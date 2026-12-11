use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use domain::diff::validate_diff;
use domain::policy::{PolicyConfig, PolicyContext};
use git_exec::GitWorkspace;

use super::{
    Arc, CommitPatchRequest, FakeForgeAdapter, ForgeCredential, InMemoryAuditSink,
    RepositoryWriteService, ServiceError, WriteOrchestrator, commit_patch_test_request,
    default_authorized,
};
use crate::validate_staged_patch;

const BRANCH: &str = "agent/patch-regression";
const LINK: &str = "obsolete-link";
const PROTECTED: &str = ".github/settings";
const LIVE: &str = "pkg/vallumd-9999.ebuild";
const OBSOLETE: &str = "pkg/vallumd-0.1.5.ebuild";
const RETAINED: &str = "pkg/vallumd-0.2.3.ebuild";
const TARGET: &str = "vallumd-9999.ebuild";
const LIVE_CONTENT: &str = "EAPI=8\n";
const OLD_CHECKSUM: &str = "EBUILD vallumd-0.1.5.ebuild 7 BLAKE2B 42553454d4797191c2960df638ccd04d5e8c34674f53ffebebd198c240c6011d241ca9e567b3036bbaf8ce16a708e6fa1dc8880aeab20ddf2cc7c7df7662123b SHA512 a8cf1c13e1f7dc7d4e045013556717688cd5e957a6ff39783612f4527d75d4d4cdeb086006c16290decb3370a38edd93c9afddd724ce09024dec6841d7405080\n";
const NEW_CHECKSUM: &str = "EBUILD vallumd-0.2.3.ebuild 7 BLAKE2B 42553454d4797191c2960df638ccd04d5e8c34674f53ffebebd198c240c6011d241ca9e567b3036bbaf8ce16a708e6fa1dc8880aeab20ddf2cc7c7df7662123b SHA512 a8cf1c13e1f7dc7d4e045013556717688cd5e957a6ff39783612f4527d75d4d4cdeb086006c16290decb3370a38edd93c9afddd724ce09024dec6841d7405080\n";

fn git(dir: &Path, args: &[&str]) -> Vec<u8> {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run Git");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).expect("Git text is UTF-8")
}

#[derive(Debug, Eq, PartialEq)]
struct Snapshot {
    sha: String,
    tree: BTreeMap<Vec<u8>, Vec<u8>>,
}

struct PatchRepo {
    temp: tempfile::TempDir,
    work: PathBuf,
    bare: PathBuf,
}

impl PatchRepo {
    fn new(seed: impl FnOnce(&Path)) -> Self {
        let temp = tempfile::tempdir().expect("create test directory");
        git(temp.path(), &["init", "--bare", "remote.git"]);
        git(temp.path(), &["init", "-b", BRANCH, "work"]);
        let work = temp.path().join("work");
        let bare = temp.path().join("remote.git");
        git(&work, &["config", "user.name", "Patch Tests"]);
        git(&work, &["config", "user.email", "patch@example.test"]);
        git(&work, &["config", "core.quotePath", "true"]);
        seed(&work);
        git(&work, &["add", "--all"]);
        git(&work, &["commit", "-m", "Seed fixture"]);
        git(&work, &["push", bare.to_str().expect("bare path"), BRANCH]);
        Self { temp, work, bare }
    }

    fn git(&self, args: &[&str]) -> Vec<u8> {
        git(&self.work, args)
    }

    fn staged_patch(&self, options: &[&str]) -> String {
        self.git(&["add", "--all"]);
        let mut args = vec!["diff", "--cached", "--binary", "--no-ext-diff"];
        args.extend_from_slice(options);
        text(self.git(&args))
    }

    fn snapshot(&self) -> Snapshot {
        let sha = text(git(&self.bare, &["rev-parse", BRANCH]))
            .trim()
            .to_owned();
        let tree = git(&self.bare, &["ls-tree", "-r", "-z", &sha])
            .split(|&byte| byte == 0)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                let delimiter = entry
                    .iter()
                    .position(|&byte| byte == b'\t')
                    .expect("tree path");
                (entry[delimiter + 1..].to_vec(), entry[..delimiter].to_vec())
            })
            .collect();
        Snapshot { sha, tree }
    }

    fn blob(&self, path: &str) -> Vec<u8> {
        git(&self.bare, &["show", &format!("{BRANCH}:{path}")])
    }

    fn request(&self, patch: String) -> CommitPatchRequest {
        let mut request = commit_patch_test_request(
            &self.bare,
            "patch-agent",
            BRANCH,
            "fixture",
            domain::CommitAuthor {
                name: "Patch Tests".into(),
                email: "patch@example.test".into(),
            },
        );
        request.commit_message = "Apply generated fixture patch".into();
        request.existing_branch = true;
        request.patch = patch;
        request
    }

    async fn publish(&self, patch: String, policy: PolicyConfig) -> Result<String, ServiceError> {
        let orchestrator = WriteOrchestrator::new(
            Arc::new(FakeForgeAdapter::default()),
            Arc::new(InMemoryAuditSink::new()),
            None,
        );
        orchestrator
            .commit_patch(
                self.request(patch),
                domain::policy::AuthorizedWrite { policy },
                &ForgeCredential { token: None },
            )
            .await
            .map(|response| response.commit_sha)
    }

    async fn reject(
        &self,
        patch: String,
        policy: PolicyConfig,
        original: &Snapshot,
    ) -> ServiceError {
        let error = self.publish(patch, policy).await.expect_err("reject patch");
        assert_eq!(&self.snapshot(), original);
        error
    }
}

fn seed_policy_files(dir: &Path) {
    fs::create_dir(dir.join(".github")).expect("create protected directory");
    fs::write(dir.join(PROTECTED), b"protected fixture\n").expect("write protected file");
    fs::write(dir.join("allowed"), b"allowed fixture\n").expect("write allowed file");
    fs::write(dir.join("source"), b"unrelated copy source\n").expect("write copy source");
    symlink("missing-target", dir.join(LINK)).expect("create dangling link");
}

#[tokio::test]
async fn commit_patch_publishes_vallumd_cleanup_atomically() {
    let repo = PatchRepo::new(|dir| {
        fs::create_dir(dir.join("pkg")).expect("create package");
        fs::write(dir.join(LIVE), LIVE_CONTENT).expect("write live ebuild");
        symlink(TARGET, dir.join(OBSOLETE)).expect("create obsolete link");
        symlink(TARGET, dir.join(RETAINED)).expect("create retained link");
        fs::write(
            dir.join("pkg/Manifest"),
            format!("{OLD_CHECKSUM}{NEW_CHECKSUM}"),
        )
        .expect("write original Manifest");
    });
    let original = repo.snapshot();
    fs::remove_file(repo.work.join(OBSOLETE)).expect("remove obsolete link");
    fs::write(repo.work.join("pkg/Manifest"), NEW_CHECKSUM).expect("update Manifest");
    let patch = repo.staged_patch(&[]);
    let returned = repo
        .publish(patch, PolicyConfig::default())
        .await
        .expect("publish cleanup");
    let mut actual = repo.snapshot();
    assert_eq!(actual.sha, returned);
    assert_ne!(original.sha, returned);
    assert_eq!(
        text(git(&repo.bare, &["rev-parse", &format!("{returned}^")])).trim(),
        original.sha
    );
    assert_eq!(repo.blob("pkg/Manifest"), NEW_CHECKSUM.as_bytes());
    assert_eq!(repo.blob(RETAINED), TARGET.as_bytes());
    assert!(actual.tree[RETAINED.as_bytes()].starts_with(b"120000 blob "));
    assert_eq!(actual.tree[LIVE.as_bytes()], original.tree[LIVE.as_bytes()]);
    let mut expected = original.tree;
    assert!(expected.remove(OBSOLETE.as_bytes()).is_some());
    assert_ne!(
        expected.remove(b"pkg/Manifest".as_slice()),
        actual.tree.remove(b"pkg/Manifest".as_slice())
    );
    assert_eq!(actual.tree, expected);
    let checkout = repo.temp.path().join("published");
    git(
        repo.temp.path(),
        &["clone", "-b", BRANCH, "remote.git", "published"],
    );
    assert_eq!(
        fs::read_link(checkout.join(RETAINED)).expect("retained link"),
        Path::new(TARGET)
    );
    assert_eq!(
        fs::read(checkout.join(RETAINED)).expect("resolve link"),
        LIVE_CONTENT.as_bytes()
    );
}

#[tokio::test]
async fn commit_patch_rejects_link_creation_modification_and_replacement() {
    let repo = PatchRepo::new(seed_policy_files);
    let original = repo.snapshot();
    for change in [
        "create",
        "retarget",
        "regular",
        "reverse",
        "descendants",
        "multi-section",
    ] {
        let link = repo.work.join(LINK);
        match change {
            "create" => symlink("missing-target", repo.work.join("added-link")).expect("add link"),
            "reverse" => {
                let path = repo.work.join("allowed");
                fs::remove_file(&path).expect("remove regular file");
                symlink("missing-target", path).expect("replace with link");
            }
            other => {
                fs::remove_file(&link).expect("remove original link");
                match other {
                    "retarget" => symlink("different-target", &link).expect("retarget link"),
                    "descendants" => {
                        fs::create_dir(&link).expect("replace link with directory");
                        fs::write(link.join("file"), b"regular content\n").expect("add descendant");
                    }
                    "regular" | "multi-section" => {
                        fs::write(&link, b"regular content\n").expect("replace with regular file");
                    }
                    _ => unreachable!(),
                }
                if other == "multi-section" {
                    fs::write(repo.work.join("allowed"), b"additional edit\n").expect("edit file");
                }
            }
        }
        let patch = repo.staged_patch(&["--no-renames"]);
        if change == "regular" || change == "multi-section" {
            assert_eq!(
                patch
                    .matches("diff --git a/obsolete-link b/obsolete-link\n")
                    .count(),
                2
            );
        }
        let error = repo.reject(patch, PolicyConfig::default(), &original).await;
        assert!(
            matches!(
                error,
                ServiceError::Validation(_) | ServiceError::GitExec(_)
            ),
            "{change}: {error}"
        );
        if change == "descendants" {
            assert!(error.to_string().contains("descendants"), "{error}");
        }
        repo.git(&["reset", "--hard", "HEAD"]);
    }
}

#[tokio::test]
async fn commit_patch_checks_every_path_in_a_mixed_patch() {
    let repo = PatchRepo::new(seed_policy_files);
    let original = repo.snapshot();
    fs::remove_file(repo.work.join(LINK)).expect("delete link");
    let deletion = repo.staged_patch(&[]);
    for malformed in [
        concat!(
            "diff --git a/allowed b/allowed\n",
            "--- a/source\n",
            "+++ b/allowed\n",
            "@@ -1 +1 @@\n",
            "-absent fixture preimage\n",
            "+unused\n"
        ),
        concat!(
            "diff --git a/.github/settings b/missing\n",
            "rename from absent-source\n",
            "rename to missing\n"
        ),
        concat!(
            "diff --git a/.github/settings b/missing\n",
            "copy from absent-source\n",
            "copy to missing\n"
        ),
    ] {
        let error = repo
            .reject(
                format!("{deletion}{malformed}"),
                PolicyConfig::default(),
                &original,
            )
            .await;
        assert!(matches!(error, ServiceError::Validation(_)), "{error}");
    }

    for (source, destination, copy) in [
        (PROTECTED, "copied", true),
        (PROTECTED, "moved", false),
        ("allowed", ".github/moved", false),
    ] {
        if copy {
            fs::copy(repo.work.join(source), repo.work.join(destination))
                .expect("copy protected source");
        } else {
            fs::rename(repo.work.join(source), repo.work.join(destination))
                .expect("rename fixture");
        }
        let patch = repo.staged_patch(&["-M", "-C", "--find-copies-harder"]);
        assert!(patch.contains(if copy { "copy from " } else { "rename from " }));
        let error = repo.reject(patch, PolicyConfig::default(), &original).await;
        assert!(
            matches!(error, ServiceError::PolicyDenied { .. }),
            "{error}"
        );
        repo.git(&["reset", "--hard", "HEAD"]);
        fs::remove_file(repo.work.join(LINK)).expect("delete link");
    }

    fs::rename(repo.work.join("allowed"), repo.work.join("moved")).expect("rename allowed file");
    fs::copy(repo.work.join("source"), repo.work.join("copied")).expect("copy allowed source");
    let patch = repo.staged_patch(&["-M", "-C", "--find-copies-harder"]);
    assert!(patch.contains("rename from allowed\n"));
    assert!(patch.contains("copy from source\n"));
    let sha = repo
        .publish(patch, PolicyConfig::default())
        .await
        .expect("publish allowed copy and rename");
    let actual = repo.snapshot();
    assert_eq!(actual.sha, sha);
    assert!(!actual.tree.contains_key(b"allowed".as_slice()));
    assert!(!actual.tree.contains_key(LINK.as_bytes()));
    assert_eq!(
        actual.tree[b"moved".as_slice()],
        original.tree[b"allowed".as_slice()]
    );
    assert_eq!(
        actual.tree[b"copied".as_slice()],
        original.tree[b"source".as_slice()]
    );
    assert_eq!(
        actual.tree[PROTECTED.as_bytes()],
        original.tree[PROTECTED.as_bytes()]
    );
}

fn check_staged(
    repo: &PatchRepo,
    patch: &str,
    declared: &[&str],
    expected: &[&str],
) -> ServiceError {
    let workspace =
        GitWorkspace::clone_repo(repo.bare.to_str().expect("bare path"), BRANCH, None, false)
            .expect("clone for staged gate");
    workspace.apply_patch(patch).expect("stage Git patch");
    let staged = workspace.staged_index().expect("read real staged records");
    let request = repo.request(String::new());
    let mut context = PolicyContext {
        action: "commit_patch".to_owned(),
        agent: request.agent,
        repository: request.repository,
        target_branch: request.new_branch,
        touched_paths: declared
            .iter()
            .map(|path| path.as_bytes().to_vec())
            .collect(),
    };
    let expected: HashSet<_> = expected
        .iter()
        .map(|path| path.as_bytes().to_vec())
        .collect();
    validate_staged_patch(
        &staged,
        &mut context,
        &default_authorized().policy,
        &expected,
    )
    .expect_err("staged gate rejects fixture")
}

#[test]
fn commit_patch_staged_gate_requires_coverage_and_applies_actual_policy() {
    let repo = PatchRepo::new(seed_policy_files);
    let original = repo.snapshot();
    fs::remove_file(repo.work.join(LINK)).expect("delete dangling link");
    fs::write(repo.work.join(PROTECTED), b"changed protected fixture\n")
        .expect("edit protected file");
    let patch = repo.staged_patch(&[]);
    let error = check_staged(&repo, &patch, &[LINK], &[LINK]);
    assert!(
        matches!(error, ServiceError::Validation(reason) if reason.contains("not declared") && reason.contains(PROTECTED))
    );
    let error = check_staged(&repo, &patch, &[LINK, PROTECTED], &[LINK]);
    assert!(matches!(error, ServiceError::PolicyDenied { reasons } if reasons.contains(PROTECTED)));
    repo.git(&["reset", "--hard", "HEAD"]);

    fs::write(repo.work.join("allowed"), b"ordinary change\n").expect("edit allowed file");
    let patch = repo.staged_patch(&[]);
    let error = check_staged(&repo, &patch, &[], &[]);
    assert!(
        matches!(error, ServiceError::Validation(reason) if reason.contains("not declared") && reason.contains("allowed"))
    );
    let error = check_staged(&repo, &patch, &["allowed", LINK], &[LINK]);
    assert!(
        matches!(error, ServiceError::Validation(reason) if reason.contains("missing from staged changes"))
    );
    repo.git(&["reset", "--hard", "HEAD"]);
    fs::remove_file(repo.work.join(LINK)).expect("delete dangling link");
    let patch = repo.staged_patch(&[]);
    let error = check_staged(&repo, &patch, &[LINK], &[]);
    assert!(
        matches!(error, ServiceError::Validation(reason) if reason.contains("not a declared symlink deletion"))
    );
    assert_eq!(repo.snapshot(), original);
}

#[tokio::test]
async fn commit_patch_keeps_header_like_hunk_data_in_additions_and_removals() {
    for (adding, delete_link) in [(true, false), (false, false), (true, true), (false, true)] {
        let content = if adding {
            b"++ \"b/looks quoted\"\n".as_slice()
        } else {
            b"retained context\n"
        };
        let repo = PatchRepo::new(|dir| {
            seed_policy_files(dir);
            if !adding {
                fs::write(
                    dir.join("header-like.txt"),
                    [content, b"-- \"a/looks quoted\""].concat(),
                )
                .expect("seed text with a header-like final line");
            }
        });
        let original = repo.snapshot();
        fs::write(repo.work.join("header-like.txt"), content).expect("write expected content");
        let standalone = repo.staged_patch(&[]);
        for headers in [
            "--- \"a/extra\"\n+++ \"b/extra\"\n",
            "--- a/extra\n+++ b/extra\n",
        ] {
            let error = repo
                .reject(
                    format!("{standalone}{headers}"),
                    PolicyConfig::default(),
                    &original,
                )
                .await;
            assert!(matches!(error, ServiceError::Validation(_)), "{error}");
        }
        if delete_link {
            fs::remove_file(repo.work.join(LINK)).expect("delete dangling link");
        }
        let patch = repo.staged_patch(&[]);
        let sha = repo
            .publish(patch, PolicyConfig::default())
            .await
            .expect("publish header-like data patch");
        let actual = repo.snapshot();
        assert_eq!(actual.sha, sha);
        assert_eq!(actual.tree.contains_key(LINK.as_bytes()), !delete_link);
        assert_eq!(repo.blob("header-like.txt"), content);
    }
}

#[tokio::test]
async fn commit_patch_authorizes_and_publishes_byte_exact_symlink_paths() {
    for (path, neighbor, protection, git_path, escaped) in [
        (
            b"pkg b/link".as_slice(),
            b"pkg b/link-other".as_slice(),
            "pkg b/",
            "pkg b/link",
            "pkg b/link",
        ),
        (
            "pkg/café".as_bytes(),
            "pkg/cafè".as_bytes(),
            "pkg/café/",
            r#""a/pkg/caf\303\251""#,
            r"pkg/caf\xc3\xa9",
        ),
        (
            b"raw/name\xff".as_slice(),
            "raw/name�".as_bytes(),
            "raw/",
            r#""a/raw/name\377""#,
            r"raw/name\xff",
        ),
    ] {
        let file_path = Path::new(OsStr::from_bytes(path));
        let neighbor_path = Path::new(OsStr::from_bytes(neighbor));
        let repo = PatchRepo::new(|dir| {
            fs::create_dir_all(dir.join(file_path.parent().expect("path directory")))
                .expect("create directory");
            fs::write(dir.join("target"), b"live target content\n").expect("write target");
            symlink("../target", dir.join(file_path)).expect("create link to delete");
            symlink("../target", dir.join(neighbor_path)).expect("create neighboring link");
        });
        let original = repo.snapshot();
        fs::remove_file(repo.work.join(file_path)).expect("delete exact path");
        let patch = repo.staged_patch(&[]);
        assert!(patch.contains(git_path), "{patch}");
        let summary = validate_diff(&patch).expect("parse generated path");
        assert_eq!(summary.files[0].path, path);
        assert!(summary.files[0].deletes_symlink);
        let policy = PolicyConfig {
            protected_paths: vec![protection.to_owned()],
            ..PolicyConfig::default()
        };
        let error = repo.reject(patch.clone(), policy, &original).await;
        assert!(
            matches!(error, ServiceError::PolicyDenied { reasons } if reasons.contains(&format!("'{escaped}'")))
        );
        let sha = repo
            .publish(patch, PolicyConfig::default())
            .await
            .expect("delete authorized path");
        let actual = repo.snapshot();
        assert_eq!(actual.sha, sha);
        let mut expected = original.tree;
        assert!(
            expected
                .remove(path)
                .expect("original mode")
                .starts_with(b"120000 blob ")
        );
        assert_eq!(actual.tree, expected);
        assert_eq!(repo.blob("target"), b"live target content\n");
    }
}
