//! Git execution via CLI subprocess.
//!
//! All operations run in ephemeral temporary directories and use HTTPS
//! with token authentication via `http.extraHeader` (never in argv or URLs).
//! Designed to be called behind `tokio::task::spawn_blocking`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine;
use tempfile::TempDir;
use thiserror::Error;

mod reword;
pub use reword::{CommitMapping, RewordOperation, validate_reword_message};

#[derive(Debug, Error)]
pub enum GitExecError {
    #[error("invalid {command} output: {reason}")]
    InvalidOutput {
        command: &'static str,
        reason: &'static str,
    },
    #[error("git command failed: {command}\nstderr: {stderr}")]
    CommandFailed { command: String, stderr: String },
    #[error("failed to spawn git: {0}")]
    Spawn(#[from] std::io::Error),
    #[error("failed to create temporary directory: {0}")]
    TempDir(String),
}

/// Result of a successful commit + push operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitCommitResult {
    pub commit_sha: String,
}

/// Builds the `http.extraHeader` value for git token authentication.
/// Uses HTTP Basic auth with "forge-mcp" as the username.
fn auth_header(token: &str) -> String {
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("forge-mcp:{token}"));
    format!("Authorization: Basic {credentials}")
}

fn identity_env(
    base_env: &[(String, String)],
    author: Option<(&str, &str)>,
    committer: (&str, &str),
) -> Vec<(String, String)> {
    let mut env = base_env.to_vec();
    if let Some((name, email)) = author {
        env.push(("GIT_AUTHOR_NAME".to_string(), name.to_string()));
        env.push(("GIT_AUTHOR_EMAIL".to_string(), email.to_string()));
    }
    env.push(("GIT_COMMITTER_NAME".to_string(), committer.0.to_string()));
    env.push(("GIT_COMMITTER_EMAIL".to_string(), committer.1.to_string()));
    env
}

/// An operation to apply during an interactive rebase.
#[derive(Clone, Debug)]
pub enum RebaseOperation {
    Drop { commit: String },
    Fixup { commit: String, into: String },
}

/// Entry mode from a raw Git diff, including the absent side of an add or delete.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryMode {
    Absent,
    Regular,
    Executable,
    Symlink,
    Gitlink,
}

impl EntryMode {
    fn parse(bytes: &[u8]) -> Option<Self> {
        match bytes {
            b"000000" => Some(Self::Absent),
            b"100644" => Some(Self::Regular),
            b"100755" => Some(Self::Executable),
            b"120000" => Some(Self::Symlink),
            b"160000" => Some(Self::Gitlink),
            _ => None,
        }
    }

    fn kind(self) -> Self {
        match self {
            Self::Executable => Self::Regular,
            other => other,
        }
    }
}

/// Status of a staged path with rename detection disabled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StagedStatus {
    Added,
    Deleted,
    Modified,
    TypeChanged,
}

/// A single staged change from HEAD to the index.
#[derive(Debug, Eq, PartialEq)]
pub struct StagedChange {
    pub old_mode: EntryMode,
    pub new_mode: EntryMode,
    pub status: StagedStatus,
    pub path: Vec<u8>,
}

/// Staged changes and the complete final index, with paths in Git's byte representation.
pub struct StagedIndex {
    pub changes: Vec<StagedChange>,
    pub paths: Vec<Vec<u8>>,
}

/// A workspace backed by a temporary directory for git operations.
pub struct GitWorkspace {
    _temp_dir: TempDir,
    auth_env: Vec<(String, String)>,
    repo_path: PathBuf,
}

impl GitWorkspace {
    /// Clones a repository into a temporary directory.
    ///
    /// The `base_branch` parameter specifies which branch to check out.
    /// When `shallow` is true the clone uses `--depth=1`; when false it
    /// performs a full clone so all branches and history are available.
    /// Authentication is handled via `http.extraHeader` environment
    /// variables — the token never appears in process arguments or URLs.
    ///
    /// # Errors
    ///
    /// Returns an error if cloning fails.
    pub fn clone_repo(
        clone_url: &str,
        base_branch: &str,
        token: Option<&str>,
        shallow: bool,
    ) -> Result<Self, GitExecError> {
        let temp_dir = TempDir::new().map_err(|e| GitExecError::TempDir(e.to_string()))?;
        let repo_path = temp_dir.path().join("repo");

        let auth_env: Vec<(String, String)> = if let Some(token) = token {
            vec![
                ("GIT_CONFIG_COUNT".to_string(), "1".to_string()),
                (
                    "GIT_CONFIG_KEY_0".to_string(),
                    "http.extraHeader".to_string(),
                ),
                ("GIT_CONFIG_VALUE_0".to_string(), auth_header(token)),
            ]
        } else {
            Vec::new()
        };

        let mut args = vec!["clone", "--branch", base_branch];
        if shallow {
            args.push("--depth=1");
        }
        args.push(clone_url);
        args.push("repo");

        run_git(temp_dir.path(), &args, &auth_env)?;

        Ok(Self {
            _temp_dir: temp_dir,
            auth_env,
            repo_path,
        })
    }

    /// Creates a new branch from the current HEAD (which is `base_branch`).
    ///
    /// # Errors
    ///
    /// Returns an error if branch creation fails.
    pub fn create_branch(&self, branch_name: &str) -> Result<(), GitExecError> {
        run_git(
            &self.repo_path,
            &["checkout", "-b", branch_name],
            &self.auth_env,
        )
        .map(|_| ())
    }

    /// Applies a unified diff patch to the working directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the patch cannot be applied.
    pub fn apply_patch(&self, patch: &str) -> Result<(), GitExecError> {
        run_git_with_stdin(
            &self.repo_path,
            &["apply", "--index", "-"],
            patch,
            &self.auth_env,
        )
        .map(|_| ())
    }

    /// Reads the staged changes and final paths in this private workspace.
    ///
    /// # Errors
    ///
    /// Returns an error if Git fails or its output contains unsupported records.
    pub fn staged_index(&self) -> Result<StagedIndex, GitExecError> {
        let changes = run_git_bytes(
            &self.repo_path,
            &[
                "diff",
                "--cached",
                "--raw",
                "-z",
                "--no-renames",
                "--no-abbrev",
                "--no-ext-diff",
                "--ignore-submodules=none",
                "HEAD",
                "--",
            ],
            &self.auth_env,
        )?;
        let changes = parse_staged_changes(&changes)?;
        let paths = run_git_bytes(
            &self.repo_path,
            &["ls-files", "--cached", "-z"],
            &self.auth_env,
        )?;
        let paths = nul_fields(&paths, "git ls-files")?
            .map(<[u8]>::to_vec)
            .collect();
        Ok(StagedIndex { changes, paths })
    }

    /// Creates a commit with the given message.
    ///
    /// # Errors
    ///
    /// Returns an error if the commit fails.
    pub fn commit(
        &self,
        message: &str,
        author_name: &str,
        author_email: &str,
    ) -> Result<GitCommitResult, GitExecError> {
        let identity_env = identity_env(
            &self.auth_env,
            Some((author_name, author_email)),
            (author_name, author_email),
        );
        run_git(&self.repo_path, &["commit", "-m", message], &identity_env)?;

        let sha = run_git(&self.repo_path, &["rev-parse", "HEAD"], &self.auth_env)?;

        Ok(GitCommitResult {
            commit_sha: sha.trim().to_string(),
        })
    }

    /// Force-pushes a branch using `--force-with-lease` to guard against
    /// concurrent updates.
    ///
    /// # Errors
    ///
    /// Returns an error if the push fails or the lease check rejects it.
    pub fn force_push_with_lease(
        &self,
        branch: &str,
        expected_old_sha: &str,
    ) -> Result<(), GitExecError> {
        run_git(
            &self.repo_path,
            &[
                "push",
                &format!("--force-with-lease=refs/heads/{branch}:{expected_old_sha}"),
                "origin",
                branch,
            ],
            &self.auth_env,
        )
        .map(|_| ())
    }

    /// Returns `true` if there are merge commits between `base` and HEAD.
    ///
    /// # Errors
    ///
    /// Returns an error if the git command fails.
    pub fn has_merge_commits(&self, base: &str) -> Result<bool, GitExecError> {
        let output = run_git(
            &self.repo_path,
            &["rev-list", "--merges", &format!("{base}..HEAD")],
            &self.auth_env,
        )?;
        Ok(!output.trim().is_empty())
    }

    /// Lists commit SHAs between `base` and HEAD in chronological order.
    ///
    /// # Errors
    ///
    /// Returns an error if the git command fails.
    pub fn list_commits_in_range(&self, base: &str) -> Result<Vec<String>, GitExecError> {
        let output = run_git(
            &self.repo_path,
            &["rev-list", "--reverse", &format!("{base}..HEAD")],
            &self.auth_env,
        )?;
        Ok(output
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect())
    }

    /// Finds the merge base of two refs.
    ///
    /// # Errors
    ///
    /// Returns an error if the git command fails.
    pub fn merge_base(&self, ref_a: &str, ref_b: &str) -> Result<String, GitExecError> {
        let output = run_git(
            &self.repo_path,
            &["merge-base", ref_a, ref_b],
            &self.auth_env,
        )?;
        Ok(output.trim().to_string())
    }

    /// Pushes the current branch to the remote.
    ///
    /// # Errors
    ///
    /// Returns an error if the push fails.
    pub fn push_branch(&self, branch_name: &str) -> Result<(), GitExecError> {
        run_git(
            &self.repo_path,
            &["push", "-u", "origin", branch_name],
            &self.auth_env,
        )
        .map(|_| ())
    }

    /// Runs a rebase with programmatic operations using explicit
    /// cherry-picks.
    ///
    /// Instead of relying on `git rebase -i` with a sequence editor
    /// script, this method manually cherry-picks each commit and
    /// applies fixup operations via `cherry-pick --no-commit` + amend.
    /// This avoids issues where `git rebase -i` silently drops new
    /// files introduced by the target commit during fixup squashing
    /// (observed with SHA-256 repositories).
    ///
    /// # Errors
    ///
    /// Returns an error if any cherry-pick or amend fails. On failure,
    /// the branch is restored to its original state.
    pub fn rebase_interactive(
        &self,
        merge_base: &str,
        operations: &[RebaseOperation],
        committer_name: &str,
        committer_email: &str,
    ) -> Result<(), GitExecError> {
        // Build operation maps
        let mut drops: HashSet<&str> = HashSet::new();
        let mut fixup_sources: HashSet<&str> = HashSet::new();
        let mut fixup_by_target: HashMap<&str, Vec<&str>> = HashMap::new();

        for op in operations {
            match op {
                RebaseOperation::Drop { commit } => {
                    drops.insert(commit);
                }
                RebaseOperation::Fixup { commit, into } => {
                    fixup_sources.insert(commit);
                    fixup_by_target
                        .entry(into.as_str())
                        .or_default()
                        .push(commit);
                }
            }
        }

        // Get commit list and save current state for rollback
        let commits = self.list_commits_in_range(merge_base)?;
        let branch = run_git(
            &self.repo_path,
            &["rev-parse", "--abbrev-ref", "HEAD"],
            &self.auth_env,
        )?
        .trim()
        .to_string();
        let original_head = self.rev_parse("HEAD")?;

        // Order fixup sources by their position in the commit list so
        // they are applied in chronological order.
        for sources in fixup_by_target.values_mut() {
            sources.sort_by_key(|s| {
                commits
                    .iter()
                    .position(|c| c.as_str() == *s)
                    .unwrap_or(usize::MAX)
            });
        }

        // Detach HEAD at merge base
        run_git(
            &self.repo_path,
            &["checkout", "--detach", merge_base],
            &self.auth_env,
        )
        .inspect_err(|_| {
            let _ = self.restore_branch(&branch, &original_head);
        })?;

        let committer_env = identity_env(&self.auth_env, None, (committer_name, committer_email));

        // Process each commit in order
        for commit in &commits {
            let sha = commit.as_str();

            if drops.contains(sha) || fixup_sources.contains(sha) {
                continue;
            }

            // Cherry-pick this commit
            if let Err(e) = run_git(&self.repo_path, &["cherry-pick", sha], &committer_env) {
                let _ = run_git(&self.repo_path, &["cherry-pick", "--abort"], &self.auth_env);
                let _ = self.restore_branch(&branch, &original_head);
                return Err(e);
            }

            // Apply fixup sources for this target
            if let Some(sources) = fixup_by_target.get(sha) {
                for source in sources {
                    if let Err(e) = self.apply_fixup(source, &committer_env) {
                        let _ = self.restore_branch(&branch, &original_head);
                        return Err(e);
                    }
                }
            }
        }

        // Update the branch ref to the new HEAD and check it out
        let new_head = self.rev_parse("HEAD")?;
        run_git(
            &self.repo_path,
            &["branch", "-f", &branch, &new_head],
            &self.auth_env,
        )?;
        run_git(&self.repo_path, &["checkout", &branch], &self.auth_env)?;

        Ok(())
    }

    /// Applies a single fixup commit on top of the current HEAD.
    fn apply_fixup(
        &self,
        source: &str,
        committer_env: &[(String, String)],
    ) -> Result<(), GitExecError> {
        if let Err(e) = run_git(
            &self.repo_path,
            &["cherry-pick", "--no-commit", source],
            &self.auth_env,
        ) {
            let _ = run_git(&self.repo_path, &["cherry-pick", "--abort"], &self.auth_env);
            return Err(e);
        }

        run_git(
            &self.repo_path,
            &["commit", "--amend", "--no-edit"],
            committer_env,
        )
        .map(|_| ())
    }

    /// Restores a branch to a known good state after a failed rebase.
    fn restore_branch(&self, branch: &str, original_head: &str) -> Result<(), GitExecError> {
        let _ = run_git(&self.repo_path, &["checkout", "-f", branch], &self.auth_env);
        run_git(
            &self.repo_path,
            &["reset", "--hard", original_head],
            &self.auth_env,
        )
        .map(|_| ())
    }

    /// Rebases the current branch onto the given ref.
    ///
    /// This performs a non-interactive `git rebase <base_ref>`, replaying
    /// all branch commits on top of the target ref.
    ///
    /// # Errors
    ///
    /// Returns an error if the rebase fails (e.g. due to conflicts).
    pub fn rebase_onto(
        &self,
        base_ref: &str,
        committer_name: &str,
        committer_email: &str,
    ) -> Result<(), GitExecError> {
        let committer_env = identity_env(&self.auth_env, None, (committer_name, committer_email));
        run_git(&self.repo_path, &["rebase", base_ref], &committer_env).map(|_| ())
    }

    /// Resolves a refspec to a full SHA.
    ///
    /// # Errors
    ///
    /// Returns an error if the git command fails.
    pub fn rev_parse(&self, refspec: &str) -> Result<String, GitExecError> {
        let output = run_git(&self.repo_path, &["rev-parse", refspec], &self.auth_env)?;
        Ok(output.trim().to_string())
    }
}

fn nul_fields<'a>(
    output: &'a [u8],
    command: &'static str,
) -> Result<impl Iterator<Item = &'a [u8]>, GitExecError> {
    let fields = if output.is_empty() {
        None
    } else {
        Some(
            output
                .strip_suffix(b"\0")
                .ok_or(GitExecError::InvalidOutput {
                    command,
                    reason: "missing NUL terminator",
                })?,
        )
    };
    let fields = fields
        .into_iter()
        .flat_map(|bytes| bytes.split(|&byte| byte == 0));
    if fields.clone().any(<[u8]>::is_empty) {
        return Err(GitExecError::InvalidOutput {
            command,
            reason: "empty NUL-delimited field",
        });
    }
    Ok(fields)
}

fn parse_staged_changes(output: &[u8]) -> Result<Vec<StagedChange>, GitExecError> {
    let mut fields = nul_fields(output, "git diff --cached --raw")?;
    let mut changes = Vec::new();
    while let Some(header) = fields.next() {
        let invalid = || GitExecError::InvalidOutput {
            command: "git diff --cached --raw",
            reason: "malformed or unsupported raw record",
        };
        let (old_mode, new_mode, status) = parse_staged_header(header).ok_or_else(invalid)?;
        let path = fields.next().ok_or_else(invalid)?.to_vec();
        changes.push(StagedChange {
            old_mode,
            new_mode,
            status,
            path,
        });
    }
    Ok(changes)
}

fn parse_staged_header(header: &[u8]) -> Option<(EntryMode, EntryMode, StagedStatus)> {
    let mut fields = header.strip_prefix(b":")?.split(|&byte| byte == b' ');
    let old_mode = EntryMode::parse(fields.next()?)?;
    let new_mode = EntryMode::parse(fields.next()?)?;
    let old_id = fields.next()?;
    let new_id = fields.next()?;
    let status = fields.next()?;
    if fields.next().is_some()
        || !matches!(old_id.len(), 40 | 64)
        || old_id.len() != new_id.len()
        || !valid_staged_id(old_id, old_mode)
        || !valid_staged_id(new_id, new_mode)
    {
        return None;
    }
    let status = match (status, old_mode, new_mode) {
        (b"A", EntryMode::Absent, new) if new != EntryMode::Absent => StagedStatus::Added,
        (b"D", old, EntryMode::Absent) if old != EntryMode::Absent => StagedStatus::Deleted,
        (b"M", old, new) if old != EntryMode::Absent && old.kind() == new.kind() => {
            StagedStatus::Modified
        }
        (b"T", old, new)
            if old != EntryMode::Absent && new != EntryMode::Absent && old.kind() != new.kind() =>
        {
            StagedStatus::TypeChanged
        }
        _ => return None,
    };
    Some((old_mode, new_mode, status))
}

fn valid_staged_id(id: &[u8], mode: EntryMode) -> bool {
    id.iter().all(u8::is_ascii_hexdigit)
        && id.iter().all(|&byte| byte == b'0') == (mode == EntryMode::Absent)
}

fn run_git(
    cwd: &Path,
    args: &[&str],
    extra_env: &[(String, String)],
) -> Result<String, GitExecError> {
    let bytes = run_git_bytes(cwd, args, extra_env)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn run_git_bytes(
    cwd: &Path,
    args: &[&str],
    extra_env: &[(String, String)],
) -> Result<Vec<u8>, GitExecError> {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd).args(args);
    cmd.env("GIT_TERMINAL_PROMPT", "0");

    for (key, value) in extra_env {
        cmd.env(key, value);
    }

    let output = cmd.output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        return Err(GitExecError::CommandFailed {
            command: format!("git {}", args.join(" ")),
            stderr,
        });
    }

    Ok(output.stdout)
}

fn run_git_with_stdin(
    cwd: &Path,
    args: &[&str],
    stdin_data: &str,
    extra_env: &[(String, String)],
) -> Result<String, GitExecError> {
    use std::io::Write;
    use std::process::Stdio;

    let mut cmd = Command::new("git");
    cmd.current_dir(cwd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.env("GIT_TERMINAL_PROMPT", "0");

    for (key, value) in extra_env {
        cmd.env(key, value);
    }

    let mut child = cmd.spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_data.as_bytes())
            .map_err(GitExecError::Spawn)?;
    }

    let output = child.wait_with_output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        return Err(GitExecError::CommandFailed {
            command: format!("git {}", args.join(" ")),
            stderr,
        });
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    #[test]
    fn staged_raw_records_preserve_path_bytes_and_reject_bad_frames() {
        let deleted_link = ":120000 000000 1111111111111111111111111111111111111111 0000000000000000000000000000000000000000 D";
        let record = [deleted_link.as_bytes(), b"\0dir/line\nwith\xffbytes\0"].concat();
        let changes = super::parse_staged_changes(&record).expect("parse raw diff");
        assert_eq!(
            changes,
            [super::StagedChange {
                old_mode: super::EntryMode::Symlink,
                new_mode: super::EntryMode::Absent,
                status: super::StagedStatus::Deleted,
                path: b"dir/line\nwith\xffbytes".to_vec(),
            }]
        );
        assert!(super::parse_staged_changes(&record[..record.len() - 1]).is_err());
        assert!(super::parse_staged_changes(&[deleted_link.as_bytes(), b"\0"].concat()).is_err());
        assert!(super::parse_staged_changes(&[deleted_link.as_bytes(), b"\0\0"].concat()).is_err());
        assert!(
            super::parse_staged_changes(
                &[
                    deleted_link.replace(" D", " R100").as_bytes(),
                    b"\0source\0destination\0",
                ]
                .concat()
            )
            .is_err()
        );
        assert!(
            super::parse_staged_changes(
                &[
                    deleted_link.replace("000000 ", "100644 ").as_bytes(),
                    b"\0path\0",
                ]
                .concat()
            )
            .is_err()
        );
        assert!(super::nul_fields(b"first\0last", "git ls-files").is_err());
        assert!(super::nul_fields(b"first\0\0last\0", "git ls-files").is_err());
    }

    use super::*;

    #[test]
    fn auth_header_encodes_correctly() {
        let header = auth_header("test-token");
        assert_eq!(header, "Authorization: Basic Zm9yZ2UtbWNwOnRlc3QtdG9rZW4=");
        let encoded = header
            .strip_prefix("Authorization: Basic ")
            .expect("strip prefix");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("base64 decode");
        assert_eq!(
            String::from_utf8(decoded).expect("utf8 decode"),
            "forge-mcp:test-token"
        );
    }

    #[test]
    fn full_workflow_with_local_repo() {
        let empty_env = Vec::new();

        // Create a bare "remote" repo
        let remote_dir = TempDir::new().expect("temp dir");
        run_git(
            remote_dir.path(),
            &["init", "--bare", "remote.git"],
            &empty_env,
        )
        .expect("run command");
        let remote_path = remote_dir.path().join("remote.git");

        // Create initial commit in a working copy
        let init_dir = TempDir::new().expect("temp dir");
        let init_path = init_dir.path().join("work");
        run_git(
            init_dir.path(),
            &["clone", remote_path.to_str().expect("path to str"), "work"],
            &empty_env,
        )
        .expect("run command");
        std::fs::write(init_path.join("README.md"), "# Hello\n").expect("write file");
        run_git(&init_path, &["add", "README.md"], &empty_env).expect("run command");
        run_git(
            &init_path,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@test",
                "commit",
                "-m",
                "init",
            ],
            &empty_env,
        )
        .expect("run command");
        run_git(
            &init_path,
            &["push", "-u", "origin", "HEAD:main"],
            &empty_env,
        )
        .expect("run command");

        // Now test our workspace — clone from base_branch "main"
        let workspace = GitWorkspace::clone_repo(
            &format!("file://{}", remote_path.display()),
            "main",
            None,
            true,
        )
        .expect("clone repo");

        workspace
            .create_branch("agent/test-branch")
            .expect("create branch");
        run_git(
            &workspace.repo_path,
            &["config", "user.name", "opencode-agent"],
            &workspace.auth_env,
        )
        .expect("configure unrelated repository author name");
        run_git(
            &workspace.repo_path,
            &["config", "user.email", "opencode-agent@example.test"],
            &workspace.auth_env,
        )
        .expect("configure unrelated repository author email");

        let patch = "\
diff --git a/README.md b/README.md
index 7e59600..1234567 100644
--- a/README.md
+++ b/README.md
@@ -1 +1,2 @@
 # Hello
+World
";
        workspace.apply_patch(patch).expect("apply patch");

        let result = workspace
            .commit("test: add world", "Test Agent", "agent@test")
            .expect("commit");
        assert!(!result.commit_sha.is_empty());
        assert_eq!(
            commit_identity(&workspace, &result.commit_sha),
            (
                "Test Agent".to_string(),
                "agent@test".to_string(),
                "Test Agent".to_string(),
                "agent@test".to_string(),
            )
        );

        workspace
            .push_branch("agent/test-branch")
            .expect("push branch");

        // Verify the branch exists on the remote
        let branches = run_git(&remote_path, &["branch"], &empty_env).expect("run command");
        assert!(branches.contains("agent/test-branch"));
    }

    /// Helper: create a bare remote with an initial commit on "main".
    fn setup_remote_with_initial_commit() -> (TempDir, PathBuf) {
        let empty_env = Vec::new();
        let remote_dir = TempDir::new().expect("temp dir");
        run_git(
            remote_dir.path(),
            &["init", "--bare", "remote.git"],
            &empty_env,
        )
        .expect("run command");
        let remote_path = remote_dir.path().join("remote.git");

        let init_dir = TempDir::new().expect("temp dir");
        let init_path = init_dir.path().join("work");
        run_git(
            init_dir.path(),
            &["clone", remote_path.to_str().expect("path to str"), "work"],
            &empty_env,
        )
        .expect("run command");
        std::fs::write(init_path.join("README.md"), "# Hello\n").expect("write file");
        run_git(&init_path, &["add", "README.md"], &empty_env).expect("run command");
        run_git(
            &init_path,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@test",
                "commit",
                "-m",
                "init",
            ],
            &empty_env,
        )
        .expect("run command");
        run_git(
            &init_path,
            &["push", "-u", "origin", "HEAD:main"],
            &empty_env,
        )
        .expect("run command");

        (remote_dir, remote_path)
    }

    /// Helper: add a commit to a workspace.
    fn add_commit(
        workspace: &GitWorkspace,
        filename: &str,
        content: &str,
        message: &str,
    ) -> String {
        std::fs::write(workspace.repo_path.join(filename), content).expect("write file");
        run_git(
            &workspace.repo_path,
            &["add", filename],
            &workspace.auth_env,
        )
        .expect("run command");
        workspace
            .commit(message, "Test", "test@test")
            .expect("commit")
            .commit_sha
    }

    fn add_commit_as(
        workspace: &GitWorkspace,
        filename: &str,
        content: &str,
        message: &str,
        author_name: &str,
        author_email: &str,
    ) -> String {
        std::fs::write(workspace.repo_path.join(filename), content).expect("write file");
        run_git(
            &workspace.repo_path,
            &["add", filename],
            &workspace.auth_env,
        )
        .expect("run command");
        workspace
            .commit(message, author_name, author_email)
            .expect("commit")
            .commit_sha
    }

    fn commit_identity(workspace: &GitWorkspace, commit: &str) -> (String, String, String, String) {
        let output = run_git(
            &workspace.repo_path,
            &["show", "-s", "--format=%an%x00%ae%x00%cn%x00%ce", commit],
            &workspace.auth_env,
        )
        .expect("inspect commit identity");
        let fields: Vec<_> = output.split('\0').map(str::trim).collect();
        assert_eq!(fields.len(), 4);
        (
            fields[0].to_string(),
            fields[1].to_string(),
            fields[2].to_string(),
            fields[3].to_string(),
        )
    }

    #[test]
    fn failing_commit_does_not_expose_identity_email() {
        let (_remote_dir, remote_path) = setup_remote_with_initial_commit();
        let remote_url = format!("file://{}", remote_path.display());
        let workspace =
            GitWorkspace::clone_repo(&remote_url, "main", None, true).expect("clone repo");
        let sensitive_email = "sensitive-commits@example.test";

        let error = workspace
            .commit("nothing to commit", "Global Committer", sensitive_email)
            .expect_err("empty commit should fail")
            .to_string();

        assert!(!error.contains(sensitive_email));
    }

    #[test]
    fn interactive_rebase_preserves_authors_and_replaces_committers() {
        let (_remote_dir, remote_path) = setup_remote_with_initial_commit();
        let remote_url = format!("file://{}", remote_path.display());
        let workspace =
            GitWorkspace::clone_repo(&remote_url, "main", None, false).expect("clone repo");
        workspace
            .create_branch("agent/identity-rebase")
            .expect("create branch");

        add_commit_as(
            &workspace,
            "alice.txt",
            "alice",
            "alice commit",
            "Alice Author",
            "alice@example.test",
        );
        add_commit_as(
            &workspace,
            "bob.txt",
            "bob",
            "bob commit",
            "Bob Author",
            "bob@example.test",
        );
        let merge_base = workspace
            .merge_base("HEAD", "origin/main")
            .expect("merge base");

        workspace
            .rebase_interactive(&merge_base, &[], "Global Committer", "global@example.test")
            .expect("rewrite commits");

        let commits = workspace
            .list_commits_in_range(&merge_base)
            .expect("list rewritten commits");
        assert_eq!(commits.len(), 2);
        assert_eq!(
            commit_identity(&workspace, &commits[0]),
            (
                "Alice Author".to_string(),
                "alice@example.test".to_string(),
                "Global Committer".to_string(),
                "global@example.test".to_string(),
            )
        );
        assert_eq!(
            commit_identity(&workspace, &commits[1]),
            (
                "Bob Author".to_string(),
                "bob@example.test".to_string(),
                "Global Committer".to_string(),
                "global@example.test".to_string(),
            )
        );
    }

    #[test]
    fn rebase_fixup_squashes_commit_into_target() {
        let (_remote_dir, remote_path) = setup_remote_with_initial_commit();
        let remote_url = format!("file://{}", remote_path.display());

        // Clone, create branch, add 3 commits
        let ws = GitWorkspace::clone_repo(&remote_url, "main", None, false).expect("clone repo");
        ws.create_branch("agent/test-rebase")
            .expect("create branch");

        let sha1 = add_commit(&ws, "file1.txt", "content1", "commit 1");
        let sha2 = add_commit(&ws, "file2.txt", "content2", "commit 2");
        let sha3 = add_commit(&ws, "file3.txt", "content3", "commit 3");

        ws.push_branch("agent/test-rebase").expect("push branch");

        // Capture tree before rebase
        let tree_before = ws.rev_parse("HEAD^{tree}").expect("rev parse");

        // Compute merge base
        let mb = ws.merge_base("HEAD", "origin/main").expect("merge base");

        // Verify we have 3 commits
        let commits = ws.list_commits_in_range(&mb).expect("list commits");
        assert_eq!(commits.len(), 3);
        assert_eq!(commits[0], sha1);
        assert_eq!(commits[1], sha2);
        assert_eq!(commits[2], sha3);

        // Fixup commit 3 into commit 1
        ws.rebase_interactive(
            &mb,
            &[RebaseOperation::Fixup {
                commit: sha3.clone(),
                into: sha1.clone(),
            }],
            "Test Committer",
            "committer@test",
        )
        .expect("rebase interactive");

        // Tree should be identical
        let tree_after = ws.rev_parse("HEAD^{tree}").expect("rev parse");
        assert_eq!(tree_before, tree_after);

        // Should now have 2 commits
        let commits_after = ws.list_commits_in_range(&mb).expect("list commits");
        assert_eq!(commits_after.len(), 2);
        for commit in commits_after {
            let (author_name, author_email, committer_name, committer_email) =
                commit_identity(&ws, &commit);
            assert_eq!(author_name, "Test");
            assert_eq!(author_email, "test@test");
            assert_eq!(committer_name, "Test Committer");
            assert_eq!(committer_email, "committer@test");
        }
    }

    #[test]
    fn rebase_drop_removes_commit() {
        let (_remote_dir, remote_path) = setup_remote_with_initial_commit();
        let remote_url = format!("file://{}", remote_path.display());

        let ws = GitWorkspace::clone_repo(&remote_url, "main", None, false).expect("clone repo");
        ws.create_branch("agent/test-drop").expect("create branch");

        add_commit(&ws, "file1.txt", "content1", "commit 1");
        let sha2 = add_commit(&ws, "file2.txt", "content2", "commit 2");
        add_commit(&ws, "file3.txt", "content3", "commit 3");

        ws.push_branch("agent/test-drop").expect("push branch");

        let mb = ws.merge_base("HEAD", "origin/main").expect("merge base");

        let commits = ws.list_commits_in_range(&mb).expect("list commits");
        assert_eq!(commits.len(), 3);

        // Drop commit 2
        ws.rebase_interactive(
            &mb,
            &[RebaseOperation::Drop {
                commit: sha2.clone(),
            }],
            "Test Committer",
            "committer@test",
        )
        .expect("rebase interactive");

        // Should now have 2 commits
        let commits_after = ws.list_commits_in_range(&mb).expect("list commits");
        assert_eq!(commits_after.len(), 2);

        // file2.txt should not exist (its commit was dropped)
        assert!(!ws.repo_path.join("file2.txt").exists());

        // file1.txt and file3.txt should still exist
        assert!(ws.repo_path.join("file1.txt").exists());
        assert!(ws.repo_path.join("file3.txt").exists());
    }

    #[test]
    fn rebase_drop_and_fixup_combined() {
        let (_remote_dir, remote_path) = setup_remote_with_initial_commit();
        let remote_url = format!("file://{}", remote_path.display());

        let ws = GitWorkspace::clone_repo(&remote_url, "main", None, false).expect("clone repo");
        ws.create_branch("agent/test-drop-fixup")
            .expect("create branch");

        let sha1 = add_commit(&ws, "file1.txt", "content1", "commit 1");
        let sha2 = add_commit(&ws, "file2.txt", "content2", "commit 2");
        let sha3 = add_commit(&ws, "file3.txt", "content3", "commit 3");

        ws.push_branch("agent/test-drop-fixup")
            .expect("push branch");
        let mb = ws.merge_base("HEAD", "origin/main").expect("merge base");

        // Drop commit 2, fixup commit 3 into commit 1
        ws.rebase_interactive(
            &mb,
            &[
                RebaseOperation::Drop {
                    commit: sha2.clone(),
                },
                RebaseOperation::Fixup {
                    commit: sha3.clone(),
                    into: sha1.clone(),
                },
            ],
            "Test Committer",
            "committer@test",
        )
        .expect("rebase interactive");

        let commits_after = ws.list_commits_in_range(&mb).expect("list commits");
        assert_eq!(commits_after.len(), 1);

        // file2.txt dropped, file1.txt and file3.txt squashed into one commit
        assert!(!ws.repo_path.join("file2.txt").exists());
        assert!(ws.repo_path.join("file1.txt").exists());
        assert!(ws.repo_path.join("file3.txt").exists());
    }

    #[test]
    fn rebase_fixup_multiple_into_same_target() {
        let (_remote_dir, remote_path) = setup_remote_with_initial_commit();
        let remote_url = format!("file://{}", remote_path.display());

        let ws = GitWorkspace::clone_repo(&remote_url, "main", None, false).expect("clone repo");
        ws.create_branch("agent/test-multi-fixup")
            .expect("create branch");

        let sha1 = add_commit(&ws, "file1.txt", "content1", "commit 1");
        let sha2 = add_commit(&ws, "file2.txt", "content2", "commit 2");
        let sha3 = add_commit(&ws, "file3.txt", "content3", "commit 3");

        let tree_before = ws.rev_parse("HEAD^{tree}").expect("rev parse");
        let mb = ws.merge_base("HEAD", "origin/main").expect("merge base");

        // Fixup both 2 and 3 into 1 — should result in single commit
        ws.rebase_interactive(
            &mb,
            &[
                RebaseOperation::Fixup {
                    commit: sha2.clone(),
                    into: sha1.clone(),
                },
                RebaseOperation::Fixup {
                    commit: sha3.clone(),
                    into: sha1.clone(),
                },
            ],
            "Test Committer",
            "committer@test",
        )
        .expect("rebase interactive");

        let tree_after = ws.rev_parse("HEAD^{tree}").expect("rev parse");
        assert_eq!(tree_before, tree_after);

        let commits_after = ws.list_commits_in_range(&mb).expect("list commits");
        assert_eq!(commits_after.len(), 1);
    }

    #[test]
    fn rebase_onto_replays_commits_on_updated_base() {
        let (_remote_dir, remote_path) = setup_remote_with_initial_commit();
        let remote_url = format!("file://{}", remote_path.display());
        let empty_env: Vec<(String, String)> = vec![];

        // Clone and create a branch with commits
        let ws = GitWorkspace::clone_repo(&remote_url, "main", None, false).expect("clone repo");
        ws.create_branch("agent/test-rebase-onto")
            .expect("create branch");

        add_commit(&ws, "branch1.txt", "branch content 1", "branch commit 1");
        add_commit(&ws, "branch2.txt", "branch content 2", "branch commit 2");

        ws.push_branch("agent/test-rebase-onto")
            .expect("push branch");

        // Simulate main advancing: clone fresh, add a commit to main, push
        let advance_dir = tempfile::TempDir::new().expect("temp dir");
        let advance_path = advance_dir.path().join("work");
        run_git(
            advance_dir.path(),
            &[
                "clone",
                "--branch",
                "main",
                remote_path.to_str().expect("path to str"),
                "work",
            ],
            &empty_env,
        )
        .expect("run command");
        std::fs::write(advance_path.join("main-update.txt"), "new main content")
            .expect("write file");
        run_git(&advance_path, &["add", "main-update.txt"], &empty_env).expect("run command");
        run_git(
            &advance_path,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@test",
                "commit",
                "-m",
                "advance main",
            ],
            &empty_env,
        )
        .expect("run command");
        run_git(&advance_path, &["push", "origin", "main"], &empty_env).expect("run command");

        // Fetch latest main into our workspace
        run_git(&ws.repo_path, &["fetch", "origin", "main"], &ws.auth_env).expect("run command");

        // Verify our branch doesn't have the main update yet
        assert!(!ws.repo_path.join("main-update.txt").exists());

        // Rebase onto updated main
        ws.rebase_onto("origin/main", "Test Committer", "committer@test")
            .expect("rebase onto");

        // Branch should now have the main update
        assert!(ws.repo_path.join("main-update.txt").exists());
        // Branch commits should still be present
        assert!(ws.repo_path.join("branch1.txt").exists());
        assert!(ws.repo_path.join("branch2.txt").exists());

        // Merge base should now be at the tip of origin/main
        let mb = ws.merge_base("HEAD", "origin/main").expect("merge base");
        let origin_main = ws.rev_parse("origin/main").expect("rev parse");
        assert_eq!(mb, origin_main);

        // Should still have 2 branch commits
        let commits = ws.list_commits_in_range(&mb).expect("list commits");
        assert_eq!(commits.len(), 2);
        for commit in commits {
            assert_eq!(
                commit_identity(&ws, &commit),
                (
                    "Test".to_string(),
                    "test@test".to_string(),
                    "Test Committer".to_string(),
                    "committer@test".to_string(),
                )
            );
        }
    }

    /// Helper: add a multi-file commit to a workspace.
    fn add_multi_file_commit(
        workspace: &GitWorkspace,
        files: &[(&str, &str)],
        message: &str,
    ) -> String {
        for (filename, content) in files {
            if let Some(parent) = Path::new(filename).parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(workspace.repo_path.join(parent)).expect("create dir");
            }
            std::fs::write(workspace.repo_path.join(filename), content).expect("write file");
            run_git(
                &workspace.repo_path,
                &["add", filename],
                &workspace.auth_env,
            )
            .expect("run command");
        }
        workspace
            .commit(message, "Test", "test@test")
            .expect("commit")
            .commit_sha
    }

    #[test]
    fn rebase_fixup_preserves_new_files_from_target() {
        let (_remote_dir, remote_path) = setup_remote_with_initial_commit();
        let remote_url = format!("file://{}", remote_path.display());

        let ws = GitWorkspace::clone_repo(&remote_url, "main", None, false).expect("clone repo");
        ws.create_branch("agent/test-fixup-newfiles")
            .expect("create branch");

        // Commit 1 (target): modifies existing file AND introduces new files
        // This matches the bug scenario from issue #77
        let sha1 = add_multi_file_commit(
            &ws,
            &[
                ("README.md", "# Hello\npub mod memory;\npub mod store;\n"),
                ("src/store.rs", "pub struct Store;\n"),
                ("src/memory.rs", "pub struct Memory;\n"),
            ],
            "add store traits and in-memory implementation",
        );

        // Commit 2 (fixup): modifies the files introduced by commit 1
        let sha2 = add_multi_file_commit(
            &ws,
            &[
                (
                    "src/store.rs",
                    "pub struct Store {\n    pub data: Vec<u8>,\n}\n",
                ),
                (
                    "src/memory.rs",
                    "pub struct Memory {\n    pub data: Vec<u8>,\n}\n",
                ),
            ],
            "return owned values from store traits",
        );

        ws.push_branch("agent/test-fixup-newfiles")
            .expect("push branch");

        // Capture tree before rebase
        let tree_before = ws.rev_parse("HEAD^{tree}").expect("rev parse");
        let mb = ws.merge_base("HEAD", "origin/main").expect("merge base");

        let commits = ws.list_commits_in_range(&mb).expect("list commits");
        assert_eq!(commits.len(), 2);

        // Fixup commit 2 into commit 1
        ws.rebase_interactive(
            &mb,
            &[RebaseOperation::Fixup {
                commit: sha2.clone(),
                into: sha1.clone(),
            }],
            "Test Committer",
            "committer@test",
        )
        .expect("rebase interactive");

        // Tree should be identical after fixup
        let tree_after = ws.rev_parse("HEAD^{tree}").expect("rev parse");
        assert_eq!(
            tree_before, tree_after,
            "tree changed after fixup — new files likely dropped"
        );

        // Should now have 1 commit
        let commits_after = ws.list_commits_in_range(&mb).expect("list commits");
        assert_eq!(commits_after.len(), 1);

        // Both new files must still exist with the fixup content
        assert!(
            ws.repo_path.join("src/store.rs").exists(),
            "src/store.rs was dropped"
        );
        assert!(
            ws.repo_path.join("src/memory.rs").exists(),
            "src/memory.rs was dropped"
        );

        let store_content =
            std::fs::read_to_string(ws.repo_path.join("src/store.rs")).expect("read file");
        assert!(
            store_content.contains("Vec<u8>"),
            "store.rs should have fixup content"
        );
    }

    #[test]
    fn rebase_no_merge_commits() {
        let (_remote_dir, remote_path) = setup_remote_with_initial_commit();
        let remote_url = format!("file://{}", remote_path.display());

        let ws = GitWorkspace::clone_repo(&remote_url, "main", None, false).expect("clone repo");
        ws.create_branch("agent/test-linear")
            .expect("create branch");
        add_commit(&ws, "file1.txt", "c1", "commit 1");

        let mb = ws.merge_base("HEAD", "origin/main").expect("merge base");
        assert!(!ws.has_merge_commits(&mb).expect("has merge commits"));
    }
}
