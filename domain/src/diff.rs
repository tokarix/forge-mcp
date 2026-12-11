//! Validates Git patch structure and accounts for every named path.

use thiserror::Error;

use crate::{escape_repository_path, validate_repository_path_bytes};

/// Maximum number of files allowed in a single patch.
const MAX_DIFF_FILES: usize = 100;

/// Maximum total bytes allowed in a single patch.
const MAX_DIFF_BYTES: usize = 1_048_576; // 1 MiB

#[derive(Debug, Error)]
pub enum DiffError {
    #[error("binary file detected: {path}")]
    BinaryFile { path: String },
    #[error("diff exceeds maximum size of {max} bytes")]
    ExceedsBudget { max: usize },
    #[error("invalid diff header: {reason}")]
    InvalidHeader { reason: String },
    #[error("invalid path in diff: {reason}")]
    InvalidPath { reason: String },
    #[error("submodule change detected: {path}")]
    SubmoduleChange { path: String },
    #[error("symlink mode change detected: {path}")]
    SymlinkChange { path: String },
    #[error("too many files in diff: {count} exceeds limit of {max}")]
    TooManyFiles { count: usize, max: usize },
}

/// A single file touched by the diff.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiffFileSummary {
    pub is_deleted: bool,
    pub is_new: bool,
    pub path: Vec<u8>,
    pub source_path: Option<Vec<u8>>,
    pub deletes_symlink: bool,
}

/// Result of validating a unified diff.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiffValidationResult {
    pub files: Vec<DiffFileSummary>,
    pub total_bytes: usize,
}

/// Validates a Git-generated unified patch and resolves its paths to bytes.
///
/// Every file header must agree with the corresponding Git operand. Binary
/// and submodule patches, symlink creation or modification, and patches over
/// the size or file budget are rejected. A declared symlink deletion must
/// still be verified against the staged index before committing.
///
/// # Errors
///
/// Returns a diff error for unsupported or inconsistent patch content.
pub fn validate_diff(patch: &str) -> Result<DiffValidationResult, DiffError> {
    let total_bytes = patch.len();
    if total_bytes > MAX_DIFF_BYTES {
        return Err(DiffError::ExceedsBudget {
            max: MAX_DIFF_BYTES,
        });
    }

    if !patch.is_empty() && !patch.ends_with('\n') {
        return Err(invalid_header(
            "unterminated patch line",
            patch.rsplit('\n').next().unwrap_or_default(),
        ));
    }
    let mut lines = patch.split_terminator('\n').peekable();
    let mut files = Vec::new();
    while let Some(line) = lines.next() {
        let header = line.strip_prefix("diff --git ").ok_or_else(|| {
            invalid_header(
                "traditional unified diff not supported; patch must use git diff format",
                line,
            )
        })?;
        if files.len() == MAX_DIFF_FILES {
            return Err(DiffError::TooManyFiles {
                count: files.len() + 1,
                max: MAX_DIFF_FILES,
            });
        }
        let section = std::iter::from_fn(|| {
            (!lines.peek()?.starts_with("diff --git "))
                .then(|| lines.next())
                .flatten()
        });
        files.push(parse_section(header, section)?);
    }
    Ok(DiffValidationResult { files, total_bytes })
}

impl DiffValidationResult {
    /// Returns all named destinations and sources, including copy sources.
    pub fn paths(&self) -> impl Iterator<Item = &[u8]> {
        self.files.iter().flat_map(|file| {
            std::iter::once(file.path.as_slice()).chain(file.source_path.as_deref())
        })
    }
}

fn invalid_header(reason: &str, data: &str) -> DiffError {
    DiffError::InvalidHeader {
        reason: format!("{reason}: {}", escape_repository_path(data.as_bytes())),
    }
}

#[derive(Default)]
struct ExtendedHeaders<'a> {
    new_file: Option<&'a str>,
    deleted_file: Option<&'a str>,
    old_mode: Option<&'a str>,
    new_mode: Option<&'a str>,
    index: Option<&'a str>,
    rename_from: Option<&'a str>,
    rename_to: Option<&'a str>,
    copy_from: Option<&'a str>,
    copy_to: Option<&'a str>,
    similarity: Option<&'a str>,
    dissimilarity: Option<&'a str>,
}

impl<'a> ExtendedHeaders<'a> {
    fn read(&mut self, line: &'a str) -> Result<(), DiffError> {
        if line.starts_with("Binary files ") || line == "GIT binary patch" {
            return Err(DiffError::BinaryFile {
                path: escape_repository_path(line.as_bytes()),
            });
        }
        if line.starts_with("Subproject commit ") {
            return Err(DiffError::SubmoduleChange {
                path: escape_repository_path(line.as_bytes()),
            });
        }
        let (slot, value) = [
            ("new file mode ", &mut self.new_file),
            ("deleted file mode ", &mut self.deleted_file),
            ("old mode ", &mut self.old_mode),
            ("new mode ", &mut self.new_mode),
            ("index ", &mut self.index),
            ("rename from ", &mut self.rename_from),
            ("rename to ", &mut self.rename_to),
            ("copy from ", &mut self.copy_from),
            ("copy to ", &mut self.copy_to),
            ("similarity index ", &mut self.similarity),
            ("dissimilarity index ", &mut self.dissimilarity),
        ]
        .into_iter()
        .find_map(|(prefix, slot)| Some((slot, line.strip_prefix(prefix)?)))
        .ok_or_else(|| invalid_header("unexpected extended or file header", line))?;
        if slot.replace(value).is_some() {
            return Err(invalid_header("duplicate extended header", line));
        }
        Ok(())
    }

    fn change(&self, header: &str) -> Result<Change, DiffError> {
        let change = match (
            self.new_file,
            self.deleted_file,
            self.rename_from,
            self.rename_to,
            self.copy_from,
            self.copy_to,
        ) {
            (Some(_), None, None, None, None, None) => Change::Add,
            (None, Some(_), None, None, None, None) => Change::Delete,
            (None, None, Some(_), Some(_), None, None) => Change::Rename,
            (None, None, None, None, Some(_), Some(_)) => Change::Copy,
            (None, None, None, None, None, None) => Change::Edit,
            _ => {
                return Err(invalid_header(
                    "incomplete or conflicting change headers",
                    header,
                ));
            }
        };
        let mode_pair = self.old_mode.zip(self.new_mode);
        if self.old_mode.is_some() != self.new_mode.is_some()
            || mode_pair.is_some_and(|(old, new)| old == new)
            || (mode_pair.is_some() && matches!(change, Change::Add | Change::Delete))
            || (self.similarity.is_some() && !change.is_transfer())
        {
            return Err(invalid_header(
                "inconsistent mode or similarity headers",
                header,
            ));
        }
        for percentage in [self.similarity, self.dissimilarity].into_iter().flatten() {
            if percentage
                .strip_suffix('%')
                .and_then(parse_number)
                .is_none_or(|n| n > 100)
            {
                return Err(invalid_header("invalid similarity percentage", percentage));
            }
        }
        Ok(change)
    }

    fn validate_modes(&self, change: Change, header: &str) -> Result<(), DiffError> {
        for mode in [self.new_file, self.old_mode, self.new_mode]
            .into_iter()
            .flatten()
        {
            validate_mode(mode, false, header)?;
        }
        if let Some(mode) = self.deleted_file {
            validate_mode(mode, true, header)?;
        }
        if let Some(index) = self.index {
            let (objects, mode) = index
                .split_once(' ')
                .map_or((index, None), |(a, b)| (a, Some(b)));
            let (old, new) = objects
                .split_once("..")
                .filter(|(old, new)| {
                    [old, new].iter().all(|oid| {
                        !oid.is_empty()
                            && oid.len() <= 64
                            && oid.bytes().all(|b| b.is_ascii_hexdigit())
                    })
                })
                .ok_or_else(|| invalid_header("invalid index object IDs", index))?;
            if old.bytes().all(|byte| byte == b'0') != (change == Change::Add)
                || new.bytes().all(|byte| byte == b'0') != (change == Change::Delete)
            {
                return Err(invalid_header(
                    "index object IDs disagree with the change",
                    index,
                ));
            }
            if let Some(mode) = mode {
                validate_mode(mode, false, header)?;
                if self.old_mode.is_some() || matches!(change, Change::Add | Change::Delete) {
                    return Err(invalid_header(
                        "index mode disagrees with extended headers",
                        index,
                    ));
                }
            }
        }
        Ok(())
    }
}

fn validate_mode(mode: &str, deleting: bool, header: &str) -> Result<(), DiffError> {
    match mode {
        "100644" | "100755" => Ok(()),
        "120000" if deleting => Ok(()),
        "120000" => Err(DiffError::SymlinkChange {
            path: escape_repository_path(header.as_bytes()),
        }),
        "160000" => Err(DiffError::SubmoduleChange {
            path: escape_repository_path(header.as_bytes()),
        }),
        _ => Err(invalid_header("unsupported file mode", mode)),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Add,
    Delete,
    Copy,
    Rename,
    Edit,
}

impl Change {
    fn is_transfer(self) -> bool {
        matches!(self, Self::Copy | Self::Rename)
    }
}

/// A file header names either a path or the absent side of an addition/deletion.
fn file_header(line: &str, prefix: &[u8]) -> Result<Option<Vec<u8>>, DiffError> {
    let bytes = line.as_bytes();
    let path = if bytes.starts_with(b"\"") {
        let (path, rest) = decode_quoted(bytes)
            .ok_or_else(|| invalid_header("malformed quoted file header", line))?;
        if !rest.is_empty() && !rest.starts_with(b"\t") {
            return Err(invalid_header(
                "expected a tab after the quoted file path",
                line,
            ));
        }
        path
    } else {
        bytes
            .split(|&byte| byte == b'\t')
            .next()
            .unwrap_or_default()
            .to_vec()
    };
    if path == b"/dev/null" {
        return Ok(None);
    }
    Ok(Some(strip_prefix(&path, prefix, line)?.to_vec()))
}

fn strip_prefix<'a>(path: &'a [u8], prefix: &[u8], header: &str) -> Result<&'a [u8], DiffError> {
    path.strip_prefix(prefix)
        .ok_or_else(|| invalid_header("incorrect path prefix", header))
}

fn agree(side: &mut Option<Vec<u8>>, path: Vec<u8>, header: &str) -> Result<(), DiffError> {
    if side.as_ref().is_some_and(|previous| *previous != path) {
        return Err(invalid_header("path-bearing headers disagree", header));
    }
    *side = Some(path);
    Ok(())
}

fn read_file_headers<'a>(
    lines: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
    old: &mut Option<Vec<u8>>,
    new: &mut Option<Vec<u8>>,
    change: Change,
    header: &str,
) -> Result<bool, DiffError> {
    let Some(from) = lines.next_if(|line| line.starts_with("--- ")) else {
        return Ok(false);
    };
    let to = lines
        .next()
        .and_then(|line| line.strip_prefix("+++ "))
        .ok_or_else(|| invalid_header("missing +++ file header", header))?;
    let from = file_header(&from[4..], b"a/")?;
    let to = file_header(to, b"b/")?;
    if from.is_none() != (change == Change::Add) || to.is_none() != (change == Change::Delete) {
        return Err(invalid_header("unexpected /dev/null side", header));
    }
    if let Some(from) = from {
        agree(old, from, header)?;
    }
    if let Some(to) = to {
        agree(new, to, header)?;
    }
    Ok(true)
}

fn parse_section<'a>(
    header: &str,
    lines: impl Iterator<Item = &'a str>,
) -> Result<DiffFileSummary, DiffError> {
    let mut lines = lines.peekable();
    let mut extended = ExtendedHeaders::default();
    while let Some(line) = lines.next_if(|line| !line.starts_with("--- ")) {
        extended.read(line)?;
    }
    let change = extended.change(header)?;
    extended.validate_modes(change, header)?;
    let mut old = extended
        .rename_from
        .or(extended.copy_from)
        .map(decode_path)
        .transpose()?;
    let mut new = extended
        .rename_to
        .or(extended.copy_to)
        .map(decode_path)
        .transpose()?;
    let has_file_headers = read_file_headers(&mut lines, &mut old, &mut new, change, header)?;
    let deletes_symlink = extended.deleted_file == Some("120000");
    if has_file_headers {
        parse_hunks(lines, change, header)?;
    } else if deletes_symlink || (change == Change::Edit && extended.old_mode.is_none()) {
        return Err(invalid_header("missing file headers", header));
    }
    let (source, destination) = resolve_operands(header, old.as_deref(), new.as_deref())?;
    if change.is_transfer() == (source == destination)
        || old.as_ref().is_some_and(|path| *path != source)
        || new.as_ref().is_some_and(|path| *path != destination)
    {
        return Err(invalid_header("path-bearing headers disagree", header));
    }
    for path in [&source, &destination] {
        validate_repository_path_bytes(path).map_err(|reason| DiffError::InvalidPath { reason })?;
    }
    Ok(DiffFileSummary {
        is_deleted: change == Change::Delete,
        is_new: change == Change::Add,
        source_path: change.is_transfer().then_some(source),
        path: destination,
        deletes_symlink,
    })
}

fn resolve_operands(
    header: &str,
    old: Option<&[u8]>,
    new: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u8>), DiffError> {
    let bytes = header.as_bytes();
    let bad_boundary = || invalid_header("cannot resolve diff operands", header);
    let (left, right) = if bytes.starts_with(b"\"") {
        let (left, remaining) = decode_quoted(bytes).ok_or_else(bad_boundary)?;
        let right = remaining.strip_prefix(b" ").ok_or_else(bad_boundary)?;
        (left, decode_path_bytes(right).ok_or_else(bad_boundary)?)
    } else {
        // Git quotes any operand containing a quote. For two unquoted operands,
        // corroborating metadata fixes a boundary by length. Without metadata
        // both sides must name the same path and therefore have equal lengths.
        let boundary = if let Some(quote) = bytes.iter().position(|&b| b == b'"') {
            quote.checked_sub(1)
        } else if let Some(old) = old {
            old.len().checked_add(2)
        } else if let Some(new) = new {
            bytes.len().checked_sub(new.len() + 3)
        } else {
            bytes.len().checked_sub(1).map(|len| len / 2)
        };
        let (left, right) = boundary
            .and_then(|i| bytes.split_at_checked(i))
            .ok_or_else(bad_boundary)?;
        let right = right.strip_prefix(b" ").ok_or_else(bad_boundary)?;
        (
            decode_path_bytes(left).ok_or_else(bad_boundary)?,
            decode_path_bytes(right).ok_or_else(bad_boundary)?,
        )
    };
    Ok((
        strip_prefix(&left, b"a/", header)?.to_vec(),
        strip_prefix(&right, b"b/", header)?.to_vec(),
    ))
}

fn decode_path(path: &str) -> Result<Vec<u8>, DiffError> {
    decode_path_bytes(path.as_bytes()).ok_or_else(|| invalid_header("malformed path", path))
}

fn decode_path_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.starts_with(b"\"") {
        let (path, remaining) = decode_quoted(bytes)?;
        remaining.is_empty().then_some(path)
    } else {
        (!bytes.iter().any(|b| matches!(b, b'"' | b'\t' | b'\r'))).then(|| bytes.to_vec())
    }
}

/// Reads a Git C-quoted operand and returns its decoded bytes and remaining input.
fn decode_quoted(bytes: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let mut bytes = bytes.strip_prefix(b"\"")?.iter();
    let mut path = Vec::new();
    while let Some(&byte) = bytes.next() {
        path.push(match byte {
            b'"' => return Some((path, bytes.as_slice())),
            b'\\' => match *bytes.next()? {
                b'a' => 7,
                b'b' => 8,
                b't' => b'\t',
                b'n' => b'\n',
                b'v' => 11,
                b'f' => 12,
                b'r' => b'\r',
                escape @ (b'"' | b'\\') => escape,
                digit @ b'0'..=b'3' => {
                    let second = bytes.next()?.checked_sub(b'0').filter(|digit| *digit < 8)?;
                    let third = bytes.next()?.checked_sub(b'0').filter(|digit| *digit < 8)?;
                    (digit - b'0') * 64 + second * 8 + third
                }
                _ => return None,
            },
            _ => byte,
        });
    }
    None
}

fn parse_number(value: &str) -> Option<usize> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn parse_range(range: &str, prefix: char) -> Option<usize> {
    let range = range.strip_prefix(prefix)?;
    let (start, count) = range.split_once(',').map_or((range, "1"), |pair| pair);
    let start = parse_number(start)?;
    let count = parse_number(count)?;
    if count != 0 {
        if start == 0 {
            return None;
        }
        start.checked_add(count - 1)?;
    }
    Some(count)
}

fn hunk_counts(line: &str) -> Option<(usize, usize)> {
    let (old, rest) = line.strip_prefix("@@ ")?.split_once(' ')?;
    let (new, rest) = rest.split_once(" @@")?;
    if !rest.is_empty() && !rest.starts_with(' ') {
        return None;
    }
    let counts = (parse_range(old, '-')?, parse_range(new, '+')?);
    (counts != (0, 0)).then_some(counts)
}

fn parse_hunks<'a>(
    mut lines: std::iter::Peekable<impl Iterator<Item = &'a str>>,
    change: Change,
    header: &str,
) -> Result<(), DiffError> {
    if lines.peek().is_none() {
        return Err(invalid_header("missing unified hunk", header));
    }
    while let Some(line) = lines.next() {
        let (mut old, mut new) =
            hunk_counts(line).ok_or_else(|| invalid_header("invalid unified hunk header", line))?;
        if (change == Change::Add && old != 0) || (change == Change::Delete && new != 0) {
            return Err(invalid_header(
                "hunk range disagrees with the absent file side",
                line,
            ));
        }
        while old != 0 || new != 0 {
            let data = lines
                .next()
                .ok_or_else(|| invalid_header("truncated unified hunk", line))?;
            let counts = match data.as_bytes().first() {
                Some(b'-') => (old.checked_sub(1), Some(new)),
                Some(b'+') => (Some(old), new.checked_sub(1)),
                Some(b' ') => (old.checked_sub(1), new.checked_sub(1)),
                _ => (None, None),
            };
            (old, new) = counts
                .0
                .zip(counts.1)
                .ok_or_else(|| invalid_header("unexpected data in unified hunk", data))?;
            lines.next_if_eq(&"\\ No newline at end of file");
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::fmt::Write;

    use super::*;

    #[test]
    fn validates_simple_patch() {
        let patch = "\
diff --git a/README.md b/README.md
index abc123..def456 100644
--- a/README.md
+++ b/README.md
@@ -1,2 +1,3 @@
 # Hello
+New line
 World
";
        let result = validate_diff(patch).expect("should be valid");
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].path, b"README.md");
        assert!(!result.files[0].is_new);
        assert!(!result.files[0].is_deleted);
    }

    #[test]
    fn validates_new_file_patch() {
        let patch = "\
diff --git a/new.txt b/new.txt
new file mode 100644
index 0000000..abc1234
--- /dev/null
+++ b/new.txt
@@ -0,0 +1 @@
+content
";
        let result = validate_diff(patch).expect("should be valid");
        assert_eq!(result.files.len(), 1);
        assert!(result.files[0].is_new);
    }

    #[test]
    fn validates_deleted_file_patch() {
        let patch = "\
diff --git a/old.txt b/old.txt
deleted file mode 100644
index abc1234..0000000
--- a/old.txt
+++ /dev/null
@@ -1 +0,0 @@
-content
";
        let result = validate_diff(patch).expect("should be valid");
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].path, b"old.txt");
        assert!(result.files[0].is_deleted);
    }

    #[test]
    fn validates_multi_file_patch() {
        let patch = "\
diff --git a/a.txt b/a.txt
--- a/a.txt
+++ b/a.txt
@@ -1 +1 @@
-old
+new
diff --git a/b.txt b/b.txt
--- a/b.txt
+++ b/b.txt
@@ -1 +1 @@
-old
+new
";
        let result = validate_diff(patch).expect("should be valid");
        assert_eq!(result.files.len(), 2);
        assert_eq!(result.files[0].path, b"a.txt");
        assert_eq!(result.files[1].path, b"b.txt");
    }

    #[test]
    fn rejects_binary_file() {
        let patch = "\
diff --git a/image.png b/image.png
Binary files /dev/null and b/image.png differ
";
        let err = validate_diff(patch).expect_err("binary should be rejected");
        assert!(matches!(err, DiffError::BinaryFile { .. }));
    }

    #[test]
    fn rejects_git_binary_patch() {
        let patch = "\
diff --git a/data.bin b/data.bin
GIT binary patch
literal 1234
";
        let err = validate_diff(patch).expect_err("git binary should be rejected");
        assert!(matches!(err, DiffError::BinaryFile { .. }));
    }

    #[test]
    fn rejects_symlink() {
        let patch = "\
diff --git a/link b/link
new file mode 120000
";
        let err = validate_diff(patch).expect_err("symlink should be rejected");
        assert!(matches!(err, DiffError::SymlinkChange { .. }));
    }

    #[test]
    fn rejects_submodule() {
        let patch = "\
diff --git a/vendor/lib b/vendor/lib
Subproject commit bbbbbbb
";
        let err = validate_diff(patch).expect_err("submodule should be rejected");
        assert!(matches!(err, DiffError::SubmoduleChange { .. }));
    }

    #[test]
    fn rejects_path_traversal_in_diff() {
        let patch = "\
diff --git a/../../../etc/passwd b/../../../etc/passwd
--- a/../../../etc/passwd
+++ b/../../../etc/passwd
@@ -1 +1 @@
-old
+new
";
        let err = validate_diff(patch).expect_err("traversal should be rejected");
        assert!(matches!(err, DiffError::InvalidPath { .. }));
    }

    #[test]
    fn rejects_oversized_patch() {
        let patch = "x".repeat(MAX_DIFF_BYTES + 1);
        let err = validate_diff(&patch).expect_err("oversized should be rejected");
        assert!(matches!(err, DiffError::ExceedsBudget { .. }));
    }

    #[test]
    fn rejects_too_many_files() {
        let mut patch = String::new();
        for i in 0..=MAX_DIFF_FILES {
            let _ = write!(
                patch,
                "diff --git a/file{i}.txt b/file{i}.txt\n--- a/file{i}.txt\n+++ b/file{i}.txt\n@@ -1 +1 @@\n-old\n+new\n"
            );
        }
        let err = validate_diff(&patch).expect_err("too many files should be rejected");
        assert!(matches!(err, DiffError::TooManyFiles { .. }));
    }

    #[test]
    fn rejects_invalid_diff_header() {
        let patch = "diff --git broken\n";
        let err = validate_diff(patch).expect_err("invalid header should be rejected");
        assert!(matches!(err, DiffError::InvalidHeader { .. }));
    }

    #[test]
    fn rejects_traditional_unified_diff() {
        let patch = "\
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -1 +1 @@
-old
+new
";
        let err = validate_diff(patch).expect_err("traditional unified diff should be rejected");
        assert!(matches!(err, DiffError::InvalidHeader { .. }));
        assert!(
            err.to_string()
                .contains("traditional unified diff not supported"),
            "error message was: {err}"
        );
    }

    #[test]
    fn rejects_smuggled_traditional_diff_after_git_section() {
        let patch = "\
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1,2 @@
 # Hello
+World
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -1 +1 @@
-old
+new
";
        let err = validate_diff(patch)
            .expect_err("smuggled traditional diff after git section should be rejected");
        assert!(matches!(err, DiffError::InvalidHeader { .. }));
    }

    #[test]
    fn rename_tracks_both_source_and_destination() {
        let patch = "\
diff --git a/.github/workflows/ci.yml b/ci.yml
similarity index 100%
rename from .github/workflows/ci.yml
rename to ci.yml
";
        let result = validate_diff(patch).expect("should be valid");
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].path, b"ci.yml");
        assert_eq!(
            result.files[0].source_path.as_deref(),
            Some(b".github/workflows/ci.yml".as_slice())
        );
    }

    #[test]
    fn parses_multiple_hunks_with_context_implicit_counts_and_newline_markers() {
        let patch = concat!(
            "diff --git a/example b/example\n",
            "--- a/example\n+++ b/example\n",
            "@@ -1,2 +1,3 @@ section label\n",
            " context\n-old\n+new\n+extra\n",
            "@@ -9,0 +11 @@\n+later\n",
            "@@ -15 +16 @@\n",
            "-old tail\n\\ No newline at end of file\n",
            "+new tail\n\\ No newline at end of file\n",
        );
        assert!(validate_diff(patch).is_ok());
    }

    #[test]
    fn rejects_bad_hunk_ranges_counts_and_marker_positions() {
        let headers = "diff --git a/f b/f\n--- a/f\n+++ b/f\n";
        for hunk in [
            "@@ -1,2 +1 @@\n-old\n+new\n",
            "@@ -1 +1 @@\n-old\n+new",
            "@@ -1 +1,2 @@\n-old\n-extra\n+new\n+more\n",
            "@@ -1 +1 @@\n-old\n+new\n+extra\n",
            "@@ -1,x +1 @@\n-old\n+new\n",
            "@@ -0 +1 @@\n-old\n+new\n",
            "@@ -1 +1 @@garbage\n-old\n+new\n",
            "@@ -1,0 +1,0 @@\n",
            "@@ -999999999999999999999999 +1 @@\n-old\n+new\n",
            "@@ -1 +1 @@\n\\ No newline at end of file\n-old\n+new\n",
            "@@ -1 +1 @@\n-old\n+new\n\\ No newline at end of file\n\\ No newline at end of file\n",
        ] {
            assert!(
                validate_diff(&format!("{headers}{hunk}")).is_err(),
                "{hunk}"
            );
        }
    }

    #[test]
    fn resolves_space_containing_operands_with_or_without_metadata() {
        let edit = "diff --git a/pkg b/link b/pkg b/link\nold mode 100644\nnew mode 100755\n";
        assert_eq!(
            validate_diff(edit).expect("same-path operands").files[0].path,
            b"pkg b/link"
        );
        let rename = concat!(
            "diff --git a/pkg b/link b/new b/link\n",
            "similarity index 100%\nrename from pkg b/link\nrename to new b/link\n",
        );
        let summary = validate_diff(rename).expect("corroborated boundaries");
        assert_eq!(
            summary.paths().collect::<Vec<_>>(),
            [b"new b/link", b"pkg b/link"]
        );
        let incomplete = "diff --git a/pkg b/link b/new b/link\nold mode 100644\nnew mode 100755\n";
        assert!(validate_diff(incomplete).is_err());
    }

    #[test]
    fn decodes_escaped_quotes_in_copy_headers_and_operands() {
        let patch = concat!(
            "diff --git \"a/pkg/so\\\"urce\" \"b/pkg/cop\\377y\"\n",
            "similarity index 100%\n",
            "copy from \"pkg/so\\\"urce\"\n",
            "copy to \"pkg/cop\\377y\"\n",
        );
        let summary = validate_diff(patch).expect("quoted copy paths");
        assert_eq!(
            summary.paths().collect::<Vec<_>>(),
            [b"pkg/cop\xffy".as_slice(), b"pkg/so\"urce"]
        );
    }

    #[test]
    fn rejects_wrong_null_side_and_incomplete_extended_headers() {
        let header = "diff --git a/file b/file\n";
        for body in [
            "rename to file\n",
            "copy from file\n",
            "old mode 100644\n",
            "new file mode 100644\ndeleted file mode 100644\n",
            "deleted file mode 120000\n",
            "deleted file mode 120000 \n--- a/file\n+++ /dev/null\n@@ -1 +0,0 @@\n-target\n",
            "deleted file mode 120000\n--- /dev/null\n+++ b/file\n@@ -0,0 +1 @@\n+target\n",
            "--- /dev/null\n+++ b/file\n@@ -0,0 +1 @@\n+target\n",
        ] {
            assert!(validate_diff(&format!("{header}{body}")).is_err(), "{body}");
        }
    }
}
