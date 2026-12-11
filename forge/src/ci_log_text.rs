//! Whole-stream redaction and canonical UTF-8 output boundaries.

use std::ops::Range;

/// Canonical stream with explicit loss and indivisible replacement boundaries.
#[derive(Debug)]
pub struct CanonicalText {
    /// Complete redacted text, with original separators preserved.
    pub text: String,
    /// Atomic replacement spans in `text`.
    pub redactions: Vec<Range<usize>>,
    /// Invalid source bytes were replaced with Unicode replacement scalars.
    pub lossy: bool,
}
pub(crate) fn redact<E>(
    decoded: &str,
    lossy: bool,
    secrets: &[&str],
    maximum: usize,
    check_deadline: impl Fn() -> Result<(), E>,
    limit: impl Fn() -> E,
) -> Result<CanonicalText, E> {
    let mut policy: Vec<_> = secrets.iter().copied().filter(|s| !s.is_empty()).collect();
    policy.sort_unstable_by_key(|s| std::cmp::Reverse(s.len()));
    policy.dedup();
    let mut canonical = CanonicalText {
        text: String::new(),
        redactions: Vec::new(),
        lossy,
    };
    let mut offset = 0;
    while offset < decoded.len() {
        check_deadline()?;
        let suffix = &decoded[offset..];
        let secret = policy.iter().find(|s| suffix.starts_with(**s));
        let (piece, consumed) = if let Some(secret) = secret {
            ("[REDACTED]", secret.len())
        } else {
            let n = suffix.chars().next().map_or(0, char::len_utf8);
            (&suffix[..n], n)
        };
        let end = canonical
            .text
            .len()
            .checked_add(piece.len())
            .ok_or_else(&limit)?;
        if end > maximum {
            return Err(limit());
        }
        if secret.is_some() {
            canonical.redactions.try_reserve(1).map_err(|_| limit())?;
            canonical.redactions.push(canonical.text.len()..end);
        }
        canonical
            .text
            .try_reserve(piece.len())
            .map_err(|_| limit())?;
        canonical.text.push_str(piece);
        offset = offset.checked_add(consumed).ok_or_else(&limit)?;
    }
    check_deadline()?;
    Ok(canonical)
}
impl CanonicalText {
    pub(crate) fn boundary(&self, offset: usize) -> bool {
        self.text.is_char_boundary(offset)
            && self
                .redactions
                .get(self.redactions.partition_point(|span| span.end <= offset))
                .is_none_or(|span| span.start >= offset)
    }

    pub(crate) fn next_unit_bytes(&self, offset: usize) -> usize {
        self.redactions
            .get(self.redactions.partition_point(|span| span.start < offset))
            .filter(|span| span.start == offset)
            .map_or_else(
                || self.text[offset..].chars().next().map_or(0, char::len_utf8),
                Range::len,
            )
    }
}
