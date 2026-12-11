//! Whole-stream redaction and canonical UTF-8 output boundaries.

use std::ops::Range;

const REPLACEMENT: &str = "[REDACTED]";
const SCAN_BYTES: usize = 4 * 1024;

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
    let mut first_bytes = [false; 256];
    for secret in &policy {
        first_bytes[usize::from(secret.as_bytes()[0])] = true;
    }
    let mut offset = 0;
    let mut scan_end = 0;
    while offset < decoded.len() {
        if offset >= scan_end {
            check_deadline()?;
            scan_end = offset.saturating_add(SCAN_BYTES).min(decoded.len());
            while !decoded.is_char_boundary(scan_end) {
                scan_end -= 1;
            }
        }
        let suffix = &decoded[offset..];
        let ordinary = decoded.as_bytes()[offset..scan_end]
            .iter()
            .position(|&byte| first_bytes[usize::from(byte)])
            .unwrap_or(scan_end - offset);
        let secret = (ordinary == 0)
            .then(|| policy.iter().find(|s| suffix.starts_with(**s)))
            .flatten();
        let (piece, consumed) = if let Some(secret) = secret {
            (REPLACEMENT, secret.len())
        } else {
            let n = if ordinary > 0 {
                ordinary
            } else {
                suffix.chars().next().map_or(0, char::len_utf8)
            };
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
            let spans = &mut canonical.redactions;
            if spans.len() == spans.capacity() {
                let capacity = spans
                    .capacity()
                    .saturating_mul(2)
                    .max(1)
                    .min(maximum / REPLACEMENT.len());
                spans
                    .try_reserve_exact(capacity - spans.len())
                    .map_err(|_| limit())?;
            }
            spans.push(canonical.text.len()..end);
        }
        if end > canonical.text.capacity() {
            let capacity = end
                .max(canonical.text.capacity().saturating_mul(2))
                .min(maximum);
            canonical
                .text
                .try_reserve_exact(capacity - canonical.text.len())
                .map_err(|_| limit())?;
        }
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
