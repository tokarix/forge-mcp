//! Verified GitHub Actions job selection and strict retained-output cursors.

use std::collections::VecDeque;
use std::mem::size_of;
use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use domain::{
    CiJobLogIdentity, CiJobLogSelector, CiJobLogStatus, CiLogStart, CiStepLogOptions,
    RepositoryCiJobLogs,
};
use reqwest::StatusCode;
use reqwest::header::{
    CACHE_CONTROL, CONTENT_ENCODING, CONTENT_RANGE, ETAG, HeaderMap, HeaderValue,
    TRANSFER_ENCODING, VARY,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    ActionsError, GitHubActionsResolutionLimits, GitHubActionsResolver, GitHubWorkflowJob,
    SignedJobLogLocation, Url,
};
use crate::ForgeError;
use crate::ci_log_text::CanonicalText;

const PROFILE: &str = "github-actions-job-log-v1";
const RESPONSE_CAP: usize = 512 * 1024;

const SELECTED_RAW_BYTES: usize = 16 * 1024 * 1024;
const SELECTED_CANONICAL_BYTES: usize = 16 * 1024 * 1024;
const SELECTED_BUILDERS: usize = 2;
const CACHE_ENTRIES: usize = 4;
const CACHE_BYTES: usize = 64 * 1024 * 1024;
const CACHE_LIFETIME: Duration = Duration::from_secs(60);
const MAX_ETAG_BYTES: usize = 1024;

#[derive(Clone, Copy)]
pub(super) struct SelectedJobLimits {
    pub(super) raw_bytes: usize,
    pub(super) canonical_bytes: usize,
}

impl Default for SelectedJobLimits {
    fn default() -> Self {
        Self {
            raw_bytes: SELECTED_RAW_BYTES,
            canonical_bytes: SELECTED_CANONICAL_BYTES,
        }
    }
}

impl SelectedJobLimits {
    pub(super) fn resolution(self) -> Result<GitHubActionsResolutionLimits, ForgeError> {
        if self.canonical_bytes == 0
            || self.canonical_bytes > SELECTED_CANONICAL_BYTES
            || self.raw_bytes > SELECTED_RAW_BYTES
        {
            return Err(ForgeError::InvalidPayload(
                "Invalid GitHub Actions selected job log byte limits".into(),
            ));
        }
        GitHubActionsResolutionLimits {
            log_downloads: 1,
            log_bytes: self.raw_bytes,
            log_total_bytes: self.raw_bytes,
            ..GitHubActionsResolutionLimits::default()
        }
        .validate()
    }
}

pub(super) fn builders() -> Arc<tokio::sync::Semaphore> {
    Arc::new(tokio::sync::Semaphore::new(SELECTED_BUILDERS))
}

pub(super) fn deadline_exceeded() -> ActionsError {
    ActionsError(
        "GitHub Actions job log deadline expired. Retry the request".into(),
        CiJobLogStatus::RetrievalLimit,
    )
}

fn byte_limit(stage: &str, bytes: usize) -> ActionsError {
    ActionsError(
        format!(
            "GitHub Actions job log exceeded the {stage} limit of {bytes} bytes. Inspect the job directly in GitHub or reduce generated output"
        ),
        CiJobLogStatus::RetrievalLimit,
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    profile: String,
    version: u8,
    binding: String,
    snapshot: String,
    offset: usize,
}

impl Cursor {
    fn parse(input: &str, max_offset: usize) -> Result<Self, ActionsError> {
        if input.is_empty() || input.len() > domain::CI_LOG_MAX_CURSOR_BYTES {
            return Err(invalid_cursor());
        }
        let bytes = BASE64_URL_SAFE_NO_PAD
            .decode(input)
            .map_err(|_| invalid_cursor())?;
        let cursor: Self = serde_json::from_slice(&bytes).map_err(|_| invalid_cursor())?;
        if cursor.profile != PROFILE
            || cursor.version != 1
            || cursor.offset > max_offset
            || [&cursor.binding, &cursor.snapshot].iter().any(|digest| {
                digest.len() != 43
                    || BASE64_URL_SAFE_NO_PAD
                        .decode(digest)
                        .map_or(true, |v| v.len() != 32)
            })
        {
            return Err(invalid_cursor());
        }
        Ok(cursor)
    }

    fn encode(binding: &str, snapshot: &str, offset: usize) -> Result<String, ActionsError> {
        let bytes = serde_json::to_vec(&Self {
            profile: PROFILE.into(),
            version: 1,
            binding: binding.into(),
            snapshot: snapshot.into(),
            offset,
        })
        .map_err(|_| ActionsError::limit("cursor serialization"))?;
        Ok(BASE64_URL_SAFE_NO_PAD.encode(bytes))
    }
}

fn invalid_cursor() -> ActionsError {
    ActionsError(
        "Invalid GitHub Actions job log cursor or byte boundary".into(),
        CiJobLogStatus::InvalidCursor,
    )
}

fn known_value(value: Option<&str>, allowed: &[&str]) -> Option<String> {
    value
        .filter(|value| allowed.contains(value))
        .map(str::to_owned)
}

fn verified_identity(
    selector: CiJobLogSelector,
    job: &GitHubWorkflowJob,
) -> Result<CiJobLogIdentity, ActionsError> {
    if job.head_sha.is_empty()
        || job.head_sha.len() > 128
        || !job
            .head_sha
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(ActionsError::inconsistent(
            "GitHub Actions returned an invalid head commit".into(),
        ));
    }
    Ok(CiJobLogIdentity {
        selector,
        head_sha: job.head_sha.clone(),
        job_status: known_value(
            job.status.as_deref(),
            &[
                "completed",
                "in_progress",
                "pending",
                "queued",
                "requested",
                "waiting",
            ],
        ),
        conclusion: known_value(
            job.conclusion.as_deref(),
            &[
                "action_required",
                "cancelled",
                "failure",
                "neutral",
                "skipped",
                "stale",
                "startup_failure",
                "success",
                "timed_out",
            ],
        ),
    })
}

struct SnapshotWindow {
    start: usize,
    end: usize,
    minimum: usize,
}

impl SnapshotWindow {
    fn new(text: &CanonicalText, offset: usize, tail: bool, budget: usize) -> Self {
        let len = text.text.len();
        if tail {
            let mut start = len.saturating_sub(budget);
            while !text.boundary(start) {
                start += 1;
            }
            if start == len && len > 0 {
                let mut last = len - 1;
                while !text.boundary(last) {
                    last -= 1;
                }
                return Self {
                    start,
                    end: len,
                    minimum: len - last,
                };
            }
            return Self {
                start,
                end: len,
                minimum: 0,
            };
        }
        let mut end = offset.saturating_add(budget).min(len);
        while !text.boundary(end) {
            end -= 1;
        }
        let minimum = if end == offset {
            text.next_unit_bytes(offset)
        } else {
            0
        };
        Self {
            start: offset,
            end,
            minimum,
        }
    }
}

struct Snapshot {
    canonical: CanonicalText,
    binding: String,
    id: String,
}

type CacheKey = [u8; 32];

#[derive(Default)]
pub(super) struct SnapshotCache(Mutex<VecDeque<CachedSnapshot>>);

#[derive(Clone)]
struct CachedSnapshot {
    key: CacheKey,
    snapshot: Arc<Snapshot>,
    etag: HeaderValue,
    created: Instant,
    size: usize,
}

impl SnapshotCache {
    fn prune(entries: &mut VecDeque<CachedSnapshot>, now: Instant) {
        entries.retain(|entry| now.duration_since(entry.created) < CACHE_LIFETIME);
    }

    fn get(&self, key: CacheKey, snapshot_id: &str) -> Option<CachedSnapshot> {
        let mut entries = self.0.lock().ok()?;
        Self::prune(&mut entries, Instant::now());
        let index = entries
            .iter()
            .position(|entry| entry.key == key && entry.snapshot.id == snapshot_id)?;
        let entry = entries.remove(index)?;
        entries.push_back(entry.clone());
        Some(entry)
    }

    fn invalidate(&self, old: &CachedSnapshot) {
        if let Ok(mut entries) = self.0.lock() {
            entries.retain(|entry| {
                entry.key != old.key || !Arc::ptr_eq(&entry.snapshot, &old.snapshot)
            });
        }
    }

    fn replace(&self, key: CacheKey, snapshot: Arc<Snapshot>, etag: Option<HeaderValue>) {
        let Ok(mut entries) = self.0.lock() else {
            return;
        };
        let now = Instant::now();
        Self::prune(&mut entries, now);
        entries.retain(|entry| entry.key != key);
        let Some(etag) = etag else { return };
        let size = size_of::<CachedSnapshot>()
            + size_of::<Snapshot>()
            + 4 * size_of::<usize>()
            + snapshot.canonical.text.capacity()
            + snapshot.canonical.redactions.capacity() * size_of::<Range<usize>>()
            + snapshot.binding.capacity()
            + snapshot.id.capacity()
            + etag.as_bytes().len();
        if size > CACHE_BYTES {
            return;
        }
        let mut retained: usize = entries.iter().map(|entry| entry.size).sum();
        while entries.len() >= CACHE_ENTRIES || retained + size > CACHE_BYTES {
            let Some(entry) = entries.pop_front() else {
                return;
            };
            retained -= entry.size;
        }
        entries.push_back(CachedSnapshot {
            key,
            snapshot,
            etag,
            created: now,
            size,
        });
    }
}

fn cache_key(binding: &str, inputs: &[&str]) -> CacheKey {
    let mut hash = Sha256::new();
    for piece in std::iter::once(binding).chain(inputs.iter().copied()) {
        hash.update(piece.len().to_be_bytes());
        hash.update(piece.as_bytes());
    }
    hash.finalize().into()
}

fn cacheable_headers(headers: &HeaderMap) -> bool {
    // Conservatively skip any named or wildcard variant.
    !headers.contains_key(VARY)
        && headers.get_all(CACHE_CONTROL).iter().all(|value| {
            value.to_str().is_ok_and(|value| {
                value.split(',').all(|directive| {
                    !directive
                        .split('=')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .eq_ignore_ascii_case("no-store")
                })
            })
        })
}

fn strong_etag(headers: &HeaderMap) -> Option<&HeaderValue> {
    let mut tags = headers.get_all(ETAG).iter();
    let tag = tags.next()?;
    let bytes = tag.as_bytes();
    if tags.next().is_some() || bytes.len() > MAX_ETAG_BYTES {
        return None;
    }
    let [b'"', opaque @ .., b'"'] = bytes else {
        return None;
    };
    opaque
        .iter()
        .all(|byte| matches!(byte, b'!' | b'#'..=b'~'))
        .then_some(tag)
}

fn cacheable_etag(
    headers: &HeaderMap,
    inputs: &[&str],
    location: &SignedJobLogLocation,
) -> Option<HeaderValue> {
    if !cacheable_headers(headers) {
        return None;
    }
    let tag = strong_etag(headers)?;
    let opaque = tag.to_str().ok()?.trim_matches('"');
    if inputs
        .iter()
        .any(|secret| !secret.is_empty() && opaque.contains(secret))
        || (!opaque.is_empty()
            && (location.original.contains(opaque) || location.url.as_str().contains(opaque)))
        || location
            .url
            .query_pairs()
            .any(|(_, value)| !value.is_empty() && opaque.contains(value.as_ref()))
    {
        return None;
    }
    // Copy the validator alone so its backing allocation cannot retain other
    // response bytes.
    let mut tag = HeaderValue::from_bytes(tag.as_bytes()).ok()?;
    tag.set_sensitive(true);
    Some(tag)
}

fn revalidate(
    response: &reqwest::Response,
    cached: Option<&CachedSnapshot>,
    job_id: u64,
) -> Result<Arc<Snapshot>, ActionsError> {
    let headers = response.headers();
    if let Some(entry) = cached
        && cacheable_headers(headers)
        && !headers.contains_key(CONTENT_RANGE)
        && !headers.contains_key(CONTENT_ENCODING)
        && !headers.contains_key(TRANSFER_ENCODING)
        && strong_etag(headers) == Some(&entry.etag)
    {
        return Ok(Arc::clone(&entry.snapshot));
    }
    Err(ActionsError::download(format!(
        "GitHub Actions could not verify the retained log validator for job {job_id}. Retry the request"
    )))
}

impl Snapshot {
    fn page(
        &self,
        identity: CiJobLogIdentity,
        options: &CiStepLogOptions,
        cursor: Option<Cursor>,
    ) -> Result<RepositoryCiJobLogs, ActionsError> {
        let offset = if let Some(cursor) = cursor {
            if cursor.snapshot != self.id {
                return Err(ActionsError(
                    "GitHub Actions job log changed. Restart from beginning or tail".into(),
                    CiJobLogStatus::StaleCursor,
                ));
            }
            if !self.canonical.boundary(cursor.offset) {
                return Err(invalid_cursor());
            }
            cursor.offset
        } else {
            0
        };
        if self.canonical.text.is_empty() {
            return Err(ActionsError(
                "GitHub Actions job log is empty".into(),
                CiJobLogStatus::Unavailable,
            ));
        }
        let tail = options.start == Some(CiLogStart::Tail);
        let window = SnapshotWindow::new(&self.canonical, offset, tail, options.budget());
        if window.minimum > 0 {
            let mut page = RepositoryCiJobLogs::unavailable(
                identity.selector,
                CiJobLogStatus::RetrievalLimit,
                "The page byte limit cannot fit the next character or redaction",
            );
            page.identity = Some(identity);
            page.minimum_page_bytes = Some(window.minimum);
            return Ok(page);
        }
        let complete = window.end == self.canonical.text.len();
        let page = RepositoryCiJobLogs {
            selector: identity.selector,
            identity: Some(identity),
            status: CiJobLogStatus::Available,
            message: None,
            minimum_page_bytes: None,
            byte_offset: Some(window.start),
            text: Some(self.canonical.text[window.start..window.end].into()),
            snapshot_complete: complete,
            next_cursor: (!complete)
                .then(|| Cursor::encode(&self.binding, &self.id, window.end))
                .transpose()?,
            beginning_cursor: tail
                .then(|| Cursor::encode(&self.binding, &self.id, 0))
                .transpose()?,
        };
        if serde_json::to_vec(&page)
            .map_err(|_| ActionsError::limit("page serialization"))?
            .len()
            > RESPONSE_CAP
        {
            return Err(ActionsError::limit("serialized page byte"));
        }
        Ok(page)
    }
}

impl GitHubActionsResolver<'_> {
    pub(super) async fn selected_job_log(
        &mut self,
        selector: CiJobLogSelector,
        options: &CiStepLogOptions,
        limits: SelectedJobLimits,
    ) -> Result<RepositoryCiJobLogs, ActionsError> {
        let cursor = options
            .cursor
            .as_deref()
            .map(|input| Cursor::parse(input, limits.canonical_bytes))
            .transpose()?;
        let jobs = self
            .workflow_jobs(selector.run_id, selector.run_attempt)
            .await?;
        let job = jobs
            .iter()
            .find(|job| job.id == selector.job_id)
            .ok_or_else(|| {
                ActionsError::missing(format!(
                    "GitHub Actions job {} was not found in run {} attempt {}",
                    selector.job_id, selector.run_id, selector.run_attempt
                ))
            })?;
        if [self.token.as_deref(), self.adapter.config.token.as_deref()]
            .into_iter()
            .flatten()
            .any(|token| !token.is_empty() && job.head_sha.contains(token))
        {
            return Err(ActionsError::inconsistent(
                "GitHub Actions returned an invalid head commit".into(),
            ));
        }
        let identity = verified_identity(selector, job)?;
        let result = self.read_snapshot(&identity, options, cursor, limits).await;
        Ok(match result {
            Ok(page) => page,
            Err(error) => {
                let active = matches!(
                    identity.job_status.as_deref(),
                    Some("in_progress" | "queued" | "waiting" | "requested" | "pending")
                );
                let (message, status) = match error.1 {
                    CiJobLogStatus::Unavailable | CiJobLogStatus::NotFound if active => (
                        "GitHub Actions has not exposed retained output for this active job. Retry later".into(),
                        CiJobLogStatus::Unavailable,
                    ),
                    CiJobLogStatus::NotFound => ("GitHub Actions did not expose a log for this job".into(), CiJobLogStatus::Unavailable),
                    CiJobLogStatus::DownloadFailed if active => (
                        format!("{}. Retry later while this job is active", error.0),
                        error.1,
                    ),
                    _ => (error.0, error.1),
                };
                let mut page = RepositoryCiJobLogs::unavailable(selector, status, message);
                page.identity = Some(identity);
                page
            }
        })
    }

    async fn read_snapshot(
        &mut self,
        identity: &CiJobLogIdentity,
        options: &CiStepLogOptions,
        cursor: Option<Cursor>,
        limits: SelectedJobLimits,
    ) -> Result<RepositoryCiJobLogs, ActionsError> {
        let api = Url::parse(self.adapter.api_base()).map_err(|_| {
            ActionsError::inconsistent("Invalid configured GitHub API origin".into())
        })?;
        let material = serde_json::to_vec(&(
            PROFILE,
            "plain_utf8_v1/whole_stream_credential_redaction_v1",
            self.repository,
            api.origin().ascii_serialization(),
            api.path().trim_end_matches('/'),
            identity.selector,
            &identity.head_sha,
        ))
        .map_err(|_| ActionsError::limit("cursor binding serialization"))?;
        let binding = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(material));
        if cursor
            .as_ref()
            .is_some_and(|cursor| cursor.binding != binding)
        {
            return Err(ActionsError(
                "GitHub Actions job log cursor belongs to a different source".into(),
                CiJobLogStatus::BindingMismatch,
            ));
        }
        let snapshot = self
            .load_snapshot(identity.selector.job_id, binding, cursor.as_ref(), limits)
            .await?;
        let page = snapshot.page(identity.clone(), options, cursor)?;
        check_deadline(self.budget.deadline)?;
        Ok(page)
    }

    async fn load_snapshot(
        &mut self,
        job_id: u64,
        binding: String,
        cursor: Option<&Cursor>,
        limits: SelectedJobLimits,
    ) -> Result<Arc<Snapshot>, ActionsError> {
        let location = self.lookup_job_log(job_id).await?;
        let tokens = [self.token.clone(), self.adapter.config.token.clone()];
        let inputs = redaction_inputs(&tokens, &location);
        let key = cache_key(&binding, &inputs);
        let cache = &self.adapter.selected_log_cache;
        let permit = tokio::time::timeout_at(
            self.budget.deadline.into(),
            Arc::clone(&self.adapter.selected_log_builders).acquire_owned(),
        )
        .await
        .map_err(|_| deadline_exceeded())?
        .map_err(|_| {
            ActionsError(
                "GitHub Actions job log processing capacity is unavailable. Retry the request"
                    .into(),
                CiJobLogStatus::RetrievalLimit,
            )
        })?;
        let cached = cursor.and_then(|cursor| cache.get(key, &cursor.snapshot));
        let response = self
            .request_signed_job_log(
                job_id,
                location.url.clone(),
                cached.as_ref().map(|entry| &entry.etag),
            )
            .await?;
        if response.status() == StatusCode::NOT_MODIFIED {
            let result = revalidate(&response, cached.as_ref(), job_id);
            if result.is_err()
                && let Some(entry) = &cached
            {
                cache.invalidate(entry);
            }
            return result;
        }
        let etag = cacheable_etag(response.headers(), &inputs, &location);
        drop(cached);
        let bytes = self
            .read_signed_job_log(job_id, response, |limit| byte_limit("raw download", limit))
            .await?;
        let deadline = self.budget.deadline;
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            Snapshot::build(bytes, job_id, binding, &location, &tokens, limits, deadline)
        });
        let snapshot = tokio::time::timeout_at(deadline.into(), worker)
            .await
            .map_err(|_| deadline_exceeded())?
            .map_err(|_| ActionsError::download(format!(
                "GitHub Actions could not process the retained log for job {job_id}. Retry the request"
            )))??;
        check_deadline(deadline)?;
        let snapshot = Arc::new(snapshot);
        cache.replace(key, Arc::clone(&snapshot), etag);
        Ok(snapshot)
    }
}

fn redaction_inputs<'a>(
    tokens: &'a [Option<String>; 2],
    location: &'a SignedJobLogLocation,
) -> [&'a str; 4] {
    let [effective, configured] = tokens;
    [
        effective.as_deref().unwrap_or_default(),
        configured.as_deref().unwrap_or_default(),
        &location.original,
        location.url.as_str(),
    ]
}

fn check_deadline(deadline: Instant) -> Result<(), ActionsError> {
    if Instant::now() >= deadline {
        return Err(deadline_exceeded());
    }
    Ok(())
}

impl Snapshot {
    fn build(
        bytes: Vec<u8>,
        job_id: u64,
        binding: String,
        location: &SignedJobLogLocation,
        tokens: &[Option<String>; 2],
        limits: SelectedJobLimits,
        deadline: Instant,
    ) -> Result<Self, ActionsError> {
        let canonical = GitHubActionsResolver::canonical_job_log(
            &bytes,
            job_id,
            &redaction_inputs(tokens, location),
            limits.canonical_bytes,
            || check_deadline(deadline),
            || byte_limit("canonical UTF-8", limits.canonical_bytes),
        )?;
        let mut hash = Sha256::new();
        hash.update(Sha256::digest(&bytes));
        drop(bytes);
        hash.update(Sha256::digest(canonical.text.as_bytes()));
        // Bind page boundaries even when literal redaction markers are present.
        for span in &canonical.redactions {
            check_deadline(deadline)?;
            hash.update(span.start.to_be_bytes());
            hash.update(span.end.to_be_bytes());
        }
        check_deadline(deadline)?;
        Ok(Self {
            canonical,
            binding,
            id: BASE64_URL_SAFE_NO_PAD.encode(hash.finalize()),
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::ci_log_text::redact;

    fn identity() -> CiJobLogIdentity {
        CiJobLogIdentity {
            selector: CiJobLogSelector {
                run_id: 100,
                run_attempt: 1,
                job_id: 200,
            },
            head_sha: "0123456789abcdef0123456789abcdef01234567".into(),
            job_status: Some("in_progress".into()),
            conclusion: None,
        }
    }

    fn snapshot(source: &str) -> Snapshot {
        Snapshot {
            canonical: redact(
                source,
                false,
                &["secret"],
                1024,
                || Ok(()),
                || ActionsError::limit("redaction"),
            )
            .expect("redacted"),
            binding: BASE64_URL_SAFE_NO_PAD.encode([0; 32]),
            id: BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(source)),
        }
    }

    #[test]
    fn tail_and_rewind_preserve_utf8_and_replacement_units() {
        let raw = "  🙂secret\r\n終";
        let options = CiStepLogOptions {
            start: Some(CiLogStart::Tail),
            page_bytes: Some(5),
            ..Default::default()
        };
        let tail = snapshot(raw)
            .page(identity(), &options, None)
            .expect("tail");
        assert_eq!(tail.text.as_deref(), Some("\r\n終"));
        assert!(tail.snapshot_complete);
        let mut next = tail.beginning_cursor;
        let mut reconstructed = String::new();
        while let Some(token) = next {
            let cursor = Cursor::parse(&token, 1024).expect("cursor");
            let options = CiStepLogOptions {
                page_bytes: Some(10),
                ..Default::default()
            };
            let page = snapshot(raw)
                .page(identity(), &options, Some(cursor))
                .expect("page");
            assert_eq!(page.byte_offset, Some(reconstructed.len()));
            reconstructed.push_str(&page.text.expect("available"));
            next = page.next_cursor;
        }
        assert_eq!(reconstructed, "  🙂[REDACTED]\r\n終");
        let tiny = snapshot("🙂")
            .page(
                identity(),
                &CiStepLogOptions {
                    page_bytes: Some(3),
                    ..Default::default()
                },
                None,
            )
            .expect("tiny result");
        assert_eq!(tiny.minimum_page_bytes, Some(4));
        assert!(tiny.text.is_none() && tiny.next_cursor.is_none());
    }

    #[test]
    fn cache_bounds_entries_and_expires_without_extending_lifetime() {
        let cache = SnapshotCache::default();
        for index in 0..=4 {
            cache.replace(
                [index; 32],
                Arc::new(snapshot("retained")),
                Some(HeaderValue::from_static(r#""stable""#)),
            );
        }
        let id = snapshot("retained").id;
        assert!(cache.get([0; 32], &id).is_none());
        assert!(cache.get([1; 32], &id).is_some());
        assert!(cache.get([1; 32], "different").is_none());
        {
            let mut entries = cache.0.lock().expect("cache entries");
            let last = entries.back_mut().expect("last used entry");
            last.created = Instant::now()
                .checked_sub(CACHE_LIFETIME)
                .expect("past instant");
        }
        assert!(cache.get([1; 32], &id).is_none());
        assert!(cache.get([2; 32], &id).is_some());
        assert_ne!(cache_key("a", &["b", "cd"]), cache_key("a", &["bc", "d"]));
    }

    #[test]
    fn cache_budget_charges_reserved_text_and_spans() {
        let cache = SnapshotCache::default();
        for index in 0..3 {
            let mut item = snapshot("fixture");
            item.canonical.text.reserve_exact(16 * 1024 * 1024);
            item.canonical.redactions.reserve_exact(512 * 1024);
            cache.replace(
                [index; 32],
                Arc::new(item),
                Some(HeaderValue::from_static(r#""stable""#)),
            );
        }
        let id = snapshot("fixture").id;
        assert!(cache.get([0; 32], &id).is_none());
        assert!(cache.get([1; 32], &id).is_some());
        assert!(cache.get([2; 32], &id).is_some());
    }

    #[test]
    fn cursor_parsing_uses_selected_canonical_ceiling() {
        let source = snapshot("content");
        let limits = SelectedJobLimits::default();
        for offset in [524_289, 2 * 1024 * 1024 + 1, limits.canonical_bytes] {
            let token = Cursor::encode(&source.binding, &source.id, offset).expect("token");
            assert_eq!(
                Cursor::parse(&token, limits.canonical_bytes)
                    .expect("cursor")
                    .offset,
                offset
            );
        }
        let token =
            Cursor::encode(&source.binding, &source.id, limits.canonical_bytes + 1).expect("token");
        assert!(Cursor::parse(&token, limits.canonical_bytes).is_err());
    }

    #[test]
    fn changed_snapshots_and_invalid_boundaries_require_explicit_restart() {
        let source = snapshot("🙂secret");
        for changed in ["🙂secret!", "short", "", "🙂rewritten"] {
            let token = Cursor::encode(&source.binding, &source.id, 0).expect("token");
            let cursor = Cursor::parse(&token, 1024).expect("cursor");
            assert_eq!(
                snapshot(changed)
                    .page(identity(), &CiStepLogOptions::default(), Some(cursor))
                    .expect_err("stale cursor")
                    .1,
                CiJobLogStatus::StaleCursor,
            );
        }
        for offset in [1, 5, 15] {
            let token = Cursor::encode(&source.binding, &source.id, offset).expect("token");
            let cursor = Cursor::parse(&token, 1024).expect("cursor");
            assert_eq!(
                snapshot("🙂secret")
                    .page(identity(), &CiStepLogOptions::default(), Some(cursor))
                    .expect_err("invalid cursor")
                    .1,
                CiJobLogStatus::InvalidCursor,
            );
        }
        for token in [
            "?".into(),
            "x".repeat(4097),
            BASE64_URL_SAFE_NO_PAD
                .encode(br#"{"version":1,"profile":"strict-download-snapshot-v1","offset":0}"#),
        ] {
            assert_eq!(
                Cursor::parse(&token, 1024).err().expect("invalid cursor").1,
                CiJobLogStatus::InvalidCursor
            );
        }
    }
}
