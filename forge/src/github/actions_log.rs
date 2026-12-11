//! Verified GitHub Actions job selection and strict retained-output cursors.

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use domain::{
    CiJobLogIdentity, CiJobLogSelector, CiJobLogStatus, CiLogStart, CiStepLogOptions,
    RepositoryCiJobLogs,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{ActionsError, GitHubActionsResolver, GitHubWorkflowJob, Url};
use crate::ci_log_text::CanonicalText;

const PROFILE: &str = "github-actions-job-log-v1";
const RESPONSE_CAP: usize = 512 * 1024;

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

impl Snapshot {
    fn page(
        self,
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
    ) -> Result<RepositoryCiJobLogs, ActionsError> {
        let cursor = options
            .cursor
            .as_deref()
            .map(|input| Cursor::parse(input, self.limits.log_bytes))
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
        let result = self.read_snapshot(&identity, options, cursor).await;
        self.remaining()?;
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
        let (raw, canonical) = self.fetch_job_log_body(identity.selector.job_id).await?;
        let mut hash = Sha256::new();
        hash.update(raw);
        hash.update(Sha256::digest(canonical.text.as_bytes()));
        // Bind page boundaries even when literal redaction markers are present.
        for span in &canonical.redactions {
            hash.update(span.start.to_be_bytes());
            hash.update(span.end.to_be_bytes());
        }
        Snapshot {
            canonical,
            binding,
            id: BASE64_URL_SAFE_NO_PAD.encode(hash.finalize()),
        }
        .page(identity.clone(), options, cursor)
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
