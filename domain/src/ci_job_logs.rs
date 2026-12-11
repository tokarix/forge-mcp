//! Repository-authorized GitHub Actions job log snapshots.

use serde::{Deserialize, Serialize};

use crate::{AgentIdentity, CiStepLogOptions, RepositoryRef};

/// Lookup hints for a job pinned to an explicit workflow attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CiJobLogSelector {
    /// Workflow run ID.
    pub run_id: u64,
    /// Exact attempt number, including for partial reruns.
    pub run_attempt: u64,
    /// Actions job ID.
    pub job_id: u64,
}

impl CiJobLogSelector {
    /// Check that all selector IDs are positive.
    #[must_use]
    pub fn valid(self) -> bool {
        self.run_id > 0 && self.run_attempt > 0 && self.job_id > 0
    }
}

/// Read one snapshot window under fresh repository authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetRepositoryCiJobLogsRequest {
    /// Gateway identity authorizing the read.
    pub agent: AgentIdentity,
    /// Authorized repository spelling.
    pub repository: RepositoryRef,
    /// Pinned Actions job.
    pub selector: CiJobLogSelector,
    /// Starting point and page limit.
    pub options: CiStepLogOptions,
}

/// Verified job identity and current provider observation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CiJobLogIdentity {
    /// Validated attempt membership.
    pub selector: CiJobLogSelector,
    /// Exact commit reported by the selected attempt's jobs.
    pub head_sha: String,
    /// Provider job status when recognized.
    pub job_status: Option<String>,
    /// Provider conclusion when recognized.
    pub conclusion: Option<String>,
}

/// Typed log availability, independent of job status and snapshot EOF.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CiJobLogStatus {
    /// Snapshot window available.
    Available,
    /// Backend does not support GitHub Actions job logs.
    Unsupported,
    /// API denied access to Actions.
    PermissionDenied,
    /// Provider rate limit.
    RateLimited,
    /// Selected attempt or job does not exist in this repository.
    NotFound,
    /// Provider evidence is incomplete or inconsistent.
    InconsistentData,
    /// Log is empty or currently unavailable.
    Unavailable,
    /// The signed destination failed validation.
    DestinationRejected,
    /// Provider or signed-host request or download failed.
    DownloadFailed,
    /// Retrieval or page budget exhausted.
    RetrievalLimit,
    /// Cursor is malformed or names an invalid byte boundary.
    InvalidCursor,
    /// The cursor belongs to a different source identity.
    BindingMismatch,
    /// The output changed and requires an explicit restart.
    StaleCursor,
}

/// One page of retained, sanitized GitHub Actions output.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RepositoryCiJobLogs {
    /// Requested IDs.
    pub selector: CiJobLogSelector,
    /// Verified evidence, when available.
    pub identity: Option<CiJobLogIdentity>,
    /// Independent retrieval result.
    pub status: CiJobLogStatus,
    /// Safe explanation on failure.
    pub message: Option<String>,
    /// Canonical UTF-8 byte limit needed to fit the next indivisible unit.
    pub minimum_page_bytes: Option<usize>,
    /// Starting canonical byte offset for this page.
    pub byte_offset: Option<usize>,
    /// Sanitized output. Concatenate pages without adding separators.
    pub text: Option<String>,
    /// EOF of this retained snapshot. Job lifecycle is reported in identity.
    pub snapshot_complete: bool,
    /// Continue the same snapshot at the next byte boundary.
    pub next_cursor: Option<String>,
    /// Rewind a tail window to the beginning of the same snapshot.
    pub beginning_cursor: Option<String>,
}

impl RepositoryCiJobLogs {
    /// Construct a result without output or cursors.
    #[must_use]
    pub fn unavailable(
        selector: CiJobLogSelector,
        status: CiJobLogStatus,
        message: impl Into<String>,
    ) -> Self {
        Self {
            selector,
            identity: None,
            status,
            message: Some(message.into()),
            minimum_page_bytes: None,
            byte_offset: None,
            text: None,
            snapshot_complete: false,
            next_cursor: None,
            beginning_cursor: None,
        }
    }

    /// Construct the default unsupported result.
    #[must_use]
    pub fn unsupported(selector: CiJobLogSelector) -> Self {
        Self::unavailable(
            selector,
            CiJobLogStatus::Unsupported,
            "This forge does not expose GitHub Actions job logs",
        )
    }
}
