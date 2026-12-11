//! Canonical domain types and service traits for forge-mcp.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

mod inline_review;
pub use inline_review::*;

mod pull_creation;
pub use pull_creation::*;

mod branch_push;
pub use branch_push::{BranchPushDetails, BranchPushEvent};
mod change_request_changes;
pub use change_request_changes::{BaseBranchChange, ChangeRequestChanges, DraftChange};

mod ci;
pub use ci::{CiChangeEvent, CiEventDetails, CiEventSource};

mod ci_job_logs;
pub use ci_job_logs::*;

mod ci_step_log_download;
pub use ci_step_log_download::*;

mod ci_step_logs;
pub use ci_step_logs::*;

pub mod diff;
pub mod policy;

#[derive(Clone)]
pub struct ForgeCredential {
    pub token: Option<String>,
}

impl std::fmt::Debug for ForgeCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForgeCredential")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ForgeKind {
    Forgejo,
    GitHub,
    GitLab,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeUser {
    pub email: String,
    pub username: String,
}

impl TryFrom<&str> for ForgeKind {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "forgejo" => Ok(Self::Forgejo),
            "github" => Ok(Self::GitHub),
            "gitlab" => Ok(Self::GitLab),
            other => Err(format!("unsupported forge type '{other}'")),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RepositoryRef {
    pub alias: String,
    pub forge: ForgeKind,
    pub host: String,
    pub name: String,
    pub owner: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentIdentity {
    pub agent_id: String,
    pub session_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitAuthor {
    pub email: String,
    pub name: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadRepositoryFileRequest {
    pub agent: AgentIdentity,
    pub repository: RepositoryRef,
    pub path: String,
    pub git_ref: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReadRepositoryFileResponse {
    pub repository: RepositoryRef,
    pub path: String,
    pub git_ref: Option<String>,
    pub content: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Repository {
    pub description: String,
    pub full_name: String,
    pub name: String,
    pub owner: String,
    pub url: String,
}

/// Provider-authoritative historical source identity, scoped to this forge.
/// This evidence does not authorize mutation of a deleted or recreated branch.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SourceBranchIdentity {
    /// Exact original branch name, without normalization.
    pub branch: String,
    /// Source repository; never substituted from the target repository.
    pub repository: SourceRepositoryIdentity,
}

/// Provider repository ID and coordinates within the responding forge.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SourceRepositoryIdentity {
    pub id: u64,
    pub owner: String,
    pub name: String,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ChangeRequest {
    /// Authoritative provider draft state; absent metadata remains unknown.
    #[serde(default)]
    pub draft: Option<bool>,
    pub base_branch: String,
    pub body: String,
    pub changed_files_count: Option<u64>,
    pub commit_count: Option<u64>,
    /// Legacy provider ref; may be synthetic and is not original-source authority.
    pub head_branch: String,
    /// Unknown or insufficient source evidence is explicitly null on the wire.
    #[serde(default)]
    pub source_branch_identity: Option<SourceBranchIdentity>,
    pub head_sha: Option<String>,
    pub has_conflicts: Option<bool>,
    pub index: u64,
    #[serde(default)]
    pub labels: Vec<String>,
    pub merge_base_sha: Option<String>,
    /// Current requested user logins; None means the provider did not supply them.
    #[serde(default)]
    pub requested_reviewers: Option<Vec<String>>,
    #[serde(default)]
    pub mergeability: Mergeability,
    pub state: ChangeRequestState,
    pub title: String,
    pub url: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryMergeSettings {
    /// Merge styles in the canonical scheduler namespace: `merge`, `rebase`,
    /// `rebase-merge`, `squash`, or `fast-forward-only`.
    ///
    /// Forge adapters must translate provider-native names before constructing
    /// this domain type.
    pub allowed_styles: Vec<String>,
    pub default_delete_branch_after_merge: Option<bool>,
    /// The repository default in the same canonical scheduler namespace as
    /// `allowed_styles`.
    pub default_merge_style: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ChannelEvent {
    pub content: String,
    pub meta: ChannelEventMeta,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ChannelEventMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_push: Option<BranchPushDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_request_changes: Option<ChangeRequestChanges>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub labels_changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci: Option<CiEventDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_review: Option<InlineReviewDetails>,
    pub action: String,
    pub change_request: Option<u64>,
    pub delivery_id: String,
    pub event_kind: String,
    pub forge_alias: String,
    pub head_sha: Option<String>,
    pub issue: Option<u64>,
    pub issue_comment: Option<u64>,
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_reviewer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_commit_id: Option<String>,
    pub review_state: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangeRequestDiff {
    pub index: u64,
    pub patch: String,
}

/// Aggregate CI/check status for a commit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CombinedCommitStatus {
    pub head_sha: String,
    pub state: CommitStatusState,
    pub statuses: Vec<CommitStatus>,
    pub total_count: u64,
}

/// A single CI/check status entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CommitStatus {
    pub context: String,
    pub description: String,
    pub state: CommitStatusState,
    pub target_url: String,
}

/// Aggregate state of commit statuses.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub enum CommitStatusState {
    Error,
    Failure,
    Pending,
    Success,
    Warning,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum ChangeRequestState {
    #[default]
    Open,
    Closed,
    Merged,
}

/// Listing predicate, distinct from the lifecycle state of a single PR.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum ChangeRequestFilter {
    #[default]
    Open,
    /// Closed without being merged.
    Closed,
    Merged,
    /// Open, closed, and merged requests.
    All,
}

impl ChangeRequestFilter {
    #[must_use]
    pub fn matches(&self, state: &ChangeRequestState) -> bool {
        matches!(
            (self, state),
            (Self::All, _)
                | (Self::Open, ChangeRequestState::Open)
                | (Self::Closed, ChangeRequestState::Closed)
                | (Self::Merged, ChangeRequestState::Merged)
        )
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Mergeability {
    Mergeable,
    Conflicting,
    NotMergeable,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangeRequestComment {
    pub body: String,
    pub id: u64,
    pub index: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangeRequestCommentDetail {
    pub author: String,
    pub body: String,
    /// For reviews: the commit SHA the review was submitted against. None for general comments.
    pub commit_id: Option<String>,
    pub created_at: String,
    pub id: u64,
    /// "comment" for general comments, "review" for formal reviews.
    pub kind: String,
    /// Provider review state: Forgejo uses `APPROVED`, `REQUEST_CHANGES`,
    /// `COMMENT`, or `DISMISSED`; GitHub uses `APPROVED`, `CHANGES_REQUESTED`,
    /// `COMMENTED`, or `DISMISSED`. GitLab exposes current `APPROVED` entries only.
    /// None for general discussion comments.
    pub review_state: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetChangeRequestCommentsRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub repository: RepositoryRef,
}

/// A read-only inline diff review comment or reply, separate from discussion
/// and formal verdicts. Optional coordinates preserve unknown locations.
/// REST does not establish thread resolution, approval, or outdated state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ChangeRequestInlineComment {
    /// Actual provider comment ID.
    pub id: u64,
    /// Provider node ID.
    pub node_id: Option<String>,
    /// Associated submitted review ID, when supplied.
    pub pull_request_review_id: Option<u64>,
    /// Reply-parent comment ID; this is not an authoritative thread ID.
    pub in_reply_to_id: Option<u64>,
    /// Author login, if the provider still exposes the user.
    pub author: Option<String>,
    /// Raw Markdown comment body.
    pub body: String,
    /// Provider creation timestamp.
    pub created_at: String,
    /// Provider last-update timestamp.
    pub updated_at: String,
    /// Comment web URL.
    pub url: String,
    /// Repository-relative file path.
    pub path: Option<String>,
    /// Provider diff hunk.
    pub diff_hunk: Option<String>,
    /// Current commit reference.
    pub commit_id: Option<String>,
    /// Original commit reference.
    pub original_commit_id: Option<String>,
    /// Current file line; absent means unknown.
    pub line: Option<u64>,
    /// Original file line.
    pub original_line: Option<u64>,
    /// Current start file line for a multi-line comment.
    pub start_line: Option<u64>,
    /// Original start file line.
    pub original_start_line: Option<u64>,
    /// Diff side for the end line, as supplied by the provider.
    pub side: Option<String>,
    /// Diff side for the start line, as supplied by the provider.
    pub start_side: Option<String>,
    /// Legacy current diff position; never a file line.
    pub position: Option<u64>,
    /// Legacy original diff position; never a file line.
    pub original_position: Option<u64>,
    /// Provider location kind, such as line or file.
    pub subject_type: Option<String>,
}

/// Identifies a pull request whose inline comments should be read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetChangeRequestInlineCommentsRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetChangeRequestReviewsRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetChangeRequestDiscussionCommentsRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub repository: RepositoryRef,
}

pub trait PublishableEvent {
    fn dedupe_key(&self) -> String;
    fn event_name(&self) -> &'static str;
    fn repository_ref(&self) -> &RepositoryRef;
    fn to_channel_event(&self) -> ChannelEvent;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ChangeRequestEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_request_changes: Option<ChangeRequestChanges>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_reviewer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub labels_changed: bool,
    /// SHA-256 of authenticated bytes; internal retry identity only.
    #[serde(skip)]
    pub payload_fingerprint: String,
    pub action: ChangeRequestEventAction,
    pub delivery_id: String,
    pub head_sha: String,
    pub index: u64,
    pub repository: RepositoryRef,
    pub title: String,
    pub url: String,
}

impl PublishableEvent for ChangeRequestEvent {
    fn dedupe_key(&self) -> String {
        if !self.delivery_id.is_empty() {
            return format!("{}:{}", self.repository.alias, self.delivery_id);
        }
        if self.change_request_changes.is_some() {
            return change_request_changes::fingerprint_key(
                "change_request:state",
                &[
                    &self.repository.alias,
                    &self.repository.owner,
                    &self.repository.name,
                    &self.index.to_string(),
                    self.action.as_str(),
                    &self.payload_fingerprint,
                ],
            );
        }
        if self.labels_changed || self.action == ChangeRequestEventAction::ReviewRequested {
            let kind = if self.labels_changed {
                "labels"
            } else {
                "review_request"
            };
            return format!(
                "{}:change_request:{kind}:{}/{}/{}:{}:{}",
                self.repository.alias,
                self.repository.owner,
                self.repository.name,
                self.index,
                self.action.as_str(),
                self.payload_fingerprint,
            );
        }
        format!(
            "{}:{}/{}/{}:{}:{}",
            self.repository.alias,
            self.repository.owner,
            self.repository.name,
            self.index,
            self.head_sha,
            self.action.as_str(),
        )
    }

    fn event_name(&self) -> &'static str {
        "change_request"
    }

    fn repository_ref(&self) -> &RepositoryRef {
        &self.repository
    }

    fn to_channel_event(&self) -> ChannelEvent {
        ChannelEvent {
            content: format!(
                "change_request {} on {}/{}/{}#{} at {}",
                self.action.as_str(),
                self.repository.alias,
                self.repository.owner,
                self.repository.name,
                self.index,
                self.head_sha,
            ),
            meta: ChannelEventMeta {
                branch_push: None,
                change_request_changes: self.change_request_changes.clone(),
                inline_review: None,
                labels_changed: self.labels_changed,
                ci: None,
                provider_action: self.provider_action.clone(),
                requested_reviewer: self.requested_reviewer.clone(),
                sender: self.sender.clone(),
                review_id: None,
                reviewed_commit_id: None,
                action: self.action.as_str().to_string(),
                change_request: Some(self.index),
                delivery_id: self.delivery_id.clone(),
                event_kind: "change_request".to_string(),
                forge_alias: self.repository.alias.clone(),
                head_sha: if (self.action.is_terminal()
                    || self.labels_changed
                    || self.action == ChangeRequestEventAction::ReviewRequested
                    || self.change_request_changes.is_some())
                    && self.head_sha.is_empty()
                {
                    None
                } else {
                    Some(self.head_sha.clone())
                },
                issue: None,
                issue_comment: None,
                owner: self.repository.owner.clone(),
                repo: self.repository.name.clone(),
                review_state: None,
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeRequestEventAction {
    Updated,
    LabelsChanged,
    Closed,
    Merged,
    Opened,
    Reopened,
    ReviewRequested,
    #[serde(rename = "synchronize")]
    Synchronized,
}

impl ChangeRequestEventAction {
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(self, Self::Closed | Self::Merged)
    }

    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Updated => "updated",
            Self::LabelsChanged => "labels_changed",
            Self::Closed => "closed",
            Self::Merged => "merged",
            Self::Opened => "opened",
            Self::Reopened => "reopened",
            Self::ReviewRequested => "review_requested",
            Self::Synchronized => "synchronize",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangeRequestReview {
    pub body: String,
    pub event: String,
    pub id: u64,
    pub index: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Issue {
    pub assignees: Vec<String>,
    pub body: String,
    pub index: u64,
    pub labels: Vec<String>,
    pub state: String,
    pub title: String,
    pub url: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum DependsOnReadContract {
    #[serde(rename = "exhaustive-v1")]
    ExhaustiveV1,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct IssueDependencies {
    /// Issues that this issue blocks (they depend on this issue).
    pub blocks: Vec<Issue>,
    /// Issues that this issue depends on (they block this issue).
    pub depends_on: Vec<Issue>,
    /// Contract describing the completeness of the direct dependency read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub depends_on_read_contract: Option<DependsOnReadContract>,
    /// Dependency rows that could not be represented in `depends_on`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opaque_depends_on_count: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IssueComment {
    pub author: String,
    pub body: String,
    pub created_at: String,
    pub id: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueCommentEventAction {
    Created,
}

impl IssueCommentEventAction {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Created => "created",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IssueCommentEvent {
    pub action: IssueCommentEventAction,
    pub body: String,
    pub comment_id: u64,
    pub delivery_id: String,
    pub issue_index: u64,
    pub repository: RepositoryRef,
}

impl PublishableEvent for IssueCommentEvent {
    fn dedupe_key(&self) -> String {
        if !self.delivery_id.is_empty() {
            return format!("{}:{}", self.repository.alias, self.delivery_id);
        }
        format!(
            "{}:{}/{}/{}:issue_comment:{}",
            self.repository.alias,
            self.repository.owner,
            self.repository.name,
            self.issue_index,
            self.comment_id,
        )
    }

    fn event_name(&self) -> &'static str {
        "issue_comment"
    }

    fn repository_ref(&self) -> &RepositoryRef {
        &self.repository
    }

    fn to_channel_event(&self) -> ChannelEvent {
        ChannelEvent {
            content: format!(
                "issue_comment {} on {}/{}/{}#{}",
                self.action.as_str(),
                self.repository.alias,
                self.repository.owner,
                self.repository.name,
                self.issue_index,
            ),
            meta: ChannelEventMeta {
                requested_reviewer: None,
                sender: None,
                branch_push: None,
                change_request_changes: None,
                inline_review: None,
                labels_changed: false,
                ci: None,
                provider_action: None,
                review_id: None,
                reviewed_commit_id: None,
                action: self.action.as_str().to_string(),
                change_request: None,
                delivery_id: self.delivery_id.clone(),
                event_kind: "issue_comment".to_string(),
                forge_alias: self.repository.alias.clone(),
                head_sha: None,
                issue: Some(self.issue_index),
                issue_comment: Some(self.comment_id),
                owner: self.repository.owner.clone(),
                repo: self.repository.name.clone(),
                review_state: None,
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IssueEvent {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub labels_changed: bool,
    #[serde(skip)]
    pub payload_fingerprint: String,
    pub action: IssueEventAction,
    pub delivery_id: String,
    pub index: u64,
    pub repository: RepositoryRef,
    pub title: String,
    pub url: String,
}

impl PublishableEvent for IssueEvent {
    fn dedupe_key(&self) -> String {
        if !self.delivery_id.is_empty() {
            return format!("{}:{}", self.repository.alias, self.delivery_id);
        }
        if self.labels_changed
            || matches!(
                self.action,
                IssueEventAction::Reopened
                    | IssueEventAction::Edited
                    | IssueEventAction::LabelsChanged
            )
        {
            return format!(
                "{}:{}/{}:issue:{}:{}:payload:{}",
                self.repository.alias,
                self.repository.owner,
                self.repository.name,
                self.index,
                self.action.as_str(),
                self.payload_fingerprint
            );
        }
        format!(
            "{}:{}/{}/{}:issue:{}",
            self.repository.alias,
            self.repository.owner,
            self.repository.name,
            self.index,
            self.action.as_str(),
        )
    }

    fn event_name(&self) -> &'static str {
        "issue"
    }

    fn repository_ref(&self) -> &RepositoryRef {
        &self.repository
    }

    fn to_channel_event(&self) -> ChannelEvent {
        ChannelEvent {
            content: format!(
                "issue {} on {}/{}/{}#{}",
                self.action.as_str(),
                self.repository.alias,
                self.repository.owner,
                self.repository.name,
                self.index,
            ),
            meta: ChannelEventMeta {
                requested_reviewer: None,
                sender: None,
                branch_push: None,
                change_request_changes: None,
                inline_review: None,
                labels_changed: self.labels_changed
                    || self.action == IssueEventAction::LabelsChanged,
                ci: None,
                provider_action: None,
                review_id: None,
                reviewed_commit_id: None,
                action: self.action.as_str().to_string(),
                change_request: None,
                delivery_id: self.delivery_id.clone(),
                event_kind: "issue".to_string(),
                forge_alias: self.repository.alias.clone(),
                head_sha: None,
                issue: Some(self.index),
                issue_comment: None,
                owner: self.repository.owner.clone(),
                repo: self.repository.name.clone(),
                review_state: None,
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueEventAction {
    Closed,
    Reopened,
    Edited,
    LabelsChanged,
    Opened,
}

impl IssueEventAction {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Reopened => "reopened",
            Self::Edited => "edited",
            Self::LabelsChanged => "labels_changed",
            Self::Opened => "opened",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PullRequestReviewEvent {
    pub action: PullRequestReviewEventAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_action: Option<String>,
    /// The provider's review commit, never inferred from the live PR head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_commit_id: Option<String>,
    /// SHA-256 of the verified provider body, used only for fallback deduplication.
    #[serde(skip)]
    pub payload_fingerprint: String,
    pub delivery_id: String,
    /// Historical submitted compatibility field with provider-dependent semantics.
    /// Lifecycle hints use only the reviewed commit here, or an empty string.
    pub head_sha: String,
    pub index: u64,
    pub repository: RepositoryRef,
    pub review_body: String,
    pub review_id: u64,
    pub review_state: Option<ReviewState>,
    pub title: String,
    pub url: String,
}

impl PublishableEvent for PullRequestReviewEvent {
    fn dedupe_key(&self) -> String {
        if !self.delivery_id.is_empty() {
            return format!("{}:{}", self.repository.alias, self.delivery_id);
        }
        if self.action != PullRequestReviewEventAction::Submitted {
            // Best effort: identical no-ID actions within the TTL look like retries;
            // differently encoded retries may survive (see README review webhooks).
            return format!(
                "{}:{}/{}/{}:pull_request_review:{}:{}:{}",
                self.repository.alias,
                self.repository.owner,
                self.repository.name,
                self.index,
                self.review_id,
                self.action.as_str(),
                self.payload_fingerprint,
            );
        }
        format!(
            "{}:{}/{}/{}:pull_request_review:{}",
            self.repository.alias,
            self.repository.owner,
            self.repository.name,
            self.index,
            self.review_id,
        )
    }

    fn event_name(&self) -> &'static str {
        "pull_request_review"
    }

    fn repository_ref(&self) -> &RepositoryRef {
        &self.repository
    }

    fn to_channel_event(&self) -> ChannelEvent {
        let verdict = self
            .review_state
            .as_ref()
            .map(|state| format!(" ({})", state.as_str()))
            .unwrap_or_default();
        let commit =
            if self.head_sha.is_empty() && self.action != PullRequestReviewEventAction::Submitted {
                String::new()
            } else {
                format!(" at {}", self.head_sha)
            };
        ChannelEvent {
            content: format!(
                "pull_request_review {}{verdict} on {}/{}/{}#{}{commit}",
                self.action.as_str(),
                self.repository.alias,
                self.repository.owner,
                self.repository.name,
                self.index,
            ),
            meta: ChannelEventMeta {
                requested_reviewer: None,
                sender: None,
                branch_push: None,
                change_request_changes: None,
                inline_review: None,
                labels_changed: false,
                ci: None,
                provider_action: self.provider_action.clone(),
                // GitLab's legacy MR note path is not a formal review resource.
                review_id: (self.repository.forge != ForgeKind::GitLab && self.review_id > 0)
                    .then_some(self.review_id),
                reviewed_commit_id: self.reviewed_commit_id.clone(),
                action: self.action.as_str().to_string(),
                change_request: Some(self.index),
                delivery_id: self.delivery_id.clone(),
                event_kind: "pull_request_review".to_string(),
                forge_alias: self.repository.alias.clone(),
                head_sha: (self.action == PullRequestReviewEventAction::Submitted
                    || !self.head_sha.is_empty())
                .then(|| self.head_sha.clone()),
                issue: None,
                issue_comment: None,
                owner: self.repository.owner.clone(),
                repo: self.repository.name.clone(),
                review_state: self
                    .review_state
                    .as_ref()
                    .map(|state| state.as_str().to_string()),
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PullRequestReviewEventAction {
    Submitted,
    Edited,
    Dismissed,
}

impl PullRequestReviewEventAction {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::Edited => "edited",
            Self::Dismissed => "dismissed",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    Approved,
    Comment,
    RequestChanges,
}

impl ReviewState {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Comment => "comment",
            Self::RequestChanges => "request_changes",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AutoMergeFailedEvent {
    pub error: String,
    pub head_sha: String,
    pub index: u64,
    pub repository: RepositoryRef,
}

impl PublishableEvent for AutoMergeFailedEvent {
    fn dedupe_key(&self) -> String {
        format!(
            "{}:{}/{}:{}:{}:auto_merge_failed",
            self.repository.alias,
            self.repository.owner,
            self.repository.name,
            self.index,
            self.head_sha,
        )
    }

    fn event_name(&self) -> &'static str {
        "auto_merge_failed"
    }

    fn repository_ref(&self) -> &RepositoryRef {
        &self.repository
    }

    fn to_channel_event(&self) -> ChannelEvent {
        ChannelEvent {
            content: format!(
                "auto_merge_failed on {}/{}/{}#{} at {}: {}",
                self.repository.alias,
                self.repository.owner,
                self.repository.name,
                self.index,
                self.head_sha,
                self.error,
            ),
            meta: ChannelEventMeta {
                requested_reviewer: None,
                sender: None,
                branch_push: None,
                change_request_changes: None,
                inline_review: None,
                labels_changed: false,
                ci: None,
                provider_action: None,
                review_id: None,
                reviewed_commit_id: None,
                action: "failed".to_string(),
                change_request: Some(self.index),
                delivery_id: String::new(),
                event_kind: "auto_merge_failed".to_string(),
                forge_alias: self.repository.alias.clone(),
                head_sha: Some(self.head_sha.clone()),
                issue: None,
                issue_comment: None,
                owner: self.repository.owner.clone(),
                repo: self.repository.name.clone(),
                review_state: None,
            },
        }
    }
}

#[derive(Clone, Debug)]
pub enum WebhookEvent {
    BranchPush(BranchPushEvent),
    PullRequestReviewComment(PullRequestReviewCommentEvent),
    PullRequestReviewThread(PullRequestReviewThreadEvent),
    CiChange(CiChangeEvent),
    ChangeRequest(ChangeRequestEvent),
    Issue(IssueEvent),
    IssueComment(IssueCommentEvent),
    PullRequestReview(PullRequestReviewEvent),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddIssueDependencyRequest {
    pub agent: AgentIdentity,
    pub dependency: u64,
    pub dependency_repository: Option<RepositoryRef>,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddIssueLabelRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub label: String,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssignIssueRequest {
    pub agent: AgentIdentity,
    pub assignee: String,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloseChangeRequestRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloseIssueRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub message: String,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommentOnChangeRequestRequest {
    pub agent: AgentIdentity,
    pub body: String,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommentOnIssueRequest {
    pub agent: AgentIdentity,
    pub body: String,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitPatchRequest {
    pub agent: AgentIdentity,
    pub base_branch: String,
    pub commit_author: CommitAuthor,
    pub commit_message: String,
    pub existing_branch: bool,
    pub new_branch: String,
    pub patch: String,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CommitPatchResponse {
    pub branch: String,
    pub commit_sha: String,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateIssueRequest {
    pub agent: AgentIdentity,
    pub body: String,
    pub repository: RepositoryRef,
    pub title: String,
}

/// Explicit repository-scoped historical run selection. IDs are lookup hints.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HistoricalCiSelector {
    /// Initially only "woodpecker" is supported.
    pub provider: String,
    /// Provider repository database identifier, verified against repository access.
    pub provider_repository_id: u64,
    /// Repository-scoped pipeline number, distinct from its database identifier.
    pub pipeline_number: u64,
}
impl HistoricalCiSelector {
    /// Whether both selectors fit the provider's positive signed identifiers.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.provider_repository_id > 0
            && self.pipeline_number > 0
            && i64::try_from(self.provider_repository_id).is_ok()
            && i64::try_from(self.pipeline_number).is_ok()
    }
}
/// Authorized historical diagnostic request, independent of PR/head state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetRepositoryCiDetailsRequest {
    pub agent: AgentIdentity,
    pub repository: RepositoryRef,
    pub selector: HistoricalCiSelector,
}
/// Historical evidence never qualifies current CI or merge eligibility.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CiEvidenceKind {
    Historical,
}
/// Repository-scoped historical diagnostic response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RepositoryCiDetails {
    pub evidence_kind: CiEvidenceKind,
    pub selector: HistoricalCiSelector,
    pub outcome: HistoricalCiOutcome,
}
/// Selected source identity and reusable evidence, or an actionable selection failure.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HistoricalCiOutcome {
    Unsupported {
        message: String,
    },
    SelectionDiagnostic {
        diagnostic: CiDiagnostic,
    },
    Selected {
        /// Exact sanitized source commit; never a PR head assertion.
        commit: String,
        /// Unknown when missing or unsafe to represent exactly.
        reference: Option<String>,
        evidence: Box<CiResolution>,
    },
}
impl RepositoryCiDetails {
    /// Explicit unsupported response for backends without historical CI.
    #[must_use]
    pub fn unsupported(selector: HistoricalCiSelector) -> Self {
        Self {
            evidence_kind: CiEvidenceKind::Historical,
            selector,
            outcome: HistoricalCiOutcome::Unsupported {
                message: "Historical CI provider is unsupported or not configured".into(),
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetChangeRequestCiDetailsRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangeRequestCiDetails {
    pub head_sha: String,
    pub state: CommitStatusState,
    pub details: Vec<CiCheckDetail>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CiCheckDetail {
    pub context: String,
    pub description: String,
    pub state: CommitStatusState,
    pub target_url: String,
    pub resolution: CiResolution,
    /// Optional GitHub Actions discovery, independent of failure excerpts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub github_actions: Option<GitHubActionsCheck>,
}

/// Validated GitHub Actions identity or a safe reason a check has no selector.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum GitHubActionsCheck {
    /// A job bound to this check run, suite, and response head commit.
    Correlated {
        /// Workflow run ID.
        run_id: u64,
        /// Attempt that contains this job.
        run_attempt: u64,
        /// Actions job ID for the repository log tool.
        job_id: u64,
        /// GitHub Checks API ID.
        check_run_id: u64,
    },
    /// The check could not be tied to a single Actions job.
    Unavailable {
        /// Stable reason code.
        code: String,
        /// Bounded explanation safe to share with the caller.
        message: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum CiResolution {
    Unsupported,
    Error {
        message: String,
    },
    Resolved {
        provider: CiProvider,
        pipeline_url: String,
        failed_steps: Vec<CiFailureStep>,
        /// Optional validated Woodpecker evidence. Resolved does not mean CI passed.
        #[serde(skip_serializing_if = "Option::is_none")]
        woodpecker: Option<Box<WoodpeckerPipelineEvidence>>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CiProvider {
    GithubActions,
    Woodpecker,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CiFailureStep {
    /// Optional provider evidence, independent of log availability.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub woodpecker: Option<WoodpeckerStepEvidence>,
    pub name: String,
    pub state: String,
    pub log_excerpt: Option<CiLogExcerpt>,
}

/// Typed CI evidence; provider text must be sanitized and bounded before construction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CiDiagnosticComponent {
    Pipeline,
    Workflow,
    StepLogs,
    Runner,
    Termination,
    Operation,
}

/// Typed CI evidence; provider text must be sanitized and bounded before construction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CiDiagnosticCode {
    CredentialMissing,
    AuthorizationDenied,
    Unavailable,
    ResourceNotFound,
    NotExposed,
    MalformedResponse,
    EmptyLogs,
    BindingMismatch,
    LimitExceeded,
}

/// Typed CI evidence; provider text must be sanitized and bounded before construction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CiDiagnostic {
    /// Affected provider component.
    pub component: CiDiagnosticComponent,
    /// Stable machine-readable diagnostic code.
    pub code: CiDiagnosticCode,
    /// Safe bounded explanation; never an upstream error body.
    pub message: String,
    /// Upstream HTTP status when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// Provider pipeline identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pipeline_id: Option<i64>,
    /// Provider workflow identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<i64>,
    /// Provider step identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_id: Option<i64>,
    /// Provider agent identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_id: Option<i64>,
}

/// Typed CI evidence; provider text must be sanitized and bounded before construction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CiTimestamps {
    /// Provider Unix timestamp in seconds; absence differs from zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<i64>,
    /// Provider Unix timestamp in seconds; absence differs from zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated: Option<i64>,
    /// Provider Unix timestamp in seconds; absence differs from zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<i64>,
    /// Provider Unix timestamp in seconds; absence differs from zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished: Option<i64>,
}

/// Typed CI evidence; provider text must be sanitized and bounded before construction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WoodpeckerStepEvidence {
    /// Containing workflow identifier.
    pub workflow_id: i64,
    /// Provider step identifier.
    pub id: i64,
    /// Provider step UUID for external log correlation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// Reported exit code; does not establish the exit cause.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    /// Sanitized provider step error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Provider step timestamps.
    pub timestamps: CiTimestamps,
    /// Component failures and limitations.
    pub diagnostics: Vec<CiDiagnostic>,
}

/// Validated child metadata for selecting retained output, independent of state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WoodpeckerStepSelector {
    /// Containing workflow database ID (not workflow position).
    pub workflow_id: i64,
    /// Step database ID; names are not identifiers.
    pub id: i64,
    /// Sanitized, bounded provider name.
    pub name: String,
    /// Sanitized, bounded provider state.
    pub state: String,
    /// Retained provider UUID, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// Retained provider timestamps.
    pub timestamps: CiTimestamps,
}

/// Typed CI evidence; provider text must be sanitized and bounded before construction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WoodpeckerWorkflowEvidence {
    /// Provider workflow identifier.
    pub id: i64,
    /// Provider workflow name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Provider workflow state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Sanitized provider workflow error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Referenced agent identifier from the validated workflow.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_id: Option<i64>,
    /// Provider workflow timestamps.
    pub timestamps: CiTimestamps,
}

/// Typed CI evidence; provider text must be sanitized and bounded before construction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WoodpeckerRunnerEvidence {
    /// Validated referenced agent identifier.
    pub id: i64,
    /// Current observed platform.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Current observed execution backend.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// Current observed agent version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Typed CI evidence; provider text must be sanitized and bounded before construction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WoodpeckerPipelineEvidence {
    /// Verified Woodpecker repository identifier.
    pub repository_id: i64,
    /// Provider pipeline identifier.
    pub id: i64,
    /// Repository-scoped pipeline number.
    pub number: i64,
    /// Provider pipeline status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Sanitized provider pipeline error messages.
    pub errors: Vec<String>,
    /// Provider pipeline timestamps.
    pub timestamps: CiTimestamps,
    /// Workflows, including failures without failed steps.
    pub workflows: Vec<WoodpeckerWorkflowEvidence>,
    /// Validated workflow children in provider order, regardless of state.
    pub steps: Vec<WoodpeckerStepSelector>,
    /// True only when all reported workflows and children were inventoried.
    /// Does not assert that the provider reports services or unreported children.
    pub steps_complete: bool,
    /// Allowlisted current observations, stored once per runner.
    pub runners: Vec<WoodpeckerRunnerEvidence>,
    /// Component failures and explicit capability limitations.
    pub diagnostics: Vec<CiDiagnostic>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CiLogExcerpt {
    pub lines: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Branch {
    pub name: String,
    pub commit_sha: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BranchDetails {
    pub exists: bool,
    pub name: String,
    pub commit_sha: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ListBranchesResponse {
    pub branches: Vec<Branch>,
    pub truncated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListBranchesRequest {
    pub agent: AgentIdentity,
    pub repository: RepositoryRef,
    pub prefix: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetBranchRequest {
    pub agent: AgentIdentity,
    pub repository: RepositoryRef,
    pub branch: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetChangeRequestChecksRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetChangeRequestDiffRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetChangeRequestRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetIssueCommentsRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetIssueDependenciesRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetIssueRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListChangeRequestsRequest {
    pub agent: AgentIdentity,
    pub repository: RepositoryRef,
    pub state: Option<ChangeRequestFilter>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListIssuesRequest {
    pub agent: AgentIdentity,
    pub repository: RepositoryRef,
    pub state: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListRepositoriesRequest {
    pub agent: AgentIdentity,
    pub forge_alias: String,
    pub owner: Option<String>,
    pub query: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenChangeRequestRequest {
    pub base_branch: String,
    pub body: String,
    pub head_branch: String,
    pub head_repo: Option<String>,
    pub repository: RepositoryRef,
    pub title: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RebaseOperation {
    Reword { commit: String, message: String },
    Drop { commit: String },
    Fixup { commit: String, into: String },
    RebaseOnto,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RebaseBranchRequest {
    pub agent: AgentIdentity,
    pub base_branch: String,
    pub branch: String,
    pub operations: Vec<RebaseOperation>,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RebaseBranchResponse {
    pub branch: String,
    pub commit_sha: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_commit_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_mapping: Option<Vec<RebaseCommitMapping>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RebaseCommitMapping {
    pub old_commit_sha: String,
    pub new_commit_sha: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveIssueDependencyRequest {
    pub agent: AgentIdentity,
    pub dependency: u64,
    pub dependency_repository: Option<RepositoryRef>,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveIssueLabelRequest {
    pub agent: AgentIdentity,
    pub index: u64,
    pub label: String,
    pub repository: RepositoryRef,
}

/// Stable validation reason for a known draft's new auto-merge schedule.
/// Automatic review scheduling treats this as deferral, not upstream failure.
pub const AUTO_MERGE_DRAFT_DEFERRAL: &str = "pull request is draft; auto-merge deferred";

/// PR-scoped cancellation; no head or merge parameters apply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CancelAutoMergeRequest {
    pub agent: AgentIdentity,
    pub repository: RepositoryRef,
    pub index: u64,
}

/// Fixed reasons deliberately exclude provider bodies, URLs and credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancellationUncertainty {
    Ambiguous404,
    UnexpectedStatus,
    Transport,
    Timeout,
}

impl std::fmt::Display for CancellationUncertainty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ambiguous404 => "ambiguous_404",
            Self::UnexpectedStatus => "unexpected_status",
            Self::Transport => "transport",
            Self::Timeout => "timeout",
        })
    }
}

/// Only a confirmed upstream 204 is success. Absence is never inferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum CancelAutoMergeError {
    #[error("auto-merge cancellation unauthorized")]
    Unauthorized,
    #[error("auto-merge cancellation forbidden")]
    Forbidden,
    #[error("auto-merge cancellation unsupported")]
    Unsupported,
    #[error(
        "auto-merge cancellation uncertain: stage=delete reason={reason} upstream_status={status:?}"
    )]
    Uncertain {
        status: Option<u16>,
        reason: CancellationUncertainty,
    },
    #[error("auto-merge cancellation audit failed before write")]
    Audit,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduleAutoMergeRequest {
    pub agent: AgentIdentity,
    pub delete_branch_after_merge: Option<bool>,
    pub expected_head_sha: String,
    pub index: u64,
    /// An explicit canonical merge style, or `None` to select from repository
    /// merge settings.
    pub merge_style: Option<String>,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpdateChangeRequestRequest {
    pub agent: AgentIdentity,
    pub body: Option<String>,
    pub index: u64,
    pub repository: RepositoryRef,
    pub title: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpdateIssueRequest {
    pub agent: AgentIdentity,
    pub body: Option<String>,
    pub index: u64,
    pub repository: RepositoryRef,
    pub title: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubmitChangeRequestReviewRequest {
    pub agent: AgentIdentity,
    pub body: String,
    /// Must be one of: `APPROVED`, `REQUEST_CHANGES`, `COMMENT`.
    pub event: String,
    pub index: u64,
    pub repository: RepositoryRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OpenChangeRequestResponse {
    pub change_request: ChangeRequest,
    pub repository: RepositoryRef,
}

/// Validates that a repository-relative path is safe.
///
/// Rejects empty paths, absolute paths, paths containing `..` components,
/// null bytes, and backslash separators.
///
/// # Errors
///
/// Returns a description of the violation if the path is unsafe.
pub fn validate_repository_path(path: &str) -> Result<(), String> {
    validate_repository_path_bytes(path.as_bytes())
}

/// Validates a repository path without requiring UTF-8.
///
/// # Errors
///
/// Returns a description of the violation if the path is unsafe.
pub fn validate_repository_path_bytes(path: &[u8]) -> Result<(), String> {
    let violation = if path.is_empty() {
        "path must not be empty"
    } else if has_boundary_whitespace(path) {
        "path must not have leading or trailing whitespace"
    } else if path.starts_with(b"/") {
        "absolute paths are not allowed"
    } else if path.contains(&0) {
        "path must not contain null bytes"
    } else if path.contains(&b'\\') {
        "backslash separators are not allowed"
    } else if path.split(|&byte| byte == b'/').any(|part| part == b"..") {
        "path must not contain '..' components"
    } else {
        return Ok(());
    };
    Err(format!("{}: {violation}", escape_repository_path(path)))
}

fn has_boundary_whitespace(path: &[u8]) -> bool {
    path.utf8_chunks()
        .next()
        .and_then(|chunk| chunk.valid().chars().next())
        .is_some_and(char::is_whitespace)
        || path.utf8_chunks().last().is_some_and(|chunk| {
            chunk.invalid().is_empty()
                && chunk
                    .valid()
                    .chars()
                    .next_back()
                    .is_some_and(char::is_whitespace)
        })
}

/// Escapes a path reversibly for single-line diagnostics.
#[must_use]
pub fn escape_repository_path(path: &[u8]) -> String {
    path.iter()
        .copied()
        .flat_map(std::ascii::escape_default)
        .map(char::from)
        .collect()
}

/// Safe, operation-specific metadata for repository file failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileReadErrorKind {
    NotFound,
    Permission,
    Transport,
    InvalidPayload,
    Upstream,
}

impl FileReadErrorKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Permission => "permission",
            Self::Transport => "transport",
            Self::InvalidPayload => "invalid_payload",
            Self::Upstream => "upstream",
        }
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
#[error("{}", self.description())]
pub struct FileReadError {
    pub kind: FileReadErrorKind,
    /// The actual HTTP response status, if one was received.
    pub upstream_status: Option<u16>,
}

impl FileReadError {
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self.kind {
            FileReadErrorKind::NotFound => {
                "repository resource unavailable at the requested path/ref"
            }
            FileReadErrorKind::Permission => "repository file access denied by upstream",
            FileReadErrorKind::Transport => "repository file upstream transport failure",
            FileReadErrorKind::InvalidPayload => "invalid repository file response",
            FileReadErrorKind::Upstream => "repository file upstream failure",
        }
    }
}

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error(transparent)]
    FileRead(FileReadError),
    #[error("audit failure: {0}")]
    Audit(String),
    #[error("git execution failed: {0}")]
    GitExec(String),
    #[error("policy denied: {reasons}")]
    PolicyDenied { reasons: String },
    #[error("upstream forge error: {0}")]
    Upstream(String),
    #[error("validation failed: {0}")]
    Validation(String),
}

#[async_trait]
pub trait RepositoryReadService: Send + Sync {
    /// Read one explicitly selected GitHub Actions job log snapshot.
    ///
    /// # Errors
    /// Returns validation, audit or upstream service errors.
    async fn get_repository_ci_job_logs(
        &self,
        request: GetRepositoryCiJobLogsRequest,
        _credential: &ForgeCredential,
    ) -> Result<RepositoryCiJobLogs, ServiceError> {
        Ok(RepositoryCiJobLogs::unsupported(request.selector))
    }

    /// Retrieve a bounded plain-text step download after authorization.
    ///
    /// # Errors
    /// Returns validation, audit or upstream service errors.
    async fn get_repository_ci_step_log_download(
        &self,
        request: GetRepositoryCiStepLogDownloadRequest,
        _credential: &ForgeCredential,
    ) -> Result<RepositoryCiStepLogDownload, ServiceError> {
        Ok(RepositoryCiStepLogDownload::unsupported(request.selector))
    }

    /// Retrieve explicitly selected retained step output after authorization.
    ///
    /// # Errors
    /// Returns validation, audit or upstream service errors.
    async fn get_repository_ci_step_logs(
        &self,
        request: GetRepositoryCiStepLogsRequest,
        _credential: &ForgeCredential,
    ) -> Result<RepositoryCiStepLogs, ServiceError> {
        Ok(RepositoryCiStepLogs::unsupported(request.selector))
    }

    /// Retrieve explicitly selected historical evidence.
    ///
    /// # Errors
    /// Returns audit or upstream service errors.
    async fn get_repository_ci_details(
        &self,
        request: GetRepositoryCiDetailsRequest,
        _credential: &ForgeCredential,
    ) -> Result<RepositoryCiDetails, ServiceError> {
        Ok(RepositoryCiDetails::unsupported(request.selector))
    }

    /// Retrieves CI details for a change request's checks.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn get_change_request_ci_details(
        &self,
        request: GetChangeRequestCiDetailsRequest,
        credential: &ForgeCredential,
    ) -> Result<ChangeRequestCiDetails, ServiceError>;

    /// Retrieves the combined CI/check status for a change request's head SHA.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn get_change_request_checks(
        &self,
        request: GetChangeRequestChecksRequest,
        credential: &ForgeCredential,
    ) -> Result<CombinedCommitStatus, ServiceError>;

    /// Retrieves the unified diff for a change request.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn get_change_request_diff(
        &self,
        request: GetChangeRequestDiffRequest,
        credential: &ForgeCredential,
    ) -> Result<ChangeRequestDiff, ServiceError>;

    /// Retrieves a single change request by index.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn get_change_request(
        &self,
        request: GetChangeRequestRequest,
        credential: &ForgeCredential,
    ) -> Result<ChangeRequest, ServiceError>;

    /// Retrieves the backward-compatible mixed discussion and review feed.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn get_change_request_comments(
        &self,
        request: GetChangeRequestCommentsRequest,
        credential: &ForgeCredential,
    ) -> Result<Vec<ChangeRequestCommentDetail>, ServiceError>;

    /// Reads inline diff comments and replies without fetching other PR resources.
    /// Currently supported by GitHub only, with bounded pagination.
    ///
    /// # Errors
    /// Returns an error on unsupported providers, audit failure or upstream failure.
    async fn get_change_request_inline_comments(
        &self,
        request: GetChangeRequestInlineCommentsRequest,
        credential: &ForgeCredential,
    ) -> Result<Vec<ChangeRequestInlineComment>, ServiceError>;

    /// Reads submitted top-level reviews without fetching discussion or inline comments.
    /// GitLab exposes current approvals only: ID is 0, body/timestamp are empty,
    /// and commit references are absent; `REQUEST_CHANGES` events are unavailable.
    /// GitHub uses bounded pagination; Forgejo reads one upstream page.
    ///
    /// # Errors
    /// Returns an error if audit recording or the selected upstream read fails.
    async fn get_change_request_reviews(
        &self,
        request: GetChangeRequestReviewsRequest,
        credential: &ForgeCredential,
    ) -> Result<Vec<ChangeRequestCommentDetail>, ServiceError>;

    /// Reads general discussion without fetching reviews or approvals.
    /// Entries have kind="comment" and absent commit ID and review state.
    /// GitLab excludes system notes. Forgejo and GitLab read one upstream page;
    /// GitHub uses bounded pagination.
    ///
    /// # Errors
    /// Returns an error if audit recording or the selected upstream read fails.
    async fn get_change_request_discussion_comments(
        &self,
        request: GetChangeRequestDiscussionCommentsRequest,
        credential: &ForgeCredential,
    ) -> Result<Vec<ChangeRequestCommentDetail>, ServiceError>;

    /// Lists change requests, optionally filtered by state.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn list_change_requests(
        &self,
        request: ListChangeRequestsRequest,
        credential: &ForgeCredential,
    ) -> Result<Vec<ChangeRequest>, ServiceError>;

    /// Retrieves a single issue by index.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn get_issue(
        &self,
        request: GetIssueRequest,
        credential: &ForgeCredential,
    ) -> Result<Issue, ServiceError>;

    /// Retrieves all comments for an issue.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn get_issue_comments(
        &self,
        request: GetIssueCommentsRequest,
        credential: &ForgeCredential,
    ) -> Result<Vec<IssueComment>, ServiceError>;

    /// Retrieves the dependency relationships for an issue.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn get_issue_dependencies(
        &self,
        request: GetIssueDependenciesRequest,
        credential: &ForgeCredential,
    ) -> Result<IssueDependencies, ServiceError>;

    /// Lists issues, optionally filtered by state.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn list_issues(
        &self,
        request: ListIssuesRequest,
        credential: &ForgeCredential,
    ) -> Result<Vec<Issue>, ServiceError>;

    /// Lists branches in a repository, optionally filtered by prefix and limit.
    ///
    /// When the pagination budget is exceeded before collecting the requested number
    /// of results, the response will have `truncated: true` rather than returning an
    /// error.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit recording fails.
    async fn list_branches(
        &self,
        request: ListBranchesRequest,
        credential: &ForgeCredential,
    ) -> Result<ListBranchesResponse, ServiceError>;

    /// Retrieves branch details by name. Returns `exists: false` only when the
    /// branch is confirmed missing on an accessible repository. Repository-not-found,
    /// auth failures, and other upstream errors remain errors.
    ///
    /// # Errors
    ///
    /// Returns an error if the repository is inaccessible, the upstream request
    /// fails unexpectedly, or audit recording fails.
    async fn get_branch(
        &self,
        request: GetBranchRequest,
        credential: &ForgeCredential,
    ) -> Result<BranchDetails, ServiceError>;

    /// Reads a single text file from a repository through the control plane.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails, the upstream forge request fails,
    /// or audit recording fails.
    async fn read_repository_file(
        &self,
        request: ReadRepositoryFileRequest,
        credential: &ForgeCredential,
    ) -> Result<ReadRepositoryFileResponse, ServiceError>;
}

#[async_trait]
pub trait RepositoryWriteService: Send + Sync {
    /// Adds a dependency on another issue (marks this issue as blocked by the
    /// dependency).
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn add_issue_dependency(
        &self,
        request: AddIssueDependencyRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<Issue, ServiceError>;

    /// Adds a label to an issue, creating the label on the repo if it does
    /// not already exist.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn add_issue_label(
        &self,
        request: AddIssueLabelRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<Issue, ServiceError>;

    /// Assigns an issue to a user.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn assign_issue(
        &self,
        request: AssignIssueRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<Issue, ServiceError>;

    /// Closes a change request after verifying branch-scope policy.
    ///
    /// # Errors
    ///
    /// Returns an error if the branch prefix check fails, the upstream forge
    /// request fails, or audit recording fails.
    async fn close_change_request(
        &self,
        request: CloseChangeRequestRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<ChangeRequest, ServiceError>;

    /// Posts a general comment on a change request.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn comment_on_change_request(
        &self,
        request: CommentOnChangeRequestRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<ChangeRequestComment, ServiceError>;

    /// Closes an issue.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn close_issue(
        &self,
        request: CloseIssueRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<Issue, ServiceError>;

    /// Posts a comment on an issue.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn comment_on_issue(
        &self,
        request: CommentOnIssueRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<IssueComment, ServiceError>;

    /// Applies a patch to a new branch and pushes it.
    ///
    /// # Errors
    ///
    /// Returns an error if validation, policy, git execution, or audit fails.
    async fn commit_patch(
        &self,
        request: CommitPatchRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<CommitPatchResponse, ServiceError>;

    /// Creates a new issue.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn create_issue(
        &self,
        request: CreateIssueRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<Issue, ServiceError>;

    /// Opens a change request (pull request) on the forge.
    ///
    /// # Errors
    ///
    /// Returns an error if validation, the upstream forge request, or audit fails.
    async fn open_change_request(
        &self,
        request: OpenChangeRequestRequest,
        authorized: PullAuthorization,
        credential: &ForgeCredential,
    ) -> Result<OpenChangeRequestResponse, ServiceError>;

    /// Rebases a branch using the given operations (e.g. fixup).
    ///
    /// Performs a full clone, validates operations, runs interactive rebase,
    /// verifies tree integrity, and force-pushes with lease.
    ///
    /// # Errors
    ///
    /// Returns an error if validation, git execution, or audit fails.
    async fn rebase_branch(
        &self,
        request: RebaseBranchRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<RebaseBranchResponse, ServiceError>;

    /// Cancels a scheduled merge only when the provider confirms deletion.
    async fn cancel_auto_merge(
        &self,
        request: CancelAutoMergeRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<(), CancelAutoMergeError>;

    /// Schedules a pull request for automatic merge when all branch
    /// protection requirements are met.
    ///
    /// # Errors
    ///
    /// Returns an error if the head SHA does not match, the merge style is
    /// invalid, the upstream forge request fails, or audit recording fails.
    async fn schedule_auto_merge(
        &self,
        request: ScheduleAutoMergeRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<(), ServiceError>;

    /// Submits a formal review on a change request.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails, the upstream forge request fails,
    /// or audit recording fails.
    async fn submit_change_request_review(
        &self,
        request: SubmitChangeRequestReviewRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<ChangeRequestReview, ServiceError>;

    /// Removes a dependency relationship from an issue.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn remove_issue_dependency(
        &self,
        request: RemoveIssueDependencyRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<Issue, ServiceError>;

    /// Removes a label from an issue.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream forge request fails or audit
    /// recording fails.
    async fn remove_issue_label(
        &self,
        request: RemoveIssueLabelRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<Issue, ServiceError>;

    /// Updates a change request's title and/or body.
    ///
    /// # Errors
    ///
    /// Returns an error if neither title nor body is provided, the upstream
    /// forge request fails, or audit recording fails.
    async fn update_change_request(
        &self,
        request: UpdateChangeRequestRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<ChangeRequest, ServiceError>;

    /// Updates an issue's title and/or body.
    ///
    /// # Errors
    ///
    /// Returns an error if neither title nor body is provided, the upstream
    /// forge request fails, or audit recording fails.
    async fn update_issue(
        &self,
        request: UpdateIssueRequest,
        authorized: policy::AuthorizedWrite,
        credential: &ForgeCredential,
    ) -> Result<Issue, ServiceError>;
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::validate_repository_path;
    use super::{
        ChangeRequest, ChangeRequestEventAction, ChangeRequestState, DependsOnReadContract,
        ForgeCredential, Issue, IssueDependencies, Mergeability,
    };

    #[test]
    fn terminal_change_request_contract() {
        use super::{ChangeRequestEvent, ForgeKind, PublishableEvent, RepositoryRef};
        let mut keys = Vec::new();
        for (action, wire) in [
            (ChangeRequestEventAction::Closed, "closed"),
            (ChangeRequestEventAction::Merged, "merged"),
            (ChangeRequestEventAction::Synchronized, "synchronize"),
        ] {
            let encoded = serde_json::to_string(&action).expect("serialize action");
            assert_eq!(encoded, format!("\"{wire}\""));
            assert_eq!(
                serde_json::from_str::<ChangeRequestEventAction>(&encoded).expect("action"),
                action
            );
            let mut event = ChangeRequestEvent {
                requested_reviewer: None,
                sender: None,
                change_request_changes: None,
                provider_action: None,
                labels_changed: false,
                payload_fingerprint: String::new(),
                action,
                delivery_id: String::new(),
                head_sha: String::new(),
                index: 42,
                repository: RepositoryRef {
                    alias: "forge".into(),
                    forge: ForgeKind::Forgejo,
                    host: "https://forge.example".into(),
                    owner: "org".into(),
                    name: "repo".into(),
                },
                title: "Change".into(),
                url: "https://forge.example/pr/42".into(),
            };
            keys.push(event.dedupe_key());
            assert_eq!(event.dedupe_key(), format!("forge:org/repo/42::{wire}"));
            assert_eq!(event.event_name(), "change_request");
            let meta = event.to_channel_event().meta;
            assert_eq!(meta.event_kind, "change_request");
            assert_eq!(meta.action, wire);
            assert_eq!(meta.change_request, Some(42));
            assert_eq!(
                meta.head_sha,
                if event.action.is_terminal() {
                    None
                } else {
                    Some(String::new())
                }
            );
            assert!(
                meta.issue.is_none() && meta.issue_comment.is_none() && meta.review_state.is_none()
            );
            event.head_sha = "source-sha".into();
            assert_eq!(
                event.to_channel_event().meta.head_sha.as_deref(),
                Some("source-sha")
            );
            event.delivery_id = "delivery".into();
            assert_eq!(event.dedupe_key(), "forge:delivery");
        }
        assert_ne!(keys[0], keys[1]);
    }

    #[test]
    fn pr_label_contract_defaults_projection_and_internal_fingerprint() {
        use super::{ChangeRequestEvent, ChannelEventMeta, PublishableEvent};
        let legacy = serde_json::json!({
            "action": "opened", "delivery_id": "", "head_sha": "", "index": 42,
            "repository": {"alias": "forge", "forge": "Forgejo", "host": "https://forge.invalid", "owner": "org", "name": "repo"},
            "title": "PR", "url": "url"
        });
        let mut event: ChangeRequestEvent =
            serde_json::from_value(legacy.clone()).expect("old event");
        assert!(!event.labels_changed);
        assert!(event.payload_fingerprint.is_empty());
        assert_eq!(
            serde_json::to_value(&event).expect("old serialization"),
            legacy
        );
        let old_meta = serde_json::to_value(event.to_channel_event().meta).expect("metadata");
        let meta: ChannelEventMeta = serde_json::from_value(old_meta.clone()).expect("old meta");
        assert!(!meta.labels_changed);
        assert_eq!(
            serde_json::to_value(meta).expect("meta serialization"),
            old_meta
        );
        event.action = ChangeRequestEventAction::LabelsChanged;
        assert!(!event.action.is_terminal());
        assert_eq!(event.action.as_str(), "labels_changed");
        assert_eq!(
            serde_json::to_value(&event.action).expect("action"),
            "labels_changed"
        );
        assert_eq!(
            serde_json::from_str::<ChangeRequestEventAction>("\"labels_changed\"").expect("action"),
            event.action
        );
        event.labels_changed = true;
        event.payload_fingerprint = "internal-only".into();
        let serialized = serde_json::to_value(&event).expect("event");
        assert_eq!(serialized["labels_changed"], true);
        assert!(serialized.get("payload_fingerprint").is_none());
        let projected = event.to_channel_event().meta;
        assert!(projected.labels_changed);
        assert_eq!(projected.change_request, Some(42));
        assert!(projected.head_sha.is_none());
        assert!(projected.issue.is_none() && projected.issue_comment.is_none());
    }

    fn dependency_issue(index: u64) -> Issue {
        Issue {
            assignees: vec![],
            body: String::new(),
            index,
            labels: vec![],
            state: "open".to_string(),
            title: format!("Issue {index}"),
            url: format!("https://forge.example/issues/{index}"),
        }
    }

    #[test]
    fn issue_dependencies_serializes_exhaustive_contract_and_zero_count() {
        let dependencies = IssueDependencies {
            blocks: vec![dependency_issue(2)],
            depends_on: vec![dependency_issue(3)],
            depends_on_read_contract: Some(DependsOnReadContract::ExhaustiveV1),
            opaque_depends_on_count: Some(0),
        };

        let json = serde_json::to_value(dependencies).expect("should serialize");
        assert_eq!(json["depends_on_read_contract"], "exhaustive-v1");
        assert_eq!(json["opaque_depends_on_count"], 0);
    }

    #[test]
    fn issue_dependencies_omits_unset_read_metadata() {
        let dependencies = IssueDependencies {
            blocks: vec![],
            depends_on: vec![],
            depends_on_read_contract: None,
            opaque_depends_on_count: None,
        };

        let json = serde_json::to_value(dependencies).expect("should serialize");
        assert_eq!(json, serde_json::json!({"blocks": [], "depends_on": []}));
    }

    #[test]
    fn issue_dependencies_deserializes_legacy_shape() {
        let dependencies: IssueDependencies = serde_json::from_value(serde_json::json!({
            "blocks": [dependency_issue(2)],
            "depends_on": [dependency_issue(3)]
        }))
        .expect("legacy response should deserialize");

        assert_eq!(dependencies.blocks[0].index, 2);
        assert_eq!(dependencies.depends_on[0].index, 3);
        assert_eq!(dependencies.depends_on_read_contract, None);
        assert_eq!(dependencies.opaque_depends_on_count, None);
    }

    #[test]
    fn issue_dependencies_marked_shape_is_compatible_with_legacy_consumer() {
        #[derive(serde::Deserialize)]
        struct LegacyIssueDependencies {
            blocks: Vec<Issue>,
            depends_on: Vec<Issue>,
        }

        let json = serde_json::to_value(IssueDependencies {
            blocks: vec![dependency_issue(2)],
            depends_on: vec![dependency_issue(3)],
            depends_on_read_contract: Some(DependsOnReadContract::ExhaustiveV1),
            opaque_depends_on_count: Some(0),
        })
        .expect("should serialize");
        let legacy: LegacyIssueDependencies =
            serde_json::from_value(json).expect("legacy consumer should ignore added fields");

        assert_eq!(legacy.blocks[0].index, 2);
        assert_eq!(legacy.depends_on[0].index, 3);
    }

    #[test]
    fn forge_credential_debug_redacts_token() {
        let cred = ForgeCredential {
            token: Some("secret-token".to_string()),
        };
        let debug = format!("{cred:?}");
        assert!(!debug.contains("secret-token"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn forge_credential_debug_none_token() {
        let cred = ForgeCredential { token: None };
        let debug = format!("{cred:?}");
        assert!(debug.contains("None"));
    }

    #[test]
    fn change_request_serializes_to_json() {
        let cr = ChangeRequest {
            draft: None,
            base_branch: "main".to_string(),
            body: "fix".to_string(),
            changed_files_count: None,
            commit_count: None,
            source_branch_identity: None,
            head_branch: "agent/fix".to_string(),
            head_sha: None,
            has_conflicts: None,
            index: 1,
            labels: vec![],
            merge_base_sha: None,
            requested_reviewers: None,
            mergeability: Mergeability::Unknown,
            state: ChangeRequestState::Open,
            title: "Fix".to_string(),
            url: "https://example.com/pulls/1".to_string(),
        };
        let json = serde_json::to_value(&cr).expect("should serialize");
        assert_eq!(json["index"], 1);
        assert_eq!(json["state"], "Open");
        assert!(json["has_conflicts"].is_null());
        assert_eq!(json["mergeability"], "unknown");
    }

    #[test]
    fn change_request_mergeability_serializes_correctly() {
        let cr = ChangeRequest {
            draft: None,
            base_branch: "main".to_string(),
            body: "fix".to_string(),
            changed_files_count: None,
            commit_count: None,
            source_branch_identity: None,
            head_branch: "agent/fix".to_string(),
            head_sha: None,
            has_conflicts: Some(true),
            index: 1,
            labels: vec![],
            merge_base_sha: None,
            requested_reviewers: None,
            mergeability: Mergeability::Conflicting,
            state: ChangeRequestState::Open,
            title: "Fix".to_string(),
            url: "https://example.com/pulls/1".to_string(),
        };
        let json = serde_json::to_value(&cr).expect("should serialize");
        assert_eq!(json["has_conflicts"], true);
        assert_eq!(json["mergeability"], "conflicting");

        let cr_mergeable = ChangeRequest {
            mergeability: Mergeability::Mergeable,
            ..cr
        };
        let json2 = serde_json::to_value(&cr_mergeable).expect("should serialize");
        assert_eq!(json2["mergeability"], "mergeable");

        let cr_not_mergeable = ChangeRequest {
            mergeability: Mergeability::NotMergeable,
            ..cr_mergeable
        };
        let json3 = serde_json::to_value(&cr_not_mergeable).expect("should serialize");
        assert_eq!(json3["mergeability"], "not_mergeable");
    }

    #[test]
    fn change_request_labels_always_serialized() {
        let cr = ChangeRequest {
            draft: None,
            base_branch: "main".to_string(),
            body: "fix".to_string(),
            changed_files_count: None,
            commit_count: None,
            source_branch_identity: None,
            head_branch: "agent/fix".to_string(),
            head_sha: None,
            has_conflicts: None,
            index: 1,
            labels: vec!["bugfix".to_string()],
            merge_base_sha: None,
            requested_reviewers: None,
            mergeability: Mergeability::Unknown,
            state: ChangeRequestState::Open,
            title: "Fix".to_string(),
            url: "https://example.com/pulls/1".to_string(),
        };
        let json = serde_json::to_value(&cr).expect("should serialize");
        assert_eq!(json["labels"], serde_json::json!(["bugfix"]));
    }

    #[test]
    fn change_request_deserializes_missing_labels_as_empty() {
        let json = r#"{
            "base_branch": "main",
            "body": "",
            "head_branch": "feature",
            "index": 1,
            "state": "Open",
            "title": "T",
            "url": "U"
        }"#;
        let cr: ChangeRequest = serde_json::from_str(json).expect("should deserialize");
        assert!(cr.labels.is_empty());
    }

    #[test]
    fn change_request_deserializes_labels_array() {
        let json = r#"{
            "base_branch": "main",
            "body": "",
            "head_branch": "feature",
            "index": 1,
            "labels": ["a", "b"],
            "state": "Open",
            "title": "T",
            "url": "U"
        }"#;
        let cr: ChangeRequest = serde_json::from_str(json).expect("should deserialize");
        assert!(cr.labels.contains(&"a".to_string()));
        assert!(cr.labels.contains(&"b".to_string()));
    }

    #[test]
    fn change_request_event_action_round_trips_synchronize() {
        let json = serde_json::to_string(&ChangeRequestEventAction::Synchronized)
            .expect("should serialize");
        assert_eq!(json, "\"synchronize\"");

        let parsed: ChangeRequestEventAction =
            serde_json::from_str(&json).expect("should deserialize");
        assert_eq!(parsed, ChangeRequestEventAction::Synchronized);
    }

    #[test]
    fn accepts_simple_relative_path() {
        assert!(validate_repository_path("README.md").is_ok());
    }

    #[test]
    fn accepts_nested_path() {
        assert!(validate_repository_path("src/main.rs").is_ok());
    }

    #[test]
    fn rejects_empty_path() {
        assert!(validate_repository_path("").is_err());
    }

    #[test]
    fn rejects_leading_or_trailing_whitespace() {
        assert!(validate_repository_path("   ").is_err());
        assert!(validate_repository_path(" README.md").is_err());
        assert!(validate_repository_path("README.md ").is_err());
    }

    #[test]
    fn byte_paths_reject_unicode_boundary_whitespace_with_non_utf8_names() {
        use super::validate_repository_path_bytes;

        for path in [
            b"\xc2\xa0pkg/\xff".as_slice(),
            b"pkg/\xff\xe2\x80\x83",
            b"\xff\n",
        ] {
            assert!(validate_repository_path_bytes(path).is_err());
        }
        assert!(validate_repository_path_bytes(b"pkg/\xff").is_ok());
        assert!(validate_repository_path_bytes(b"pkg/non\xc2\xa0breaking/\xff").is_ok());
    }

    #[test]
    fn rejects_absolute_path() {
        assert!(validate_repository_path("/etc/passwd").is_err());
    }

    #[test]
    fn rejects_dotdot_traversal() {
        assert!(validate_repository_path("../secret").is_err());
        assert!(validate_repository_path("src/../../etc/passwd").is_err());
        assert!(validate_repository_path("foo/..").is_err());
    }

    #[test]
    fn rejects_null_bytes() {
        assert!(validate_repository_path("foo\0bar").is_err());
    }

    #[test]
    fn rejects_backslash_separators() {
        assert!(validate_repository_path("src\\main.rs").is_err());
    }

    #[test]
    fn allows_dotfiles_and_single_dot() {
        assert!(validate_repository_path(".gitignore").is_ok());
        assert!(validate_repository_path("src/.hidden").is_ok());
        assert!(validate_repository_path("./src/main.rs").is_ok());
    }

    #[test]
    fn issue_refresh_contract_is_additive_and_bounded() {
        use super::{IssueEvent, IssueEventAction, PublishableEvent};
        let old = serde_json::json!({"action":"opened","delivery_id":"","index":42,
            "repository":{"alias":"test","forge":"Forgejo","host":"host","name":"repo","owner":"org"},"title":"title","url":"url"});
        let mut event: IssueEvent = serde_json::from_value(old).expect("legacy event");
        assert!(!event.labels_changed);
        assert!(
            serde_json::to_value(&event)
                .expect("JSON")
                .get("labels_changed")
                .is_none()
        );
        let old_key = event.dedupe_key();
        for action in [
            IssueEventAction::Opened,
            IssueEventAction::Closed,
            IssueEventAction::Reopened,
            IssueEventAction::Edited,
            IssueEventAction::LabelsChanged,
        ] {
            event.action = action;
            assert_eq!(
                serde_json::to_value(&event.action).expect("JSON"),
                event.action.as_str()
            );
            for marker in [false, true] {
                event.labels_changed = marker;
                event.payload_fingerprint = "private-fingerprint".into();
                event.title = "large".repeat(100_000);
                let channel = event.to_channel_event();
                assert_eq!(
                    channel.meta.labels_changed,
                    marker || event.action == IssueEventAction::LabelsChanged
                );
                let json = serde_json::to_string(&channel).expect("JSON");
                assert!(json.len() < 1024);
                assert!(!json.contains("private-fingerprint"));
            }
        }
        event.action = IssueEventAction::Edited;
        event.payload_fingerprint = "one".into();
        let key = event.dedupe_key();
        assert_ne!(key, old_key);
        event.payload_fingerprint = "two".into();
        assert_ne!(key, event.dedupe_key());
        event.delivery_id = "unchanged".into();
        assert_eq!(event.dedupe_key(), "test:unchanged");
    }

    #[test]
    fn issue_event_to_channel_event_sets_meta_fields() {
        use super::{ForgeKind, IssueEvent, IssueEventAction, PublishableEvent, RepositoryRef};
        let event = IssueEvent {
            labels_changed: false,
            payload_fingerprint: String::new(),
            action: IssueEventAction::LabelsChanged,
            delivery_id: "delivery-1".to_string(),
            index: 42,
            repository: RepositoryRef {
                alias: "test".to_string(),
                forge: ForgeKind::Forgejo,
                host: "https://forge.example".to_string(),
                name: "repo".to_string(),
                owner: "org".to_string(),
            },
            title: "Bug report".to_string(),
            url: "https://forge.example/org/repo/issues/42".to_string(),
        };
        assert_eq!(
            serde_json::to_string(&event.action).expect("serialize issue action"),
            "\"labels_changed\""
        );
        let channel = event.to_channel_event();
        assert_eq!(channel.meta.action, "labels_changed");
        assert_eq!(channel.meta.delivery_id, "delivery-1");
        assert_eq!(channel.meta.event_kind, "issue");
        assert_eq!(channel.meta.forge_alias, "test");
        assert_eq!(channel.meta.issue, Some(42));
        assert_eq!(channel.meta.owner, "org");
        assert_eq!(channel.meta.repo, "repo");
        assert_eq!(channel.meta.change_request, None);
        assert_eq!(channel.meta.head_sha, None);
        assert_eq!(channel.meta.issue_comment, None);
        assert_eq!(channel.meta.review_state, None);
        assert_eq!(event.dedupe_key(), "test:delivery-1");
    }

    #[test]
    fn pull_request_review_event_to_channel_event_sets_meta_fields() {
        use super::{
            ForgeKind, PublishableEvent, PullRequestReviewEvent, PullRequestReviewEventAction,
            RepositoryRef, ReviewState,
        };
        let event = PullRequestReviewEvent {
            action: PullRequestReviewEventAction::Submitted,
            provider_action: None,
            reviewed_commit_id: None,
            payload_fingerprint: String::new(),
            delivery_id: "delivery-3".to_string(),
            head_sha: "abc123".to_string(),
            index: 7,
            repository: RepositoryRef {
                alias: "test".to_string(),
                forge: ForgeKind::Forgejo,
                host: "https://forge.example".to_string(),
                name: "repo".to_string(),
                owner: "org".to_string(),
            },
            review_body: "Approved!".to_string(),
            review_id: 55,
            review_state: Some(ReviewState::Approved),
            title: "Fix typo".to_string(),
            url: "https://forge.example/org/repo/pulls/7".to_string(),
        };
        let channel = event.to_channel_event();
        assert_eq!(channel.meta.event_kind, "pull_request_review");
        assert_eq!(channel.meta.change_request, Some(7));
        assert_eq!(channel.meta.head_sha, Some("abc123".to_string()));
        assert_eq!(channel.meta.review_state, Some("approved".to_string()));
        assert_eq!(channel.meta.issue, None);
        assert_eq!(channel.meta.issue_comment, None);
        assert_eq!(event.event_name(), "pull_request_review");
        assert_eq!(event.dedupe_key(), "test:delivery-3");
    }

    #[test]
    fn review_lifecycle_metadata_is_backward_compatible() {
        let old = serde_json::json!({
            "action": "submitted", "change_request": 7,
            "delivery_id": "old", "event_kind": "pull_request_review",
            "forge_alias": "test", "owner": "org", "repo": "repo",
            "head_sha": "head", "review_state": "approved"
        });
        let meta: super::ChannelEventMeta = serde_json::from_value(old).expect("old metadata");
        assert_eq!(meta.provider_action, None);
        assert_eq!(meta.review_id, None);
        assert_eq!(meta.reviewed_commit_id, None);
        let value = serde_json::to_value(meta).expect("metadata");
        for key in ["provider_action", "review_id", "reviewed_commit_id"] {
            assert!(value.get(key).is_none());
        }
        for (action, name) in [
            (super::PullRequestReviewEventAction::Edited, "edited"),
            (super::PullRequestReviewEventAction::Dismissed, "dismissed"),
        ] {
            assert_eq!(action.as_str(), name);
            assert_eq!(serde_json::to_value(&action).expect("action"), name);
            assert_eq!(
                serde_json::from_value::<super::PullRequestReviewEventAction>(serde_json::json!(
                    name
                ))
                .expect("action"),
                action
            );
        }
    }

    #[test]
    fn auto_merge_failed_event_channel_event() {
        use super::{AutoMergeFailedEvent, ForgeKind, PublishableEvent, RepositoryRef};
        let event = AutoMergeFailedEvent {
            error: "upstream timeout".to_string(),
            head_sha: "abc123".to_string(),
            index: 42,
            repository: RepositoryRef {
                alias: "forge1".to_string(),
                forge: ForgeKind::Forgejo,
                host: "example.com".to_string(),
                name: "repo".to_string(),
                owner: "org".to_string(),
            },
        };

        assert_eq!(event.event_name(), "auto_merge_failed");
        assert_eq!(
            event.dedupe_key(),
            "forge1:org/repo:42:abc123:auto_merge_failed"
        );

        let channel = event.to_channel_event();
        assert_eq!(channel.meta.event_kind, "auto_merge_failed");
        assert_eq!(channel.meta.change_request, Some(42));
        assert_eq!(channel.meta.head_sha, Some("abc123".to_string()));
        assert_eq!(channel.meta.forge_alias, "forge1");
        assert_eq!(channel.meta.owner, "org");
        assert_eq!(channel.meta.repo, "repo");
    }

    #[test]
    fn issue_comment_event_to_channel_event_sets_meta_fields() {
        use super::{
            ForgeKind, IssueCommentEvent, IssueCommentEventAction, PublishableEvent, RepositoryRef,
        };
        let event = IssueCommentEvent {
            action: IssueCommentEventAction::Created,
            body: "looks good".to_string(),
            comment_id: 99,
            delivery_id: "delivery-2".to_string(),
            issue_index: 42,
            repository: RepositoryRef {
                alias: "test".to_string(),
                forge: ForgeKind::Forgejo,
                host: "https://forge.example".to_string(),
                name: "repo".to_string(),
                owner: "org".to_string(),
            },
        };
        let channel = event.to_channel_event();
        assert_eq!(channel.meta.event_kind, "issue_comment");
        assert_eq!(channel.meta.issue, Some(42));
        assert_eq!(channel.meta.issue_comment, Some(99));
        assert_eq!(channel.meta.change_request, None);
    }

    #[test]
    fn combined_commit_status_serializes() {
        use super::{CombinedCommitStatus, CommitStatus, CommitStatusState};
        let status = CombinedCommitStatus {
            head_sha: "abc123".to_string(),
            state: CommitStatusState::Success,
            statuses: vec![CommitStatus {
                context: "ci/woodpecker".to_string(),
                description: "build passed".to_string(),
                state: CommitStatusState::Success,
                target_url: "https://ci.example/1".to_string(),
            }],
            total_count: 1,
        };
        let json = serde_json::to_value(&status).expect("should serialize");
        assert_eq!(json["head_sha"], "abc123");
        assert_eq!(json["state"], "Success");
        assert_eq!(json["total_count"], 1);
        assert_eq!(json["statuses"][0]["context"], "ci/woodpecker");
    }

    #[test]
    fn ci_details_serializes() {
        use super::{
            ChangeRequestCiDetails, CiCheckDetail, CiProvider, CiResolution, CommitStatusState,
        };
        let details = ChangeRequestCiDetails {
            head_sha: "abc123".to_string(),
            state: CommitStatusState::Failure,
            details: vec![CiCheckDetail {
                github_actions: None,
                context: "build".to_string(),
                description: "failed".to_string(),
                state: CommitStatusState::Failure,
                target_url: "https://github.example/checks/42".to_string(),
                resolution: CiResolution::Resolved {
                    woodpecker: None,
                    provider: CiProvider::GithubActions,
                    pipeline_url: "https://github.example/actions/runs/7".to_string(),
                    failed_steps: vec![super::CiFailureStep {
                        woodpecker: None,
                        name: "build / test".to_string(),
                        state: "failure".to_string(),
                        log_excerpt: Some(super::CiLogExcerpt {
                            lines: vec!["assertion failed".to_string()],
                        }),
                    }],
                },
            }],
        };
        let json = serde_json::to_value(&details).expect("should serialize");
        assert_eq!(json["head_sha"], "abc123");
        assert_eq!(json["state"], "Failure");
        assert_eq!(json["details"][0]["context"], "build");
        assert_eq!(json["details"][0]["resolution"]["type"], "resolved");
        assert_eq!(
            json["details"][0]["resolution"]["provider"],
            "github_actions"
        );
        assert_eq!(
            json["details"][0]["resolution"]["failed_steps"][0]["name"],
            "build / test"
        );
        assert_eq!(
            json["details"][0]["resolution"]["failed_steps"][0]["log_excerpt"]["lines"][0],
            "assertion failed"
        );
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod draft_contract_tests {
    use super::*;

    #[test]
    fn draft_is_nullable_and_legacy_json_remains_compatible() {
        for draft in [Some(true), Some(false), None] {
            let request = ChangeRequest {
                draft,
                ..ChangeRequest::default()
            };
            let mut json = serde_json::to_value(&request).expect("valid test fixture");
            assert_eq!(json["draft"], serde_json::json!(draft));
            assert_eq!(
                serde_json::from_value::<ChangeRequest>(json.clone())
                    .expect("valid test fixture")
                    .draft,
                draft
            );
            json.as_object_mut()
                .expect("valid test fixture")
                .remove("draft");
            assert_eq!(
                serde_json::from_value::<ChangeRequest>(json)
                    .expect("valid test fixture")
                    .draft,
                None
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod historical_ci_tests {
    use super::*;
    #[test]
    fn historical_selector_boundaries_and_marker() {
        let mut selector = HistoricalCiSelector {
            provider: "woodpecker".into(),
            provider_repository_id: 29,
            pipeline_number: 248,
        };
        for n in [0, i64::MAX as u64 + 1, u64::MAX] {
            selector.pipeline_number = n;
            assert!(!selector.valid());
        }
        selector.pipeline_number = i64::MAX as u64;
        assert!(selector.valid());
        let json = serde_json::to_value(RepositoryCiDetails::unsupported(selector)).expect("json");
        assert_eq!(json["evidence_kind"], "historical");
        assert_eq!(json["outcome"]["type"], "unsupported");
        assert!(json.get("head_sha").is_none());
        assert!(json.get("state").is_none());
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod source_identity_contract_tests {
    use super::*;
    #[test]
    fn identity_is_nullable_and_legacy_json_defaults_to_unknown() {
        let mut request = ChangeRequest::default();
        let json = serde_json::to_value(&request).expect("JSON");
        assert!(json["source_branch_identity"].is_null());
        let mut legacy = json;
        legacy
            .as_object_mut()
            .expect("object")
            .remove("source_branch_identity");
        assert_eq!(
            serde_json::from_value::<ChangeRequest>(legacy)
                .expect("legacy")
                .source_branch_identity,
            None
        );
        request.source_branch_identity = Some(SourceBranchIdentity {
            branch: "Case/λ+punctuation".into(),
            repository: SourceRepositoryIdentity {
                id: 42,
                owner: "fork".into(),
                name: "repo".into(),
            },
        });
        assert_eq!(
            serde_json::from_value::<ChangeRequest>(serde_json::to_value(&request).expect("JSON"))
                .expect("round trip"),
            request
        );
    }
}
