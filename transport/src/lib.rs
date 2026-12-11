//! MCP shim — translates MCP tool calls into HTTP requests to the control plane.

mod http_client;

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rmcp::{
    ErrorData as McpError, ServerHandler, ServiceExt,
    handler::server::{common::schema_for_type, router::tool::ToolRouter, wrapper::Parameters},
    model::{
        CustomNotification, Implementation, ServerCapabilities, ServerConfig, ServerNotification,
    },
    service::{NotificationContext, RoleServer},
    tool, tool_handler, tool_router,
    transport::stdio,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Configuration for a single gateway.
#[derive(Clone)]
pub struct GatewayConfig {
    /// Human-readable name for this gateway.
    pub name: String,
    /// Bearer token for authentication.
    pub token: String,
    /// Base URL of the gateway (e.g. `https://forge-mcp.example:8443`).
    pub url: String,
}

impl std::fmt::Debug for GatewayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayConfig")
            .field("name", &self.name)
            .field("token", &"[REDACTED]")
            .field("url", &self.url)
            .finish()
    }
}

/// Configuration for the MCP shim.
#[derive(Clone, Debug)]
pub struct ShimConfig {
    pub channel_startup_spike: bool,
    pub enable_channels: bool,
    pub gateways: Vec<GatewayConfig>,
    pub read_only: bool,
    pub server_name: String,
    pub server_version: String,
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("mcp server initialization failed: {0}")]
    Initialize(Box<rmcp::service::ServerInitializeError>),
    #[error("mcp server task failed: {0}")]
    Runtime(#[from] tokio::task::JoinError),
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AddIssueDependencyTool {
    /// Index of the issue that this issue depends on (the blocking issue).
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub dependency: u64,
    /// Override owner for the dependency issue (cross-repository dependency).
    /// Must be provided together with `dependency_repo` or both omitted.
    pub dependency_owner: Option<String>,
    /// Override repository for the dependency issue (cross-repository dependency).
    /// Must be provided together with `dependency_owner` or both omitted.
    pub dependency_repo: Option<String>,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Issue index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AddIssueLabelTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Issue index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Label name to add. The label will be created on the repository if it
    /// does not already exist.
    pub label: String,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AssignIssueTool {
    /// User to assign the issue to.
    pub assignee: String,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Issue index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CloseChangeRequestTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CloseIssueTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Issue index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Closing comment message.
    pub message: String,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CommentOnChangeRequestTool {
    /// Comment text.
    pub body: String,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CommentOnIssueTool {
    /// Comment body text.
    pub body: String,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Issue index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CommitPatchTool {
    /// Optional commit author email. If omitted, the shim will try to use the
    /// local git author identity.
    pub author_email: Option<String>,
    /// Optional commit author name. If omitted, the shim will try to use the
    /// local git author identity.
    pub author_name: Option<String>,
    /// Base branch to create from (e.g. "main").
    pub base_branch: String,
    /// Commit message.
    pub commit_message: String,
    /// Set to true to push to an existing branch instead of creating a new one.
    /// Requires a configured `branch_prefix` in the agent's policy.
    #[serde(default)]
    pub existing_branch: bool,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// New branch name (must start with "agent/").
    pub new_branch: String,
    /// Repository owner or organization.
    pub owner: String,
    /// Git-format patch to apply. Must be produced by `git diff` or `git show`
    /// and begin with `diff --git`; traditional unified diffs are rejected.
    /// The patch must be generated from a repository with the correct history
    /// (e.g., your workspace clone or worktree). DO NOT generate patches from a newly
    /// `git init`ed directory or a fake repository, as they will be rejected.
    /// Provide either this or `patch_file`.
    pub patch: Option<String>,
    /// Path to a file containing a git-format patch. Use this instead of
    /// `patch` for large diffs that may exceed tool parameter limits.
    pub patch_file: Option<String>,
    /// Repository name.
    pub repo: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CommitAuthor {
    email: String,
    name: String,
}

fn parse_git_author_ident(output: &str) -> Option<CommitAuthor> {
    let trimmed = output.trim();
    let email_end = trimmed.rfind('>')?;
    let email_start = trimmed[..email_end].rfind('<')?;
    let name = trimmed[..email_start].trim();
    let email = trimmed[email_start + 1..email_end].trim();
    if name.is_empty() || email.is_empty() {
        return None;
    }
    Some(CommitAuthor {
        email: email.to_string(),
        name: name.to_string(),
    })
}

fn discover_local_commit_author() -> Option<CommitAuthor> {
    let output = Command::new("git")
        .args(["var", "GIT_AUTHOR_IDENT"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    parse_git_author_ident(&stdout)
}

fn resolve_commit_author<F>(
    request: &CommitPatchTool,
    discover: F,
) -> Result<Option<CommitAuthor>, McpError>
where
    F: FnOnce() -> Option<CommitAuthor>,
{
    match (&request.author_name, &request.author_email) {
        (Some(name), Some(email)) => {
            let name = name.trim();
            let email = email.trim();
            if name.is_empty() || email.is_empty() {
                return Err(McpError::invalid_params(
                    "author_name and author_email must be non-empty when provided".to_string(),
                    None,
                ));
            }
            Ok(Some(CommitAuthor {
                email: email.to_string(),
                name: name.to_string(),
            }))
        }
        (None, None) => Ok(discover()),
        _ => Err(McpError::invalid_params(
            "author_name and author_email must be provided together".to_string(),
            None,
        )),
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateIssueTool {
    /// Issue body text.
    pub body: String,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
    /// Issue title. Check for an existing open issue first to avoid duplicates.
    pub title: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetChangeRequestDiffTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetChangeRequestChecksTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request (pull request) index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

/// Initial retained snapshot window; continuation always uses a cursor.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CiStepLogStartTool {
    /// Start at the first array position.
    Beginning,
    /// Last bounded window, with a `beginning_cursor` for rewind.
    Tail,
}

/// Read one GitHub Actions job pinned to a run attempt.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetRepositoryCiJobLogsTool {
    /// Forge alias.
    pub forge: String,
    /// Authorized repository owner.
    pub owner: String,
    /// Authorized repository name.
    pub repo: String,
    /// Positive workflow run ID from the check's `github_actions` selector.
    #[schemars(range(min = 1))]
    pub run_id: u64,
    /// Positive attempt number from the selector.
    #[schemars(range(min = 1))]
    pub run_attempt: u64,
    /// Positive Actions job ID from the selector.
    #[schemars(range(min = 1))]
    pub job_id: u64,
    /// Untrusted GitHub Actions snapshot cursor.
    pub cursor: Option<String>,
    /// Beginning (default) or tail. Mutually exclusive with cursor.
    pub start: Option<CiStepLogStartTool>,
    /// Canonical UTF-8 bytes from 1 through 65536. Default 16384.
    #[schemars(range(min = 1, max = 65536))]
    pub page_bytes: Option<usize>,
}

/// Explicit retained output selection, independent of provider step state.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetRepositoryCiStepLogsTool {
    /// Forge alias.
    pub forge: String,
    /// Authorized repository owner.
    pub owner: String,
    /// Authorized repository name.
    pub repo: String,
    /// Initially only woodpecker is supported.
    pub provider: String,
    /// Positive provider repository database ID.
    pub provider_repository_id: u64,
    /// Positive repository-scoped run number, distinct from pipeline database ID.
    pub pipeline_number: u64,
    /// Workflow database ID, never UI position or pid.
    pub workflow_id: u64,
    /// Step database ID, never runner ID.
    pub step_id: u64,
    /// Untrusted strict snapshot continuation; changes require explicit restart.
    pub cursor: Option<String>,
    /// Beginning (default) or tail; cannot be combined with cursor.
    pub start: Option<CiStepLogStartTool>,
    /// Canonical UTF-8 text byte budget: 1 through 65536; default 16384.
    pub page_bytes: Option<usize>,
}

/// Explicit plain-text download selection, independent of provider step state.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetRepositoryCiStepLogDownloadTool {
    /// Forge alias.
    pub forge: String,
    /// Authorized repository owner.
    pub owner: String,
    /// Authorized repository name.
    pub repo: String,
    /// Initially only woodpecker is supported.
    pub provider: String,
    /// Positive provider repository database ID.
    pub provider_repository_id: u64,
    /// Positive repository-scoped run number, distinct from pipeline database ID.
    pub pipeline_number: u64,
    /// Workflow database ID, never UI position or pid.
    pub workflow_id: u64,
    /// Step database ID, never runner ID.
    pub step_id: u64,
    /// Untrusted strict snapshot continuation; changes require explicit restart.
    pub cursor: Option<String>,
    /// Beginning (default) or tail; cannot be combined with cursor.
    pub start: Option<CiStepLogStartTool>,
    /// Canonical UTF-8 text byte budget: 1 through 65536; default 16384.
    pub page_bytes: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetRepositoryCiDetailsTool {
    /// Forge alias.
    pub forge: String,
    /// Repository owner.
    pub owner: String,
    /// Repository name.
    pub repo: String,
    /// Initially only woodpecker is supported.
    pub provider: String,
    /// Positive provider repository database ID, verified against repository access.
    pub provider_repository_id: u64,
    /// Positive repository-scoped run number, distinct from pipeline database ID.
    pub pipeline_number: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetChangeRequestCiDetailsTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request (pull request) index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetChangeRequestCommentsTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetChangeRequestInlineCommentsTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetChangeRequestReviewsTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetChangeRequestDiscussionCommentsTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetChangeRequestTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetIssueTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Issue index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetIssueCommentsTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Issue index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetIssueDependenciesTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Issue index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetBranchTool {
    /// Branch name to look up.
    pub branch: String,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListBranchesTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Maximum number of branches to return.
    pub limit: Option<u32>,
    /// Repository owner or organization.
    pub owner: String,
    /// Optional prefix to filter branches by name.
    pub prefix: Option<String>,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PullStateFilter {
    Open,
    Closed,
    Merged,
    All,
}

impl PullStateFilter {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Merged => "merged",
            Self::All => "all",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListChangeRequestsTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
    /// Optional state filter: open, closed (unmerged), merged, all.
    /// Omission preserves provider defaults. GitLab rejects all.
    pub state: Option<PullStateFilter>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListIssuesTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
    /// Optional state filter: open, closed.
    pub state: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListRepositoriesTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Optional owner or organization filter. Required when the agent's
    /// access is scoped to a specific owner (e.g. `alias/owner/*`).
    pub owner: Option<String>,
    /// Optional search query to filter repositories by name.
    pub query: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OpenChangeRequestTool {
    /// Base branch for the change request.
    pub base_branch: String,
    /// Description body.
    pub body: String,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Short head branch for the destination repository, or `OWNER:BRANCH` for a GitHub fork.
    pub head_branch: String,
    /// Optional GitHub fork short repository name for `OWNER:BRANCH`. Defaults to the destination repository's short name.
    pub head_repo: Option<String>,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
    /// Title of the change request.
    pub title: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RebaseBranchTool {
    /// Base branch to compute merge-base against (e.g. "main").
    pub base_branch: String,
    /// Branch to rebase (must match your configured branch prefix).
    pub branch: String,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// List of rebase operations as JSON objects. Each object must have a
    /// `"type"` field. Use `rebase_onto` only to update the branch base; it
    /// preserves every branch commit separately and must be the sole operation.
    /// For squash/fixup cleanup, `{"type":"rebase_onto"}` is wrong; use
    /// `{"type":"fixup","commit":"<fix_sha>","into":"<original_sha>"}`.
    /// Supported operations also include `{"type":"drop","commit":"<sha>"}`.
    /// Message-only mode accepts one or more distinct rewords, exclusively:
    /// `{"type":"reword","commit":"<full-id>","message":"Subject\n"}`.
    /// Targets must be exact full IDs in merge-base..original-head. Request
    /// order does not change commit order. Messages must be nonblank, NUL-free,
    /// and at most 65536 UTF-8 bytes. Trailing newlines are retained; one LF is
    /// appended if absent. Returns `old_commit_sha` and a complete ordered
    /// `commit_mapping`. Targets and descendants may change IDs and lose old
    /// signatures; earlier IDs, trees, authors and author dates are preserved.
    /// Uses the server's existing committer policy and current committer dates.
    pub operations: Vec<RebaseBranchOperationTool>,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RebaseBranchOperationTool {
    Reword {
        /// Exact full object ID within merge-base..original-head.
        commit: String,
        /// Replacement message: nonblank, no NUL, at most 65536 UTF-8 bytes.
        /// Retains trailing newlines, or appends one LF if absent.
        message: String,
    },
    Drop {
        /// Full SHA of the commit to remove.
        commit: String,
    },
    /// Correct operation for folding a later fixup or cleanup commit into an
    /// earlier original commit. Select both commits by their explicit full SHAs.
    Fixup {
        /// Full SHA of the commit to squash.
        commit: String,
        /// Full SHA of the commit to squash into.
        into: String,
    },
    /// Update only the branch base by replaying all branch commits onto the
    /// latest base branch head. Preserves every branch commit separately, must
    /// be the sole operation, and is not for squash, fixup, or history cleanup.
    RebaseOnto {},
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadRepositoryFileTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Optional git ref such as a branch, tag, or commit SHA.
    pub git_ref: Option<String>,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository-relative file path.
    pub path: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RemoveIssueDependencyTool {
    /// Index of the dependency issue to remove.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub dependency: u64,
    /// Override owner for the dependency issue (cross-repository dependency).
    /// Must be provided together with `dependency_repo` or both omitted.
    pub dependency_owner: Option<String>,
    /// Override repository for the dependency issue (cross-repository dependency).
    /// Must be provided together with `dependency_owner` or both omitted.
    pub dependency_repo: Option<String>,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Issue index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RemoveIssueLabelTool {
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Issue index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Label name to remove.
    pub label: String,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScheduleAutoMergeTool {
    /// Optional override for whether to delete the source branch after merge.
    /// If omitted, the repository's default behavior is used.
    pub delete_branch_after_merge: Option<bool>,
    /// Expected head commit SHA -- prevents scheduling on a stale PR.
    pub expected_head_sha: String,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Optional canonical merge style: rebase, rebase-merge, merge, squash,
    /// or fast-forward-only. Omit to use the allowed repository default, then
    /// the scheduler fallback order.
    pub merge_style: Option<String>,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Debug, Serialize)]
struct ScheduleAutoMergeBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    delete_branch_after_merge: Option<bool>,
    expected_head_sha: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    merge_style: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateChangeRequestTool {
    /// New PR body/description. Omit to leave unchanged.
    pub body: Option<String>,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
    /// New PR title. Omit to leave unchanged.
    pub title: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateIssueTool {
    /// New issue body/description. Omit to leave unchanged.
    pub body: Option<String>,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Issue index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
    /// New issue title. Omit to leave unchanged.
    pub title: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitChangeRequestReviewTool {
    /// Review body text.
    pub body: String,
    /// Review event: `APPROVED`, `REQUEST_CHANGES`, or `COMMENT`.
    pub event: String,
    /// Forge alias -- use `forge_info` to discover available aliases.
    pub forge: String,
    /// Change request index number.
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    pub index: u64,
    /// Repository owner or organization.
    pub owner: String,
    /// Repository name.
    pub repo: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CiEventSource {
    CommitStatus,
    CheckRun,
    CheckSuite,
    Pipeline,
    Job,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CiEventDetails {
    pub source: CiEventSource,
    pub provider_event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_delivery_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_id_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conclusion: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ChannelEventMetaEnvelope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    branch_push: Option<domain::BranchPushDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    change_request_changes: Option<domain::ChangeRequestChanges>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    labels_changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ci: Option<CiEventDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inline_review: Option<domain::InlineReviewDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requested_reviewer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    review_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reviewed_commit_id: Option<String>,
    action: String,
    change_request: Option<u64>,
    delivery_id: String,
    event_kind: String,
    forge_alias: String,
    head_sha: Option<String>,
    issue: Option<u64>,
    issue_comment: Option<u64>,
    owner: String,
    repo: String,
    review_state: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AgentEventEnvelope {
    content: String,
    kind: String,
    meta: ChannelEventMetaEnvelope,
}

#[derive(Debug, Default)]
struct PendingSseEvent {
    data_lines: Vec<String>,
    id: Option<String>,
}

#[derive(Debug, Default)]
struct SseParser {
    buffer: Vec<u8>,
    pending: PendingSseEvent,
}

#[derive(Debug)]
struct SseEvent {
    data: String,
    id: Option<String>,
}

impl PendingSseEvent {
    fn process_line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            return self.finish();
        }
        if line.starts_with(':') {
            return None;
        }

        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };

        match field {
            "data" => self.data_lines.push(value.to_string()),
            "id" => self.id = Some(value.to_string()),
            _ => {}
        }

        None
    }

    fn finish(&mut self) -> Option<SseEvent> {
        if self.data_lines.is_empty() && self.id.is_none() {
            return None;
        }

        let event = SseEvent {
            data: self.data_lines.join("\n"),
            id: self.id.take(),
        };
        self.data_lines.clear();
        Some(event)
    }
}

impl SseParser {
    fn push_chunk(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        self.buffer.extend_from_slice(chunk);

        let mut events = Vec::new();
        while let Some(newline_index) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let mut line = self.buffer.drain(..=newline_index).collect::<Vec<_>>();
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }

            let line = String::from_utf8_lossy(&line);
            if let Some(event) = self.pending.process_line(&line) {
                events.push(event);
            }
        }

        events
    }

    fn finish(&mut self) -> Option<SseEvent> {
        if !self.buffer.is_empty() {
            let line = String::from_utf8_lossy(&self.buffer).to_string();
            self.buffer.clear();
            if let Some(event) = self.pending.process_line(&line) {
                return Some(event);
            }
        }

        self.pending.finish()
    }
}

pub struct McpShim {
    client: reqwest::Client,
    config: ShimConfig,
    event_buffer: Arc<Mutex<VecDeque<AgentEventEnvelope>>>,
    event_forwarder_started: AtomicBool,
    tool_router: ToolRouter<Self>,
}

impl McpShim {
    /// # Panics
    /// Panics if the HTTP client cannot initialize, as with `reqwest::Client::new`.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn new(config: ShimConfig) -> Self {
        Self {
            client: http_client::client_builder()
                .build()
                .expect("failed to build gateway client"),
            config,
            event_buffer: Arc::new(Mutex::new(VecDeque::new())),
            event_forwarder_started: AtomicBool::new(false),
            tool_router: Self::tool_router(),
        }
    }

    /// Return an error if the shim is in read-only mode.
    fn ensure_writable(&self) -> Result<(), McpError> {
        if self.config.read_only {
            return Err(McpError::invalid_params(
                "forge-mcp is in read-only mode: this write operation is disabled".to_string(),
                None,
            ));
        }
        Ok(())
    }

    /// Discover which forge aliases each gateway advertises and build the
    /// routing table.
    ///
    /// Unreachable gateways are logged and skipped so that one down gateway
    /// does not prevent routing to healthy ones.  Returns an error only if
    /// two reachable gateways claim the same alias.
    async fn discover_routes(&self) -> Result<HashMap<String, usize>, McpError> {
        let mut routes: HashMap<String, usize> = HashMap::new();
        for (index, gateway) in self.config.gateways.iter().enumerate() {
            let url = match Self::build_url(&gateway.url, &["api", "v1", "agent", "info"]) {
                Ok(u) => u,
                Err(e) => {
                    tracing::warn!(
                        gateway = gateway.name,
                        error = %e,
                        "skipping gateway with malformed URL during route discovery",
                    );
                    continue;
                }
            };
            let body = match self.gateway_get(url, &gateway.token).await {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(
                        gateway = gateway.name,
                        error = %e,
                        "skipping unreachable gateway during route discovery",
                    );
                    continue;
                }
            };
            let info: serde_json::Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(
                        gateway = gateway.name,
                        error = %e,
                        "skipping gateway with invalid discovery JSON",
                    );
                    continue;
                }
            };
            if let Some(forges) = info["forges"].as_array() {
                for forge in forges {
                    if let Some(alias) = forge["alias"].as_str() {
                        if let Some(existing_idx) = routes.get(alias).copied() {
                            return Err(McpError::internal_error(
                                format!(
                                    "ambiguous forge alias \'{}\': advertised by gateways \'{}\' and \'{}\'",
                                    alias, self.config.gateways[existing_idx].name, gateway.name,
                                ),
                                None,
                            ));
                        }
                        routes.insert(alias.to_string(), index);
                    }
                }
            }
        }
        Ok(routes)
    }

    /// Resolve a forge alias to the gateway that advertises it.
    ///
    /// Single-gateway configurations skip discovery entirely — all aliases
    /// route to the sole configured gateway.  Multi-gateway configurations
    /// discover routes on every call so that topology changes (added, removed,
    /// or moved forge aliases) and gateway recovery are picked up immediately.
    async fn resolve_gateway(&self, forge: &str) -> Result<&GatewayConfig, McpError> {
        if self.config.gateways.len() == 1 {
            return Ok(&self.config.gateways[0]);
        }

        let routes = self.discover_routes().await?;
        match routes.get(forge) {
            Some(&index) => Ok(&self.config.gateways[index]),
            None => Err(McpError::invalid_params(
                format!("unknown forge alias '{forge}': not advertised by any configured gateway"),
                None,
            )),
        }
    }

    /// Builds a URL by appending percent-encoded path segments to a gateway base URL.
    fn build_url(gateway_url: &str, segments: &[&str]) -> Result<reqwest::Url, McpError> {
        let mut base = gateway_url.to_string();
        if !base.ends_with('/') {
            base.push('/');
        }
        let mut url = reqwest::Url::parse(&base)
            .map_err(|e| McpError::internal_error(format!("invalid gateway URL: {e}"), None))?;
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| McpError::internal_error("cannot-be-a-base URL".to_string(), None))?;
            for segment in segments {
                path.push(segment);
            }
        }
        Ok(url)
    }

    /// Sends an HTTP response through the standard error-handling pipeline.
    fn map_http_error(status: reqwest::StatusCode, body: String) -> McpError {
        if status.as_u16() == 401 {
            McpError::invalid_params("authentication failed".to_string(), None)
        } else if status.is_client_error() {
            McpError::invalid_params(body, None)
        } else {
            McpError::internal_error(body, None)
        }
    }

    /// Makes an HTTP GET request to a gateway.
    async fn gateway_get(&self, url: reqwest::Url, token: &str) -> Result<String, McpError> {
        let response = self
            .client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| McpError::internal_error(format!("HTTP request failed: {e}"), None))?;

        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| McpError::internal_error(format!("failed to read response: {e}"), None))?;

        if !status.is_success() {
            return Err(Self::map_http_error(status, body));
        }

        Ok(body)
    }

    /// Makes an HTTP DELETE request to a gateway.
    async fn gateway_delete(&self, url: reqwest::Url, token: &str) -> Result<String, McpError> {
        let response = self
            .client
            .delete(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| McpError::internal_error(format!("HTTP request failed: {e}"), None))?;

        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| McpError::internal_error(format!("failed to read response: {e}"), None))?;

        if !status.is_success() {
            return Err(Self::map_http_error(status, body));
        }

        Ok(body)
    }

    /// Makes an HTTP PATCH request to a gateway.
    async fn gateway_patch(
        &self,
        url: reqwest::Url,
        token: &str,
        json_body: &impl serde::Serialize,
    ) -> Result<String, McpError> {
        let response = self
            .client
            .patch(url)
            .bearer_auth(token)
            .json(json_body)
            .send()
            .await
            .map_err(|e| McpError::internal_error(format!("HTTP request failed: {e}"), None))?;

        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| McpError::internal_error(format!("failed to read response: {e}"), None))?;

        if !status.is_success() {
            return Err(Self::map_http_error(status, body));
        }

        Ok(body)
    }

    /// Makes an HTTP POST request to a gateway.
    async fn gateway_post(
        &self,
        url: reqwest::Url,
        token: &str,
        json_body: &impl serde::Serialize,
    ) -> Result<String, McpError> {
        let response = self
            .client
            .post(url)
            .bearer_auth(token)
            .json(json_body)
            .send()
            .await
            .map_err(|e| McpError::internal_error(format!("HTTP request failed: {e}"), None))?;

        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| McpError::internal_error(format!("failed to read response: {e}"), None))?;

        if !status.is_success() {
            return Err(Self::map_http_error(status, body));
        }

        Ok(body)
    }

    fn channel_notification_payload(event: &AgentEventEnvelope) -> serde_json::Value {
        // Serialize the envelope metadata once so optional identity omission is
        // identical in poll_events and channel notifications.
        let mut meta = serde_json::json!(event.meta);
        if let Some(fields) = meta.as_object_mut()
            && let Some(alias) = fields.remove("forge_alias")
        {
            fields.insert("forge".to_string(), alias);
        }
        serde_json::json!({"content": event.content, "meta": meta})
    }

    async fn send_channel_notification(
        peer: &rmcp::service::Peer<RoleServer>,
        event: &AgentEventEnvelope,
    ) -> Result<(), rmcp::service::ServiceError> {
        peer.send_notification(ServerNotification::CustomNotification(
            CustomNotification::new(
                "notifications/claude/channel",
                Some(Self::channel_notification_payload(event)),
            ),
        ))
        .await
    }

    fn channel_capabilities(&self) -> ServerCapabilities {
        let mut capabilities = ServerCapabilities::builder().enable_tools().build();
        if self.config.enable_channels {
            let mut experimental = rmcp::model::ExperimentalCapabilities::new();
            experimental.insert("claude/channel".to_string(), serde_json::Map::new());
            capabilities.experimental = Some(experimental);
        }
        capabilities
    }

    fn instructions(&self) -> String {
        let mut instructions = String::from(
            "MCP shim for forge-mcp control plane. Proxies tool calls to the HTTP API.\n\
             \n\
             ### Discovery & Identity\n\
             - Use `forge_info` FIRST to discover available forges, gateway URLs, git URL templates, branch prefixes, and auth details.\n\
             - Multi-gateway mode: Always call `forge_info` to map the `forge` alias to its correct gateway entry. \
               Use that gateway's specific git URL template for clone/fetch operations. \
               Do not assume a single global gateway URL when multiple gateways are configured.\n\
             - Repository Discovery: NOT supported. Repository `owner/repo` must come from user input, an existing local checkout / git remote, \
               issue or PR context, or other external context already available to the agent.\n\
             \n\
             ### Git Proxy (Read-Only)\n\
             - Each gateway provides a read-only git smart HTTP proxy for `clone` and `fetch` operations.\n\
             - URL: <gateway_url>/git/{forge}/{owner}/{repo}\n\
             - Auth: HTTP Basic -- any non-empty username, password is your agent token.\n\
             - `git push` is BLOCKED -- use the `commit_patch` tool instead.\n",
        );

        if self.config.gateways.len() == 1 {
            let gw_url = self.config.gateways[0].url.trim_end_matches('/');
            let _ = write!(
                instructions,
                "\nGateway: {gw_url}\n\
                 Git URL template: {gw_url}/git/{{forge}}/{{owner}}/{{repo}}\n",
            );
        } else {
            instructions.push_str("\nConfigured gateways:\n");
            for gw in &self.config.gateways {
                let gw_url = gw.url.trim_end_matches('/');
                let _ = writeln!(instructions, "- {}: {gw_url}", gw.name);
            }
        }

        instructions.push_str(
            "\n\
             ### Write Workflow\n\
             1. **Detached Worktree**: Always work in a detached `git worktree` instead of editing in the main checkout. \
                This keeps the main working tree clean and prevents unrelated changes from being included in patches.\n\
             2. **Generate Patch**: Use git itself (`git diff --no-ext-diff --binary` or `git show`) to produce a `diff --git` format patch. \
                Never hand-write traditional unified diffs.\n\
             3. **Submit**: Use `commit_patch` to apply and push the patch to a branch matching your configured `branch_prefix` (never commit to the default branch directly). \
                The server validates the patch and applies it in a clean clone of the base branch — do NOT run `git apply --check` locally (it will fail because your worktree already contains the changes).\n\
             4. **Open PR**: Use `open_change_request` for the initial PR.\n\
             5. **Update PR**: Push follow-up fixes to the existing branch using `commit_patch(existing_branch=true)`. Do NOT open duplicate PRs.\n\
             6. **Refine**: Use `rebase_branch` for squash/fixup operations on your branch after review feedback.\n",
        );

        if self.config.enable_channels {
            instructions.push_str(
                "\n\
                 ### Channel Events\n\
                 Channel events arrive as review triggers. Always fetch authoritative state with `get_change_request` tools before acting. \
                 If the current PR head differs from the event `head_sha`, treat the event as stale and skip it. \
                 If you already reviewed the same `head_sha` in this session, skip duplicate review.\n",
            );
        }

        instructions
    }

    async fn run_event_forwarder(
        client: reqwest::Client,
        gateway: GatewayConfig,
        channel_startup_spike: bool,
        event_buffer: Arc<Mutex<VecDeque<AgentEventEnvelope>>>,
        subscriber_id: String,
        peer: rmcp::service::Peer<RoleServer>,
    ) {
        if channel_startup_spike {
            let startup_event = AgentEventEnvelope {
                content: "change_request opened on test/org/repo#1 at deadbeef".to_string(),
                kind: "change_request".to_string(),
                meta: ChannelEventMetaEnvelope {
                    branch_push: None,
                    change_request_changes: None,
                    inline_review: None,
                    labels_changed: false,
                    ci: None,
                    provider_action: None,
                    requested_reviewer: None,
                    sender: None,
                    review_id: None,
                    reviewed_commit_id: None,
                    action: "opened".to_string(),
                    change_request: Some(1),
                    delivery_id: "startup-spike".to_string(),
                    event_kind: "change_request".to_string(),
                    forge_alias: "test".to_string(),
                    head_sha: Some("deadbeef".to_string()),
                    issue: None,
                    issue_comment: None,
                    owner: "org".to_string(),
                    repo: "repo".to_string(),
                    review_state: None,
                },
            };
            if let Err(error) = Self::send_channel_notification(&peer, &startup_event).await {
                tracing::warn!(error = %error, "failed to send startup channel spike");
            }
        }

        let mut backoff = Duration::from_secs(1);
        let mut last_event_id: Option<String> = None;

        while !peer.is_transport_closed() {
            let response = match send_event_stream_request(
                &client,
                &gateway,
                &subscriber_id,
                last_event_id.as_deref(),
            )
            .await
            {
                Ok(response) => response,
                Err(error) => {
                    tracing::warn!(error = %error, "event stream connection failed");
                    sleep_with_peer_check(&peer, backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(10));
                    continue;
                }
            };

            if !response.status().is_success() {
                tracing::warn!(status = %response.status(), "event stream returned error");
                sleep_with_peer_check(&peer, backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(10));
                continue;
            }

            backoff = Duration::from_secs(1);
            if !read_event_stream(&peer, &event_buffer, response, &mut last_event_id).await {
                return;
            }

            sleep_with_peer_check(&peer, backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(10));
        }
    }
}

fn generate_subscriber_id() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    format!("shim-{}-{now}", std::process::id())
}

fn build_event_stream_url(gateway_url: &str, subscriber_id: &str) -> Result<reqwest::Url, String> {
    let mut base = gateway_url.to_string();
    if !base.ends_with('/') {
        base.push('/');
    }

    let mut url =
        reqwest::Url::parse(&base).map_err(|error| format!("invalid gateway URL: {error}"))?;
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|()| "invalid gateway URL path".to_string())?;
        segments.push("api");
        segments.push("v1");
        segments.push("agent");
        segments.push("events");
    }
    url.query_pairs_mut()
        .append_pair("subscriber_id", subscriber_id);
    Ok(url)
}

async fn send_event_stream_request(
    client: &reqwest::Client,
    gateway: &GatewayConfig,
    subscriber_id: &str,
    last_event_id: Option<&str>,
) -> Result<reqwest::Response, String> {
    let url = build_event_stream_url(&gateway.url, subscriber_id)?;

    let mut request = client
        .get(url)
        .bearer_auth(&gateway.token)
        .header("accept", "text/event-stream");
    if let Some(last_event_id) = last_event_id {
        request = request.header("last-event-id", last_event_id);
    }
    request
        .send()
        .await
        .map_err(|error| format!("HTTP request failed: {error}"))
}

const KNOWN_EVENT_KINDS: &[&str] = &[
    "branch_push",
    "pull_request_review_comment",
    "pull_request_review_thread",
    "ci",
    "change_request",
    "issue",
    "issue_comment",
    "pull_request_review",
];

async fn buffer_sse_event(
    peer: &rmcp::service::Peer<RoleServer>,
    event_buffer: &Mutex<VecDeque<AgentEventEnvelope>>,
    event: SseEvent,
    last_event_id: &mut Option<String>,
) {
    if let Some(event_id) = &event.id {
        last_event_id.replace(event_id.clone());
    }

    let envelope = match serde_json::from_str::<AgentEventEnvelope>(&event.data) {
        Ok(envelope) => envelope,
        Err(error) => {
            tracing::warn!(error = %error, "dropping invalid SSE event payload");
            return;
        }
    };

    if !KNOWN_EVENT_KINDS.contains(&envelope.kind.as_str()) {
        return;
    }

    if let Ok(mut buffer) = event_buffer.lock() {
        buffer.push_back(envelope.clone());
    }

    // Also attempt channel notification (currently broken in Claude Code,
    // but will start working once anthropics/claude-code#36411 is fixed).
    {
        if let Err(error) = McpShim::send_channel_notification(peer, &envelope).await {
            tracing::debug!(error = %error, "channel notification failed (expected)");
        }
    }
}

async fn read_event_stream(
    peer: &rmcp::service::Peer<RoleServer>,
    event_buffer: &Mutex<VecDeque<AgentEventEnvelope>>,
    mut response: reqwest::Response,
    last_event_id: &mut Option<String>,
) -> bool {
    let mut parser = SseParser::default();

    loop {
        if peer.is_transport_closed() {
            return false;
        }

        let next_chunk = tokio::select! {
            chunk = response.chunk() => chunk,
            () = tokio::time::sleep(Duration::from_secs(1)) => {
                continue;
            }
        };

        match next_chunk {
            Ok(Some(chunk)) => {
                for event in parser.push_chunk(&chunk) {
                    buffer_sse_event(peer, event_buffer, event, last_event_id).await;
                }
            }
            Ok(None) => {
                if let Some(event) = parser.finish() {
                    buffer_sse_event(peer, event_buffer, event, last_event_id).await;
                }
                return true;
            }
            Err(error) => {
                tracing::warn!(error = %error, "event stream read failed");
                return true;
            }
        }
    }
}

async fn sleep_with_peer_check(peer: &rmcp::service::Peer<RoleServer>, duration: Duration) {
    let step = Duration::from_millis(100);
    let deadline = std::time::Instant::now() + duration;
    while std::time::Instant::now() < deadline {
        if peer.is_transport_closed() {
            return;
        }
        tokio::time::sleep(step.min(deadline.saturating_duration_since(std::time::Instant::now())))
            .await;
    }
}

// Keep the full 1.3 input schemas, including root titles. The 3.4 macro
// default uses schema_for_input, which strips those titles and descriptions.
#[tool_router]
impl McpShim {
    /// Mark an issue as depending on another issue (blocked-by relationship).
    #[tool(
        input_schema = schema_for_type::<AddIssueDependencyTool>(),
        name = "add_issue_dependency",
        description = "Mark an issue as depending on another issue. The issue at `index` will be blocked by the issue at `dependency`."
    )]
    async fn add_issue_dependency(
        &self,
        Parameters(request): Parameters<AddIssueDependencyTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        match (&request.dependency_owner, &request.dependency_repo) {
            (Some(_), None) | (None, Some(_)) => {
                return Err(McpError::invalid_params(
                    "dependency_owner and dependency_repo must both be provided or both omitted"
                        .to_string(),
                    None,
                ));
            }
            _ => {}
        }
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
                &request.index.to_string(),
                "dependencies",
            ],
        )?;
        let body = serde_json::json!({
            "dependency": request.dependency,
            "dependency_owner": request.dependency_owner,
            "dependency_repo": request.dependency_repo,
        });
        self.gateway_post(url, &gw.token, &body).await
    }

    /// Add a label to an issue, creating the label if it does not exist.
    #[tool(
        input_schema = schema_for_type::<AddIssueLabelTool>(),
        name = "add_issue_label",
        description = "Add a label to an issue. Creates the label on the repository if it does not already exist."
    )]
    async fn add_issue_label(
        &self,
        Parameters(request): Parameters<AddIssueLabelTool>,
    ) -> Result<String, McpError> {
        // Enforce read-only mode for adding issue labels
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
                &request.index.to_string(),
                "labels",
            ],
        )?;
        let body = serde_json::json!({"label": request.label});
        self.gateway_post(url, &gw.token, &body).await
    }

    /// Assign an issue to a user.
    #[tool(
        input_schema = schema_for_type::<AssignIssueTool>(),
        name = "assign_issue",
        description = "Assign an issue to a user."
    )]
    async fn assign_issue(
        &self,
        Parameters(request): Parameters<AssignIssueTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
                &request.index.to_string(),
            ],
        )?;
        let body = serde_json::json!({"assignees": [request.assignee]});
        self.gateway_patch(url, &gw.token, &body).await
    }

    /// Close a change request (pull request) on the forge.
    #[tool(
        input_schema = schema_for_type::<CloseChangeRequestTool>(),
        name = "close_change_request",
        description = "Close a change request (pull request) on the forge. Only works for PRs whose head branch matches your configured branch prefix."
    )]
    async fn close_change_request(
        &self,
        Parameters(request): Parameters<CloseChangeRequestTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
            ],
        )?;
        self.gateway_delete(url, &gw.token).await
    }

    /// Close an issue.
    #[tool(input_schema = schema_for_type::<CloseIssueTool>(), name = "close_issue", description = "Close an issue.")]
    async fn close_issue(
        &self,
        Parameters(request): Parameters<CloseIssueTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
                &request.index.to_string(),
            ],
        )?;
        let body = serde_json::json!({"state": "closed", "message": request.message});
        self.gateway_patch(url, &gw.token, &body).await
    }

    /// Post a comment on an issue.
    #[tool(
        input_schema = schema_for_type::<CommentOnIssueTool>(),
        name = "comment_on_issue",
        description = "Post a comment on an issue. For the body, pass plain Markdown text with real newlines; do NOT pre-escape paragraph breaks as literal `\\n` sequences."
    )]
    async fn comment_on_issue(
        &self,
        Parameters(request): Parameters<CommentOnIssueTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
                &request.index.to_string(),
                "comments",
            ],
        )?;
        let body = serde_json::json!({"body": request.body});
        self.gateway_post(url, &gw.token, &body).await
    }

    /// Create a new issue after checking for an existing open issue.
    #[tool(
        input_schema = schema_for_type::<CreateIssueTool>(),
        name = "create_issue",
        description = "Create a new issue. Check for an existing open issue first to avoid duplicates. For the body, pass plain Markdown text with real newlines; do NOT pre-escape paragraph breaks as literal `\\n` sequences."
    )]
    async fn create_issue(
        &self,
        Parameters(request): Parameters<CreateIssueTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
            ],
        )?;
        let body = serde_json::json!({"title": request.title, "body": request.body});
        self.gateway_post(url, &gw.token, &body).await
    }

    /// Post a general comment on a change request (pull request).
    #[tool(
        input_schema = schema_for_type::<CommentOnChangeRequestTool>(),
        name = "comment_on_change_request",
        description = "Post a general comment on a change request (pull request). This is not a formal review — use submit_change_request_review for that. For the body, pass plain Markdown text with real newlines; do NOT pre-escape paragraph breaks as literal `\\n` sequences."
    )]
    async fn comment_on_change_request(
        &self,
        Parameters(request): Parameters<CommentOnChangeRequestTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
                "comments",
            ],
        )?;
        let body = serde_json::json!({
            "body": request.body,
        });
        self.gateway_post(url, &gw.token, &body).await
    }

    /// Apply a git-format patch to a new branch and push it.
    #[tool(
        input_schema = schema_for_type::<CommitPatchTool>(),
        name = "commit_patch",
        description = "Apply a git-format patch to a new branch and push it. This is the REQUIRED way to push code (raw `git push` is strictly blocked). Patch must come from git itself (for example `git diff --no-ext-diff --binary` or `git show`) and start with `diff --git`; traditional unified diffs are rejected. New files must use git headers like `new file mode`, `--- /dev/null`, and `+++ b/<path>`. The server validates the patch and applies it in a clean clone of the base branch — do NOT run `git apply --check` locally (it will fail because your worktree already contains the changes)."
    )]
    async fn commit_patch(
        &self,
        Parameters(request): Parameters<CommitPatchTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let commit_author = resolve_commit_author(&request, discover_local_commit_author)?;

        // Resolve patch content from either inline or file
        let patch = match (&request.patch, &request.patch_file) {
            (Some(p), _) => p.clone(),
            (None, Some(path)) => std::fs::read_to_string(path).map_err(|e| {
                McpError::invalid_params(format!("failed to read patch_file '{path}': {e}"), None)
            })?,
            (None, None) => {
                return Err(McpError::invalid_params(
                    "either patch or patch_file must be provided".to_string(),
                    None,
                ));
            }
        };

        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "patches",
            ],
        )?;
        let body = serde_json::json!({
            "author_email": commit_author.as_ref().map(|a| a.email.clone()),
            "author_name": commit_author.as_ref().map(|a| a.name.clone()),
            "base_branch": request.base_branch,
            "commit_message": request.commit_message,
            "existing_branch": request.existing_branch,
            "new_branch": request.new_branch,
            "patch": patch,
        });
        self.gateway_post(url, &gw.token, &body).await
    }

    /// Get the backward-compatible mixed discussion and review feed.
    #[tool(
        input_schema = schema_for_type::<GetChangeRequestCommentsTool>(),
        name = "get_change_request_comments",
        description = "Get the backward-compatible mixed chronological feed of general discussion and formal reviews. Use get_change_request_discussion_comments or get_change_request_reviews for isolated reads; inline review comments are excluded. Provider pagination limits apply."
    )]
    async fn get_change_request_comments(
        &self,
        Parameters(request): Parameters<GetChangeRequestCommentsTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
                "comments",
            ],
        )?;
        self.gateway_get(url, &gw.token).await
    }

    /// Read discussion comments only.
    #[tool(
        input_schema = schema_for_type::<GetChangeRequestDiscussionCommentsTool>(),
        name = "get_change_request_discussion_comments",
        description = "Get general PR discussion comments only, excluding formal reviews and inline review comments. GitLab returns non-system merge request notes only. Use get_change_request_comments for the backward-compatible mixed feed."
    )]
    async fn get_change_request_discussion_comments(
        &self,
        Parameters(request): Parameters<GetChangeRequestDiscussionCommentsTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
                "discussion-comments",
            ],
        )?;
        self.gateway_get(url, &gw.token).await
    }

    /// Read inline diff comments and replies only.
    #[tool(
        input_schema = schema_for_type::<GetChangeRequestInlineCommentsTool>(),
        name = "get_change_request_inline_comments",
        description = "Get read-only inline PR diff review comments and replies (GitHub only). Preserves review/reply IDs, raw Markdown, paths, diff hunks and optional current/original coordinates. Unknown locations remain null; diff positions are not file lines. Reply-parent IDs are not thread IDs. Does not report thread resolution, approval or authoritative outdated state. Bounded pagination fails the whole read on errors; unsupported providers return an error."
    )]
    async fn get_change_request_inline_comments(
        &self,
        Parameters(request): Parameters<GetChangeRequestInlineCommentsTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
                "inline-comments",
            ],
        )?;
        self.gateway_get(url, &gw.token).await
    }

    /// Read reviews only.
    #[tool(
        input_schema = schema_for_type::<GetChangeRequestReviewsTool>(),
        name = "get_change_request_reviews",
        description = "Get submitted top-level formal reviews only, excluding discussion and inline review comments. GitLab returns current approvals only, with no review ID, timestamp, body or commit reference; it cannot identify REQUEST_CHANGES events. Use get_change_request_comments for the backward-compatible mixed feed."
    )]
    async fn get_change_request_reviews(
        &self,
        Parameters(request): Parameters<GetChangeRequestReviewsTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
                "reviews",
            ],
        )?;
        self.gateway_get(url, &gw.token).await
    }

    /// Get the unified diff for a change request, written to a local file.
    #[tool(
        input_schema = schema_for_type::<GetChangeRequestDiffTool>(),
        name = "get_change_request_diff",
        description = "Get the unified diff (patch) for a change request (pull request). The diff is written to a temporary file to avoid truncation of large patches. Returns JSON with `diff_file` (path to the patch file), `index`, and `size_bytes`. Use a file-reading tool to access the full diff content."
    )]
    async fn get_change_request_diff(
        &self,
        Parameters(request): Parameters<GetChangeRequestDiffTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
                "diff",
            ],
        )?;
        let body = self.gateway_get(url, &gw.token).await?;

        // Parse the JSON response to extract the patch text.
        let parsed: serde_json::Value = serde_json::from_str(&body).map_err(|e| {
            McpError::internal_error(format!("failed to parse diff response: {e}"), None)
        })?;
        let patch = parsed["patch"].as_str().ok_or_else(|| {
            McpError::internal_error("missing patch field in response".to_string(), None)
        })?;

        // Write the patch to a temporary file so large diffs are not
        // truncated by MCP message-size limits.
        let diff_file = std::env::temp_dir().join(format!(
            "forge-mcp-diff-{}-{}-{}-{}.patch",
            request.forge, request.owner, request.repo, request.index,
        ));
        tokio::fs::write(&diff_file, patch).await.map_err(|e| {
            McpError::internal_error(format!("failed to write diff file: {e}"), None)
        })?;

        let result = serde_json::json!({
            "diff_file": diff_file.display().to_string(),
            "index": request.index,
            "size_bytes": patch.len(),
        });
        Ok(result.to_string())
    }

    /// Get a single change request by index.
    #[tool(
        input_schema = schema_for_type::<GetChangeRequestTool>(),
        name = "get_change_request",
        description = "Get a single change request (pull request) by index. Returns nullable source_branch_identity (exact original branch and source repository within this forge), authoritative draft, mergeability, nullable has_conflicts, and labels. NotMergeable is not conflict evidence; re-read get before readiness decisions."
    )]
    async fn get_change_request(
        &self,
        Parameters(request): Parameters<GetChangeRequestTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
            ],
        )?;
        self.gateway_get(url, &gw.token).await
    }

    /// Get the combined CI/check status for a change request's current head.
    #[tool(
        input_schema = schema_for_type::<GetChangeRequestChecksTool>(),
        name = "get_change_request_checks",
        description = "Get the combined CI/check status for a change request (pull request). Returns the aggregate state (success, pending, failure, error) and per-check details for the current PR head SHA."
    )]
    async fn get_change_request_checks(
        &self,
        Parameters(request): Parameters<GetChangeRequestChecksTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
                "checks",
            ],
        )?;
        self.gateway_get(url, &gw.token).await
    }

    /// Read one independently authorized, pinned job log snapshot.
    #[tool(
        input_schema = schema_for_type::<GetRepositoryCiJobLogsTool>(),
        name = "get_repository_ci_job_logs",
        description = "Read retained GitHub Actions text for the repository and explicit run_id, run_attempt and job_id from github_actions check discovery. Works with successful, failed and running jobs when GitHub exposes the log. Retry later if an active job has no output. Actions: read and installation reapproval may be needed. Each request authorizes, revalidates the attempt, and looks up the signed resource under a shared 30-second deadline. Continuation and rewind may reuse a snapshot after a matching strong ETag on a 304 from the same signed resource. Without an eligible cached validator or after a gateway restart, the gateway fetches the whole log. A failed conditional response returns an error. Limits are 16 MiB raw and 16 MiB canonical UTF-8 after redaction. For oversized logs, inspect the job in GitHub or reduce generated output. Smaller pages cannot bypass these limits. Default beginning and 16384 UTF-8 bytes per page, range 1-65536. Use start=tail for recent warnings and beginning_cursor to rewind. Pass next_cursor to continue and concatenate text without separators. A changed snapshot requires a fresh beginning or tail. Snapshot EOF describes retained output. GitHub Actions and Woodpecker cursors are distinct."
    )]
    async fn get_repository_ci_job_logs(
        &self,
        Parameters(request): Parameters<GetRepositoryCiJobLogsTool>,
    ) -> Result<String, McpError> {
        let selector = domain::CiJobLogSelector {
            run_id: request.run_id,
            run_attempt: request.run_attempt,
            job_id: request.job_id,
        };
        let options = domain::CiStepLogOptions {
            cursor: request.cursor,
            page_bytes: request.page_bytes,
            start: request.start.map(|start| match start {
                CiStepLogStartTool::Beginning => domain::CiLogStart::Beginning,
                CiStepLogStartTool::Tail => domain::CiLogStart::Tail,
            }),
        };
        if !selector.valid() {
            return Err(McpError::invalid_params(
                "Job log IDs must be positive u64 values",
                None,
            ));
        }
        options
            .validate()
            .map_err(|message| McpError::invalid_params(message, None))?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let mut url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "ci",
                "github-actions",
                "runs",
                &selector.run_id.to_string(),
                "attempts",
                &selector.run_attempt.to_string(),
                "jobs",
                &selector.job_id.to_string(),
                "logs",
            ],
        )?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(cursor) = options.cursor {
                query.append_pair("cursor", &cursor);
            }
            if let Some(start) = options.start {
                query.append_pair(
                    "start",
                    match start {
                        domain::CiLogStart::Beginning => "beginning",
                        domain::CiLogStart::Tail => "tail",
                    },
                );
            }
            if let Some(bytes) = options.page_bytes {
                query.append_pair("page_bytes", &bytes.to_string());
            }
        }
        let response = self
            .client
            .get(url)
            .bearer_auth(&gw.token)
            .send()
            .await
            .map_err(|_| {
                McpError::internal_error("GitHub Actions job log gateway request failed", None)
            })?;
        let status = response.status();
        if !status.is_success() {
            let message = match status {
                reqwest::StatusCode::BAD_REQUEST => {
                    "Invalid GitHub Actions job log selector, options or cursor"
                }
                reqwest::StatusCode::FORBIDDEN => "Repository access denied",
                _ => "GitHub Actions job log gateway request failed",
            };
            return Err(Self::map_http_error(status, message.into()));
        }
        response.text().await.map_err(|_| {
            McpError::internal_error(
                "Could not read GitHub Actions job log gateway response",
                None,
            )
        })
    }

    /// Explicit bounded retained output; no live following or current-head authority.
    #[tool(
        input_schema = schema_for_type::<GetRepositoryCiStepLogsTool>(),
        name = "get_repository_ci_step_logs",
        description = "Read retained Woodpecker step output independently of step state. workflow_id and step_id are database IDs; pipeline_number is the repository run number. strict-snapshot-v1 re-fetches up to 8 MiB on every page (30 seconds, 3 upstream requests). Any raw output or source/security binding change invalidates continuation; restart explicitly from beginning or tail. Default page_bytes 16384, range 1-65536. Tail supplies beginning_cursor for rewind. JSON source woodpecker_step_log_json / json_records_v1 reports unknown full output retention even at source EOF or provider completion. Concatenate decoded/redacted text without separators. JSON and download cursors cannot mix; 4 KiB cursor cap, 256 fragments and 512 KiB serialized envelope. Metadata cap 2 MiB each, aggregate fetched cap 12 MiB; no terminal-string heuristic qualifies CI. Historical evidence never establishes current-head CI success or merge eligibility."
    )]
    async fn get_repository_ci_step_logs(
        &self,
        Parameters(request): Parameters<GetRepositoryCiStepLogsTool>,
    ) -> Result<String, McpError> {
        let selector = domain::CiStepLogSelector {
            provider: request.provider,
            provider_repository_id: request.provider_repository_id,
            pipeline_number: request.pipeline_number,
            workflow_id: request.workflow_id,
            step_id: request.step_id,
        };
        let options = domain::CiStepLogOptions {
            cursor: request.cursor,
            page_bytes: request.page_bytes,
            start: request.start.map(|start| match start {
                CiStepLogStartTool::Beginning => domain::CiLogStart::Beginning,
                CiStepLogStartTool::Tail => domain::CiLogStart::Tail,
            }),
        };
        if selector.provider != "woodpecker" || !selector.valid() {
            return Err(McpError::invalid_params(
                "Woodpecker and positive signed 64-bit IDs are required",
                None,
            ));
        }
        options
            .validate()
            .map_err(|message| McpError::invalid_params(message, None))?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let mut url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "ci",
                "woodpecker",
                &selector.provider_repository_id.to_string(),
                "pipelines",
                &selector.pipeline_number.to_string(),
                "workflows",
                &selector.workflow_id.to_string(),
                "steps",
                &selector.step_id.to_string(),
                "logs",
            ],
        )?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(cursor) = options.cursor {
                query.append_pair("cursor", &cursor);
            }
            if let Some(start) = options.start {
                query.append_pair(
                    "start",
                    match start {
                        domain::CiLogStart::Beginning => "beginning",
                        domain::CiLogStart::Tail => "tail",
                    },
                );
            }
            if let Some(bytes) = options.page_bytes {
                query.append_pair("page_bytes", &bytes.to_string());
            }
        }
        self.gateway_get(url, &gw.token).await
    }

    /// Explicit bounded retained output; no live following or current-head authority.
    #[tool(
        input_schema = schema_for_type::<GetRepositoryCiStepLogDownloadTool>(),
        name = "get_repository_ci_step_log_download",
        description = "Read the version-dependent Woodpecker plain-text step download independently of step state. workflow_id and step_id are database IDs; pipeline_number is the repository run number. strict-download-snapshot-v1 re-fetches up to 8 MiB on every page (30 seconds, 3 upstream requests). Any raw output or source/security binding change invalidates continuation; restart explicitly from beginning or tail. Default page_bytes 16384, range 1-65536. Tail supplies beginning_cursor for rewind. Concatenate text fragments without separators; offsets count decoded/redacted UTF-8 bytes. Full output retention is always unknown, even at snapshot EOF or provider step completion. 404 leaves capability uncertain; lossy decoding remains truncated. No fallback to JSON. Separate JSON and download cursors cannot be mixed. Historical evidence never establishes current-head CI success or merge eligibility."
    )]
    async fn get_repository_ci_step_log_download(
        &self,
        Parameters(request): Parameters<GetRepositoryCiStepLogDownloadTool>,
    ) -> Result<String, McpError> {
        let selector = domain::CiStepLogSelector {
            provider: request.provider,
            provider_repository_id: request.provider_repository_id,
            pipeline_number: request.pipeline_number,
            workflow_id: request.workflow_id,
            step_id: request.step_id,
        };
        let options = domain::CiStepLogOptions {
            cursor: request.cursor,
            page_bytes: request.page_bytes,
            start: request.start.map(|start| match start {
                CiStepLogStartTool::Beginning => domain::CiLogStart::Beginning,
                CiStepLogStartTool::Tail => domain::CiLogStart::Tail,
            }),
        };
        if selector.provider != "woodpecker" || !selector.valid() {
            return Err(McpError::invalid_params(
                "Woodpecker and positive signed 64-bit IDs are required",
                None,
            ));
        }
        options
            .validate()
            .map_err(|message| McpError::invalid_params(message, None))?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let mut url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "ci",
                "woodpecker",
                &selector.provider_repository_id.to_string(),
                "pipelines",
                &selector.pipeline_number.to_string(),
                "workflows",
                &selector.workflow_id.to_string(),
                "steps",
                &selector.step_id.to_string(),
                "logs",
                "download",
            ],
        )?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(cursor) = options.cursor {
                query.append_pair("cursor", &cursor);
            }
            if let Some(start) = options.start {
                query.append_pair(
                    "start",
                    match start {
                        domain::CiLogStart::Beginning => "beginning",
                        domain::CiLogStart::Tail => "tail",
                    },
                );
            }
            if let Some(bytes) = options.page_bytes {
                query.append_pair("page_bytes", &bytes.to_string());
            }
        }
        self.gateway_get(url, &gw.token).await
    }

    /// Explicit repository-scoped historical diagnostic lookup.
    #[tool(
        input_schema = schema_for_type::<GetRepositoryCiDetailsTool>(),
        name = "get_repository_ci_details",
        description = "Retrieve one explicitly selected historical Woodpecker pipeline, using provider_repository_id (repository database ID) and pipeline_number (repository-scoped run number). Returns actual commit/ref, state and bounded partial evidence still retained upstream, including woodpecker.steps numeric workflow_id/id selectors for every reported child state and steps_complete. Services are selectable only if reported as children. Historical evidence never qualifies current PR CI or merge eligibility, even when selecting the newest run."
    )]
    async fn get_repository_ci_details(
        &self,
        Parameters(request): Parameters<GetRepositoryCiDetailsTool>,
    ) -> Result<String, McpError> {
        if request.provider != "woodpecker" {
            return Err(McpError::invalid_params(
                "Unsupported historical CI provider",
                None,
            ));
        }
        if request.provider_repository_id == 0
            || request.pipeline_number == 0
            || i64::try_from(request.provider_repository_id).is_err()
            || i64::try_from(request.pipeline_number).is_err()
        {
            return Err(McpError::invalid_params(
                "Historical selectors must be positive signed 64-bit integers",
                None,
            ));
        }
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "ci",
                "woodpecker",
                &request.provider_repository_id.to_string(),
                "pipelines",
                &request.pipeline_number.to_string(),
            ],
        )?;
        self.gateway_get(url, &gw.token).await
    }

    /// Get the detailed CI/check status for a change request's current head.
    #[tool(
        input_schema = schema_for_type::<GetChangeRequestCiDetailsTool>(),
        name = "get_change_request_ci_details",
        description = "Get the detailed CI/check status for a change request (pull request). Returns the aggregate state (success, pending, failure, error) and detailed per-check information for the current PR head SHA, including bounded Woodpecker pipeline, workflow, step, runner and partial-log evidence when available. A correlated github_actions field provides the run, attempt and job IDs for get_repository_ci_job_logs on a running or completed check. Discovery is independent of failure excerpts. A resolved diagnostic does not mean CI passed; component diagnostics describe missing evidence and limits."
    )]
    async fn get_change_request_ci_details(
        &self,
        Parameters(request): Parameters<GetChangeRequestCiDetailsTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
                "ci-details",
            ],
        )?;
        self.gateway_get(url, &gw.token).await
    }

    /// Get a single issue by index.
    #[tool(input_schema = schema_for_type::<GetIssueTool>(), name = "get_issue", description = "Get a single issue by index.")]
    async fn get_issue(
        &self,
        Parameters(request): Parameters<GetIssueTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
                &request.index.to_string(),
            ],
        )?;
        self.gateway_get(url, &gw.token).await
    }

    /// Get all comments for an issue.
    #[tool(
        input_schema = schema_for_type::<GetIssueCommentsTool>(),
        name = "get_issue_comments",
        description = "Get all comments for an issue."
    )]
    async fn get_issue_comments(
        &self,
        Parameters(request): Parameters<GetIssueCommentsTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
                &request.index.to_string(),
                "comments",
            ],
        )?;
        self.gateway_get(url, &gw.token).await
    }

    /// Get the dependency relationships for an issue.
    #[tool(
        input_schema = schema_for_type::<GetIssueDependenciesTool>(),
        name = "get_issue_dependencies",
        description = "Get the dependency relationships for an issue. Returns issues that this issue depends on (blocks it) and issues that it blocks. For Forgejo, depends_on_read_contract: \"exhaustive-v1\" together with opaque_depends_on_count: 0 signals that every direct depends_on row returned by the provider is present."
    )]
    async fn get_issue_dependencies(
        &self,
        Parameters(request): Parameters<GetIssueDependenciesTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
                &request.index.to_string(),
                "dependencies",
            ],
        )?;
        self.gateway_get(url, &gw.token).await
    }

    /// List change requests for a repository.
    #[tool(
        input_schema = schema_for_type::<ListChangeRequestsTool>(),
        name = "list_change_requests",
        description = "List change requests (pull requests) as a JSON array. Filters: open, closed (unmerged), merged, all. Forgejo success exhausts pagination within safety budgets; any page/continuation/budget failure errors, never returns a prefix. GitLab does not support all. This is not an atomic snapshot: use fresh detail/head checks and admission fences; concurrent PR creation remains possible. Returns nullable source_branch_identity (exact original branch and source repository within this forge), authoritative draft, mergeability, nullable has_conflicts, and labels for each request. head_branch may be synthetic. Unknown source identity is null and cannot establish branch mismatch or absence; scope comparisons to the source repository. Sparse metadata remains unknown; re-read get before readiness decisions."
    )]
    async fn list_change_requests(
        &self,
        Parameters(request): Parameters<ListChangeRequestsTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let mut url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
            ],
        )?;
        if let Some(state) = &request.state {
            url.query_pairs_mut().append_pair("state", state.as_str());
        }
        self.gateway_get(url, &gw.token).await
    }

    /// Get details about a specific branch, including whether it exists.
    #[tool(
        input_schema = schema_for_type::<GetBranchTool>(),
        name = "get_branch",
        description = "Get branch details by name. Returns branch information with an explicit `exists` flag. Returns `exists: false` only for a confirmed missing branch; repository, auth, or upstream errors remain errors."
    )]
    async fn get_branch(
        &self,
        Parameters(request): Parameters<GetBranchTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let mut url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "branches",
                "by-name",
            ],
        )?;
        url.query_pairs_mut().append_pair("branch", &request.branch);
        self.gateway_get(url, &gw.token).await
    }

    /// List branches in a repository, optionally filtered by prefix.
    #[tool(
        input_schema = schema_for_type::<ListBranchesTool>(),
        name = "list_branches",
        description = "List branches in a repository. Accepts an optional `prefix` to filter branch names and a `limit` to cap results (default ~20, max ~100). Results may be truncated if the pagination budget is exceeded."
    )]
    async fn list_branches(
        &self,
        Parameters(request): Parameters<ListBranchesTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let mut url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "branches",
            ],
        )?;
        if let Some(prefix) = &request.prefix {
            url.query_pairs_mut().append_pair("prefix", prefix);
        }
        if let Some(limit) = request.limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        self.gateway_get(url, &gw.token).await
    }

    /// List an exhaustive, deduplicated issue snapshot for a repository within
    /// the provider pagination safety envelope. Exceeding a safety budget
    /// fails the whole call.
    #[tool(
        input_schema = schema_for_type::<ListIssuesTool>(),
        name = "list_issues",
        description = "List an exhaustive, deduplicated issue snapshot within the provider pagination safety envelope; budget failures reject the whole call."
    )]
    async fn list_issues(
        &self,
        Parameters(request): Parameters<ListIssuesTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let mut url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
            ],
        )?;
        if let Some(state) = &request.state {
            url.query_pairs_mut().append_pair("state", state);
        }
        self.gateway_get(url, &gw.token).await
    }

    /// List repositories on a forge, optionally filtered by owner and/or query.
    #[tool(
        input_schema = schema_for_type::<ListRepositoriesTool>(),
        name = "list_repositories",
        description = "List repositories available on a forge instance. Use `owner` to restrict results to a specific organization or user namespace, and `query` to search by name."
    )]
    async fn list_repositories(
        &self,
        Parameters(request): Parameters<ListRepositoriesTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let mut url = Self::build_url(&gw.url, &["api", "v1", "repos", &request.forge])?;
        if let Some(owner) = &request.owner {
            url.query_pairs_mut().append_pair("owner", owner);
        }
        if let Some(query) = &request.query {
            url.query_pairs_mut().append_pair("q", query);
        }
        self.gateway_get(url, &gw.token).await
    }

    /// Open a change request (pull request) on the forge.
    #[tool(
        input_schema = schema_for_type::<OpenChangeRequestTool>(),
        name = "open_change_request",
        description = "Open a change request (pull request) on the forge.\n\
            Before calling this tool, check if a PR already exists for your branch \
            using list_change_requests. If one exists, do NOT open a new PR — push \
            fixes to the existing branch using commit_patch with existing_branch: true.\n\
            Use a bare BRANCH for the destination repository or OWNER:BRANCH for a GitHub fork. \
            For a qualified head, head_repo defaults to the destination repository's short name.\n\
            For the body, pass plain Markdown text with real newlines; do NOT pre-escape \
            paragraph breaks as literal `\\n` sequences."
    )]
    async fn open_change_request(
        &self,
        Parameters(request): Parameters<OpenChangeRequestTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
            ],
        )?;
        let mut body = serde_json::json!({
            "base_branch": request.base_branch,
            "body": request.body,
            "head_branch": request.head_branch,
            "title": request.title,
        });
        if let Some(head_repo) = request.head_repo {
            body["head_repo"] = head_repo.into();
        }
        self.gateway_post(url, &gw.token, &body).await
    }

    /// Rewrite a branch with explicit operations or update its base.
    #[tool(
        input_schema = schema_for_type::<RebaseBranchTool>(),
        name = "rebase_branch",
        description = "Rewrite a branch with explicit operations or update its base. Use `rebase_onto` only to replay the existing branch commits onto the latest `base_branch` tip. It preserves the branch's commits as separate commits and does not squash, fix up, drop, rename, or reorder them. For review-driven commit hygiene, use explicit `fixup` and/or `drop` operations with full commit SHAs. Use exclusive reword-only operations to replace messages for distinct exact full IDs in merge-base..original-head, preserving commit order and trees. Messages must be nonblank, NUL-free and at most 65536 UTF-8 bytes; retain supplied trailing newlines or append one LF if absent. Reword returns old_commit_sha and the complete ordered commit_mapping. Targets and descendants may change IDs and lose signatures; authors and author dates are preserved, with the existing server committer policy and current committer dates. This is the REQUIRED way to rewrite history and force-push (raw `git push` is strictly blocked). Performs a full clone, validates operations, runs the rebase, and force-pushes with lease. Only works on branches matching your configured branch prefix."
    )]
    async fn rebase_branch(
        &self,
        Parameters(request): Parameters<RebaseBranchTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "rebase",
            ],
        )?;

        let operations: Vec<serde_json::Value> = request
            .operations
            .iter()
            .map(|op| match op {
                RebaseBranchOperationTool::Reword { commit, message } => {
                    serde_json::json!({"type": "reword", "commit": commit, "message": message})
                }
                RebaseBranchOperationTool::Drop { commit } => {
                    serde_json::json!({
                        "type": "drop",
                        "commit": commit,
                    })
                }
                RebaseBranchOperationTool::Fixup { commit, into } => {
                    serde_json::json!({
                        "type": "fixup",
                        "commit": commit,
                        "into": into,
                    })
                }
                RebaseBranchOperationTool::RebaseOnto {} => {
                    serde_json::json!({
                        "type": "rebase_onto",
                    })
                }
            })
            .collect();

        let body = serde_json::json!({
            "base_branch": request.base_branch,
            "branch": request.branch,
            "operations": operations,
        });
        self.gateway_post(url, &gw.token, &body).await
    }

    /// Cancel a scheduled merge using the caller's gateway identity.
    #[tool(
        input_schema = schema_for_type::<GetChangeRequestTool>(),
        name = "cancel_auto_merge",
        description = "Cancel scheduled auto-merge for a PR (Forgejo only). Authenticated bodyless DELETE; no head precondition. Only upstream 204 confirms cancellation. Every upstream 404 is uncertainty (502), including never-scheduled and repeated cancellation, even after a successful PR read. Read access need not grant cancellation rights. Does not undo completed merges or prevent future independent schedules."
    )]
    async fn cancel_auto_merge(
        &self,
        Parameters(request): Parameters<GetChangeRequestTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
                "automerge",
            ],
        )?;
        self.gateway_delete(url, &gw.token).await
    }

    /// Schedule a pull request for automatic merge when all checks pass.
    #[tool(
        input_schema = schema_for_type::<ScheduleAutoMergeTool>(),
        name = "schedule_auto_merge",
        description = "Schedule a pull request for automatic merge when all branch protection requirements are met. Requires the expected head SHA to prevent scheduling on a stale PR. Known drafts return validation deferral; this does not cancel existing schedules. The merge style is optional; when omitted, the repository default is used when allowed, followed by the scheduler fallback order."
    )]
    async fn schedule_auto_merge(
        &self,
        Parameters(request): Parameters<ScheduleAutoMergeTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
                "automerge",
            ],
        )?;
        let body = ScheduleAutoMergeBody {
            delete_branch_after_merge: request.delete_branch_after_merge,
            expected_head_sha: request.expected_head_sha,
            merge_style: request.merge_style,
        };
        self.gateway_post(url, &gw.token, &body).await
    }

    /// Poll for pending webhook events. Returns any buffered change request
    /// events that arrived since the last poll, then clears the buffer.
    #[tool(
        name = "poll_events",
        description = "Poll for pending normalized change request and issue webhook events. Returns buffered events since last poll. Call periodically to receive forge notifications. Inline review comment/thread events are refresh hints: refetch authoritative feedback and unresolved-thread state before mutations; resolution never changes a formal verdict. Keep periodic polling as fallback. Issue actions `opened`, `closed`, `reopened`, `edited`, and `labels_changed` are refresh hints; refetch authoritative issue state with `get_issue` before acting."
    )]
    async fn poll_events(&self) -> Result<String, McpError> {
        let events: Vec<AgentEventEnvelope> = {
            let mut buffer = self
                .event_buffer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            buffer.drain(..).collect()
        };
        serde_json::to_string_pretty(&events)
            .map_err(|e| McpError::internal_error(format!("serialization failed: {e}"), None))
    }

    /// Read a single UTF-8 text file from a repository.
    #[tool(
        input_schema = schema_for_type::<ReadRepositoryFileTool>(),
        name = "read_repository_file",
        description = "Read a single UTF-8 text file from a repository."
    )]
    async fn read_repository_file(
        &self,
        Parameters(request): Parameters<ReadRepositoryFileTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        // Each path component is pushed as a separate segment so reqwest
        // percent-encodes reserved characters (?, #, &, etc.) automatically.
        let mut segments: Vec<&str> = vec![
            "api",
            "v1",
            "repos",
            &request.forge,
            &request.owner,
            &request.repo,
            "contents",
        ];
        let path_parts: Vec<&str> = request.path.split('/').collect();
        segments.extend(path_parts.iter());
        let mut url = Self::build_url(&gw.url, &segments)?;

        if let Some(git_ref) = &request.git_ref {
            url.query_pairs_mut().append_pair("ref", git_ref);
        }
        let response = self.gateway_get(url, &gw.token).await?;

        // Extract just the content field from the JSON response
        let parsed: serde_json::Value = serde_json::from_str(&response)
            .map_err(|e| McpError::internal_error(format!("invalid JSON response: {e}"), None))?;
        parsed["content"]
            .as_str()
            .map(ToString::to_string)
            .ok_or_else(|| McpError::internal_error("missing content field".to_string(), None))
    }

    /// Remove a dependency relationship from an issue.
    #[tool(
        input_schema = schema_for_type::<RemoveIssueDependencyTool>(),
        name = "remove_issue_dependency",
        description = "Remove a dependency relationship from an issue. The issue at `index` will no longer be blocked by the issue at `dependency`."
    )]
    async fn remove_issue_dependency(
        &self,
        Parameters(request): Parameters<RemoveIssueDependencyTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        match (&request.dependency_owner, &request.dependency_repo) {
            (Some(_), None) | (None, Some(_)) => {
                return Err(McpError::invalid_params(
                    "dependency_owner and dependency_repo must both be provided or both omitted"
                        .to_string(),
                    None,
                ));
            }
            _ => {}
        }
        let gw = self.resolve_gateway(&request.forge).await?;
        let mut url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
                &request.index.to_string(),
                "dependencies",
                &request.dependency.to_string(),
            ],
        )?;
        if let Some(ref owner) = request.dependency_owner {
            url.query_pairs_mut().append_pair("dependency_owner", owner);
        }
        if let Some(ref repo) = request.dependency_repo {
            url.query_pairs_mut().append_pair("dependency_repo", repo);
        }
        self.gateway_delete(url, &gw.token).await
    }

    /// Remove a label from an issue.
    #[tool(
        input_schema = schema_for_type::<RemoveIssueLabelTool>(),
        name = "remove_issue_label",
        description = "Remove a label from an issue."
    )]
    async fn remove_issue_label(
        &self,
        Parameters(request): Parameters<RemoveIssueLabelTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
                &request.index.to_string(),
                "labels",
                &request.label,
            ],
        )?;
        self.gateway_delete(url, &gw.token).await
    }

    /// Submit a formal review on a change request (pull request).
    #[tool(
        input_schema = schema_for_type::<SubmitChangeRequestReviewTool>(),
        name = "submit_change_request_review",
        description = "Submit a formal review on a change request (pull request). Event must be APPROVED, REQUEST_CHANGES, or COMMENT. For the body, pass plain Markdown text with real newlines; do NOT pre-escape paragraph breaks as literal `\\n` sequences."
    )]
    async fn submit_change_request_review(
        &self,
        Parameters(request): Parameters<SubmitChangeRequestReviewTool>,
    ) -> Result<String, McpError> {
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
                "reviews",
            ],
        )?;
        let body = serde_json::json!({
            "body": request.body,
            "event": request.event,
        });
        self.gateway_post(url, &gw.token, &body).await
    }

    /// Update a change request's title and/or body.
    #[tool(
        input_schema = schema_for_type::<UpdateChangeRequestTool>(),
        name = "update_change_request",
        description = "Update a change request (pull request) title and/or body. Provide at least one of title or body. For the body, pass plain Markdown text with real newlines; do NOT pre-escape paragraph breaks as literal `\\n` sequences."
    )]
    async fn update_change_request(
        &self,
        Parameters(request): Parameters<UpdateChangeRequestTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "pulls",
                &request.index.to_string(),
            ],
        )?;
        let mut json_body = serde_json::Map::new();
        if let Some(title) = &request.title {
            json_body.insert(
                "title".to_string(),
                serde_json::Value::String(title.clone()),
            );
        }
        if let Some(body) = &request.body {
            json_body.insert("body".to_string(), serde_json::Value::String(body.clone()));
        }
        self.gateway_patch(url, &gw.token, &serde_json::Value::Object(json_body))
            .await
    }

    /// Update an issue's title and/or body.
    #[tool(
        input_schema = schema_for_type::<UpdateIssueTool>(),
        name = "update_issue",
        description = "Update an issue's title and/or body. Provide at least one of title or body. For the body, pass plain Markdown text with real newlines; do NOT pre-escape paragraph breaks as literal `\\n` sequences."
    )]
    async fn update_issue(
        &self,
        Parameters(request): Parameters<UpdateIssueTool>,
    ) -> Result<String, McpError> {
        self.ensure_writable()?;
        let gw = self.resolve_gateway(&request.forge).await?;
        let url = Self::build_url(
            &gw.url,
            &[
                "api",
                "v1",
                "repos",
                &request.forge,
                &request.owner,
                &request.repo,
                "issues",
                &request.index.to_string(),
            ],
        )?;
        let mut json_body = serde_json::Map::new();
        if let Some(title) = &request.title {
            json_body.insert(
                "title".to_string(),
                serde_json::Value::String(title.clone()),
            );
        }
        if let Some(body) = &request.body {
            json_body.insert("body".to_string(), serde_json::Value::String(body.clone()));
        }
        self.gateway_patch(url, &gw.token, &serde_json::Value::Object(json_body))
            .await
    }

    /// Discover available forges across all configured gateways.
    #[tool(
        name = "forge_info",
        description = "Discover dynamic facts like available forge instances, gateway URLs, git URL templates, branch prefixes, and authentication details. Call this FIRST to learn which forges you can access and to map forge aliases to the correct gateway in multi-gateway mode. IMPORTANT: forge-mcp strictly blocks `git push`. You MUST use the `commit_patch` and `rebase_branch` tools for all write operations."
    )]
    async fn forge_info(&self) -> Result<String, McpError> {
        let git_auth = serde_json::json!({
            "scheme": "basic",
            "username": "any non-empty value",
            "password_source": "git_token from the root response (single gateway) or from the matching forges[] entry (multi-gateway)"
        });

        // Single gateway: preserve the original flat response shape.
        if self.config.gateways.len() == 1 {
            let gw = &self.config.gateways[0];
            let url = Self::build_url(&gw.url, &["api", "v1", "agent", "info"])?;
            let response = self.gateway_get(url, &gw.token).await?;
            let mut parsed: serde_json::Value = serde_json::from_str(&response).map_err(|e| {
                McpError::internal_error(format!("invalid JSON response: {e}"), None)
            })?;

            let gw_url = gw.url.trim_end_matches('/');
            parsed["gateway_url"] = serde_json::Value::String(gw_url.to_string());
            parsed["git_url_template"] =
                serde_json::Value::String(format!("{gw_url}/git/{{forge}}/{{owner}}/{{repo}}"));
            parsed["git_token"] = serde_json::Value::String(gw.token.clone());
            parsed["git_auth"] = git_auth.clone();

            return serde_json::to_string_pretty(&parsed).map_err(|e| {
                McpError::internal_error(format!("JSON serialization failed: {e}"), None)
            });
        }

        // Multiple gateways: aggregate per-gateway info and merge forges.
        // Unreachable gateways are included with an error note rather than
        // failing the entire response.
        let mut all_forges = Vec::new();
        let mut alias_sources: HashMap<String, String> = HashMap::new();
        let mut ambiguous_aliases: Vec<String> = Vec::new();
        let mut gateway_entries = Vec::new();

        for gw in &self.config.gateways {
            let gw_url = gw.url.trim_end_matches('/');
            let url = match Self::build_url(&gw.url, &["api", "v1", "agent", "info"]) {
                Ok(u) => u,
                Err(e) => {
                    tracing::warn!(
                        gateway = gw.name,
                        error = %e,
                        "skipping gateway with malformed URL during forge_info",
                    );
                    gateway_entries.push(serde_json::json!({
                        "name": gw.name,
                        "gateway_url": gw_url,
                        "error": format!("{e}"),
                    }));
                    continue;
                }
            };
            let response = match self.gateway_get(url, &gw.token).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(
                        gateway = gw.name,
                        error = %e,
                        "gateway unreachable during forge_info",
                    );
                    gateway_entries.push(serde_json::json!({
                        "name": gw.name,
                        "gateway_url": gw_url,
                        "error": format!("{e}"),
                    }));
                    continue;
                }
            };
            let info: serde_json::Value = match serde_json::from_str(&response) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(
                        gateway = gw.name,
                        error = %e,
                        "gateway returned invalid JSON during forge_info",
                    );
                    gateway_entries.push(serde_json::json!({
                        "name": gw.name,
                        "gateway_url": gw_url,
                        "error": format!("invalid JSON: {e}"),
                    }));
                    continue;
                }
            };

            let forges = info["forges"].clone();
            if let Some(forge_arr) = forges.as_array() {
                for forge in forge_arr {
                    let mut annotated_forge = forge.clone();
                    if let Some(obj) = annotated_forge.as_object_mut() {
                        obj.insert(
                            "git_token".to_string(),
                            serde_json::Value::String(gw.token.clone()),
                        );
                        obj.insert(
                            "gateway_name".to_string(),
                            serde_json::Value::String(gw.name.clone()),
                        );
                        obj.insert(
                            "gateway_url".to_string(),
                            serde_json::Value::String(gw_url.to_string()),
                        );
                    }
                    if let Some(alias) = annotated_forge["alias"].as_str() {
                        if let Some(existing_gw) = alias_sources.get(alias) {
                            ambiguous_aliases.push(format!(
                                "forge alias '{}' advertised by gateways '{}' and '{}'",
                                alias, existing_gw, gw.name,
                            ));
                        } else {
                            alias_sources.insert(alias.to_string(), gw.name.clone());
                        }
                    }
                    all_forges.push(annotated_forge);
                }
            }

            gateway_entries.push(serde_json::json!({
                "name": gw.name,
                "gateway_url": gw_url,
                "git_url_template": format!("{gw_url}/git/{{forge}}/{{owner}}/{{repo}}"),
                "agent_id": info["agent_id"],
                "branch_prefix": info["branch_prefix"],
                "forges": forges,
            }));
        }

        let mut result = serde_json::json!({
            "forges": all_forges,
            "gateways": gateway_entries,
            "git_auth": git_auth,
        });
        if !ambiguous_aliases.is_empty() {
            result["ambiguous_aliases"] = serde_json::json!(ambiguous_aliases);
        }

        serde_json::to_string_pretty(&result)
            .map_err(|e| McpError::internal_error(format!("JSON serialization failed: {e}"), None))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for McpShim {
    fn supported_protocol_versions(
        &self,
    ) -> std::borrow::Cow<'static, [rmcp::model::ProtocolVersion]> {
        std::borrow::Cow::Borrowed(rmcp::model::ProtocolVersion::known_up_to(
            &rmcp::model::ProtocolVersion::V_2025_06_18,
        ))
    }

    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, McpError> {
        // rmcp 3.x's router converts parameter extraction errors into tool
        // results. Invoke the route directly to retain our JSON-RPC error
        // contract, without reclassifying legitimate isError tool results.
        if !self.tool_router.has_route(&request.name) {
            return Err(McpError::invalid_params("tool not found", None));
        }
        let route = self
            .tool_router
            .map
            .get(&request.name)
            .ok_or_else(|| McpError::invalid_params("tool not found", None))?;
        (route.call)(rmcp::handler::server::tool::ToolCallContext::new(
            self, request, context,
        ))
        .await
    }

    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(self.channel_capabilities())
            .with_protocol_version(rmcp::model::ProtocolVersion::V_2025_06_18)
            .with_instructions(self.instructions())
            .with_server_info(Implementation::new(
                self.config.server_name.clone(),
                self.config.server_version.clone(),
            ))
    }

    async fn on_initialized(&self, context: NotificationContext<RoleServer>) {
        // Always start the event forwarders so poll_events works regardless of
        // whether Claude channel notifications are enabled.
        if self
            .event_forwarder_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }

        // Start one event forwarder per gateway. Each has its own SSE
        // connection and reconnect state, but they share the event buffer.
        for (i, gateway) in self.config.gateways.iter().enumerate() {
            let peer = context.peer.clone();
            let client = self.client.clone();
            let gw = gateway.clone();
            let event_buffer = self.event_buffer.clone();
            let subscriber_id = generate_subscriber_id();
            // Only send the startup spike on the first gateway.
            let startup_spike = i == 0 && self.config.channel_startup_spike;
            tracing::info!(
                gateway = gw.name,
                channels = self.config.enable_channels,
                "event forwarder started",
            );
            tokio::spawn(async move {
                // Also cancel a pending HTTP connection/header read when the
                // MCP peer closes, not only an established SSE body or backoff.
                tokio::select! {
                    () = async {
                        while !peer.is_transport_closed() {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    } => {},
                    () = Self::run_event_forwarder(
                        client, gw, startup_spike, event_buffer, subscriber_id, peer.clone(),
                    ) => {},
                }
            });
        }
    }
}

/// Serve the MCP shim over stdio.
///
/// # Errors
///
/// Returns an error if the MCP server cannot initialize or if the runtime task
/// exits unexpectedly.
pub async fn serve_stdio(config: ShimConfig) -> Result<(), TransportError> {
    McpShim::new(config)
        .serve(stdio())
        .await
        .map_err(Box::new)
        .map_err(TransportError::Initialize)?
        .waiting()
        .await?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::fmt::Write;
    use std::sync::Arc;

    use rmcp::{
        ClientHandler, ServiceExt,
        model::{CallToolRequestParams, ClientConfig, CustomNotification},
    };
    use tokio::sync::{Mutex, Notify};

    use super::*;

    #[tokio::test]
    async fn compatibility_dispatch_preserves_tool_errors_and_disabled_routes()
    -> Result<(), Box<dyn std::error::Error>> {
        use rmcp::handler::server::router::tool::ToolRoute;
        use rmcp::model::{CallToolResult, ContentBlock, Tool};

        let mut shim = McpShim::new(test_config("http://fixture.invalid"));
        let schema = serde_json::json!({"type":"object","properties":{}})
            .as_object()
            .expect("schema")
            .clone();
        shim.tool_router.add_route(ToolRoute::new(
            Tool::new("fixture_tool_error", "test only", schema),
            || async { CallToolResult::error(vec![ContentBlock::text("legitimate tool failure")]) },
        ));
        shim.tool_router.disable_route("get_issue");
        let (server, client) = tokio::io::duplex(65536);
        let task = tokio::spawn(async move {
            shim.serve(server)
                .await
                .expect("initialize server")
                .waiting()
                .await
        });
        let client = ClientConfig::default()
            .with_protocol_version(rmcp::model::ProtocolVersion::V_2025_06_18)
            .serve(client)
            .await?;
        let result = client
            .call_tool(CallToolRequestParams::new("fixture_tool_error"))
            .await?;
        assert_eq!(result.is_error, Some(true));
        assert_eq!(
            result.content[0].as_text().expect("text").text,
            "legitimate tool failure"
        );
        assert!(result.structured_content.is_none());
        let error = client
            .call_tool(CallToolRequestParams::new("get_issue"))
            .await
            .expect_err("disabled tool");
        assert!(error.to_string().contains("tool not found"));
        let catalog = client.list_all_tools().await?;
        assert!(!catalog.iter().any(|tool| tool.name == "get_issue"));
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), task).await???;
        Ok(())
    }

    #[test]
    fn deserialize_add_issue_label_tool() {
        let json = r#"{"forge":"f","index":5,"label":"needs-input","owner":"o","repo":"r"}"#;
        let tool: AddIssueLabelTool =
            serde_json::from_str(json).expect("deserialize AddIssueLabelTool");
        assert_eq!(tool.forge, "f");
        assert_eq!(tool.index, 5);
        assert_eq!(tool.label, "needs-input");
        assert_eq!(tool.owner, "o");
        assert_eq!(tool.repo, "r");
    }

    #[test]
    fn deserialize_add_issue_label_tool_string_index() {
        let json = r#"{"forge":"f","index":"5","label":"needs-input","owner":"o","repo":"r"}"#;
        let tool: AddIssueLabelTool =
            serde_json::from_str(json).expect("deserialize AddIssueLabelTool from string index");
        assert_eq!(tool.index, 5);
    }

    #[test]
    fn deserialize_remove_issue_label_tool() {
        let json = r#"{"forge":"f","index":3,"label":"needs-input","owner":"o","repo":"r"}"#;
        let tool: RemoveIssueLabelTool =
            serde_json::from_str(json).expect("deserialize RemoveIssueLabelTool");
        assert_eq!(tool.forge, "f");
        assert_eq!(tool.index, 3);
        assert_eq!(tool.label, "needs-input");
        assert_eq!(tool.owner, "o");
        assert_eq!(tool.repo, "r");
    }

    #[test]
    fn deserialize_index_from_number() {
        let json = r#"{"forge":"f","index":5,"owner":"o","repo":"r"}"#;
        let tool: CloseChangeRequestTool =
            serde_json::from_str(json).expect("deserialize index from number");
        assert_eq!(tool.index, 5);
    }

    #[test]
    fn deserialize_index_from_string() {
        let json = r#"{"forge":"f","index":"5","owner":"o","repo":"r"}"#;
        let tool: CloseChangeRequestTool =
            serde_json::from_str(json).expect("deserialize index from string");
        assert_eq!(tool.index, 5);
    }

    #[derive(Debug, Clone, Default)]
    struct DummyClientHandler;

    impl ClientHandler for DummyClientHandler {
        fn get_info(&self) -> ClientConfig {
            ClientConfig::default()
        }
    }

    #[derive(Clone, Debug, Default)]
    struct ChannelCaptureClient {
        payload: Arc<Mutex<Option<CapturedNotification>>>,
        receive_signal: Arc<Notify>,
    }

    type CapturedNotification = (String, Option<serde_json::Value>);

    impl ClientHandler for ChannelCaptureClient {
        fn get_info(&self) -> ClientConfig {
            ClientConfig::default()
        }

        async fn on_custom_notification(
            &self,
            notification: CustomNotification,
            _context: rmcp::service::NotificationContext<rmcp::RoleClient>,
        ) {
            let CustomNotification { method, params, .. } = notification;
            *self.payload.lock().await = Some((method, params));
            self.receive_signal.notify_one();
        }
    }

    fn test_config(gateway_url: &str) -> ShimConfig {
        ShimConfig {
            channel_startup_spike: false,
            enable_channels: false,
            gateways: vec![GatewayConfig {
                name: "test".to_string(),
                token: "test-token".to_string(),
                url: gateway_url.to_string(),
            }],
            read_only: false,
            server_name: "forge-mcp-shim".to_string(),
            server_version: "0.1.0-test".to_string(),
        }
    }

    fn test_channel_config(gateway_url: &str) -> ShimConfig {
        ShimConfig {
            enable_channels: true,
            ..test_config(gateway_url)
        }
    }

    fn test_multi_gateway_config(urls: &[(&str, &str, &str)]) -> ShimConfig {
        ShimConfig {
            channel_startup_spike: false,
            enable_channels: false,
            gateways: urls
                .iter()
                .map(|(name, url, token)| GatewayConfig {
                    name: (*name).to_string(),
                    token: (*token).to_string(),
                    url: (*url).to_string(),
                })
                .collect(),
            read_only: false,
            server_name: "forge-mcp-shim".to_string(),
            server_version: "0.1.0-test".to_string(),
        }
    }

    #[test]
    fn feedback_tools_advertise_distinct_scopes_and_shared_arguments() {
        let shim = McpShim::new(test_config("http://localhost"));
        for (name, scope) in [
            ("get_change_request_comments", "mixed chronological feed"),
            (
                "get_change_request_reviews",
                "top-level formal reviews only",
            ),
            (
                "get_change_request_discussion_comments",
                "discussion comments only",
            ),
            ("get_change_request_inline_comments", "GitHub only"),
        ] {
            let tool = shim.tool_router.get(name).expect("advertised tool");
            assert!(
                tool.description
                    .as_deref()
                    .expect("description")
                    .contains(scope)
            );
            let schema = serde_json::to_value(&tool.input_schema).expect("schema");
            for argument in ["forge", "owner", "repo", "index"] {
                assert!(schema["properties"][argument].is_object());
                assert!(
                    schema["required"]
                        .as_array()
                        .expect("required")
                        .contains(&serde_json::json!(argument))
                );
            }
        }
    }

    #[test]
    fn rebase_branch_tool_metadata_distinguishes_base_updates_from_cleanup() {
        let shim = McpShim::new(test_config("http://localhost"));
        let tool = shim
            .tool_router
            .get("rebase_branch")
            .expect("rebase_branch tool metadata");
        let description = tool.description.as_deref().expect("tool description");

        assert!(description.contains("replay the existing branch commits"));
        assert!(description.contains("preserves the branch's commits as separate commits"));
        assert!(description.contains("use explicit `fixup` and/or `drop` operations"));

        let schema = serde_json::to_string(&tool.input_schema).expect("serialize input schema");
        assert!(schema.contains("Preserves every branch commit separately"));
        assert!(schema.contains("Correct operation for folding a later fixup or cleanup commit"));
        assert!(schema.contains("For squash/fixup cleanup"));
        assert!(schema.contains("is wrong; use"));
        assert!(schema.contains("<fix_sha>"));
        assert!(schema.contains("<original_sha>"));
    }

    #[test]
    fn debug_redacts_token() {
        let config = test_config("https://example.com");
        let debug = format!("{config:?}");
        assert!(!debug.contains("test-token"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn gateway_config_debug_redacts_token() {
        let gw = GatewayConfig {
            name: "test".to_string(),
            token: "super-secret".to_string(),
            url: "https://example.com".to_string(),
        };
        let debug = format!("{gw:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn get_info_advertises_claude_channel_when_enabled() {
        let shim = McpShim::new(test_channel_config("https://example.com"));
        let info = shim.get_info();
        let experimental = info
            .capabilities
            .experimental
            .expect("experimental capabilities");
        assert!(experimental.contains_key("claude/channel"));
    }

    #[test]
    fn get_info_returns_updated_instructions() {
        let shim = McpShim::new(test_config("https://example.com"));
        let info = shim.get_info();
        let instructions = info.instructions.expect("instructions");
        assert!(instructions.contains("### Discovery & Identity"));
        assert!(instructions.contains("### Git Proxy (Read-Only)"));
        assert!(instructions.contains("### Write Workflow"));
        assert!(instructions.contains("Detached Worktree"));
        assert!(instructions.contains("Repository Discovery: NOT supported"));
        assert!(instructions.contains("forge_info` FIRST"));
    }

    #[test]
    fn build_url_encodes_reserved_characters() {
        let url = McpShim::build_url(
            "https://example.com",
            &["api", "v1", "repos", "org", "repo", "contents", "a?b#c"],
        )
        .expect("build url with reserved characters");
        let path = url.path();
        // '?' and '#' change URL semantics and must be percent-encoded in paths
        assert!(
            !path.contains('?'),
            "path should not contain raw '?': {path}"
        );
        assert!(
            !path.contains('#'),
            "path should not contain raw '#': {path}"
        );
        assert!(
            path.contains("a%3Fb%23c"),
            "path should encode ? and #: {path}"
        );
    }

    #[test]
    fn build_url_query_params_encoded() {
        let mut url = McpShim::build_url(
            "https://example.com",
            &["api", "v1", "repos", "org", "repo", "contents", "file"],
        )
        .expect("build url for query params test");
        url.query_pairs_mut()
            .append_pair("ref", "feat/branch&evil=1");
        let query = url.query().expect("url should have query string");
        // The & in the ref value should be encoded, not treated as a separator
        assert!(
            !query.contains("evil=1"),
            "query should encode & in values: {query}"
        );
    }

    #[test]
    fn build_url_nested_path_segments() {
        let path_parts: Vec<&str> = "src/main.rs".split('/').collect();
        let mut segments: Vec<&str> = vec!["api", "v1", "repos", "org", "repo", "contents"];
        segments.extend(path_parts.iter());
        let url = McpShim::build_url("https://example.com", &segments)
            .expect("build url with nested path");
        assert_eq!(url.path(), "/api/v1/repos/org/repo/contents/src/main.rs");
    }

    #[test]
    fn get_branch_url_construction() {
        let mut url = McpShim::build_url(
            "https://gateway.example",
            &[
                "api",
                "v1",
                "repos",
                "adlevio",
                "tokarix",
                "forge-mcp",
                "branches",
                "by-name",
            ],
        )
        .expect("build url");
        url.query_pairs_mut().append_pair("branch", "feature");
        assert_eq!(
            url.path(),
            "/api/v1/repos/adlevio/tokarix/forge-mcp/branches/by-name"
        );
        let query = url.query().expect("should have query");
        assert_eq!(query, "branch=feature");
    }

    #[test]
    fn get_branch_url_encodes_special_branch_name_in_query() {
        let mut url = McpShim::build_url(
            "https://gateway.example",
            &[
                "api",
                "v1",
                "repos",
                "adlevio",
                "tokarix",
                "forge-mcp",
                "branches",
                "by-name",
            ],
        )
        .expect("build url");
        url.query_pairs_mut()
            .append_pair("branch", "feature/foo?bar&baz");
        let query = url.query().expect("should have query");
        assert!(
            !query.contains("feature/foo"),
            "slash in branch name should be encoded: {query}"
        );
        assert!(
            query.contains("feature%2Ffoo%3Fbar%26baz")
                || query.contains("feature%2ffoo%3fbar%26baz"),
            "expected encoded branch name: {query}"
        );
    }

    #[test]
    fn list_branches_url_construction() {
        let url = McpShim::build_url(
            "https://gateway.example",
            &[
                "api",
                "v1",
                "repos",
                "adlevio",
                "tokarix",
                "forge-mcp",
                "branches",
            ],
        )
        .expect("build url");
        assert_eq!(
            url.path(),
            "/api/v1/repos/adlevio/tokarix/forge-mcp/branches"
        );
        assert!(url.query().is_none());
    }

    #[test]
    fn list_branches_url_with_prefix_and_limit() {
        let mut url = McpShim::build_url(
            "https://gateway.example",
            &[
                "api",
                "v1",
                "repos",
                "adlevio",
                "tokarix",
                "forge-mcp",
                "branches",
            ],
        )
        .expect("build url");
        url.query_pairs_mut().append_pair("prefix", "feature");
        url.query_pairs_mut().append_pair("limit", "50");
        let query = url.query().expect("should have query");
        assert!(query.contains("prefix=feature"));
        assert!(query.contains("limit=50"));
    }

    #[test]
    fn parse_git_author_ident_extracts_name_and_email() {
        let ident = "Your Name <you@example.com> 1710853140 +0200";
        let author = parse_git_author_ident(ident).expect("should parse");
        assert_eq!(
            author,
            CommitAuthor {
                email: "you@example.com".to_string(),
                name: "Your Name".to_string(),
            }
        );
    }

    #[tokio::test]
    async fn commit_patch_fails_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = CommitPatchTool {
            author_email: None,
            author_name: None,
            base_branch: "main".to_string(),
            commit_message: "feat: something".to_string(),
            existing_branch: false,
            forge: "test".to_string(),
            new_branch: "agent/task-1".to_string(),
            patch: Some("diff --git ...".to_string()),
            patch_file: None,
            repo: "cockpit".to_string(),
            owner: "tokarix".to_string(),
        };

        let err = shim
            .commit_patch(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn comment_on_issue_allowed_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = CommentOnIssueTool {
            body: "hello".to_string(),
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .comment_on_issue(Parameters(request))
            .await
            .expect_err("should fail at HTTP layer, not writability");
        assert!(!err.message.contains("read-only mode"));
    }

    #[tokio::test]
    async fn add_issue_label_blocked_in_read_only_mode() {
        // Verify that add_issue_label is correctly blocked when read_only is true
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = AddIssueLabelTool {
            forge: "test".to_string(),
            index: 1,
            label: "test".to_string(),
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .add_issue_label(Parameters(request))
            .await
            .expect_err("should be blocked due to read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn submit_change_request_review_allowed_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = SubmitChangeRequestReviewTool {
            body: "looks good".to_string(),
            event: "APPROVED".to_string(),
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .submit_change_request_review(Parameters(request))
            .await
            .expect_err("should fail at HTTP layer, not writability");
        assert!(!err.message.contains("read-only mode"));
    }

    #[tokio::test]
    async fn remove_issue_dependency_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = RemoveIssueDependencyTool {
            dependency: 2,
            dependency_owner: None,
            dependency_repo: None,
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .remove_issue_dependency(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn remove_issue_label_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = RemoveIssueLabelTool {
            forge: "test".to_string(),
            index: 1,
            label: "test".to_string(),
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .remove_issue_label(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn add_issue_dependency_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = AddIssueDependencyTool {
            dependency: 2,
            dependency_owner: None,
            dependency_repo: None,
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .add_issue_dependency(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn add_issue_dependency_rejects_partial_cross_repo_owner_only() {
        let mock_server = wiremock::MockServer::start().await;
        let config = test_config(&mock_server.uri());
        let shim = McpShim::new(config);

        let request = AddIssueDependencyTool {
            dependency: 2,
            dependency_owner: Some("other-org".to_string()),
            dependency_repo: None,
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .add_issue_dependency(Parameters(request))
            .await
            .expect_err("should fail on partial input");
        assert!(
            err.message
                .contains("must both be provided or both omitted"),
            "unexpected error: {}",
            err.message
        );

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(requests.is_empty(), "no requests should reach the gateway");
    }

    #[tokio::test]
    async fn get_issue_dependencies_preserves_gateway_response() {
        let mock_server = wiremock::MockServer::start().await;
        let gateway_body = serde_json::json!({
            "blocks": [{"index": 4, "state": "open"}],
            "depends_on": [{"index": 2, "state": "closed"}],
            "depends_on_read_contract": "exhaustive-v1",
            "opaque_depends_on_count": 0
        });
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test/owner/repo/issues/1/dependencies",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(gateway_body.clone()))
            .expect(1)
            .mount(&mock_server)
            .await;
        let shim = McpShim::new(test_config(&mock_server.uri()));

        let response = shim
            .get_issue_dependencies(Parameters(GetIssueDependenciesTool {
                forge: "test".to_string(),
                index: 1,
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            }))
            .await
            .expect("dependency read should succeed");

        let returned: serde_json::Value = serde_json::from_str(&response).expect("JSON response");
        assert_eq!(returned, gateway_body);
    }

    #[tokio::test]
    async fn get_issue_dependencies_gateway_failure_is_mcp_error() {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test/owner/repo/issues/1/dependencies",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(502)
                    .set_body_string(r#"{"error":"upstream failed"}"#),
            )
            .expect(1)
            .mount(&mock_server)
            .await;
        let shim = McpShim::new(test_config(&mock_server.uri()));

        let error = shim
            .get_issue_dependencies(Parameters(GetIssueDependenciesTool {
                forge: "test".to_string(),
                index: 1,
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            }))
            .await
            .expect_err("gateway failure should be an MCP error");

        assert!(error.message.contains("upstream failed"));
        assert!(!error.message.contains("depends_on_read_contract"));
        assert!(!error.message.contains("opaque_depends_on_count"));
    }

    #[tokio::test]
    async fn add_issue_dependency_rejects_partial_cross_repo_repo_only() {
        let mock_server = wiremock::MockServer::start().await;
        let config = test_config(&mock_server.uri());
        let shim = McpShim::new(config);

        let request = AddIssueDependencyTool {
            dependency: 2,
            dependency_owner: None,
            dependency_repo: Some("other-repo".to_string()),
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .add_issue_dependency(Parameters(request))
            .await
            .expect_err("should fail on partial input");
        assert!(
            err.message
                .contains("must both be provided or both omitted"),
            "unexpected error: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn add_issue_dependency_accepts_full_cross_repo() {
        let mock_server = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test/owner/repo/issues/1/dependencies",
            ))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({
                "dependency": 2,
                "dependency_owner": "other-org",
                "dependency_repo": "other-repo"
            })))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("{}"))
            .expect(1)
            .mount(&mock_server)
            .await;

        let config = test_config(&mock_server.uri());
        let shim = McpShim::new(config);

        let request = AddIssueDependencyTool {
            dependency: 2,
            dependency_owner: Some("other-org".to_string()),
            dependency_repo: Some("other-repo".to_string()),
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        shim.add_issue_dependency(Parameters(request))
            .await
            .expect("should succeed");
    }

    #[tokio::test]
    async fn add_issue_dependency_accepts_no_cross_repo() {
        let mock_server = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test/owner/repo/issues/1/dependencies",
            ))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({
                "dependency": 2,
                "dependency_owner": null,
                "dependency_repo": null
            })))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("{}"))
            .expect(1)
            .mount(&mock_server)
            .await;

        let config = test_config(&mock_server.uri());
        let shim = McpShim::new(config);

        let request = AddIssueDependencyTool {
            dependency: 2,
            dependency_owner: None,
            dependency_repo: None,
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        shim.add_issue_dependency(Parameters(request))
            .await
            .expect("should succeed");
    }

    #[tokio::test]
    async fn remove_issue_dependency_rejects_partial_cross_repo_owner_only() {
        let mock_server = wiremock::MockServer::start().await;
        let config = test_config(&mock_server.uri());
        let shim = McpShim::new(config);

        let request = RemoveIssueDependencyTool {
            dependency: 2,
            dependency_owner: Some("other-org".to_string()),
            dependency_repo: None,
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .remove_issue_dependency(Parameters(request))
            .await
            .expect_err("should fail on partial input");
        assert!(
            err.message
                .contains("must both be provided or both omitted"),
            "unexpected error: {}",
            err.message
        );

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(requests.is_empty(), "no requests should reach the gateway");
    }

    #[tokio::test]
    async fn remove_issue_dependency_rejects_partial_cross_repo_repo_only() {
        let mock_server = wiremock::MockServer::start().await;
        let config = test_config(&mock_server.uri());
        let shim = McpShim::new(config);

        let request = RemoveIssueDependencyTool {
            dependency: 2,
            dependency_owner: None,
            dependency_repo: Some("other-repo".to_string()),
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .remove_issue_dependency(Parameters(request))
            .await
            .expect_err("should fail on partial input");
        assert!(
            err.message
                .contains("must both be provided or both omitted"),
            "unexpected error: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn remove_issue_dependency_accepts_full_cross_repo() {
        let mock_server = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("DELETE"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test/owner/repo/issues/1/dependencies/2",
            ))
            .and(wiremock::matchers::query_param(
                "dependency_owner",
                "other-org",
            ))
            .and(wiremock::matchers::query_param(
                "dependency_repo",
                "other-repo",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(""))
            .expect(1)
            .mount(&mock_server)
            .await;

        let config = test_config(&mock_server.uri());
        let shim = McpShim::new(config);

        let request = RemoveIssueDependencyTool {
            dependency: 2,
            dependency_owner: Some("other-org".to_string()),
            dependency_repo: Some("other-repo".to_string()),
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        shim.remove_issue_dependency(Parameters(request))
            .await
            .expect("should succeed");
    }

    #[tokio::test]
    async fn remove_issue_dependency_accepts_no_cross_repo() {
        let mock_server = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("DELETE"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test/owner/repo/issues/1/dependencies/2",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(""))
            .expect(1)
            .mount(&mock_server)
            .await;

        let config = test_config(&mock_server.uri());
        let shim = McpShim::new(config);

        let request = RemoveIssueDependencyTool {
            dependency: 2,
            dependency_owner: None,
            dependency_repo: None,
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        shim.remove_issue_dependency(Parameters(request))
            .await
            .expect("should succeed");
    }

    #[tokio::test]
    async fn assign_issue_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = AssignIssueTool {
            assignee: "user".to_string(),
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .assign_issue(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn close_change_request_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = CloseChangeRequestTool {
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .close_change_request(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn close_issue_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = CloseIssueTool {
            forge: "test".to_string(),
            index: 1,
            message: "fixes done".to_string(),
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .close_issue(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn close_issue_sends_correct_payload() {
        let mock_server = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("PATCH"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test/owner/repo/issues/1",
            ))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({
                "state": "closed",
                "message": "fixes done"
            })))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("{}"))
            .expect(1)
            .mount(&mock_server)
            .await;

        let config = test_config(&mock_server.uri());
        let shim = McpShim::new(config);

        let request = CloseIssueTool {
            forge: "test".to_string(),
            index: 1,
            message: "fixes done".to_string(),
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let result = shim
            .close_issue(Parameters(request))
            .await
            .expect("should succeed");
        assert_eq!(result, "{}");
    }

    #[tokio::test]
    async fn create_issue_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = CreateIssueTool {
            body: "test body".to_string(),
            forge: "test".to_string(),
            owner: "owner".to_string(),
            repo: "repo".to_string(),
            title: "test title".to_string(),
        };

        let err = shim
            .create_issue(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn comment_on_change_request_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = CommentOnChangeRequestTool {
            body: "test body".to_string(),
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .comment_on_change_request(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn open_change_request_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = OpenChangeRequestTool {
            base_branch: "main".to_string(),
            body: "test body".to_string(),
            forge: "test".to_string(),
            head_branch: "agent/branch".to_string(),
            head_repo: None,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
            title: "test title".to_string(),
        };

        let err = shim
            .open_change_request(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn rebase_branch_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = RebaseBranchTool {
            base_branch: "main".to_string(),
            branch: "agent/branch".to_string(),
            forge: "test".to_string(),
            operations: vec![RebaseBranchOperationTool::Reword {
                commit: "full-id".into(),
                message: "subject".into(),
            }],
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .rebase_branch(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn reword_transmits_exact_message_and_returns_mapping() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{body_json, method, path},
        };
        let mock = MockServer::start().await;
        let message = "  café\n\n# comment `cmd`; $(cmd)\n\n";
        let response = serde_json::json!({"branch":"agent/reword", "commit_sha":"new", "old_commit_sha":"old", "commit_mapping":[{"old_commit_sha":"old", "new_commit_sha":"new"}]});
        Mock::given(method("POST")).and(path("/api/v1/repos/test/owner/repo/rebase"))
            .and(body_json(serde_json::json!({"base_branch":"main", "branch":"agent/reword", "operations":[{"type":"reword", "commit":"old", "message":message}]})))
            .respond_with(ResponseTemplate::new(200).set_body_json(&response)).expect(1).mount(&mock).await;
        let shim = McpShim::new(test_config(&mock.uri()));
        let result = shim
            .rebase_branch(Parameters(RebaseBranchTool {
                base_branch: "main".into(),
                branch: "agent/reword".into(),
                forge: "test".into(),
                owner: "owner".into(),
                repo: "repo".into(),
                operations: vec![RebaseBranchOperationTool::Reword {
                    commit: "old".into(),
                    message: message.into(),
                }],
            }))
            .await
            .expect("reword");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&result).expect("response"),
            response
        );
        let schema =
            serde_json::to_value(schemars::schema_for!(RebaseBranchOperationTool)).expect("schema");
        let variant = schema["oneOf"]
            .as_array()
            .expect("variants")
            .iter()
            .find(|v| v["properties"]["type"]["const"] == "reword")
            .expect("reword variant");
        let required = variant["required"].as_array().expect("required");
        for field in ["type", "commit", "message"] {
            assert!(required.contains(&serde_json::json!(field)));
        }
    }

    #[tokio::test]
    async fn cancellation_read_only_precedes_discovery() {
        let mock = wiremock::MockServer::start().await;
        let mut config = test_config(&mock.uri());
        config.read_only = true;
        let shim = McpShim::new(config);
        let error = shim
            .cancel_auto_merge(Parameters(GetChangeRequestTool {
                forge: "unknown".into(),
                owner: "org".into(),
                repo: "repo".into(),
                index: 42,
            }))
            .await
            .expect_err("read only");
        assert!(error.message.contains("read-only mode"));
        assert!(mock.received_requests().await.expect("requests").is_empty());
    }

    #[tokio::test]
    async fn cancellation_tool_schema_and_bodyless_gateway_request()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("DELETE"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test-forge/org/repo/pulls/42/automerge",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer test-token",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock)
            .await;
        let (client, handle) = spawn_shim_and_client(test_config(&mock.uri())).await?;
        let listing = client.list_tools(None).await?;
        let tool = listing
            .tools
            .iter()
            .find(|tool| tool.name == "cancel_auto_merge")
            .expect("tool discovery");
        let properties = tool.input_schema["properties"]
            .as_object()
            .expect("properties");
        assert_eq!(properties.len(), 4);
        for name in ["forge", "owner", "repo", "index"] {
            assert!(properties.contains_key(name));
        }
        let result = client.call_tool(CallToolRequestParams::new("cancel_auto_merge").with_arguments(
            serde_json::json!({"forge":"test-forge", "owner":"org", "repo":"repo", "index":42})
                .as_object().expect("args").clone())).await?;
        assert_ne!(result.is_error, Some(true));
        let requests = mock.received_requests().await.expect("requests");
        let deletes: Vec<_> = requests.iter().filter(|r| r.method == "DELETE").collect();
        assert_eq!(deletes.len(), 1);
        assert!(deletes[0].body.is_empty());
        assert!(deletes[0].url.query().is_none());
        drop(client);
        handle.abort();
        Ok(())
    }

    #[tokio::test]
    async fn cancellation_tool_propagates_gateway_failures() {
        for status in [400, 401, 403, 500, 501, 502] {
            let mock = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("DELETE"))
                .respond_with(
                    wiremock::ResponseTemplate::new(status)
                        .set_body_json(serde_json::json!({"error":"cancellation uncertain"})),
                )
                .expect(1)
                .mount(&mock)
                .await;
            let shim = McpShim::new(test_config(&mock.uri()));
            let error = shim
                .cancel_auto_merge(Parameters(GetChangeRequestTool {
                    forge: "test-forge".into(),
                    owner: "org".into(),
                    repo: "repo".into(),
                    index: 42,
                }))
                .await
                .expect_err("gateway failure");
            let expected = if status == 401 {
                "authentication failed"
            } else {
                "cancellation uncertain"
            };
            assert!(error.to_string().contains(expected));
        }
    }

    #[tokio::test]
    async fn schedule_auto_merge_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = ScheduleAutoMergeTool {
            delete_branch_after_merge: None,
            expected_head_sha: "sha".to_string(),
            forge: "test".to_string(),
            index: 1,
            merge_style: Some("rebase".to_string()),
            owner: "owner".to_string(),
            repo: "repo".to_string(),
        };

        let err = shim
            .schedule_auto_merge(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn update_change_request_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = UpdateChangeRequestTool {
            body: None,
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
            title: Some("new title".to_string()),
        };

        let err = shim
            .update_change_request(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[tokio::test]
    async fn update_issue_blocked_in_read_only_mode() {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_config(&mock_server.uri());
        config.read_only = true;
        let shim = McpShim::new(config);

        let request = UpdateIssueTool {
            body: None,
            forge: "test".to_string(),
            index: 1,
            owner: "owner".to_string(),
            repo: "repo".to_string(),
            title: Some("new title".to_string()),
        };

        let err = shim
            .update_issue(Parameters(request))
            .await
            .expect_err("should fail in read-only mode");
        assert!(err.message.contains("read-only mode"));

        let requests = mock_server
            .received_requests()
            .await
            .expect("received requests");
        assert!(
            requests.is_empty(),
            "no requests should reach the gateway in read-only mode"
        );
    }

    #[test]
    fn resolve_commit_author_prefers_explicit_values() {
        let request = CommitPatchTool {
            author_email: Some("explicit@example.com".to_string()),
            author_name: Some("Explicit User".to_string()),
            base_branch: "main".to_string(),
            commit_message: "fix".to_string(),
            existing_branch: false,
            forge: "test-forge".to_string(),
            new_branch: "agent/fix".to_string(),
            owner: "org".to_string(),
            patch: Some("diff...".to_string()),
            patch_file: None,
            repo: "repo".to_string(),
        };
        let author = resolve_commit_author(&request, || None).expect("should resolve");
        assert_eq!(
            author,
            Some(CommitAuthor {
                email: "explicit@example.com".to_string(),
                name: "Explicit User".to_string(),
            })
        );
    }

    async fn spawn_shim_and_client(
        config: ShimConfig,
    ) -> Result<
        (
            rmcp::service::RunningService<rmcp::service::RoleClient, DummyClientHandler>,
            tokio::task::JoinHandle<Result<(), TransportError>>,
        ),
        Box<dyn std::error::Error>,
    > {
        let (server_transport, client_transport) = tokio::io::duplex(4096);

        let server_handle = tokio::spawn(async move {
            McpShim::new(config)
                .serve(server_transport)
                .await
                .map_err(Box::new)
                .map_err(TransportError::Initialize)?
                .waiting()
                .await
                .map_err(TransportError::Runtime)?;
            Ok::<(), TransportError>(())
        });

        let client = DummyClientHandler.serve(client_transport).await?;
        Ok((client, server_handle))
    }

    async fn spawn_shim_and_channel_client(
        config: ShimConfig,
    ) -> Result<
        (
            rmcp::service::RunningService<rmcp::service::RoleClient, ChannelCaptureClient>,
            Arc<Mutex<Option<CapturedNotification>>>,
            Arc<Notify>,
            tokio::task::JoinHandle<Result<(), TransportError>>,
        ),
        Box<dyn std::error::Error>,
    > {
        let (server_transport, client_transport) = tokio::io::duplex(4096);

        let server_handle = tokio::spawn(async move {
            McpShim::new(config)
                .serve(server_transport)
                .await
                .map_err(Box::new)
                .map_err(TransportError::Initialize)?
                .waiting()
                .await
                .map_err(TransportError::Runtime)?;
            Ok::<(), TransportError>(())
        });

        let payload = Arc::new(Mutex::new(None));
        let receive_signal = Arc::new(Notify::new());
        let client = ChannelCaptureClient {
            payload: Arc::clone(&payload),
            receive_signal: Arc::clone(&receive_signal),
        }
        .serve(client_transport)
        .await?;

        Ok((client, payload, receive_signal, server_handle))
    }

    #[tokio::test]
    async fn file_tool_preserves_path_encoding_and_ref_presence()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock = wiremock::MockServer::start().await;
        let (client, shim) = spawn_shim_and_client(test_config(&mock.uri())).await?;
        for (path, encoded) in [
            ("src/nested/module.rs", "src/nested/module.rs"),
            ("dir/a?#% b.txt", "dir/a%3F%23%25%20b.txt"),
            ("dir/%2F.txt", "dir/%252F.txt"),
        ] {
            for reference in [
                None,
                Some("HEAD"),
                Some("main"),
                Some("topic/branch?secret=value"),
            ] {
                mock.reset().await;
                wiremock::Mock::given(wiremock::matchers::method("GET"))
                    .and(wiremock::matchers::path_regex(
                        "/api/v1/repos/.+/contents/.+",
                    ))
                    .respond_with(
                        wiremock::ResponseTemplate::new(200)
                            .set_body_json(serde_json::json!({"content":"hello"})),
                    )
                    .expect(1)
                    .mount(&mock)
                    .await;
                let args = serde_json::json!({"forge":"test-forge","owner":"org","repo":"repo","path":path,"git_ref":reference}).as_object().expect("args").clone();
                let result = client
                    .call_tool(
                        CallToolRequestParams::new("read_repository_file").with_arguments(args),
                    )
                    .await?;
                assert_eq!(result.content[0].as_text().expect("text").text, "hello");
                let requests = mock.received_requests().await.expect("requests");
                // Initialization starts gateway discovery/event requests. Only
                // the contents operation belongs to this forwarding contract.
                let requests: Vec<_> = requests
                    .iter()
                    .filter(|request| {
                        !matches!(
                            request.url.path(),
                            "/api/v1/agent/info" | "/api/v1/agent/events"
                        )
                    })
                    .collect();
                assert_eq!(requests.len(), 1);
                assert_eq!(
                    requests[0].url.path(),
                    format!("/api/v1/repos/test-forge/org/repo/contents/{encoded}")
                );
                let query: Vec<_> = requests[0].url.query_pairs().collect();
                if let Some(reference) = reference {
                    assert_eq!(query.len(), 1);
                    assert_eq!(query[0].0, "ref");
                    assert_eq!(query[0].1, reference);
                } else {
                    assert!(query.is_empty());
                }
            }
        }
        drop(client);
        shim.await??;
        Ok(())
    }

    #[tokio::test]
    async fn read_repository_file_calls_gateway() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path_regex(
                r"/api/v1/repos/.+/.+/.+/contents/.+",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer test-token",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "content": "hello world",
                    "git_ref": "main",
                    "path": "README.md"
                })),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "path": "README.md",
            "git_ref": "main"
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(CallToolRequestParams::new("read_repository_file").with_arguments(args))
            .await?;

        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert_eq!(text, "hello world");

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn commit_patch_calls_gateway() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(
                r"/api/v1/repos/.+/.+/.+/patches",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer test-token",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "branch": "agent/fix",
                    "commit_sha": "abc123"
                })),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "base_branch": "main",
            "new_branch": "agent/fix",
            "commit_message": "fix",
            "patch": "diff..."
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(CallToolRequestParams::new("commit_patch").with_arguments(args))
            .await?;

        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("agent/fix"));

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn schedule_auto_merge_propagates_draft_validation()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test-forge/org/repo/pulls/42/automerge",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(400).set_body_json(serde_json::json!({
                    "error": "pull request is draft; auto-merge deferred"
                })),
            )
            .expect(1)
            .mount(&mock)
            .await;
        let shim = McpShim::new(test_config(&mock.uri()));
        let error = shim.schedule_auto_merge(Parameters(serde_json::from_value(serde_json::json!({
            "forge":"test-forge", "owner":"org", "repo":"repo", "index":42, "expected_head_sha":"abc123"
        }))?)).await.expect_err("draft validation must reach MCP caller");
        assert!(
            error
                .to_string()
                .contains("pull request is draft; auto-merge deferred")
        );
        Ok(())
    }

    #[tokio::test]
    async fn schedule_auto_merge_calls_gateway() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(
                r"/api/v1/repos/.+/.+/.+/pulls/\d+/automerge",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer test-token",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "index": 42,
            "delete_branch_after_merge": true,
            "expected_head_sha": "abc123",
            "merge_style": "rebase"
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(CallToolRequestParams::new("schedule_auto_merge").with_arguments(args))
            .await?;

        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains('{'));

        // Verify the request body sent to the gateway (filter out SSE requests)
        let requests: Vec<_> = mock_server
            .received_requests()
            .await
            .expect("received requests")
            .into_iter()
            .filter(|r| r.url.path().contains("automerge"))
            .collect();
        assert_eq!(requests.len(), 1);
        let body: serde_json::Value =
            serde_json::from_slice(&requests[0].body).expect("valid JSON");
        assert_eq!(body["delete_branch_after_merge"], true);
        assert_eq!(body["expected_head_sha"], "abc123");
        assert_eq!(body["merge_style"], "rebase");

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn schedule_auto_merge_omits_merge_style_when_unspecified()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test-forge/org/repo/pulls/42/automerge",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;
        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "index": 42,
            "expected_head_sha": "abc123"
        })
        .as_object()
        .expect("json args as object")
        .clone();

        client
            .call_tool(CallToolRequestParams::new("schedule_auto_merge").with_arguments(args))
            .await?;

        let requests: Vec<_> = mock_server
            .received_requests()
            .await
            .expect("received requests")
            .into_iter()
            .filter(|request| request.url.path().contains("automerge"))
            .collect();
        assert_eq!(requests.len(), 1);
        let body: serde_json::Value =
            serde_json::from_slice(&requests[0].body).expect("valid JSON");
        assert_eq!(body["expected_head_sha"], "abc123");
        assert!(body.get("merge_style").is_none());

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn schedule_auto_merge_omits_delete_branch_when_unspecified()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test-forge/org/repo/pulls/42/automerge",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "index": 42,
            "expected_head_sha": "abc123",
            "merge_style": "rebase"
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(CallToolRequestParams::new("schedule_auto_merge").with_arguments(args))
            .await?;

        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains('{'));

        let requests: Vec<_> = mock_server
            .received_requests()
            .await
            .expect("received requests")
            .into_iter()
            .filter(|r| r.url.path().contains("automerge"))
            .collect();
        assert_eq!(requests.len(), 1);
        let body: serde_json::Value =
            serde_json::from_slice(&requests[0].body).expect("valid JSON");
        assert!(body.get("delete_branch_after_merge").is_none());
        assert_eq!(body["expected_head_sha"], "abc123");
        assert_eq!(body["merge_style"], "rebase");

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn get_change_request_comments_calls_gateway() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path_regex(
                r"/api/v1/repos/.+/.+/.+/pulls/\d+/comments",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer test-token",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!([
                    {
                        "author": "reviewer",
                        "body": "looks good",
                        "created_at": "2026-03-18T10:00:00Z",
                        "id": 1,
                        "kind": "comment",
                        "review_state": null
                    }
                ])),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "index": 1
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(
                CallToolRequestParams::new("get_change_request_comments").with_arguments(args),
            )
            .await?;

        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("looks good"));

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn get_change_request_discussion_comments_calls_gateway()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path_regex(
                r"/api/v1/repos/.+/.+/.+/pulls/\d+/discussion-comments",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer test-token",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!([
                    {
                        "author": "reviewer",
                        "body": "looks good",
                        "created_at": "2026-03-18T10:00:00Z",
                        "id": 1,
                        "kind": "comment",
                        "review_state": null
                    }
                ])),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "index": "1"
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(
                CallToolRequestParams::new("get_change_request_discussion_comments")
                    .with_arguments(args),
            )
            .await?;

        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        let forwarded: serde_json::Value = serde_json::from_str(&text)?;
        assert_eq!(
            forwarded,
            serde_json::json!([{
                "author": "reviewer", "body": "looks good", "created_at": "2026-03-18T10:00:00Z",
                "id": 1, "kind": "comment", "review_state": null
            }])
        );

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn get_change_request_inline_comments_calls_gateway()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path_regex(
                r"/api/v1/repos/.+/.+/.+/pulls/\d+/inline-comments",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer test-token",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!([
                    {"id": 101, "body": "**raw**", "in_reply_to_id": 100,
                     "line": null, "original_line": 14, "position": null}
                ])),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "index": "1"
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(
                CallToolRequestParams::new("get_change_request_inline_comments")
                    .with_arguments(args),
            )
            .await?;

        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        let forwarded: serde_json::Value = serde_json::from_str(&text)?;
        assert_eq!(
            forwarded,
            serde_json::json!([{"id":101, "body":"**raw**", "in_reply_to_id":100,
                "line":null, "original_line":14, "position":null}])
        );

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn get_change_request_reviews_calls_gateway() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path_regex(
                r"/api/v1/repos/.+/.+/.+/pulls/\d+/reviews",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer test-token",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!([
                    {
                        "author": "reviewer",
                        "body": "looks good",
                        "created_at": "2026-03-18T10:00:00Z",
                        "id": 1,
                        "kind": "review",
                        "review_state": null
                    }
                ])),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "index": "1"
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(
                CallToolRequestParams::new("get_change_request_reviews").with_arguments(args),
            )
            .await?;

        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        let forwarded: serde_json::Value = serde_json::from_str(&text)?;
        assert_eq!(
            forwarded,
            serde_json::json!([{
                "author": "reviewer", "body": "looks good", "created_at": "2026-03-18T10:00:00Z",
                "id": 1, "kind": "review", "review_state": null
            }])
        );

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn startup_channel_spike_reaches_client() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        let mut config = test_channel_config(&mock_server.uri());
        config.channel_startup_spike = true;

        let (client, payload, receive_signal, server_handle) =
            spawn_shim_and_channel_client(config).await?;

        tokio::time::timeout(Duration::from_secs(5), receive_signal.notified()).await?;

        let (method, params) = payload.lock().await.take().expect("payload set");
        assert_eq!(method, "notifications/claude/channel");
        assert_eq!(
            params
                .as_ref()
                .and_then(|value| value["meta"]["forge"].as_str()),
            Some("test")
        );
        assert_eq!(
            params
                .as_ref()
                .and_then(|value| value["meta"]["delivery_id"].as_str()),
            Some("startup-spike")
        );

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn sse_event_is_forwarded_as_channel_notification()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        let event_body = serde_json::json!({
            "kind": "change_request",
            "content": "change_request synchronize on internal/org/repo#24 at 5e4e9ed3",
            "meta": {
                "forge_alias": "internal",
                "owner": "org",
                "repo": "repo",
                "event_kind": "change_request",
                "action": "synchronize",
                "change_request": 24,
                "head_sha": "5e4e9ed3d19c2d7114eb7da1453913a3ab4f56ca",
                "delivery_id": "delivery-123"
            }
        });
        let sse = format!(
            "event: change_request\nid: internal:delivery-123\ndata: {}\n\n",
            serde_json::to_string(&event_body)?
        );

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/events"))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer test-token",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(sse),
            )
            .mount(&mock_server)
            .await;

        let (client, payload, receive_signal, server_handle) =
            spawn_shim_and_channel_client(test_channel_config(&mock_server.uri())).await?;

        tokio::time::timeout(Duration::from_secs(5), receive_signal.notified()).await?;

        let (method, params) = payload.lock().await.take().expect("payload set");
        assert_eq!(method, "notifications/claude/channel");
        assert_eq!(
            params
                .as_ref()
                .and_then(|value| value["meta"]["forge"].as_str()),
            Some("internal")
        );
        assert_eq!(
            params
                .as_ref()
                .and_then(|value| value["meta"]["change_request"].as_u64()),
            Some(24)
        );
        assert_eq!(
            params
                .as_ref()
                .and_then(|value| value["meta"]["delivery_id"].as_str()),
            Some("delivery-123")
        );

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn list_issues_calls_gateway() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test-forge/org/repo/issues",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!([{"number": 1, "title": "Bug"}])),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "state": "open"
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(CallToolRequestParams::new("list_issues").with_arguments(args))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Bug"));

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn get_issue_calls_gateway() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test-forge/org/repo/issues/42",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"number": 42, "title": "Fix login"})),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "index": 42
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(CallToolRequestParams::new("get_issue").with_arguments(args))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Fix login"));

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn comment_on_issue_calls_gateway() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test-forge/org/repo/issues/42/comments",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(201)
                    .set_body_json(serde_json::json!({"id": 1, "body": "noted"})),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "index": 42,
            "body": "noted"
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(CallToolRequestParams::new("comment_on_issue").with_arguments(args))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("noted"));

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn create_issue_calls_gateway() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test-forge/org/repo/issues",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "number": 42,
                    "title": "Bug report",
                    "body": "Something is broken",
                    "state": "open",
                    "html_url": "https://forge.example/org/repo/issues/42",
                    "labels": [],
                    "assignees": []
                })),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "title": "Bug report",
            "body": "Something is broken"
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(CallToolRequestParams::new("create_issue").with_arguments(args))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Bug report"));

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn sse_event_is_buffered_for_polling() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        let event_body = serde_json::json!({
            "kind": "change_request",
            "content": "change_request opened on internal/org/repo#24 at abc123",
            "meta": {
                "forge_alias": "internal",
                "owner": "org",
                "repo": "repo",
                "event_kind": "change_request",
                "action": "opened",
                "change_request": 24,
                "head_sha": "abc123",
                "delivery_id": "delivery-456"
            }
        });
        let review_request = serde_json::json!({
            "kind": "change_request",
            "content": "change_request review_requested on internal/org/repo#92 at ",
            "meta": {
                "forge_alias": "internal", "owner": "org", "repo": "repo",
                "event_kind": "change_request", "action": "review_requested",
                "change_request": 92, "head_sha": null,
                "requested_reviewer": "agent-reviewer", "sender": "requester",
                "delivery_id": "review-delivery"
            }
        });
        let sse = format!(
            "event: change_request\nid: internal:delivery-456\ndata: {event_body}\n\nevent: change_request\nid: internal:review-delivery\ndata: {review_request}\n\n"
        );

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/events"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(sse),
            )
            .mount(&mock_server)
            .await;

        let (client, _payload, _receive_signal, server_handle) =
            spawn_shim_and_channel_client(test_channel_config(&mock_server.uri())).await?;

        // Wait for the event to be processed
        tokio::time::sleep(Duration::from_millis(500)).await;

        let result = client
            .call_tool(CallToolRequestParams::new("poll_events"))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text content");
        let events: Vec<serde_json::Value> = serde_json::from_str(&text)?;
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["meta"]["delivery_id"], "delivery-456");
        assert_eq!(events[0]["meta"]["forge_alias"], "internal");
        assert_eq!(events[0]["meta"]["change_request"], 24);
        assert_eq!(events[1]["meta"]["action"], "review_requested");
        assert_eq!(events[1]["meta"]["change_request"], 92);
        assert_eq!(events[1]["meta"]["requested_reviewer"], "agent-reviewer");
        assert_eq!(events[1]["meta"]["sender"], "requester");

        // Second poll returns empty
        let result = client
            .call_tool(CallToolRequestParams::new("poll_events"))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text content");
        assert_eq!(text, "[]");

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn poll_events_works_without_channels() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        let event_body = serde_json::json!({
            "kind": "change_request",
            "content": "change_request opened on internal/org/repo#24 at abc123",
            "meta": {
                "forge_alias": "internal",
                "owner": "org",
                "repo": "repo",
                "event_kind": "change_request",
                "action": "opened",
                "change_request": 24,
                "head_sha": "abc123",
                "delivery_id": "delivery-no-channels"
            }
        });
        let sse = format!(
            "event: change_request\nid: internal:delivery-no-channels\ndata: {event_body}\n\n",
        );

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/events"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(sse),
            )
            .mount(&mock_server)
            .await;

        // Use test_config (channels disabled), not test_channel_config.
        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        tokio::time::sleep(Duration::from_millis(500)).await;

        let result = client
            .call_tool(CallToolRequestParams::new("poll_events"))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text content");
        let events: Vec<serde_json::Value> = serde_json::from_str(&text)?;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["meta"]["delivery_id"], "delivery-no-channels");

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn issue_event_is_buffered_for_polling() -> Result<(), Box<dyn std::error::Error>> {
        for (action, marker) in [
            ("opened", false),
            ("reopened", false),
            ("edited", false),
            ("labels_changed", true),
            ("edited", true),
        ] {
            let mock_server = wiremock::MockServer::start().await;
            let event_body = serde_json::json!({
                "kind": "issue",
                "content": "issue opened on internal/org/repo#42",
                "meta": {
                    "forge_alias": "internal",
                    "owner": "org",
                    "repo": "repo",
                    "event_kind": "issue",
                    "action": action,
                    "labels_changed": marker,
                    "change_request": null,
                    "head_sha": null,
                    "issue": 42,
                    "issue_comment": null,
                    "delivery_id": "delivery-issue-1"
                }
            });
            let sse =
                format!("event: issue\nid: internal:delivery-issue-1\ndata: {event_body}\n\n",);

            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path("/api/v1/agent/events"))
                .respond_with(
                    wiremock::ResponseTemplate::new(200)
                        .insert_header("content-type", "text/event-stream")
                        .set_body_string(sse),
                )
                .mount(&mock_server)
                .await;

            let (client, payload, receive_signal, server_handle) =
                spawn_shim_and_channel_client(test_channel_config(&mock_server.uri())).await?;

            tokio::time::timeout(Duration::from_secs(5), receive_signal.notified()).await?;
            let (method, params) = payload.lock().await.take().expect("notification");
            assert_eq!(method, "notifications/claude/channel");
            let params = params.expect("parameters");
            assert_eq!(params["meta"]["action"], action);
            assert_eq!(
                params["meta"]["labels_changed"].as_bool().unwrap_or(false),
                marker
            );

            let result = client
                .call_tool(CallToolRequestParams::new("poll_events"))
                .await?;
            let text = result
                .content
                .first()
                .and_then(|c| c.as_text())
                .map(|t| t.text.clone())
                .expect("text content");
            let events: Vec<serde_json::Value> = serde_json::from_str(&text)?;
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["meta"]["event_kind"], "issue");
            assert_eq!(events[0]["meta"]["issue"], 42);
            assert!(events[0]["meta"]["change_request"].is_null());

            drop(client);
            server_handle.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn labels_changed_issue_event_is_buffered_without_channels()
    -> Result<(), Box<dyn std::error::Error>> {
        for (action, marker) in [
            ("reopened", false),
            ("edited", false),
            ("labels_changed", true),
            ("edited", true),
        ] {
            let mock_server = wiremock::MockServer::start().await;
            let event_body = serde_json::json!({
                "kind": "issue",
                "content": "issue labels_changed on internal/org/repo#42",
                "meta": {
                    "forge_alias": "internal",
                    "owner": "org",
                    "repo": "repo",
                    "event_kind": "issue",
                    "action": action,
                    "labels_changed": marker,
                    "change_request": null,
                    "head_sha": null,
                    "issue": 42,
                    "issue_comment": null,
                    "delivery_id": "delivery-labels-changed",
                    "review_state": null
                }
            });
            let sse = format!(
                "event: issue\nid: internal:delivery-labels-changed\ndata: {event_body}\n\n",
            );

            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path("/api/v1/agent/events"))
                .respond_with(
                    wiremock::ResponseTemplate::new(200)
                        .insert_header("content-type", "text/event-stream")
                        .set_body_string(sse),
                )
                .mount(&mock_server)
                .await;

            let (client, server_handle) =
                spawn_shim_and_client(test_config(&mock_server.uri())).await?;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let events = loop {
                let result = client
                    .call_tool(CallToolRequestParams::new("poll_events"))
                    .await?;
                let text = result
                    .content
                    .first()
                    .and_then(|content| content.as_text())
                    .map(|text| text.text.clone())
                    .expect("text content");
                let events: Vec<serde_json::Value> = serde_json::from_str(&text)?;
                if !events.is_empty() {
                    break events;
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(std::io::Error::other(
                        "timed out waiting for labels_changed event",
                    )
                    .into());
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            };

            assert_eq!(events.len(), 1);
            let meta = &events[0]["meta"];
            assert_eq!(events[0]["kind"], "issue");
            assert_eq!(meta["event_kind"], "issue");
            assert_eq!(meta["action"], action);
            assert_eq!(meta["labels_changed"].as_bool().unwrap_or(false), marker);
            assert_eq!(meta["forge_alias"], "internal");
            assert_eq!(meta["owner"], "org");
            assert_eq!(meta["repo"], "repo");
            assert_eq!(meta["issue"], 42);
            assert_eq!(meta["delivery_id"], "delivery-labels-changed");
            assert!(meta["change_request"].is_null());
            assert!(meta["head_sha"].is_null());
            assert!(meta["issue_comment"].is_null());
            assert!(meta["review_state"].is_null());

            let drained = client
                .call_tool(CallToolRequestParams::new("poll_events"))
                .await?;
            let text = drained
                .content
                .first()
                .and_then(|content| content.as_text())
                .map(|text| text.text.clone())
                .expect("text content");
            assert_eq!(text, "[]");

            drop(client);
            server_handle.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn issue_comment_event_is_buffered_for_polling() -> Result<(), Box<dyn std::error::Error>>
    {
        let mock_server = wiremock::MockServer::start().await;
        let event_body = serde_json::json!({
            "kind": "issue_comment",
            "content": "issue_comment created on internal/org/repo#42",
            "meta": {
                "forge_alias": "internal",
                "owner": "org",
                "repo": "repo",
                "event_kind": "issue_comment",
                "action": "created",
                "change_request": null,
                "head_sha": null,
                "issue": 42,
                "issue_comment": 99,
                "delivery_id": "delivery-comment-1"
            }
        });
        let sse = format!(
            "event: issue_comment\nid: internal:delivery-comment-1\ndata: {event_body}\n\n",
        );

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/events"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(sse),
            )
            .mount(&mock_server)
            .await;

        let (client, _payload, _receive_signal, server_handle) =
            spawn_shim_and_channel_client(test_channel_config(&mock_server.uri())).await?;

        tokio::time::sleep(Duration::from_millis(500)).await;

        let result = client
            .call_tool(CallToolRequestParams::new("poll_events"))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text content");
        let events: Vec<serde_json::Value> = serde_json::from_str(&text)?;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["meta"]["event_kind"], "issue_comment");
        assert_eq!(events[0]["meta"]["issue"], 42);
        assert_eq!(events[0]["meta"]["issue_comment"], 99);
        assert!(events[0]["meta"]["change_request"].is_null());

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[test]
    fn review_lifecycle_old_envelopes_default_and_omit_new_identity() {
        let event: AgentEventEnvelope = serde_json::from_value(serde_json::json!({
            "kind": "pull_request_review", "content": "old review",
            "meta": {
                "action": "submitted", "event_kind": "pull_request_review",
                "change_request": 42, "delivery_id": "old", "forge_alias": "internal",
                "owner": "org", "repo": "repo", "head_sha": "head", "review_state": "approved"
            }
        }))
        .expect("old envelope");
        assert!(event.meta.provider_action.is_none());
        assert!(event.meta.review_id.is_none());
        assert!(event.meta.reviewed_commit_id.is_none());
        let polled = serde_json::to_value(&event).expect("serialize");
        let channel = McpShim::channel_notification_payload(&event);
        for value in [polled, channel] {
            for key in [
                "provider_action",
                "review_id",
                "reviewed_commit_id",
                "branch_push",
                "change_request_changes",
            ] {
                assert!(value["meta"].get(key).is_none());
            }
        }
    }

    #[tokio::test]
    async fn review_lifecycle_sse_metadata_reaches_channels_and_polling()
    -> Result<(), Box<dyn std::error::Error>> {
        for channels in [false, true] {
            for action in ["edited", "dismissed"] {
                let mock_server = wiremock::MockServer::start().await;
                let mut event = serde_json::json!({
                    "kind": "pull_request_review", "content": "review refresh hint",
                    "meta": {
                        "action": action, "provider_action": action,
                        "review_id": 71, "event_kind": "pull_request_review",
                        "change_request": 42, "delivery_id": "review-delivery",
                        "forge_alias": "internal", "owner": "org", "repo": "repo",
                        "head_sha": null, "review_state": null, "issue": null, "issue_comment": null
                    }
                });
                if action == "edited" {
                    event["meta"]["reviewed_commit_id"] = serde_json::json!("older-commit");
                    event["meta"]["head_sha"] = serde_json::json!("older-commit");
                    event["meta"]["review_state"] = serde_json::json!("approved");
                }
                let sse = format!(
                    "event: pull_request_review\nid: internal:review-delivery\ndata: {event}\n\n"
                );
                wiremock::Mock::given(wiremock::matchers::method("GET"))
                    .and(wiremock::matchers::path("/api/v1/agent/events"))
                    .respond_with(
                        wiremock::ResponseTemplate::new(200)
                            .insert_header("content-type", "text/event-stream")
                            .set_body_string(sse),
                    )
                    .up_to_n_times(1)
                    .mount(&mock_server)
                    .await;
                let mut config = test_config(&mock_server.uri());
                config.enable_channels = channels;
                let (client, captured, received, task) =
                    spawn_shim_and_channel_client(config).await?;
                if channels {
                    tokio::time::timeout(Duration::from_secs(5), received.notified()).await?;
                    let (method, params) = captured.lock().await.take().expect("channel");
                    assert_eq!(method, "notifications/claude/channel");
                    let mut expected = event.clone();
                    let meta = expected["meta"].as_object_mut().expect("metadata");
                    meta.remove("forge_alias");
                    meta.insert("forge".into(), serde_json::json!("internal"));
                    expected.as_object_mut().expect("envelope").remove("kind");
                    assert_eq!(params, Some(expected));
                }
                let events = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        let result = client
                            .call_tool(CallToolRequestParams::new("poll_events"))
                            .await?;
                        let text = result
                            .content
                            .first()
                            .and_then(|c| c.as_text())
                            .expect("text");
                        let events: Vec<serde_json::Value> = serde_json::from_str(&text.text)?;
                        if !events.is_empty() {
                            return Ok::<_, Box<dyn std::error::Error>>(events);
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await??;
                assert_eq!(events, vec![event]);
                let result = client
                    .call_tool(CallToolRequestParams::new("poll_events"))
                    .await?;
                assert_eq!(
                    result
                        .content
                        .first()
                        .and_then(|c| c.as_text())
                        .expect("text")
                        .text,
                    "[]"
                );
                drop(client);
                task.await??;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn branch_state_sse_metadata_reaches_channels_and_polling()
    -> Result<(), Box<dyn std::error::Error>> {
        for channels in [false, true] {
            for (kind, action) in [("branch_push", "pushed"), ("change_request", "updated")] {
                let mock_server = wiremock::MockServer::start().await;
                let mut event = serde_json::json!({
                    "kind": kind, "content": "branch/state refresh hint",
                    "meta": {
                        "action": action, "event_kind": kind,
                        "change_request": null, "delivery_id": "review-delivery",
                        "forge_alias": "internal", "owner": "org", "repo": "repo",
                        "head_sha": null, "review_state": null, "issue": null, "issue_comment": null
                    }
                });
                if kind == "branch_push" {
                    event["meta"]["branch_push"] = serde_json::json!({
                        "ref": "refs/heads/release/next", "before_sha": "a".repeat(40),
                        "after_sha": "b".repeat(40), "deleted": false, "provider_event": "push"
                    });
                } else {
                    event["meta"]["change_request"] = serde_json::json!(7);
                    event["meta"]["provider_action"] = serde_json::json!("update");
                    event["meta"]["change_request_changes"] = serde_json::json!({
                        "base": {"previous": "main", "current": "release/next"},
                        "draft": {"previous": true, "current": false}
                    });
                }
                let sse = format!("event: {kind}\nid: internal:review-delivery\ndata: {event}\n\n");
                wiremock::Mock::given(wiremock::matchers::method("GET"))
                    .and(wiremock::matchers::path("/api/v1/agent/events"))
                    .respond_with(
                        wiremock::ResponseTemplate::new(200)
                            .insert_header("content-type", "text/event-stream")
                            .set_body_string(sse),
                    )
                    .up_to_n_times(1)
                    .mount(&mock_server)
                    .await;
                let mut config = test_config(&mock_server.uri());
                config.enable_channels = channels;
                let (client, captured, received, task) =
                    spawn_shim_and_channel_client(config).await?;
                if channels {
                    tokio::time::timeout(Duration::from_secs(5), received.notified()).await?;
                    let (method, params) = captured.lock().await.take().expect("channel");
                    assert_eq!(method, "notifications/claude/channel");
                    let mut expected = event.clone();
                    let meta = expected["meta"].as_object_mut().expect("metadata");
                    meta.remove("forge_alias");
                    meta.insert("forge".into(), serde_json::json!("internal"));
                    expected.as_object_mut().expect("envelope").remove("kind");
                    assert_eq!(params, Some(expected));
                }
                let events = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        let result = client
                            .call_tool(CallToolRequestParams::new("poll_events"))
                            .await?;
                        let text = result
                            .content
                            .first()
                            .and_then(|c| c.as_text())
                            .expect("text");
                        let events: Vec<serde_json::Value> = serde_json::from_str(&text.text)?;
                        if !events.is_empty() {
                            return Ok::<_, Box<dyn std::error::Error>>(events);
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await??;
                assert_eq!(events, vec![event]);
                let result = client
                    .call_tool(CallToolRequestParams::new("poll_events"))
                    .await?;
                assert_eq!(
                    result
                        .content
                        .first()
                        .and_then(|c| c.as_text())
                        .expect("text")
                        .text,
                    "[]"
                );
                drop(client);
                task.await??;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn inline_review_sse_metadata_reaches_channels_and_polling()
    -> Result<(), Box<dyn std::error::Error>> {
        for channels in [false, true] {
            for (kind, action) in [
                ("pull_request_review_comment", "edited"),
                ("pull_request_review_thread", "unresolved"),
            ] {
                let mock_server = wiremock::MockServer::start().await;
                let event = serde_json::json!({
                    "kind": kind, "content": "review refresh hint",
                    "meta": {
                        "action": action, "provider_action": action,
                        "event_kind": kind, "inline_review": {"thread_id": "opaque", "comments": [{"comment_id": 8, "review_id": 99, "commit_id": "older", "line": 12, "side": "LEFT"}, {"comment_id": 9, "review_id": 100}]},
                        "change_request": 42, "delivery_id": "review-delivery",
                        "forge_alias": "internal", "owner": "org", "repo": "repo",
                        "head_sha": null, "review_state": null, "issue": null, "issue_comment": null
                    }
                });
                let sse = format!("event: {kind}\nid: internal:review-delivery\ndata: {event}\n\n");
                wiremock::Mock::given(wiremock::matchers::method("GET"))
                    .and(wiremock::matchers::path("/api/v1/agent/events"))
                    .respond_with(
                        wiremock::ResponseTemplate::new(200)
                            .insert_header("content-type", "text/event-stream")
                            .set_body_string(sse),
                    )
                    .up_to_n_times(1)
                    .mount(&mock_server)
                    .await;
                let mut config = test_config(&mock_server.uri());
                config.enable_channels = channels;
                let (client, captured, received, task) =
                    spawn_shim_and_channel_client(config).await?;
                if channels {
                    tokio::time::timeout(Duration::from_secs(5), received.notified()).await?;
                    let (method, params) = captured.lock().await.take().expect("channel");
                    assert_eq!(method, "notifications/claude/channel");
                    let mut expected = event.clone();
                    let meta = expected["meta"].as_object_mut().expect("metadata");
                    meta.remove("forge_alias");
                    meta.insert("forge".into(), serde_json::json!("internal"));
                    expected.as_object_mut().expect("envelope").remove("kind");
                    assert_eq!(params, Some(expected));
                }
                let events = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        let result = client
                            .call_tool(CallToolRequestParams::new("poll_events"))
                            .await?;
                        let text = result
                            .content
                            .first()
                            .and_then(|c| c.as_text())
                            .expect("text");
                        let events: Vec<serde_json::Value> = serde_json::from_str(&text.text)?;
                        if !events.is_empty() {
                            return Ok::<_, Box<dyn std::error::Error>>(events);
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await??;
                assert_eq!(events, vec![event]);
                let result = client
                    .call_tool(CallToolRequestParams::new("poll_events"))
                    .await?;
                assert_eq!(
                    result
                        .content
                        .first()
                        .and_then(|c| c.as_text())
                        .expect("text")
                        .text,
                    "[]"
                );
                drop(client);
                task.await??;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn pr_labels_sse_metadata_reaches_channels_and_polling()
    -> Result<(), Box<dyn std::error::Error>> {
        for channels in [false, true] {
            for action in ["labels_changed", "synchronize", "opened"] {
                let mock_server = wiremock::MockServer::start().await;
                let mut event = serde_json::json!({
                    "kind": "change_request", "content": "PR label refresh hint",
                    "meta": {
                        "action": action, "event_kind": "change_request",
                        "change_request": 42, "delivery_id": "label-delivery",
                        "forge_alias": "internal", "owner": "org", "repo": "repo",
                        "head_sha": null, "review_state": null, "issue": null, "issue_comment": null
                    }
                });
                if action != "opened" {
                    event["meta"]["labels_changed"] = serde_json::json!(true);
                }
                let sse = format!(
                    "event: change_request\nid: internal:label-delivery\ndata: {event}\n\n"
                );
                wiremock::Mock::given(wiremock::matchers::method("GET"))
                    .and(wiremock::matchers::path("/api/v1/agent/events"))
                    .respond_with(
                        wiremock::ResponseTemplate::new(200)
                            .insert_header("content-type", "text/event-stream")
                            .set_body_string(sse),
                    )
                    .up_to_n_times(1)
                    .mount(&mock_server)
                    .await;
                let mut config = test_config(&mock_server.uri());
                config.enable_channels = channels;
                let (client, captured, received, task) =
                    spawn_shim_and_channel_client(config).await?;
                if channels {
                    tokio::time::timeout(Duration::from_secs(5), received.notified()).await?;
                    let (method, params) = captured.lock().await.take().expect("channel");
                    assert_eq!(method, "notifications/claude/channel");
                    let mut expected = event.clone();
                    let meta = expected["meta"].as_object_mut().expect("metadata");
                    meta.remove("forge_alias");
                    meta.insert("forge".into(), serde_json::json!("internal"));
                    expected.as_object_mut().expect("envelope").remove("kind");
                    assert_eq!(params, Some(expected));
                }
                let events = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        let result = client
                            .call_tool(CallToolRequestParams::new("poll_events"))
                            .await?;
                        let text = result
                            .content
                            .first()
                            .and_then(|c| c.as_text())
                            .expect("text");
                        let events: Vec<serde_json::Value> = serde_json::from_str(&text.text)?;
                        if !events.is_empty() {
                            return Ok::<_, Box<dyn std::error::Error>>(events);
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await??;
                assert_eq!(events, vec![event]);
                let result = client
                    .call_tool(CallToolRequestParams::new("poll_events"))
                    .await?;
                assert_eq!(
                    result
                        .content
                        .first()
                        .and_then(|c| c.as_text())
                        .expect("text")
                        .text,
                    "[]"
                );
                drop(client);
                task.await??;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn ci_sse_metadata_reaches_channels_and_polling() -> Result<(), Box<dyn std::error::Error>>
    {
        for channels in [false, true] {
            for source in [
                "commit_status",
                "check_run",
                "check_suite",
                "pipeline",
                "job",
            ] {
                let mock_server = wiremock::MockServer::start().await;
                let event = serde_json::json!({
                    "kind": "ci", "content": "ci changed",
                    "meta": {
                        "action": "changed", "provider_action": "completed",
                        "event_kind": "ci", "change_request": null, "delivery_id": "ci-delivery",
                        "forge_alias": "internal", "owner": "org", "repo": "repo",
                        "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "review_state": null, "issue": null, "issue_comment": null,
                        "ci": {"source": source, "provider_event": "native", "id": 71,
                            "parent_id": 9, "status": "completed", "conclusion": "neutral",
                            "provider_event_id": "event", "provider_delivery_id": "delivery",
                            "delivery_id_source": "webhook-id", "name": "unit", "context": "test",
                            "started_at": "2026-09-07T00:00:00Z", "completed_at": "2026-09-07T00:01:00Z",
                            "updated_at": "2026-09-07T00:01:00Z"}
                    }
                });
                let sse = format!("event: ci\nid: internal:ci-delivery\ndata: {event}\n\n");
                wiremock::Mock::given(wiremock::matchers::method("GET"))
                    .and(wiremock::matchers::path("/api/v1/agent/events"))
                    .respond_with(
                        wiremock::ResponseTemplate::new(200)
                            .insert_header("content-type", "text/event-stream")
                            .set_body_string(sse),
                    )
                    .up_to_n_times(1)
                    .mount(&mock_server)
                    .await;
                let mut config = test_config(&mock_server.uri());
                config.enable_channels = channels;
                let (client, captured, received, task) =
                    spawn_shim_and_channel_client(config).await?;
                if channels {
                    tokio::time::timeout(Duration::from_secs(5), received.notified()).await?;
                    let (method, params) = captured.lock().await.take().expect("channel");
                    assert_eq!(method, "notifications/claude/channel");
                    let mut expected = event.clone();
                    let meta = expected["meta"].as_object_mut().expect("metadata");
                    meta.remove("forge_alias");
                    meta.insert("forge".into(), serde_json::json!("internal"));
                    expected.as_object_mut().expect("envelope").remove("kind");
                    assert_eq!(params, Some(expected));
                }
                let events = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        let result = client
                            .call_tool(CallToolRequestParams::new("poll_events"))
                            .await?;
                        let text = result
                            .content
                            .first()
                            .and_then(|c| c.as_text())
                            .expect("text");
                        let events: Vec<serde_json::Value> = serde_json::from_str(&text.text)?;
                        if !events.is_empty() {
                            return Ok::<_, Box<dyn std::error::Error>>(events);
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await??;
                assert_eq!(events, vec![event]);
                let result = client
                    .call_tool(CallToolRequestParams::new("poll_events"))
                    .await?;
                assert_eq!(
                    result
                        .content
                        .first()
                        .and_then(|c| c.as_text())
                        .expect("text")
                        .text,
                    "[]"
                );
                drop(client);
                task.await??;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn pull_request_review_event_is_buffered_for_polling()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        let event_body = serde_json::json!({
            "kind": "pull_request_review",
            "content": "pull_request_review submitted (approved) on internal/org/repo#7 at abc123",
            "meta": {
                "forge_alias": "internal",
                "owner": "org",
                "repo": "repo",
                "event_kind": "pull_request_review",
                "action": "submitted",
                "change_request": 7,
                "head_sha": "abc123",
                "issue": null,
                "issue_comment": null,
                "delivery_id": "delivery-review-1",
                "review_state": "approved"
            }
        });
        let sse = format!(
            "event: pull_request_review\nid: internal:delivery-review-1\ndata: {event_body}\n\n",
        );

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/events"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(sse),
            )
            .mount(&mock_server)
            .await;

        let (client, _payload, _receive_signal, server_handle) =
            spawn_shim_and_channel_client(test_channel_config(&mock_server.uri())).await?;

        tokio::time::sleep(Duration::from_millis(500)).await;

        let result = client
            .call_tool(CallToolRequestParams::new("poll_events"))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text content");
        let events: Vec<serde_json::Value> = serde_json::from_str(&text)?;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["meta"]["event_kind"], "pull_request_review");
        assert_eq!(events[0]["meta"]["change_request"], 7);
        assert_eq!(events[0]["meta"]["review_state"], "approved");
        assert!(events[0]["meta"]["issue"].is_null());

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn update_issue_calls_gateway() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PATCH"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/test-forge/org/repo/issues/7",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "number": 7,
                    "title": "Updated title",
                    "body": "Updated body",
                    "state": "open",
                    "html_url": "https://forge.example/org/repo/issues/7",
                    "labels": [],
                    "assignees": []
                })),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "index": 7,
            "title": "Updated title",
            "body": "Updated body"
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(CallToolRequestParams::new("update_issue").with_arguments(args))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Updated title"));

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn get_change_request_diff_writes_file() -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        let patch_text = "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1,2 @@\n # Hello\n+World\n";
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path_regex(
                r"/api/v1/repos/.+/.+/.+/pulls/\d+/diff",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer test-token",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "index": 1,
                    "patch": patch_text,
                })),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "index": 1
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(CallToolRequestParams::new("get_change_request_diff").with_arguments(args))
            .await?;

        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        let parsed: serde_json::Value = serde_json::from_str(&text)?;
        assert_eq!(parsed["index"], 1);
        assert_eq!(parsed["size_bytes"], patch_text.len());

        let diff_file = parsed["diff_file"].as_str().expect("diff_file path");
        let contents: String = tokio::fs::read_to_string(diff_file).await?;
        assert_eq!(contents, patch_text);

        // Clean up temp file
        let _ = tokio::fs::remove_file(diff_file).await;

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn get_change_request_diff_handles_large_patch() -> Result<(), Box<dyn std::error::Error>>
    {
        let mock_server = wiremock::MockServer::start().await;
        // Build a patch larger than 52KB to reproduce the truncation scenario.
        let mut large_patch = String::from(
            "diff --git a/big.txt b/big.txt\n--- a/big.txt\n+++ b/big.txt\n@@ -1 +1,6001 @@\n",
        );
        for i in 0..6000 {
            let _ = writeln!(large_patch, "+line {i:04} padding to make each line longer");
        }
        let expected_len = large_patch.len();
        assert!(expected_len > 52_000, "patch should exceed 52KB");

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path_regex(
                r"/api/v1/repos/.+/.+/.+/pulls/\d+/diff",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "index": 42,
                    "patch": &large_patch,
                })),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let args = serde_json::json!({
            "forge": "test-forge",
            "owner": "org",
            "repo": "repo",
            "index": 42
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(CallToolRequestParams::new("get_change_request_diff").with_arguments(args))
            .await?;

        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        let parsed: serde_json::Value = serde_json::from_str(&text)?;
        assert_eq!(parsed["index"], 42);
        assert_eq!(parsed["size_bytes"], expected_len);

        // The file must contain the complete diff, not a truncated version.
        let diff_file = parsed["diff_file"].as_str().expect("diff_file path");
        let contents: String = tokio::fs::read_to_string(diff_file).await?;
        assert_eq!(
            contents.len(),
            expected_len,
            "diff file must not be truncated"
        );
        assert_eq!(contents, large_patch);

        let _ = tokio::fs::remove_file(diff_file).await;

        drop(client);
        server_handle.await??;
        Ok(())
    }
    #[tokio::test]
    async fn multi_gateway_routes_to_correct_gateway() -> Result<(), Box<dyn std::error::Error>> {
        let mock_gw_a = wiremock::MockServer::start().await;
        let mock_gw_b = wiremock::MockServer::start().await;

        // Gateway A advertises forge "alpha"
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "forges": [{"alias": "alpha", "type": "forgejo"}]
                })),
            )
            .mount(&mock_gw_a)
            .await;

        // Gateway B advertises forge "beta"
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "forges": [{"alias": "beta", "type": "gitlab"}]
                })),
            )
            .mount(&mock_gw_b)
            .await;

        // Issue endpoint only on gateway A (forge alpha)
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/alpha/org/repo/issues/1",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer token-a",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"number": 1, "title": "Alpha issue"})),
            )
            .mount(&mock_gw_a)
            .await;

        // Issue endpoint only on gateway B (forge beta)
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/beta/org/repo/issues/2",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer token-b",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"number": 2, "title": "Beta issue"})),
            )
            .mount(&mock_gw_b)
            .await;

        let config = test_multi_gateway_config(&[
            ("gw-a", &mock_gw_a.uri(), "token-a"),
            ("gw-b", &mock_gw_b.uri(), "token-b"),
        ]);
        let (client, server_handle) = spawn_shim_and_client(config).await?;

        // Request to forge "alpha" should hit gateway A
        let args_alpha = serde_json::json!({
            "forge": "alpha", "owner": "org", "repo": "repo", "index": 1
        })
        .as_object()
        .expect("json args as object")
        .clone();
        let result = client
            .call_tool(CallToolRequestParams::new("get_issue").with_arguments(args_alpha))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Alpha issue"));

        // Request to forge "beta" should hit gateway B
        let args_beta = serde_json::json!({
            "forge": "beta", "owner": "org", "repo": "repo", "index": 2
        })
        .as_object()
        .expect("json args as object")
        .clone();
        let result = client
            .call_tool(CallToolRequestParams::new("get_issue").with_arguments(args_beta))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Beta issue"));

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn multi_gateway_discussion_comments_routes_to_correct_gateway()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_gw_a = wiremock::MockServer::start().await;
        let mock_gw_b = wiremock::MockServer::start().await;

        // Gateway A advertises forge "alpha"
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "forges": [{"alias": "alpha", "type": "forgejo"}]
                })),
            )
            .mount(&mock_gw_a)
            .await;

        // Gateway B advertises forge "beta"
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "forges": [{"alias": "beta", "type": "gitlab"}]
                })),
            )
            .mount(&mock_gw_b)
            .await;

        // Issue endpoint only on gateway A (forge alpha)
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/alpha/org/repo/pulls/1/discussion-comments",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer token-a",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"number": 1, "title": "Alpha issue"})),
            )
            .mount(&mock_gw_a)
            .await;

        // Issue endpoint only on gateway B (forge beta)
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/beta/org/repo/pulls/2/discussion-comments",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer token-b",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"number": 2, "title": "Beta issue"})),
            )
            .mount(&mock_gw_b)
            .await;

        let config = test_multi_gateway_config(&[
            ("gw-a", &mock_gw_a.uri(), "token-a"),
            ("gw-b", &mock_gw_b.uri(), "token-b"),
        ]);
        let (client, server_handle) = spawn_shim_and_client(config).await?;

        // Request to forge "alpha" should hit gateway A
        let args_alpha = serde_json::json!({
            "forge": "alpha", "owner": "org", "repo": "repo", "index": 1
        })
        .as_object()
        .expect("json args as object")
        .clone();
        let result = client
            .call_tool(
                CallToolRequestParams::new("get_change_request_discussion_comments")
                    .with_arguments(args_alpha),
            )
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Alpha issue"));

        // Request to forge "beta" should hit gateway B
        let args_beta = serde_json::json!({
            "forge": "beta", "owner": "org", "repo": "repo", "index": 2
        })
        .as_object()
        .expect("json args as object")
        .clone();
        let result = client
            .call_tool(
                CallToolRequestParams::new("get_change_request_discussion_comments")
                    .with_arguments(args_beta),
            )
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Beta issue"));

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn multi_gateway_reviews_routes_to_correct_gateway()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_gw_a = wiremock::MockServer::start().await;
        let mock_gw_b = wiremock::MockServer::start().await;

        // Gateway A advertises forge "alpha"
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "forges": [{"alias": "alpha", "type": "forgejo"}]
                })),
            )
            .mount(&mock_gw_a)
            .await;

        // Gateway B advertises forge "beta"
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "forges": [{"alias": "beta", "type": "gitlab"}]
                })),
            )
            .mount(&mock_gw_b)
            .await;

        // Issue endpoint only on gateway A (forge alpha)
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/alpha/org/repo/pulls/1/reviews",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer token-a",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"number": 1, "title": "Alpha issue"})),
            )
            .mount(&mock_gw_a)
            .await;

        // Issue endpoint only on gateway B (forge beta)
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/beta/org/repo/pulls/2/reviews",
            ))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer token-b",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"number": 2, "title": "Beta issue"})),
            )
            .mount(&mock_gw_b)
            .await;

        let config = test_multi_gateway_config(&[
            ("gw-a", &mock_gw_a.uri(), "token-a"),
            ("gw-b", &mock_gw_b.uri(), "token-b"),
        ]);
        let (client, server_handle) = spawn_shim_and_client(config).await?;

        // Request to forge "alpha" should hit gateway A
        let args_alpha = serde_json::json!({
            "forge": "alpha", "owner": "org", "repo": "repo", "index": 1
        })
        .as_object()
        .expect("json args as object")
        .clone();
        let result = client
            .call_tool(
                CallToolRequestParams::new("get_change_request_reviews").with_arguments(args_alpha),
            )
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Alpha issue"));

        // Request to forge "beta" should hit gateway B
        let args_beta = serde_json::json!({
            "forge": "beta", "owner": "org", "repo": "repo", "index": 2
        })
        .as_object()
        .expect("json args as object")
        .clone();
        let result = client
            .call_tool(
                CallToolRequestParams::new("get_change_request_reviews").with_arguments(args_beta),
            )
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Beta issue"));

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn multi_gateway_ambiguous_alias_returns_error() -> Result<(), Box<dyn std::error::Error>>
    {
        let mock_gw_a = wiremock::MockServer::start().await;
        let mock_gw_b = wiremock::MockServer::start().await;

        // Both gateways advertise forge "shared"
        for mock in [&mock_gw_a, &mock_gw_b] {
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path("/api/v1/agent/info"))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({
                        "agent_id": "test",
                        "forges": [{"alias": "shared", "type": "forgejo"}]
                    }),
                ))
                .mount(mock)
                .await;
        }

        let config = test_multi_gateway_config(&[
            ("gw-a", &mock_gw_a.uri(), "token-a"),
            ("gw-b", &mock_gw_b.uri(), "token-b"),
        ]);
        let (client, server_handle) = spawn_shim_and_client(config).await?;

        let args = serde_json::json!({
            "forge": "shared", "owner": "org", "repo": "repo", "index": 1
        })
        .as_object()
        .expect("json args as object")
        .clone();

        // MCP tool errors propagate as Err from call_tool
        let result = client
            .call_tool(CallToolRequestParams::new("get_issue").with_arguments(args))
            .await;
        let err = result.expect_err("expected error for ambiguous alias");
        let err_msg = format!("{err}");
        assert!(
            err_msg.contains("ambiguous"),
            "error should mention ambiguity: {err_msg}"
        );

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn multi_gateway_unknown_forge_returns_error() -> Result<(), Box<dyn std::error::Error>> {
        let mock_gw = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "forges": [{"alias": "known", "type": "forgejo"}]
                })),
            )
            .mount(&mock_gw)
            .await;

        // Need a second gateway to trigger multi-gw discovery path
        let mock_gw_b = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "forges": [{"alias": "other", "type": "gitlab"}]
                })),
            )
            .mount(&mock_gw_b)
            .await;

        let config = test_multi_gateway_config(&[
            ("gw-a", &mock_gw.uri(), "token-a"),
            ("gw-b", &mock_gw_b.uri(), "token-b"),
        ]);
        let (client, server_handle) = spawn_shim_and_client(config).await?;

        let args = serde_json::json!({
            "forge": "nonexistent", "owner": "org", "repo": "repo", "index": 1
        })
        .as_object()
        .expect("json args as object")
        .clone();

        // MCP tool errors propagate as Err from call_tool
        let result = client
            .call_tool(CallToolRequestParams::new("get_issue").with_arguments(args))
            .await;
        let err = result.expect_err("expected error for unknown forge");
        let err_msg = format!("{err}");
        assert!(
            err_msg.contains("unknown forge alias"),
            "error should mention unknown alias: {err_msg}"
        );

        drop(client);
        server_handle.await??;
        Ok(())
    }

    /// A gateway that was unreachable during initial discovery becomes
    /// reachable later.  The shim should re-discover and route to it.
    #[tokio::test]
    async fn multi_gateway_rediscovers_when_gateway_recovers()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_gw_a = wiremock::MockServer::start().await;
        let mock_gw_b = wiremock::MockServer::start().await;

        // Gateway A advertises forge "alpha" and always responds.
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "forges": [{"alias": "alpha", "type": "forgejo"}]
                })),
            )
            .mount(&mock_gw_a)
            .await;

        // Gateway B initially returns 503 (unreachable) for discovery, then
        // responds normally.  We use `up_to(1)` for the 503 so the first
        // discovery hits a failure, then mount a 200 for the retry.
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(wiremock::ResponseTemplate::new(503))
            .up_to_n_times(1)
            .expect(1)
            .mount(&mock_gw_b)
            .await;

        // Issue endpoint on gateway A (forge alpha)
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/alpha/org/repo/issues/1",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"number": 1, "title": "Alpha issue"})),
            )
            .mount(&mock_gw_a)
            .await;

        // Issue endpoint on gateway B (forge beta) — will be reachable later.
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/beta/org/repo/issues/2",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"number": 2, "title": "Beta issue"})),
            )
            .mount(&mock_gw_b)
            .await;

        let config = test_multi_gateway_config(&[
            ("gw-a", &mock_gw_a.uri(), "token-a"),
            ("gw-b", &mock_gw_b.uri(), "token-b"),
        ]);
        let (client, server_handle) = spawn_shim_and_client(config).await?;

        // First call to forge "alpha" triggers discovery — gateway B is
        // unreachable (503), but alpha works because it's on gateway A.
        let args_alpha = serde_json::json!({
            "forge": "alpha", "owner": "org", "repo": "repo", "index": 1
        })
        .as_object()
        .expect("json args as object")
        .clone();
        let result = client
            .call_tool(CallToolRequestParams::new("get_issue").with_arguments(args_alpha))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Alpha issue"));

        // Now gateway B "recovers" — mount the 200 response for discovery.
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "forges": [{"alias": "beta", "type": "gitlab"}]
                })),
            )
            .mount(&mock_gw_b)
            .await;

        // Request to forge "beta" — should trigger re-discovery since gateway B
        // was unreachable before.
        let args_beta = serde_json::json!({
            "forge": "beta", "owner": "org", "repo": "repo", "index": 2
        })
        .as_object()
        .expect("json args as object")
        .clone();
        let result = client
            .call_tool(CallToolRequestParams::new("get_issue").with_arguments(args_beta))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Beta issue"));

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn multi_gateway_forge_info_aggregates() -> Result<(), Box<dyn std::error::Error>> {
        let mock_gw_a = wiremock::MockServer::start().await;
        let mock_gw_b = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test-a",
                    "branch_prefix": "agent/test/",
                    "forges": [{"alias": "alpha", "type": "forgejo"}]
                })),
            )
            .mount(&mock_gw_a)
            .await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test-b",
                    "branch_prefix": "agent/test/",
                    "forges": [{"alias": "beta", "type": "gitlab"}]
                })),
            )
            .mount(&mock_gw_b)
            .await;

        let config = test_multi_gateway_config(&[
            ("gw-a", &mock_gw_a.uri(), "token-a"),
            ("gw-b", &mock_gw_b.uri(), "token-b"),
        ]);
        let (client, server_handle) = spawn_shim_and_client(config).await?;

        let result = client
            .call_tool(CallToolRequestParams::new("forge_info"))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        let parsed: serde_json::Value = serde_json::from_str(&text)?;

        // Should have merged forges list with per-forge auth metadata
        let forges = parsed["forges"].as_array().expect("forges array");
        assert_eq!(forges.len(), 2);
        let aliases: Vec<&str> = forges.iter().filter_map(|f| f["alias"].as_str()).collect();
        assert!(aliases.contains(&"alpha"));
        assert!(aliases.contains(&"beta"));

        // Each forge entry should carry git_token, gateway_name, gateway_url
        for forge in forges {
            assert!(
                forge["git_token"].is_string(),
                "each forge should have git_token"
            );
            assert!(
                forge["gateway_name"].is_string(),
                "each forge should have gateway_name"
            );
            assert!(
                forge["gateway_url"].is_string(),
                "each forge should have gateway_url"
            );
        }

        // Tokens must not cross between gateways
        let forge_by_alias: std::collections::HashMap<_, _> = forges
            .iter()
            .filter_map(|f| f["alias"].as_str())
            .zip(forges.iter())
            .collect();
        if let Some(alpha_forge) = forge_by_alias.get(&"alpha") {
            assert_eq!(
                alpha_forge["git_token"], "token-a",
                "alpha should use token-a",
            );
            assert_eq!(alpha_forge["gateway_name"], "gw-a");
        }
        if let Some(beta_forge) = forge_by_alias.get(&"beta") {
            assert_eq!(
                beta_forge["git_token"], "token-b",
                "beta should use token-b",
            );
            assert_eq!(beta_forge["gateway_name"], "gw-b");
        }

        // Should have gateways array
        let gateways = parsed["gateways"].as_array().expect("gateways array");
        assert_eq!(gateways.len(), 2);
        assert_eq!(gateways[0]["name"], "gw-a");
        assert_eq!(gateways[1]["name"], "gw-b");

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn single_gateway_forge_info_preserves_flat_shape()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "branch_prefix": "agent/test/",
                    "forges": [{"alias": "internal", "type": "forgejo"}]
                })),
            )
            .mount(&mock_server)
            .await;

        let (client, server_handle) =
            spawn_shim_and_client(test_config(&mock_server.uri())).await?;

        let result = client
            .call_tool(CallToolRequestParams::new("forge_info"))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        let parsed: serde_json::Value = serde_json::from_str(&text)?;

        // Single gateway should preserve flat shape with gateway_url
        assert!(parsed["gateway_url"].is_string(), "should have gateway_url");
        assert!(
            parsed["git_url_template"].is_string(),
            "should have git_url_template"
        );
        assert!(parsed["git_auth"].is_object(), "should have git_auth");
        assert_eq!(
            parsed["git_auth"]["password_source"],
            "git_token from the root response (single gateway) or from the matching forges[] entry (multi-gateway)"
        );
        // Should expose the git token for per-command credential injection
        assert_eq!(parsed["git_token"], "test-token", "should expose git_token");
        // Should NOT have gateways array in single-gateway mode
        assert!(
            parsed["gateways"].is_null(),
            "should not have gateways array"
        );

        drop(client);
        server_handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn multi_gateway_skips_unreachable_during_discovery()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_gw_healthy = wiremock::MockServer::start().await;

        // Healthy gateway advertises forge "healthy"
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "forges": [{"alias": "healthy", "type": "forgejo"}]
                })),
            )
            .mount(&mock_gw_healthy)
            .await;

        // Issue endpoint on healthy gateway
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/healthy/org/repo/issues/1",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"number": 1, "title": "Healthy issue"})),
            )
            .mount(&mock_gw_healthy)
            .await;

        // Second gateway is unreachable (port that nothing listens on)
        let config = test_multi_gateway_config(&[
            ("gw-healthy", &mock_gw_healthy.uri(), "token-h"),
            ("gw-down", "http://127.0.0.1:1", "token-d"),
        ]);
        let (client, server_handle) = spawn_shim_and_client(config).await?;

        // Request to the healthy forge should succeed despite the other gateway being down
        let args = serde_json::json!({
            "forge": "healthy", "owner": "org", "repo": "repo", "index": 1
        })
        .as_object()
        .expect("json args as object")
        .clone();

        let result = client
            .call_tool(CallToolRequestParams::new("get_issue").with_arguments(args))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        assert!(text.contains("Healthy issue"));

        drop(client);
        server_handle.await??;
        Ok(())
    }

    /// A gateway with a malformed URL must be skipped during discovery,
    /// not abort routing to healthy gateways.
    #[tokio::test]
    async fn multi_gateway_skips_malformed_url_during_discovery()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_gw_healthy = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "forges": [{"alias": "healthy", "type": "forgejo"}]
                })),
            )
            .mount(&mock_gw_healthy)
            .await;

        // "://bad" is not a valid URL — build_url will fail for this gateway.
        let config = test_multi_gateway_config(&[
            ("gw-healthy", &mock_gw_healthy.uri(), "token-h"),
            ("gw-bad", "://bad", "token-b"),
        ]);
        let shim = McpShim::new(config);

        // Discovery should succeed, routing "healthy" to gw-healthy.
        let gw = shim.resolve_gateway("healthy").await?;
        assert_eq!(gw.name, "gw-healthy");

        Ok(())
    }

    #[tokio::test]
    async fn multi_gateway_forge_info_includes_unreachable_gateway()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_gw_healthy = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "branch_prefix": "agent/test/",
                    "forges": [{"alias": "healthy", "type": "forgejo"}]
                })),
            )
            .mount(&mock_gw_healthy)
            .await;

        let config = test_multi_gateway_config(&[
            ("gw-healthy", &mock_gw_healthy.uri(), "token-h"),
            ("gw-down", "http://127.0.0.1:1", "token-d"),
        ]);
        let (client, server_handle) = spawn_shim_and_client(config).await?;

        let result = client
            .call_tool(CallToolRequestParams::new("forge_info"))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        let parsed: serde_json::Value = serde_json::from_str(&text)?;

        // Merged forges should only contain the healthy gateway's forge
        let forges = parsed["forges"].as_array().expect("forges array");
        assert_eq!(forges.len(), 1);
        assert_eq!(forges[0]["alias"], "healthy");
        // Exposed forge must carry valid auth metadata
        assert_eq!(forges[0]["git_token"], "token-h");
        assert_eq!(forges[0]["gateway_name"], "gw-healthy");
        assert!(forges[0]["gateway_url"].is_string());

        // Gateways array should contain both entries
        let gateways = parsed["gateways"].as_array().expect("gateways array");
        assert_eq!(gateways.len(), 2);

        // Healthy gateway should have forges, no error
        assert_eq!(gateways[0]["name"], "gw-healthy");
        assert!(
            gateways[0]["error"].is_null(),
            "healthy gw should have no error"
        );

        // Down gateway should have an error field
        assert_eq!(gateways[1]["name"], "gw-down");
        assert!(
            gateways[1]["error"].is_string(),
            "down gw should have error"
        );

        drop(client);
        server_handle.await??;
        Ok(())
    }

    /// A gateway with a malformed URL must be skipped during `forge_info`,
    /// not abort the entire response.
    #[tokio::test]
    async fn multi_gateway_forge_info_skips_malformed_url() -> Result<(), Box<dyn std::error::Error>>
    {
        let mock_gw_healthy = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test",
                    "branch_prefix": "agent/test/",
                    "forges": [{"alias": "healthy", "type": "forgejo"}]
                })),
            )
            .mount(&mock_gw_healthy)
            .await;

        // "://bad" is not a valid URL — build_url will fail for this gateway.
        let config = test_multi_gateway_config(&[
            ("gw-healthy", &mock_gw_healthy.uri(), "token-h"),
            ("gw-bad", "://bad", "token-b"),
        ]);
        let (client, server_handle) = spawn_shim_and_client(config).await?;

        let result = client
            .call_tool(CallToolRequestParams::new("forge_info"))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        let parsed: serde_json::Value = serde_json::from_str(&text)?;

        // Merged forges should only contain the healthy gateway's forge
        let forges = parsed["forges"].as_array().expect("forges array");
        assert_eq!(forges.len(), 1);
        assert_eq!(forges[0]["alias"], "healthy");
        // Exposed forge must carry valid auth metadata
        assert_eq!(forges[0]["git_token"], "token-h");
        assert_eq!(forges[0]["gateway_name"], "gw-healthy");
        assert!(forges[0]["gateway_url"].is_string());

        // Gateways array should contain both entries
        let gateways = parsed["gateways"].as_array().expect("gateways array");
        assert_eq!(gateways.len(), 2);

        // Healthy gateway should have forges, no error
        assert_eq!(gateways[0]["name"], "gw-healthy");
        assert!(
            gateways[0]["error"].is_null(),
            "healthy gw should have no error"
        );

        // Malformed gateway should have an error field
        assert_eq!(gateways[1]["name"], "gw-bad");
        assert!(
            gateways[1]["error"].is_string(),
            "malformed gw should have error"
        );

        drop(client);
        server_handle.await??;
        Ok(())
    }

    /// When two gateways advertise the same forge alias, `forge_info` must
    /// include an `ambiguous_aliases` field so the caller can see the problem
    /// before tool routing fails.
    #[tokio::test]
    async fn multi_gateway_forge_info_surfaces_ambiguous_aliases()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock_gw_a = wiremock::MockServer::start().await;
        let mock_gw_b = wiremock::MockServer::start().await;

        // Both gateways advertise forge "shared"
        for mock in [&mock_gw_a, &mock_gw_b] {
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path("/api/v1/agent/info"))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({
                        "agent_id": "test",
                        "branch_prefix": "agent/test/",
                        "forges": [{"alias": "shared", "type": "forgejo"}]
                    }),
                ))
                .mount(mock)
                .await;
        }

        let config = test_multi_gateway_config(&[
            ("gw-a", &mock_gw_a.uri(), "token-a"),
            ("gw-b", &mock_gw_b.uri(), "token-b"),
        ]);
        let (client, server_handle) = spawn_shim_and_client(config).await?;

        let result = client
            .call_tool(CallToolRequestParams::new("forge_info"))
            .await?;
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text result");
        let parsed: serde_json::Value = serde_json::from_str(&text)?;

        let ambiguous = parsed["ambiguous_aliases"]
            .as_array()
            .expect("ambiguous_aliases array");
        assert_eq!(ambiguous.len(), 1);
        let msg = ambiguous[0].as_str().expect("ambiguous alias as string");
        assert!(
            msg.contains("shared"),
            "ambiguity message should mention the alias: {msg}"
        );
        assert!(
            msg.contains("gw-a") && msg.contains("gw-b"),
            "ambiguity message should mention both gateways: {msg}"
        );

        drop(client);
        server_handle.await??;
        Ok(())
    }

    /// When a forge alias moves between gateways, `resolve_gateway` must
    /// pick up the change immediately (no stale cached routing).
    #[tokio::test]
    async fn multi_gateway_picks_up_topology_change() -> Result<(), Box<dyn std::error::Error>> {
        let mock_gw_a = wiremock::MockServer::start().await;
        let mock_gw_b = wiremock::MockServer::start().await;

        // Initial topology: gw-a has "alpha", gw-b has "beta".
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test-a",
                    "forges": [{"alias": "alpha", "type": "forgejo"}]
                })),
            )
            .up_to_n_times(1)
            .mount(&mock_gw_a)
            .await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test-b",
                    "forges": [{"alias": "beta", "type": "gitlab"}]
                })),
            )
            .up_to_n_times(1)
            .mount(&mock_gw_b)
            .await;

        let config = test_multi_gateway_config(&[
            ("gw-a", &mock_gw_a.uri(), "token-a"),
            ("gw-b", &mock_gw_b.uri(), "token-b"),
        ]);
        let shim = McpShim::new(config);

        // First resolve discovers "alpha" on gw-a.
        let gw = shim.resolve_gateway("alpha").await?;
        assert_eq!(gw.name, "gw-a");

        // Change topology: gw-a no longer has "alpha", gw-b now has "alpha".
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test-a",
                    "forges": []
                })),
            )
            .mount(&mock_gw_a)
            .await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/agent/info"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "agent_id": "test-b",
                    "forges": [{"alias": "alpha", "type": "forgejo"}, {"alias": "beta", "type": "gitlab"}]
                })),
            )
            .mount(&mock_gw_b)
            .await;

        // Next resolve should immediately discover "alpha" moved to gw-b.
        let gw = shim.resolve_gateway("alpha").await?;
        assert_eq!(gw.name, "gw-b");

        Ok(())
    }

    #[tokio::test]
    async fn step_log_tool_preserves_pages_queries_and_rejects_invalid_inputs()
    -> Result<(), Box<dyn std::error::Error>> {
        use wiremock::{
            Mock, ResponseTemplate,
            matchers::{path, query_param},
        };
        let mock = wiremock::MockServer::start().await;
        let expected = serde_json::json!({"status":"available","snapshot_complete":false,
            "next_cursor":"a+/= ?","fragments":[{"text":"  終\n"}]});
        Mock::given(path("/api/v1/repos/adlevio/tokarix/forge-mcp/ci/woodpecker/29/pipelines/42/workflows/6001/steps/7001/logs"))
            .and(query_param("cursor", "a+/= ?")).and(query_param("page_bytes", "31"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&expected)).expect(1).mount(&mock).await;
        let shim = McpShim::new(test_config(&mock.uri()));
        let request = serde_json::json!({"forge":"adlevio","owner":"tokarix","repo":"forge-mcp","provider":"woodpecker",
            "provider_repository_id":29,"pipeline_number":42,"workflow_id":6001,"step_id":7001,"cursor":"a+/= ?","page_bytes":31});
        let response = shim
            .get_repository_ci_step_logs(Parameters(serde_json::from_value(request.clone())?))
            .await?;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&response)?,
            expected
        );
        for (field, value) in [
            ("provider", serde_json::json!("other")),
            ("provider_repository_id", serde_json::json!(0)),
            ("pipeline_number", serde_json::json!(0)),
            (
                "workflow_id",
                serde_json::json!(9_223_372_036_854_775_808_u64),
            ),
            ("step_id", serde_json::json!(0)),
            ("page_bytes", serde_json::json!(0)),
            ("page_bytes", serde_json::json!(65537)),
            ("cursor", serde_json::json!("")),
            ("cursor", serde_json::json!("x".repeat(4097))),
            ("start", serde_json::json!("beginning")),
        ] {
            let mut invalid = request.clone();
            invalid[field] = value;
            assert!(
                shim.get_repository_ci_step_logs(Parameters(serde_json::from_value(invalid)?))
                    .await
                    .is_err()
            );
        }
        assert_eq!(mock.received_requests().await.expect("requests").len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn historical_tool_passes_selected_identity_and_rejects_invalid_inputs()
    -> Result<(), Box<dyn std::error::Error>> {
        for state in ["success", "running", "failure"] {
            let mock = wiremock::MockServer::start().await;
            let expected = serde_json::json!({
                "evidence_kind":"historical",
                "selector":{"provider":"woodpecker","provider_repository_id":29,"pipeline_number":248},
                "outcome":{"type":"selected","commit":"old-commit","reference":"refs/heads/old",
                    "evidence":{"type":"resolved","provider":"woodpecker","pipeline_url":"https://ci.invalid/repos/29/pipeline/248","failed_steps":[],
                        "woodpecker":{"status":state,"steps_complete":true,"steps":[
                            {"workflow_id":6001,"id":7001,"name":"verify","state":"success","timestamps":{}},
                            {"workflow_id":6001,"id":7002,"name":"verify","state":"running","timestamps":{}},
                            {"workflow_id":6001,"id":7003,"name":"verify","state":"failure","timestamps":{}}
                        ]}}}
            });
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path(
                    "/api/v1/repos/adlevio/tokarix/forge-mcp/ci/woodpecker/29/pipelines/248",
                ))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(&expected))
                .expect(1)
                .mount(&mock)
                .await;
            let shim = McpShim::new(test_config(&mock.uri()));
            let mut request = serde_json::json!({"forge":"adlevio","owner":"tokarix","repo":"forge-mcp",
            "provider":"woodpecker","provider_repository_id":29,"pipeline_number":248});
            let result = shim
                .get_repository_ci_details(Parameters(serde_json::from_value(request.clone())?))
                .await?;
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&result)?,
                expected
            );
            for (field, value) in [
                ("provider", serde_json::json!("other")),
                ("pipeline_number", serde_json::json!(0)),
                ("provider_repository_id", serde_json::json!(u64::MAX)),
            ] {
                let original = request[field].clone();
                request[field] = value;
                assert!(
                    shim.get_repository_ci_details(Parameters(serde_json::from_value(
                        request.clone()
                    )?))
                    .await
                    .is_err()
                );
                request[field] = original;
            }
        }
        let schema = schema_for_type::<GetRepositoryCiDetailsTool>();
        assert!(schema["properties"].get("pipeline_number").is_some());
        Ok(())
    }

    #[tokio::test]
    async fn get_change_request_ci_details_tool() -> Result<(), Box<dyn std::error::Error>> {
        let mock = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/adlevio/tokarix/forge-mcp/pulls/147/ci-details",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "head_sha": "abc123",
                    "state": "failure",
                    "details": [
                        {
                            "context": "build",
                            "description": "failed",
                            "state": "failure",
                            "target_url": "https://ci.example/1",
                            "resolution": {
                                "type": "resolved",
                                "provider": "github_actions",
                                "pipeline_url": "https://github.example/actions/runs/1",
                                "failed_steps": [{
                                    "name": "build / test",
                                    "state": "failure",
                                    "log_excerpt": {"lines": ["error log"]}
                                }]
                            }
                        }
                    ]
                })),
            )
            .mount(&mock)
            .await;

        let config = test_config(&mock.uri());
        let shim = McpShim::new(config);

        let request = serde_json::json!({
            "forge": "adlevio",
            "owner": "tokarix",
            "repo": "forge-mcp",
            "index": 147
        });

        let result = shim
            .get_change_request_ci_details(Parameters(serde_json::from_value(request)?))
            .await?;

        let json: serde_json::Value = serde_json::from_str(&result)?;
        assert_eq!(json["head_sha"], "abc123");
        assert_eq!(json["state"], "failure");
        assert_eq!(json["details"][0]["context"], "build");
        assert_eq!(
            json["details"][0]["resolution"]["provider"],
            "github_actions"
        );
        assert_eq!(
            json["details"][0]["resolution"]["failed_steps"][0]["log_excerpt"]["lines"][0],
            "error log"
        );

        Ok(())
    }

    #[tokio::test]
    async fn ci_details_preserves_woodpecker_partial_evidence()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock = wiremock::MockServer::start().await;
        let evidence = serde_json::json!({
            "head_sha": "abc123", "state": "failure",
            "details": [{
                "context": "ci/woodpecker/pr/checks", "description": "Pipeline failed",
                "state": "failure", "target_url": "https://ci.example/repos/29/pipeline/42/1",
                "resolution": {
                    "type": "resolved", "provider": "woodpecker",
                    "pipeline_url": "https://ci.example/repos/29/pipeline/42",
                    "woodpecker": {
                        "repository_id": 29, "id": 5001, "number": 42,
                        "status": "failure", "errors": [], "timestamps": {"started": 0},
                        "workflows": [{"id": 6001, "state": "failure",
                            "error": "step failed", "runner_id": 17, "timestamps": {}}],
                        "runners": [{"id": 17, "platform": "linux/amd64", "version": "3.11.0"}],
                        "diagnostics": [{"component": "termination", "code": "not_exposed",
                            "message": "Historical termination evidence is not exposed",
                            "pipeline_id": 5001}]
                    },
                    "failed_steps": [{
                        "name": "verify", "state": "failure", "log_excerpt": null,
                        "woodpecker": {"workflow_id": 6001, "id": 7001,
                            "uuid": "fixture-step-uuid", "exit_code": 255, "timestamps": {},
                            "diagnostics": [{"component": "step_logs", "code": "authorization_denied",
                                "message": "Log lookup denied", "http_status": 403,
                                "pipeline_id": 5001, "workflow_id": 6001, "step_id": 7001}]}
                    }]
                }
            }]
        });
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/adlevio/tokarix/forge-mcp/pulls/267/ci-details",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(&evidence))
            .expect(1)
            .mount(&mock)
            .await;
        let shim = McpShim::new(test_config(&mock.uri()));
        let result = shim
            .get_change_request_ci_details(Parameters(serde_json::from_value(
                serde_json::json!({"forge": "adlevio", "owner": "tokarix",
                "repo": "forge-mcp", "index": 267}),
            )?))
            .await?;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&result)?,
            evidence
        );
        Ok(())
    }

    #[tokio::test]
    async fn get_change_request_tool_passes_mergeability() -> Result<(), Box<dyn std::error::Error>>
    {
        let mock = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/adlevio/tokarix/forge-mcp/pulls/1",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "index": 1,
                    "title": "Fix",
                    "state": "Open",
                    "base_branch": "main",
                    "head_branch": "agent/fix",
                    "body": "Fix bug",
                    "url": "https://example.com/pulls/1",
                    "source_branch_identity": {"branch":"original/λ", "repository":{"id":42,"owner":"fork","name":"source"}},
                    "mergeability": "conflicting",
                    "has_conflicts": true,
                    "draft": true,
                    "head_sha": "abc123",
                    "merge_base_sha": "def456",
                    "labels": ["bugfix"]
                })),
            )
            .mount(&mock)
            .await;

        let config = test_config(&mock.uri());
        let shim = McpShim::new(config);

        let request = serde_json::json!({
            "forge": "adlevio",
            "owner": "tokarix",
            "repo": "forge-mcp",
            "index": 1
        });

        let result = shim
            .get_change_request(Parameters(serde_json::from_value(request)?))
            .await?;

        let json: serde_json::Value = serde_json::from_str(&result)?;
        assert_eq!(json["index"], 1);
        assert_eq!(json["source_branch_identity"]["branch"], "original/λ");
        assert_eq!(
            json["source_branch_identity"]["repository"]["owner"],
            "fork"
        );
        assert_eq!(json["mergeability"], "conflicting");
        assert_eq!(json["has_conflicts"], true);
        assert_eq!(json["draft"], true);
        assert_eq!(json["labels"], serde_json::json!(["bugfix"]));

        Ok(())
    }

    #[tokio::test]
    async fn list_change_requests_tool_passes_mergeability()
    -> Result<(), Box<dyn std::error::Error>> {
        let mock = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/api/v1/repos/adlevio/tokarix/forge-mcp/pulls",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!([
                    {
                        "index": 1,
                        "title": "Fix",
                        "state": "Open",
                        "base_branch": "main",
                        "head_branch": "agent/fix",
                        "body": "Fix bug",
                        "url": "https://example.com/pulls/1",
                        "source_branch_identity": null,
                        "mergeability": "mergeable",
                        "has_conflicts": false,
                        "draft": false,
                        "labels": ["frontend"]
                    },
                    {
                        "index": 2,
                        "title": "Feature",
                        "state": "Open",
                        "base_branch": "main",
                        "head_branch": "agent/feature",
                        "body": "Add feature",
                        "url": "https://example.com/pulls/2",
                        "mergeability": "conflicting",
                        "has_conflicts": true,
                        "draft": null,
                        "labels": ["backend", "priority"]
                    }
                ])),
            )
            .mount(&mock)
            .await;

        let config = test_config(&mock.uri());
        let shim = McpShim::new(config);

        let request = serde_json::json!({
            "forge": "adlevio",
            "owner": "tokarix",
            "repo": "forge-mcp"
        });

        let result = shim
            .list_change_requests(Parameters(serde_json::from_value(request)?))
            .await?;

        let json: serde_json::Value = serde_json::from_str(&result)?;
        assert!(json[0]["source_branch_identity"].is_null());
        assert!(json[1].get("source_branch_identity").is_none());
        assert_eq!(json[0]["mergeability"], "mergeable");
        assert_eq!(json[0]["has_conflicts"], false);
        assert_eq!(json[0]["draft"], false);
        assert!(json[1].get("draft").expect("valid test fixture").is_null());
        assert_eq!(json[0]["labels"], serde_json::json!(["frontend"]));
        assert_eq!(json[1]["mergeability"], "conflicting");
        assert_eq!(json[1]["has_conflicts"], true);
        assert_eq!(
            json[1]["labels"],
            serde_json::json!(["backend", "priority"])
        );

        Ok(())
    }
}
