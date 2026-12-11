//! HTTP control plane for forge-mcp.
// The utoipa OpenApi derive macro generates code that triggers this lint.
#![allow(clippy::needless_for_each)]

pub mod api;
pub mod auth;
pub mod auto_merge;
pub mod config;
pub mod events;
pub mod git_proxy;
pub mod handlers;
pub mod http_client;
pub mod registry;

pub mod diagnostics;

use axum::{Router, routing::delete, routing::get, routing::post};
use handlers::AppState;
use utoipa::OpenApi;
use utoipa_scalar::{Scalar, Servable};

#[derive(OpenApi)]
#[openapi(
    paths(
        handlers::add_issue_dependency,
        handlers::add_issue_label,
        handlers::agent_events,
        handlers::close_pull,
        handlers::get_branch,
        handlers::comment_on_issue,
        handlers::comment_on_pull,
        handlers::create_issue,
        handlers::get_contents,
        handlers::get_issue,
        handlers::get_issue_comments,
        handlers::get_issue_dependencies,
        handlers::get_pull,
        handlers::list_branches,
        handlers::get_pull_checks,
        handlers::get_pull_ci_details,
        handlers::get_repository_ci_details,
        handlers::get_repository_ci_job_logs,
        handlers::get_repository_ci_step_logs,
        handlers::get_repository_ci_step_log_download,
        handlers::get_pull_comments,
        handlers::get_pull_reviews,
        handlers::get_pull_inline_comments,
        handlers::get_pull_discussion_comments,
        handlers::get_pull_diff,
        handlers::list_issues,
        handlers::list_pulls,
        handlers::list_repositories,
        handlers::post_patches,
        handlers::post_pulls,
        handlers::post_rebase,
        handlers::remove_issue_dependency,
        handlers::remove_issue_label,
        handlers::schedule_auto_merge,
        handlers::cancel_auto_merge,
        handlers::submit_pull_review,
        handlers::update_issue,
        handlers::update_pull,
    ),
    components(schemas(
        api::AddIssueDependencyBody,
        api::AddIssueLabelBody,
        api::RepositoryCiDetailsResult,
        api::CiStepLogSelectorResult,
        api::CiStepLogIdentityResult,
        api::CiLogPositionResult,
        api::CiLogRecordMetadataResult,
        api::CiLogFragmentResult,
        api::CiStepLogStatusResult,
        api::CiStepLogDiagnosticResult,
        api::CiJobLogSelectorResult,
        api::CiJobLogIdentityResult,
        api::CiJobLogStatusResult,
        api::RepositoryCiJobLogsResult,
        api::GitHubActionsCheckResult,
        api::RepositoryCiStepLogsResult,
        api::CiStepLogSourceResult,
        api::CiStepLogRepresentationResult,
        api::CiStepLogDownloadSourceResult,
        api::CiStepLogDownloadRepresentationResult,
        api::CiLogOutputCompletenessResult,
        api::CiStepLogDownloadStatusResult,
        api::CiStepLogDownloadFragmentResult,
        api::CiStepLogDownloadDiagnosticResult,
        api::RepositoryCiStepLogDownloadResult,


        api::HistoricalEvidenceKindResult,
        api::HistoricalCiSelectorResult,
        api::HistoricalCiOutcomeResult,
        api::ChangeRequestCiDetailsResult,
        api::CiCheckDetailResult,
        api::CiResolutionResult,
        api::CiProviderResult,
        api::CiFailureStepResult,
        api::CiDiagnosticComponentResult,
        api::CiDiagnosticCodeResult,
        api::CiDiagnosticResult,
        api::CiTimestampsResult,
        api::WoodpeckerStepEvidenceResult,
        api::WoodpeckerWorkflowEvidenceResult,
        api::WoodpeckerStepSelectorResult,
        api::WoodpeckerRunnerEvidenceResult,
        api::WoodpeckerPipelineEvidenceResult,

        api::BranchDetailsResult,
        api::BranchItem,
        api::CiLogExcerptResult,
        api::CommentBody,
        api::CommentOnIssueBody,
        api::CommitPatchBody,
        api::CommitPatchResult,
        api::ContentsResult,
        api::CreateIssueBody,
        api::ListBranchesResponse,
        api::ErrorBody,
        domain::ChangeRequest,
        domain::SourceBranchIdentity,
        domain::SourceRepositoryIdentity,
        domain::ChangeRequestState,
        domain::DependsOnReadContract,
        domain::Issue,
        domain::IssueDependencies,
        domain::Mergeability,
        api::OpenPullBody,
        api::RebaseBranchBody,
        api::RebaseBranchResult,
        api::RebaseCommitMapping,
        api::RebaseOperationBody,
        api::ScheduleAutoMergeBody,
        api::SubmitReviewBody,
        api::UpdateChangeRequestBody,
        api::UpdateIssueBody,
    )),
    modifiers(&SecurityAddon),
)]
struct ApiDoc;

struct SecurityAddon;

impl utoipa::Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            utoipa::openapi::security::SecurityScheme::Http(
                utoipa::openapi::security::HttpBuilder::new()
                    .scheme(utoipa::openapi::security::HttpAuthScheme::Bearer)
                    .build(),
            ),
        );
    }
}

fn add_docs_routes(router: Router<AppState>) -> Router<AppState> {
    router.merge(Scalar::with_url("/api/v1/docs", ApiDoc::openapi()))
}

/// Builds the axum router with all API routes.
/// When `enable_docs` is true, serves Scalar UI at `/api/v1/docs`.
pub fn build_router(state: AppState, enable_docs: bool) -> Router {
    build_router_with_diagnostics(
        state,
        enable_docs,
        diagnostics::FileReadDiagnosticPolicy::default(),
    )
}

/// Builds the router with a validated administrator disclosure policy.
#[allow(clippy::too_many_lines)]
pub fn build_router_with_diagnostics(
    state: AppState,
    enable_docs: bool,
    policy: diagnostics::FileReadDiagnosticPolicy,
) -> Router {
    let mut router = Router::new()
        .route("/api/v1/agent/info", get(handlers::agent_info))
        .route("/api/v1/agent/events", get(handlers::agent_events))
        .route(
            "/api/v1/forges/{forge}/webhook",
            post(handlers::post_webhook),
        )
        .route("/api/v1/repos/{forge}", get(handlers::list_repositories))
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/contents/{*path}",
            get(handlers::get_contents),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/patches",
            post(handlers::post_patches),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/issues",
            get(handlers::list_issues).post(handlers::create_issue),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/issues/{index}",
            get(handlers::get_issue).patch(handlers::update_issue),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/issues/{index}/comments",
            get(handlers::get_issue_comments).post(handlers::comment_on_issue),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/issues/{index}/dependencies",
            get(handlers::get_issue_dependencies).post(handlers::add_issue_dependency),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/issues/{index}/dependencies/{dependency}",
            delete(handlers::remove_issue_dependency),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/issues/{index}/labels",
            post(handlers::add_issue_label),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/issues/{index}/labels/{label}",
            delete(handlers::remove_issue_label),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/pulls",
            get(handlers::list_pulls).post(handlers::post_pulls),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/rebase",
            post(handlers::post_rebase),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/pulls/{index}",
            delete(handlers::close_pull)
                .get(handlers::get_pull)
                .patch(handlers::update_pull),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/pulls/{index}/automerge",
            post(handlers::schedule_auto_merge).delete(handlers::cancel_auto_merge),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/pulls/{index}/checks",
            get(handlers::get_pull_checks),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/pulls/{index}/ci-details",
            get(handlers::get_pull_ci_details),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/ci/github-actions/runs/{run_id}/attempts/{run_attempt}/jobs/{job_id}/logs",
            get(handlers::get_repository_ci_job_logs),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/ci/woodpecker/{provider_repository_id}/pipelines/{pipeline_number}",
            get(handlers::get_repository_ci_details),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/ci/woodpecker/{provider_repository_id}/pipelines/{pipeline_number}/workflows/{workflow_id}/steps/{step_id}/logs",
            get(handlers::get_repository_ci_step_logs),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/ci/woodpecker/{provider_repository_id}/pipelines/{pipeline_number}/workflows/{workflow_id}/steps/{step_id}/logs/download",
            get(handlers::get_repository_ci_step_log_download),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/pulls/{index}/comments",
            get(handlers::get_pull_comments).post(handlers::comment_on_pull),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/pulls/{index}/discussion-comments",
            get(handlers::get_pull_discussion_comments),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/pulls/{index}/diff",
            get(handlers::get_pull_diff),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/pulls/{index}/inline-comments",
            get(handlers::get_pull_inline_comments),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/pulls/{index}/reviews",
            get(handlers::get_pull_reviews).post(handlers::submit_pull_review),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/branches",
            get(handlers::list_branches),
        )
        .route(
            "/api/v1/repos/{forge}/{owner}/{repo}/branches/by-name",
            get(handlers::get_branch),
        )
        .route(
            "/git/{forge}/{owner}/{repo}/git-receive-pack",
            post(git_proxy::receive_pack_rejected),
        )
        .route(
            "/git/{forge}/{owner}/{repo}/git-upload-pack",
            post(git_proxy::upload_pack),
        )
        .route(
            "/git/{forge}/{owner}/{repo}/info/refs",
            get(git_proxy::info_refs),
        );

    if enable_docs {
        router = add_docs_routes(router);
    }

    router
        .layer(axum::Extension(std::sync::Arc::new(policy)))
        .layer(axum::middleware::from_fn(diagnostics::request_context))
        .with_state(state)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod draft_schema_tests {
    use super::*;

    #[test]
    fn open_pull_schema_keeps_the_fork_repository_selector_optional() {
        let document = serde_json::to_value(ApiDoc::openapi()).expect("schema");
        let schema = &document["components"]["schemas"]["OpenPullBody"];
        assert_eq!(
            schema["required"],
            serde_json::json!(["base_branch", "body", "head_branch", "title"])
        );
        assert_eq!(
            schema["properties"]["head_repo"]["type"],
            serde_json::json!(["string", "null"])
        );
        assert!(
            schema["properties"]["head_repo"]["description"]
                .as_str()
                .expect("selector is documented")
                .contains("destination short name")
        );
    }

    #[test]
    fn source_identity_schema_is_optional_nullable_and_registered() {
        let document = serde_json::to_value(ApiDoc::openapi()).expect("schema");
        let schemas = &document["components"]["schemas"];
        let schema = &schemas["ChangeRequest"];
        assert!(
            !schema["required"]
                .as_array()
                .expect("required")
                .iter()
                .any(|v| v == "source_branch_identity")
        );
        let property = &schema["properties"]["source_branch_identity"];
        let serialized = property.to_string();
        assert!(serialized.contains("null"));
        assert!(serialized.contains("SourceBranchIdentity"));
        assert!(schemas["SourceBranchIdentity"].is_object());
        assert!(schemas["SourceRepositoryIdentity"].is_object());
    }

    #[test]
    fn change_request_draft_schema_is_optional_nullable_boolean() {
        let document = serde_json::to_value(ApiDoc::openapi()).expect("valid test fixture");
        let schema = &document["components"]["schemas"]["ChangeRequest"];
        assert_eq!(
            schema["properties"]["draft"]["type"],
            serde_json::json!(["boolean", "null"])
        );
        assert!(
            !schema["required"]
                .as_array()
                .expect("valid test fixture")
                .iter()
                .any(|field| field == "draft")
        );
    }
}
