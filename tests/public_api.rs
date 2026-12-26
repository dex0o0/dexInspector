use dex_inspector::{
    api::{
        CancellationToken, CollectorId, InspectionError, InspectionEvent, InspectionRequest,
        InspectionResult, RequestValidationError, RouteQuery, RouteQueryResult,
        RouteQueryValidationError, Snapshot,
    },
    compare_snapshots, diagnose, diagnose_snapshot, diagnose_snapshot_detailed, explain_route,
    explain_route_query, inspect,
    model::{Finding, Report, RouteLookup},
    DetailedFinding, DetailedFindingValidationError, FindingCategory, FindingConfidence,
    FindingEvidenceRef, Inspector, SnapshotComparison, SnapshotComparisonError,
    SnapshotComparisonOmissionReason, SnapshotScope,
};
use std::net::IpAddr;

#[test]
fn exposes_read_only_inspection_and_diagnostics_api() {
    let _: fn(Option<&str>) -> Result<Report, String> = inspect;
    let _: fn(IpAddr) -> Result<RouteLookup, String> = explain_route;
    let _: fn(&Report) -> Vec<Finding> = diagnose;
}

#[test]
fn exposes_interactive_core_contracts() {
    let request = InspectionRequest::default();
    let _: Result<(), RequestValidationError> = request.validate();
    let _: Vec<CollectorId> = request.selected_collectors();

    let token = CancellationToken::new();
    token.cancel();
    assert!(token.is_cancelled());

    let _: Option<InspectionEvent> = None;
}

#[test]
fn exposes_interactive_inspection_engine() {
    let _: fn() -> Result<Inspector, InspectionError> = Inspector::linux;
    let _: fn(&Inspector, InspectionRequest) -> Result<InspectionResult, InspectionError> =
        Inspector::run;
}

#[test]
fn exposes_core_c_route_query_and_offline_snapshot_apis() {
    let _: fn(RouteQuery) -> Result<RouteQueryResult, String> = explain_route_query;
    let _: fn(&Snapshot) -> Result<Vec<Finding>, dex_inspector::api::SnapshotValidationError> =
        diagnose_snapshot;
    let _: fn(&Snapshot, &Snapshot) -> Result<SnapshotComparison, SnapshotComparisonError> =
        compare_snapshots;

    let query = RouteQuery::new("8.8.8.8".parse().unwrap());
    let _: Result<(), RouteQueryValidationError> = query.validate();
}

#[test]
fn exposes_detailed_snapshot_diagnostics_api() {
    let _: fn(
        &Snapshot,
    ) -> Result<Vec<DetailedFinding>, dex_inspector::api::SnapshotValidationError> =
        diagnose_snapshot_detailed;

    let _: Option<FindingConfidence> = None;
    let _: Option<FindingEvidenceRef> = None;
    let _: Option<DetailedFindingValidationError> = None;
    let _: Option<FindingCategory> = Some(FindingCategory::Dns);

    let scope = SnapshotScope::default();
    assert!(scope.is_unfiltered());

    let _: Option<SnapshotComparisonOmissionReason> =
        Some(SnapshotComparisonOmissionReason::RequestScopeUnknown);
}
