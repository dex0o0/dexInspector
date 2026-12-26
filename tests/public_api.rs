use dex_inspector::{
    diagnose, explain_route, inspect,
    api::{
        CancellationToken, CollectorId, InspectionEvent, InspectionRequest, RequestValidationError,
    },
    model::{Finding, Report, RouteLookup},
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
