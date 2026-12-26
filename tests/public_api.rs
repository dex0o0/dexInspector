use dex_inspector::{
    diagnose, explain_route, inspect,
    model::{Finding, Report, RouteLookup},
};
use std::net::IpAddr;

#[test]
fn exposes_read_only_inspection_and_diagnostics_api() {
    let _: fn(Option<&str>) -> Result<Report, String> = inspect;
    let _: fn(IpAddr) -> Result<RouteLookup, String> = explain_route;
    let _: fn(&Report) -> Vec<Finding> = diagnose;
}
