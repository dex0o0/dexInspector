use dex_inspector::{
    explain_route,
    inspect,
    model::{Report, RouteLookup},
};
use std::net::IpAddr;

#[test]
fn exposes_read_only_inspection_api() {
    let _: fn(Option<&str>) -> Result<Report, String> = inspect;
    let _: fn(IpAddr) -> Result<RouteLookup, String> = explain_route;
}
