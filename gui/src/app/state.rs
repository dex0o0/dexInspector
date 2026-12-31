use super::*;

pub(super) struct ReportViews {
    pub(super) overview: GtkBox,
    pub(super) interfaces: GtkBox,
    pub(super) routes: GtkBox,
    pub(super) policy_rules: GtkBox,
    pub(super) services: GtkBox,
    pub(super) diagnostics: GtkBox,
}

pub(super) struct UiState {
    pub(super) status: Label,
    pub(super) snapshot: Option<Snapshot>,
    pub(super) views: ReportViews,
    pub(super) route_entry: Entry,
    pub(super) route_result: Label,
}
