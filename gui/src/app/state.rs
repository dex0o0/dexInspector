use super::*;

pub(super) struct ReportViews {
    pub(super) overview: GtkBox,
    pub(super) interfaces: GtkBox,
    pub(super) routes: GtkBox,
    pub(super) policy_rules: GtkBox,
    pub(super) services: GtkBox,
    pub(super) comparison: GtkBox,
    pub(super) diagnostics_filters: GtkBox,
    pub(super) diagnostics_findings: GtkBox,
    pub(super) diagnostics_detail: GtkBox,
    pub(super) diagnostics_collection: GtkBox,
}

pub(super) struct UiState {
    pub(super) status: Label,
    pub(super) snapshot: Option<Snapshot>,
    /// The snapshot immediately preceding the currently displayed snapshot.
    pub(super) previous_snapshot: Option<Snapshot>,
    pub(super) selected_collectors: BTreeSet<CollectorId>,
    pub(super) collector_menu: MenuButton,
    pub(super) active_cancellation: Option<CancellationToken>,
    pub(super) progress: ProgressBar,
    pub(super) progress_label: Label,
    pub(super) cancel_button: Button,
    pub(super) views: ReportViews,
    pub(super) route_entry: Entry,
    pub(super) route_result: Label,
}
