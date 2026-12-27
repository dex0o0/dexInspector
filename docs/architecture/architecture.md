# DexInspector Architecture

## Goals

DexInspector is a standalone Linux network-inspection tool. It explains the machine's current network state before any future feature considers changing that state.

The current implementation consists of a reusable Rust inspection engine, a lightweight CLI, and a separate GTK4 desktop package. The engine runs seven independent collectors through an internal Linux platform adapter; the CLI and GUI consume the same library models and do not invoke the CLI as a subprocess. Core A–C are implemented on `master`. PR #17 delivered Core C operations, and PR #18 fixed collector progress-event ordering; PR #18's combined Core/GUI CI run `51948319443` passed.

## Target core architecture

The target design for the complete interactive application is specified in [core-design.md](core-design.md). The implemented engine provides typed requests/results/errors, independent collectors, a Linux platform adapter, cancellation, ordered lifecycle/progress/issue events, partial snapshots, selector-aware route queries, conservative offline snapshot comparison, and validated snapshot-based offline diagnosis. Core D now adds detailed findings for DNS, IPv4/IPv6 route absence, and collection quality, with explicit confidence and validated field-to-evidence references. Request scope governs both route-absence diagnostics and scope-sensitive snapshot comparison; individual collection-issue provenance is retained. The fixture matrix is in place. Live validation now includes the maintainer's Arch Linux host, an Ubuntu 24.04.5 LTS systemd VM, and an Alpine 3.22 no-systemd container smoke test. Manager-specific resolver hosts and a real non-systemd/OpenRC host remain open.

The target core stays independent of GTK and terminal rendering. A frontend submits typed requests and consumes typed events and results. It must not own discovery logic or parse CLI output. The existing GTK application is a functional prototype; substantial UI/UX work is deliberately deferred until the core implementation gates in the design document are met.

The existing `inspect`, `explain_route`, and `diagnose` functions remain compatibility entry points while the richer API is introduced additively. The first implementation stays in the current root library package; a workspace split is not justified until another platform adapter or independent package consumer exists.

## Components

- **Library API:** exposes structured report models, compatibility functions (`inspect`, `explain_route`, and `diagnose`), plus `Inspector`, typed requests, snapshots, outcomes, events, and cancellation.
- **CLI binary:** parses inspection, diagnostics, and route-explanation commands and selects text or JSON output by calling the library.
- **GTK4 frontend:** presents the report in a native desktop window, supports manual refresh, and requests destination-only route lookups through the shared API.
- **Inspection engine:** validates requests, runs selected collectors in deterministic order, emits ordered lifecycle/progress/issue events, enforces collector deadlines, and assembles full or partial snapshots.
- **Collectors:** independently gather interfaces, addresses, routes, policy rules, DNS configuration, resolver ownership, and service state. Each collector returns its own status and issues.
- **Linux platform adapter:** provides fakeable filesystem operations and a closed set of typed `iproute2`/`systemd` commands. Child commands are executed without a shell, with bounded output, deadlines, and cancellation.
- **Service detection:** reports known network-manager, routing-helper, and DNS-resolver unit states when systemd is present.
- **DNS ownership:** records resolv.conf link metadata and emits an evidence-backed owner hint with an explicit confidence level.
- **Diagnostics engine:** evaluates an already collected `Report` or validated `Snapshot` offline. The compatibility `Finding` model remains unchanged. The additive `diagnose_snapshot_detailed(&Snapshot)` emits `DNS001`, `ROUTE001-IPV4`, `ROUTE001-IPV6`, and `INSPECT001` with category, severity, confidence, field paths, observed values, and snapshot evidence references. Each finding is bound to its source RunId; `DetailedFinding::validate_against` checks run identity and every evidence reference. Route-absence rules require a known unfiltered request scope and family-complete collection.
- **Model:** defines the report, route-lookup, collection-diagnostic, and analysis-finding structures shared by consumers. The additive `api` module defines typed inspection requests, collector selection/outcomes, collection issues, evidence provenance, snapshot envelopes, progress events, cancellation tokens, and typed errors.
- **Renderer:** prints a human-readable summary in the CLI. JSON serialization uses the same model structures.

The platform adapter maps a closed `PlatformCommand` enum to fixed executable/argument combinations. It does not use a shell and does not accept arbitrary commands from callers. Route destinations are typed as `IpAddr` before a lookup request is formed. The adapter reads stdout and stderr concurrently, caps captured output, polls child completion, and kills the child on timeout or cancellation. Filesystem and command operations are behind the internal `Platform` trait so collector tests can use fixtures without reading or changing the host.

## Source layout and tests

The root Rust crate is organized by responsibility rather than keeping unrelated implementation and test code in large flat files:

- `src/api/` contains the stable public contracts, grouped into request, collection, snapshot, event, cancellation, and error modules.
- `src/collectors/` contains one module per collector plus shared support and parser helpers.
- `src/analysis/` contains snapshot comparison and legacy/detailed diagnostics.
- `src/engine/` contains inspection orchestration.
- `src/platform/` separates the platform contract, Linux filesystem integration, and bounded process execution.
- `src/cli/` groups argument parsing and terminal rendering. The CLI remains private to the binary.
- `gui/src/app/` separates GTK application state, actions, widgets, and report views.

Unit-test bodies are kept under `tests/unit/` and included by their owning source modules with explicit `#[path]` declarations. CLI tests are grouped under `tests/unit/cli/` (`parser.rs` and `render.rs`), while GTK tests are grouped under `tests/unit/gui/` (`app.rs`). Other module-level unit tests remain directly under `tests/unit/`. This keeps tests close to the module's visibility boundary while removing test bodies from production files. The existing top-level integration tests, such as `tests/public_api.rs`, `tests/platform_live.rs`, and `tests/netns.rs`, remain independent integration-test targets.

## Package boundaries

The repository intentionally keeps the desktop frontend outside the root package:

- The root package `dex-inspector` builds the `dex_inspector` library and the `dex-inspector` CLI.
- `gui/Cargo.toml` defines the optional `dex-inspector-gtk` package and depends on the root package by path.
- GTK4 dependencies are not part of the root package's dependency graph. CLI/library builds do not require GTK development libraries.

Build the CLI with `cargo build --release` and the desktop application with `cargo run --manifest-path gui/Cargo.toml`.

## Public library API

The package is named `dex-inspector`; its Rust library crate is `dex_inspector`.

- `inspect(Option<&str>) -> Result<Report, String>` collects the current system snapshot. An optional interface name filters the interface list and associated routes.
- `explain_route(IpAddr) -> Result<RouteLookup, String>` asks the kernel for a destination-only route lookup.
- `explain_route_query(RouteQuery) -> Result<RouteQueryResult, String>` performs a typed lookup with optional source address, UID, firewall mark, input interface, and output interface selectors.
- `compare_snapshots(&Snapshot, &Snapshot)` compares complete collector data offline and reports omitted coverage for incomplete sources. Interface, address, and route comparisons also require matching, known request scope; unknown legacy scope or a scope mismatch is surfaced as a structured `SnapshotComparisonOmissionReason`.
- `diagnose_snapshot(&Snapshot)` validates and analyzes an imported or live snapshot without refreshing the host.
- `diagnose(&Report) -> Vec<Finding>` evaluates the supplied snapshot only; it does not refresh the host or make changes.
- `Inspector::linux() -> Result<Inspector, InspectionError>` creates the Linux engine. `run` executes a request; `run_with_observer` emits typed lifecycle and issue events and accepts a cancellation token.
- `InspectionRequest` supports full or selected collectors, interface filtering, command/collector deadlines, output bounds, and optional-source selection.
- `Snapshot` wraps the existing `Report` with versioned metadata, per-collector outcomes, structured issues, evidence provenance, and optional request scope. A missing scope on legacy JSON means unknown; a known unfiltered scope is required for host-wide route-absence findings. Snapshot comparison also suppresses interface/address/route changes when the two request scopes differ or are unknown. `validate` checks schema versions, timestamp order, scope values, unique collectors, and evidence identifiers.
- Existing report models support Serde deserialization as well as serialization, enabling validated offline snapshot import.

The legacy functions remain compatibility entry points and now call the same collector engine/platform path.

The library has no GTK or terminal-rendering dependency. The CLI and GUI call this API directly rather than invoke the CLI as a subprocess or parse its output.

## Desktop UI and threading

The initial GTK4 frontend contains these views:

- **Overview:** snapshot timestamp, counts, and DNS ownership summary.
- **Interfaces:** link metadata and assigned addresses.
- **Routes:** discovered routes plus an IPv4/IPv6 destination lookup.
- **Policy Rules:** policy selectors and lookup actions.
- **Services & DNS:** service-manager state, resolver units, DNS configuration, and ownership evidence.
- **Diagnostics:** rule-based network findings with stable codes, severity, summaries, evidence, and recommendations, followed by the underlying collection warnings.

Refresh and route lookups run on named worker threads. Results are passed back through channels and polled by the GLib main loop. GTK widgets are only accessed from the main thread. Refresh is user-initiated; the application does not run a daemon or periodic background scan.

The GTK4 frontend is observational only. It does not expose controls to change interfaces, routes, policy rules, DNS, firewall rules, or service state. When a snapshot is rendered, the GUI evaluates `diagnose(&Report)` and displays the resulting findings separately from collection warnings. The analyzer is pure and does not trigger additional inspection or network probes.

The future network controller is intentionally not part of this package boundary. It must be a separate, opt-in layer with ownership detection, dry-run planning, explicit apply, state backup, verification, and rollback.

## Data sources

| Information | Source | Behavior |
|---|---|---|
| Interface list | `/sys/class/net` | Read directory entries |
| Link metadata | `/sys/class/net/NAME/*` | Read individual files when available |
| IP addresses | `ip -j address show` | Parse JSON |
| IPv4 routes | `ip -j -4 route show table all` | Parse JSON |
| IPv6 routes | `ip -j -6 route show table all` | Parse JSON |
| IPv4 policy rules | `ip -j -4 rule show` | Parse JSON |
| IPv6 policy rules | `ip -j -6 rule show` | Parse JSON |
| Route lookup | `ip -j -4/-6 route get ADDRESS` | Ask the kernel to resolve a destination-only lookup |
| DNS | `/etc/resolv.conf` | Parse nameserver, search/domain, and options directives |
| Resolver ownership evidence | symlink and canonical-path inspection of `/etc/resolv.conf` | Record link metadata and classify recognized resolver paths |
| Network-manager state | `systemctl show` | Read known unit load/active/sub states when systemd is available |
| Routing-helper state | `systemctl show` | Read optional routing-helper units, including the InterMux watcher |
| Resolver-service state | `systemctl show` | Read known resolver unit load/active/sub states when systemd is available |

Default routes are sorted before more-specific routes for human readability. This is presentation ordering only; it does not reproduce the kernel's complete route-selection process.

The route-explanation command delegates lookup to the kernel. It reports the returned route without attempting to infer a result from interface order, route metrics, or policy rules. The current query supplies only a destination; source address, firewall mark, UID, input interface, and other packet selectors are not specified. When the kernel reports `Network is unreachable` or `No route to host`, the command returns a normal lookup result with status `unreachable` and preserves the kernel message. Other command failures remain application errors.

A source may be unavailable or partially readable. Such cases are represented as diagnostics where possible; they should not discard otherwise valid information. Service discovery is skipped when systemd is not detected. Only loaded units are included in the report. DNS ownership is a hint: recognized symlink targets are high-confidence evidence, a systemd-resolved loopback stub address is medium-confidence evidence, and all other cases remain unknown. An active service alone is never treated as proof of DNS ownership.

## Safety invariants

1. Discovery is read-only; no network configuration is changed.
2. No command is invoked through a shell.
3. No privileged command or automatic privilege escalation is used.
4. A missing optional data source produces a diagnostic rather than an attempted installation or repair.
5. Route explanation uses the kernel's read-only lookup operation.
6. Service status is queried with `systemctl show` only; DexInspector never starts, stops, enables, disables, or reloads a service.
7. DNS ownership is reported as evidence and confidence, not inferred from service activity alone.
8. The initial GUI is also read-only and has no network-configuration controls.
9. The diagnostics engine is a pure function over a supplied report; it performs no refresh, probing, privilege escalation, or writes.
10. Future mutation features must be isolated from discovery and diagnostics and designed with dry-run, explicit apply, state backup, verification, and rollback.
11. NetworkManager, systemd-networkd, firewalld/nftables, VPN clients, and third-party routing managers must be considered before any future rule-management feature is enabled.

## Current quality coverage

The repository CI workflow checks formatting, Clippy, and tests for both the root package and optional GTK4 package on GitHub Actions `ubuntu-latest`. The Core D fixtures cover detailed rule evidence, service states, resolver target families, policy-routing selectors, tunnel-style interface/route shapes, and non-systemd degradation. A separate manual workflow input can run the namespace integration test when the runner has the required privileges. The privileged disposable-namespace integration has passed on the maintainer's Arch Linux host. Live smoke validation has also passed on Ubuntu 24.04.5 LTS (systemd) and inside an Alpine 3.22 container (no systemd).

The maintainer's Arch Linux live run (kernel `7.3.11-arch1-2`, 2026-12-26) completed all seven collectors with zero collection issues. Its regular `/etc/resolv.conf` contained two nameservers, but no recognized resolver ownership evidence was present, so `owner_hint` correctly remained `unknown`; DNS ownership collection itself completed successfully. The Ubuntu 24.04.5 LTS GitHub-hosted VM also passed with systemd and `systemd-resolved` recognized at high confidence. Alpine 3.22 passed inside a container with service discovery explicitly `Unsupported` and the remaining six collectors complete; this is not an OpenRC host test. The disposable namespace integration passed separately on Arch.

Core D validation work is tracked in [core-d-validation.md](../validation/core-d-validation.md). The default CI workflow runs format/Clippy/tests on `ubuntu-latest`; an opt-in manual `workflow_dispatch` job runs the disposable namespace integration harness. Each environment must be labelled as fixture-tested, CI-tested, or live-tested; those levels are not interchangeable.

## Roadmap

### Milestone 1 — Network and DNS discovery

**Implemented and validated on Arch Linux.** Includes interface/address discovery, IPv4/IPv6 routes and policy rules, DNS configuration, network-manager and resolver service discovery, InterMux routing-helper detection, and evidence-based DNS ownership hints.

### Milestone 2 — Shared Rust core

**Merged into `master`.** The library exposes report models and read-only inspection functions; the CLI consumes the library, and a public API test plus usage example are present.

### Milestone 3 — Native GTK4 desktop application

**Initial foundation implemented; validation and refinement in progress.**

- Separate `gui/` package, independent from the CLI package's dependency graph.
- Native navigation across the shared report sections.
- Manual refresh and worker-thread inspection.
- Destination-only IPv4/IPv6 route explanation.
- Read-only safety boundary.

Core D now includes the detailed finding contract, request-scope provenance, issue-level evidence, expanded service/resolver/policy-routing/tunnel-shape fixtures, and an opt-in disposable-namespace integration test with a manual GitHub Actions entry point. Remaining work is live validation for NetworkManager, ConnMan, and openresolv resolver arrangements, plus a real non-systemd/OpenRC host or VM. Ubuntu systemd and Alpine container smoke checks are already recorded. Major UI refinement remains deferred until Core D's exit gate is met.

### Milestone 4 — Validation and distribution

Core D now owns additional distribution and service-manager validation, resolver fixtures, and confidence/evidence hardening. Packaging instructions remain tracked separately.

### Milestone 5 — Read-only diagnostics

The pure rule engine, CLI command, and GTK4 Diagnostics view are implemented. The detailed snapshot API now covers all current stable rule codes: `DNS001`, `ROUTE001-IPV4`, `ROUTE001-IPV6`, and `INSPECT001`. Route absence is emitted only for unfiltered snapshots with complete coverage for the relevant family. Findings are observations, not definitive connectivity tests. See [diagnostic-rules.md](../diagnostics/diagnostic-rules.md).

### Milestone 6 — Explicit network controller

Design only. Any future controller must be isolated from the read-only core and require owner detection, dry-run, explicit confirmation, backup, post-change verification, and rollback. It must fail closed on ambiguous configuration ownership.

### Later research — Application-specific routing

Evaluate policy routing, packet marks, cgroup classification, and supported launch wrappers. Detect conflicts with NetworkManager, systemd-networkd, VPN clients, firewalls, and third-party routing managers such as InterMux. Any future mutation workflow requires dry-run, explicit apply, backup, and rollback.
