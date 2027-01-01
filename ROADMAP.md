# DexInspector Roadmap

DexInspector is a read-only Linux network inspection tool with a reusable Rust core, CLI, and optional native desktop frontend. Core A–D and the supported live-validation matrix are implemented. ConnMan live resolver validation remains explicitly deferred, and sustained fuzz campaigns are still outstanding; neither changes the read-only guarantees of the current core. The GTK4 frontend is the next major development area, and every frontend must continue to use the same engine and domain models.

## Project principles

- **Read-only by default:** discovery must never change interfaces, routes, policy rules, DNS, firewall state, or services.
- **One source of truth:** CLI and GUI consume the same typed core requests, events, results, and domain models.
- **Keep the CLI lightweight:** GTK dependencies belong only to the separate GUI package, never to the core library or CLI.
- **Evidence over guesses:** report the source and confidence of inferred ownership; do not claim a service controls DNS merely because it is running.
- **No background daemon in the initial desktop release:** refresh on demand and keep system inspection transparent.

## Execution order from the current baseline

Core A–D are implemented on `master` for the supported matrix. Evidence validation, conservative import, fixture coverage, namespace integration, and live Arch/Ubuntu/Alpine OpenRC checks are recorded. Isolated NetworkManager and openresolv resolver profiles pass in CI; ConnMan's live resolver profile remains explicitly deferred and excluded from the supported matrix. The snapshot-import fuzz target now has a bounded CI smoke run; sustained fuzz campaigns remain open. The GTK4 application consumes the interactive Snapshot/Inspector API and supports event-driven progress/cancellation (PRs #32–#33, merged 2026-12-31); selective inspection, evidence drill-down, snapshot comparison, per-collector partial-data reporting, and diagnostics filters are implemented.

1. **Core A — contracts:** typed requests, outcomes, issues, evidence provenance, versioned snapshots, lifecycle events, and cancellation.
2. **Core B — collection engine:** seven independent collectors, a fakeable platform boundary, bounded no-shell Linux commands, deadlines, cancellation, and partial-result reporting.
3. **Core C — interactive operations:** selected collectors, typed route selectors, ordered progress events, offline snapshot comparison, and offline snapshot diagnosis.
4. **Core D — diagnostic confidence and platform validation:** structured evidence references, explicit confidence, rule contracts and fixtures, namespace/VM tests, and cross-distribution validation.
5. **Arch desktop validation:** GTK4 application build and runtime verified on the maintainer's Arch Linux desktop (2026-12-31); published release binaries remain to be checked.
6. **UI/UX redesign:** build on the stable core API for progress, cancellation, selective inspection, evidence drill-down, and snapshot comparison.
7. **Network controller:** a separate future project; it is not part of the read-only core.

**Current follow-up:** continue the broader GTK4 UI/UX redesign, focusing on navigation, density, and detailed interface/route exploration. The frontend now exposes per-collector coverage and issue codes, structured collection-issue evidence, severity/category filters for findings, and recent-snapshot comparison. Preserve the read-only guarantee.

## Interactive core implementation status

**Core A — contract foundation: implemented; CI passed on the Core A revision.**

- [x] Typed inspection request and collector selection.
- [x] Per-collector result states and machine-readable collection issues.
- [x] Evidence provenance and versioned snapshot envelope.
- [x] Progress/lifecycle event types and shared cancellation token.
- [x] Typed request, snapshot, and fatal inspection errors.
- [x] Preserve existing `inspect`, `explain_route`, and `diagnose` entry points.
- [x] Serde deserialization and snapshot validation tests added.
- [x] Confirm formatting, Clippy, core tests, and GUI tests in CI on the Core A revision.

**Core B — collector/adapter isolation: implemented on `master`; combined CI passed (run `51928057835`).**

- [x] Split discovery into seven independently executed collectors.
- [x] Add fakeable filesystem and typed command platform ports.
- [x] Add the Linux adapter with no-shell allowlisted subprocesses, output limits, and command deadlines.
- [x] Add per-collector deadlines, linked cancellation, and partial snapshot outcomes.
- [x] Route legacy `inspect` and `explain_route` through the engine/platform path.
- [x] Add fixture coverage for full/partial snapshots, selective collectors, timeout, cancellation, and optional-source skipping.
- [x] Verify formatting, Clippy, core tests, and GUI tests in CI (run `51928057835`).
- [x] Validate the Linux adapter on the maintainer's Arch Linux host, including regular-file DNS ownership handling.

## Core C — Interactive operations

**Status: implemented on `master`; PR #17 and the follow-up ordering fix PR #18 are merged. Core/GUI CI passed for both revisions (PR #17 run `51947317762`; PR #18 run `51948319443`).**

- [x] Selected-collector requests, deterministic ordering, lifecycle events, and cancellation (delivered with Core B).
- [x] Emit completed/selected collector progress before the corresponding collector-finished event.
- [x] Typed route query selectors: source address, UID, firewall mark, input interface, and output interface.
- [x] Preserve the destination-only route lookup API as a compatibility wrapper.
- [x] Pure offline comparison for interfaces, addresses, routes, policy rules, DNS settings, resolver ownership, and service state.
- [x] Preserve source run identifiers and evidence references in comparison output.
- [x] Avoid false removal reports when either snapshot has incomplete or uncollected source data.
- [x] Validate and diagnose imported snapshots without live collection.
- [x] Add a non-GUI interactive-core example and focused unit/public API tests.
- [x] Confirm Core/GUI formatting, Clippy, and tests in CI for the merged revision (run `51947317762`).

## Core D — Diagnostic coverage and platform validation

**Status: implementation and recorded validation are complete for the supported matrix; ConnMan live resolver validation is deferred.** The harness evaluates detailed findings against real snapshots, validates every emitted evidence reference, and can assert expected init-system, service-manager unit state, and resolver ownership. Live checks passed on Arch Linux, Ubuntu 24.04.5 LTS with `systemd-resolved`, an active NetworkManager resolver profile, openresolv 3.17.4, and an Alpine Linux v3.22.2 OpenRC guest VM. The Alpine v3.22 container smoke remains a separate no-systemd degradation check. NetworkManager/openresolv profiles are isolated manager smoke tests on an Ubuntu CI host rather than a claim of full native distribution coverage. ConnMan live resolver validation is intentionally deferred and excluded from CI; fixture coverage does not imply live support.

- [x] Inventory current diagnostic rules and publish the rule catalog with stable code, intent, severity, confidence criteria, required collectors, evidence paths, exclusions, and limitations.
- [x] Add additive structured findings for `DNS001`, `ROUTE001-IPV4`, `ROUTE001-IPV6`, and `INSPECT001`; preserve the legacy `Finding` and compatibility entry points.
- [x] Keep confidence separate from severity and validate the source RunId, evidence IDs, collector ownership, field paths, and observed values against the supplied snapshot.
- [x] Make rule evaluation coverage-aware: unavailable, unsupported, skipped, timed-out, failed, cancelled, or ambiguous prerequisites must not be interpreted as proof that a condition is absent.
- [x] Preserve request scope in snapshots; unknown and interface-filtered scopes suppress host-wide route-absence findings.
- [x] Make snapshot comparison scope-aware: interface/address/route changes are compared only when both known request scopes match; otherwise an explicit omission reason is returned.
- [x] Record the collector identity as the subject of newly generated collector evidence records while retaining compatibility with older snapshots that omit the subject.
- [x] Add an individual evidence record for each structured collection issue.
- [x] Add fixtures for service-manager active/inactive/missing states, known resolver manager targets, full policy-routing selectors, tunnel-style interfaces/routes, and non-systemd service discovery.
- [x] Add an opt-in Linux integration test using a disposable network namespace and an isolated dummy interface/address/default route; host routes and DNS are not modified.
- [x] Expand resolver fixtures for empty, missing, unreadable, and multi-nameserver files, including search-domain/options parsing and deduplication.
- [x] Validate a live NetworkManager resolver profile with the unit active and owner identified at high confidence on Ubuntu 24.04.5 CI (2026-12-27).
- [x] Validate a live openresolv 3.17.4 resolver profile and owner at high confidence on Ubuntu 24.04.5 CI (2026-12-27).
- [ ] (Deferred; not in the supported live-validation matrix) Validate a live ConnMan resolver profile. ConnMan's CI live test was removed after repeated environment/setup failures; no live support claim is made.
- [x] Record a successful privileged namespace integration run on the maintainer's Arch Linux host (2026-12-26; 1 passed, 0 failed).
- [x] Record a successful Ubuntu 24.04.5 LTS systemd-VM smoke run in CI (2026-12-26; all seven collectors complete; `systemd-resolved` detected).
- [x] Validate a real non-systemd/OpenRC VM: Alpine Linux v3.22.2 QEMU guest passed on 2026-12-27 (`init_system=openrc`, kernel `6.12.51-0-virt`, 1 live test passed). Keep the Alpine 3.22 container smoke as a separate check.
- [x] Document the tested matrix, prerequisites, and limitations in `docs/validation/core-d-validation.md`; append live CI/host results as they pass.

- [x] Restore Core D regression cases for contradictory collector summaries, inconsistent issue metadata, and invalid imported snapshot envelopes.
- [x] Add a checked-in version-1 pre-scope snapshot fixture and verify conservative legacy import plus JSON round-trip behavior.
- [x] Add dependency-free generated boundary and snapshot round-trip property tests for run identifiers and interface filters.
- [x] Add an isolated libFuzzer target for arbitrary snapshot JSON import, validation, and detailed-finding evidence checks.
- [x] Build the fuzz target and run a bounded 30-second snapshot-import smoke campaign in CI.
- [ ] Run and record sustained fuzz campaigns; preserve minimized failures as deterministic regression fixtures.

**Exit gate:** every emitted high-confidence finding has direct, complete, unambiguous evidence; rules with incomplete prerequisites are suppressed or explicitly indeterminate; fixture and integration coverage passes for every environment listed as validated. See [Core D validation plan](docs/validation/core-d-validation.md) and the [documentation index](docs/README.md).

## Baseline — CLI network inspection

- [x] Interface inventory and link metadata from sysfs.
- [x] IPv4 and IPv6 address discovery.
- [x] IPv4 and IPv6 route discovery across routing tables.
- [x] IPv4 and IPv6 policy-rule discovery.
- [x] Kernel-backed destination-only route explanation.
- [x] Structured <code>resolved</code> / <code>unreachable</code> route lookup results.
- [x] DNS configuration parsing from <code>/etc/resolv.conf</code>.
- [x] Human-readable and versioned JSON output.
- [x] Diagnostics for unavailable tools and partial discovery failures.
- [x] CI workflow for formatting, Clippy, and tests.
- [x] Initial validation on the maintainer's Arch Linux system.

## Milestone 1 — Network manager and DNS ownership discovery

**Status: Implemented and validated on Arch Linux**

- [x] Detect whether systemd is available before querying service state.
- [x] Inspect known network-management units without changing them:
  - NetworkManager
  - systemd-networkd
  - ConnMan
  - dhcpcd
  - netctl
  - wicked
- [x] Inspect the InterMux watcher separately as a routing helper, when installed.
- [x] Inspect common resolver services:
  - systemd-resolved
  - dnsmasq
  - unbound
  - BIND/named
  - Knot Resolver
  - dnscrypt-proxy and Stubby
- [x] Record unit load, active, and sub-state values; report inspection failures as diagnostics.
- [x] Inspect whether <code>/etc/resolv.conf</code> is a symlink, preserve its link target, and record its resolved target when available.
- [x] Identify known resolver targets (systemd-resolved, NetworkManager, ConnMan, resolvconf/openresolv) using path evidence.
- [x] Use a loopback stub nameserver only as a lower-confidence hint; do not infer exact ownership from an active service alone.
- [x] Expose the results in both human-readable and JSON reports.
- [x] Add unit tests for recognized resolver paths, unknown/regular-file cases, missing units, and unavailable systemd.

**Exit criteria:** manager/service status and resolver-file evidence are visible in text and JSON; uncertain ownership remains explicitly unknown; validated on Arch Linux.

## Milestone 2 — Shared Rust core

**Status: Merged into <code>master</code>**

- [x] Move report models and read-only discovery APIs into the <code>dex_inspector</code> library crate.
- [x] Keep the CLI as a frontend over that library.
- [x] Preserve the existing command interface and structured JSON models.
- [x] Add public-API compile coverage and a library usage example.
- [x] Keep GTK and desktop dependencies out of the core and CLI dependency graph.
- [x] Run formatting, Clippy, and test checks in CI for pull requests.

**Exit criteria:** a separate Rust frontend can consume the core without parsing CLI output or spawning the CLI.

## Milestone 3 — Native GTK4 desktop application

**Status: Functional prototype implemented; major UI/UX redesign intentionally deferred until the core gates pass.**

### Initial foundation
- [x] Add a separate <code>gui/</code> package depending on the shared library.
- [x] Add GTK4 navigation for overview, interfaces, routes, policy rules, services/DNS, and diagnostics.
- [x] Display the shared core snapshot directly without parsing CLI output.
- [x] Add manual refresh with explicit loading and error states.
- [x] Run inspection and route lookup work on background threads; update GTK only on the main thread.
- [x] Add destination-only IPv4/IPv6 route explanation using the shared library API.
- [x] Keep the GUI read-only and preserve the CLI as a first-class interface.
- [x] Add GTK development dependencies and GUI checks to CI.

### Deferred until core completion
- [x] Validate build and runtime behavior on the maintainer's Arch Linux desktop (2026-12-31).
- [ ] Redesign navigation, density, layout, and detailed interface/route exploration around the stable core API.
- [x] Connect the GTK refresh flow to the interactive Snapshot/Inspector API (PR #32, merged 2026-12-31).
- [x] Add event-driven collector progress and cooperative cancellation to GTK refresh.
- [x] Expose selective collector inspection in GTK4 using the shared CollectorSelection request contract.
- [x] Add evidence drill-down for structured findings and collection evidence, including source IDs, field paths, observed values, and provenance details.
- [x] Add snapshot comparison in the GTK4 frontend using the offline core API; compare the two most recent in-memory snapshots and explain omitted collector coverage.
- [x] Improve partial-data presentation with per-collector state, item counts, issue codes, and explicit no-result reporting.
- [x] Add Diagnostics filters for finding severity and category; show structured collection issues with evidence links.
- [x] Add focused helper tests for partial-coverage formatting and severity/category filtering without requiring a display server.
- [x] Add compact expandable interface and route entries, keeping full address/link and route metadata available on demand.

**Exit criteria:** GUI builds independently, displays the same core snapshot as the CLI, remains responsive during refresh, and performs no network-configuration writes.

## Milestone 4 — Validation, hardening, and distribution

- [ ] Keep the Core D validation matrix current as additional distributions and service-manager configurations are tested.
- [ ] Track packaging/build instructions and runtime dependencies for the CLI and optional GTK application.
- [ ] Re-run the release smoke checks after Core D changes that affect platform behavior.

## Tagged Linux binary releases

**Status: v0.1.0 published.**

- [x] Trigger release builds when a <code>v*</code> tag is pushed.
- [x] Build separate CLI and GTK4 desktop executables for Linux x86_64.
- [x] Verify the tag matches the root Cargo package version.
- [x] Attach binaries, runtime notes, and SHA-256 checksums to a GitHub Release.
- [x] Validate the first tagged release workflow and upload both Linux x86_64 binaries.
- [ ] Run the published binaries on the maintainer's Arch Linux desktop.
- [ ] Add other architectures or distributions after defining a reliable validation matrix.

## crates.io package

**Status: v0.1.0 published.**

- [x] Select the dual <code>MIT OR Apache-2.0</code> license and add both license texts.
- [x] Complete Cargo metadata, including repository, README, keywords, and categories.
- [x] Exclude the separate GTK4 frontend and repository-only files from the root crate archive.
- [x] Review the package file list and complete <code>cargo publish --dry-run --locked</code>.
- [x] Publish <code>dex-inspector</code> v0.1.0.
- [ ] Keep crate documentation and installation instructions synchronized with future releases.

The root package provides both the <code>dex_inspector</code> library and <code>dex-inspector</code> CLI. The GTK4 frontend remains a separate package and is not required by library consumers.


## Milestone 5 — Read-only network diagnostics

**Status: baseline rule engine, CLI command, and GTK4 Diagnostics view implemented; Core D's detailed evidence-linked findings, explicit confidence, request scope, issue provenance, expanded fixtures, and isolated namespace integration are implemented. Arch namespace/live tests, Ubuntu systemd-resolved, NetworkManager and openresolv resolver profiles, and an Alpine OpenRC VM have passed. ConnMan live resolver validation is deferred and is not part of the validated matrix.**

- [x] Add a pure <code>diagnose(&Report)</code> API that analyzes an existing snapshot without new system calls.
- [x] Add stable finding codes, severity, summary, evidence, and a suggested next step.
- [x] Detect an empty observed nameserver list without claiming DNS is necessarily offline.
- [x] Flag a global address with no observed default route as an informational observation, including alternate routing tables in the check.
- [x] Surface partial-collection warnings as an explicit finding.
- [x] Add the <code>diagnose</code> CLI command with text and JSON output.
- [ ] Expand rules only when the available evidence supports low-false-positive conclusions.
- [x] Add parser/model fixtures for NetworkManager/systemd unit state, resolver-manager target families, policy-routing selectors, tunnel-style interfaces/routes, and non-systemd service discovery.
- [x] Validate manager-specific resolver smoke profiles for NetworkManager and openresolv on the Ubuntu 24.04.5 CI host; ConnMan remains deferred and is not claimed as live-validated.
- [x] Present findings in the GTK4 Diagnostics view, including evidence and confidence limitations.
- [x] Add diagnostic schema/versioning guidance for downstream library consumers in `docs/api/snapshot-schema.md`.

**Exit criteria:** every finding has a stable code, traceable evidence, a cautious recommendation, and tests that cover normal and ambiguous configurations. Diagnostics remain read-only.

## Milestone 6 — Explicit network controller

**Status: Architecture proposal documented; no network-changing code is implemented.** The read-only core remains unchanged. Application routing must be proven in isolated namespaces before a backend is selected. GTK4 development is deferred until the controller and application-routing core exit gates pass.

The controller must remain separate from the read-only discovery and diagnostics core. The initial direction is:

- [ ] Design a separate controller package/module with explicit backend adapters; do not add mutation commands to <code>inspect</code> or <code>diagnose</code>.
- [ ] Detect the active configuration owner and refuse changes when ownership is ambiguous or conflicting.
- [ ] Provide a human-readable plan and dry-run preview before any operation.
- [ ] Require an explicit user confirmation for every apply operation.
- [ ] Capture relevant pre-change state and write a restorable backup before applying changes.
- [ ] Verify the resulting state and provide a bounded rollback path on failure.
- [ ] Request elevated privileges only for the specific operation that needs them; never run the whole GUI as root.
- [ ] Log the requested change, evidence, result, and rollback status.
- [ ] Add integration tests with isolated network namespaces or disposable virtual machines before enabling real-host operations.

**Hard safety gate:** no automatic repair, silent manager takeover, or destructive fallback. Unsupported managers, ambiguous ownership, failed backups, and unverified rollback must fail closed.

## Later research — Application-specific routing

Application-specific routing is deliberately outside the initial read-only milestones.

- [ ] Evaluate policy routing, packet marks, cgroup classification, and supported launch wrappers.
- [ ] Detect conflicts with NetworkManager, systemd-networkd, VPN clients, firewalls, and third-party routing managers such as InterMux.
- [ ] Design dry-run, explicit apply, state backup, and rollback before implementing any mutation.


## Core E — Network controller foundation

**Status: Architecture proposal documented; implementation not started.** The controller will be a separate crate/package consuming the read-only `dex_inspector` API. It must not add mutation operations to `Inspector`, collectors, `inspect`, or `diagnose`.

- [ ] Prove a safe Linux backend in disposable namespaces; compare cgroup v2/nftables/fwmark with network namespaces/veth.
- [ ] Define typed policy, capability, conflict, plan, apply, verify, and rollback contracts.
- [ ] Detect resource ownership and collisions across routes, rules, marks, firewall tables, network managers, VPN clients, and InterMux.
- [ ] Build a read-only preflight and deterministic dry-run planner.
- [ ] Implement a narrow privileged executor only after the preflight and backend proof pass.
- [ ] Verify transactional apply/remove and exact ownership-scoped rollback.

**Exit criteria:** unsupported or ambiguous configurations fail closed; apply/remove never flushes or overwrites unrelated firewall or routing state; partial failures are rolled back and verified.

## Core F — Application-specific routing

**Status: Not implemented; depends on Core E.** Launching a new process inside a policy boundary is the first supported workflow. Attaching arbitrary existing PIDs is deferred.

- [ ] Implement process launch inside a cgroup/network namespace before the target executes.
- [ ] Route two concurrently running applications through two distinct selected egress interfaces.
- [ ] Keep unassigned processes on normal host routing.
- [ ] Handle IPv4, IPv6, TCP, UDP, DNS, local destinations, child processes, and process exit.
- [ ] Prove DNS does not escape the selected policy; reject unsupported resolver paths rather than silently leaking.
- [ ] Handle selected-link failure and route refresh without falling back to the main table.
- [ ] Validate apply, remove, crash cleanup, rollback, collisions, and repeated lifecycle cycles in disposable namespaces.

**Exit criteria:** two programs use their assigned interfaces concurrently with no DNS or IP-family leak; unrelated processes and host routes/firewall state remain unaffected.

## UI scheduling

GTK4 redesign and controller UI work are explicitly postponed until Core E and Core F exit criteria pass. The existing GTK code remains a read-only consumer of the core.
