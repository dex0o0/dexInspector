# DexInspector Roadmap

DexInspector is a read-only Linux network inspection tool with a reusable Rust core, CLI, and optional native desktop frontend. The next priority is to complete the interactive core contract and implementation before a substantial desktop UI/UX redesign. Every frontend must use the same engine and domain models.

## Project principles

- **Read-only by default:** discovery must never change interfaces, routes, policy rules, DNS, firewall state, or services.
- **One source of truth:** CLI and GUI consume the same typed core requests, events, results, and domain models.
- **Keep the CLI lightweight:** GTK dependencies belong only to the separate GUI package, never to the core library or CLI.
- **Evidence over guesses:** report the source and confidence of inferred ownership; do not claim a service controls DNS merely because it is running.
- **No background daemon in the initial desktop release:** refresh on demand and keep system inspection transparent.

## Execution order from the current baseline

The GTK4 application already exists as a functional prototype. It will not receive a major visual or interaction redesign while the underlying application contract is still evolving.

1. **Core design:** define the complete target architecture and public contracts in [docs/core-design.md](docs/core-design.md). This is a design proposal, not an implementation claim.
2. **Core implementation:** Core A contracts are in place. Core B now connects the typed API to seven independent collectors and a fakeable Linux platform adapter with deadlines, cancellation, bounded commands, and partial-result reporting.
3. **Core operations and validation:** selective collection and cancellation are implemented; typed route-query selectors, conservative offline snapshot comparison, and snapshot-based offline diagnostics are implemented on the Core C branch. Cross-distribution validation remains.
4. **UI/UX redesign:** only after the core exit gates pass, redesign the desktop application around the stable interactive API.
5. **Network controller:** remains a separate future project with its own safety review; it is not part of the read-only core.

**Current focus:** core architecture and implementation. UI changes beyond correctness fixes and compatibility updates are deferred.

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

**Core B — collector/adapter isolation: implemented on this PR; combined CI passed.**

- [x] Split discovery into seven independently executed collectors.
- [x] Add fakeable filesystem and typed command platform ports.
- [x] Add the Linux adapter with no-shell allowlisted subprocesses, output limits, and command deadlines.
- [x] Add per-collector deadlines, linked cancellation, and partial snapshot outcomes.
- [x] Route legacy `inspect` and `explain_route` through the engine/platform path.
- [x] Add fixture coverage for full/partial snapshots, selective collectors, timeout, cancellation, and optional-source skipping.
- [x] Verify formatting, Clippy, core tests, and GUI tests in CI (run `51928057835`).
- [ ] Perform real-host runtime validation on Arch Linux.

## Core C — Interactive operations

**Status: merged into `master` via PR #17; CI passed (run `51947317762`).**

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
- [ ] Validate build and runtime behavior on the maintainer's Arch Linux desktop.
- [ ] Redesign navigation, density, layout, and detailed interface/route exploration around the stable core API.
- [ ] Add interactive progress, cancellation, selective inspection, evidence drill-down, and snapshot comparison.
- [ ] Improve partial-data presentation and diagnostics filtering.
- [ ] Add focused UI/helper tests where they provide value without requiring a display server.

**Exit criteria:** GUI builds independently, displays the same core snapshot as the CLI, remains responsive during refresh, and performs no network-configuration writes.

## Milestone 4 — Validation, hardening, and distribution

- [ ] Validate on more than one Linux distribution and service-manager configuration.
- [ ] Add fixtures for systemd and non-systemd environments and unusual resolver layouts.
- [ ] Audit subprocess invocation, timeouts, permissions, and partial-failure reporting.
- [ ] Document supported data sources and detection limitations.
- [ ] Add packaging/build instructions for the CLI and optional GTK application.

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

**Status: Initial rule engine, CLI command, and GTK4 findings view implemented; expanded rule coverage and schema guidance remain.**

- [x] Add a pure <code>diagnose(&Report)</code> API that analyzes an existing snapshot without new system calls.
- [x] Add stable finding codes, severity, summary, evidence, and a suggested next step.
- [x] Detect an empty observed nameserver list without claiming DNS is necessarily offline.
- [x] Flag a global address with no observed default route as an informational observation, including alternate routing tables in the check.
- [x] Surface partial-collection warnings as an explicit finding.
- [x] Add the <code>diagnose</code> CLI command with text and JSON output.
- [ ] Expand rules only when the available evidence supports low-false-positive conclusions.
- [ ] Add more fixture coverage for NetworkManager, systemd-networkd, VPN, policy-routing, and non-systemd cases.
- [x] Present findings in the GTK4 Diagnostics view, including evidence and confidence limitations.
- [ ] Add diagnostic schema/versioning guidance for downstream library consumers.

**Exit criteria:** every finding has a stable code, traceable evidence, a cautious recommendation, and tests that cover normal and ambiguous configurations. Diagnostics remain read-only.

## Milestone 6 — Explicit network controller

**Status: Design only; no network-changing code is implemented.**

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
