# DexInspector Core Design

**Status: Core A–D are implemented, with the current supported validation matrix recorded.** The live harness runs detailed diagnostics against each live snapshot and validates every emitted evidence reference. It can also assert an expected network-manager unit and active state, alongside resolver ownership. Recorded validation includes Arch Linux, Ubuntu 24.04.5 LTS with `systemd-resolved`, isolated NetworkManager and openresolv resolver smoke profiles on the Ubuntu CI host, and an Alpine Linux v3.22.2 OpenRC QEMU guest. ConnMan live resolver validation is deferred and excluded from the supported matrix; its fixture coverage is not a live-support claim.

**Core A:** typed request/result/error/status/event/cancellation contracts, versioned snapshots, provenance records, and validated JSON deserialization are implemented in `src/api/`.

**Core B:** seven independent collectors live in `src/collectors/`; the internal fakeable `Platform` boundary and Linux adapter are in `src/platform/`; orchestration is in `src/engine/`. `Inspector::linux`, `run`, and `run_with_observer` connect requests and events to the collectors. Legacy `inspect` and `explain_route` remain compatibility wrappers. Collectors preserve complete/partial/unavailable/unsupported/timed-out/skipped/cancelled/failed outcomes. The adapter uses typed allowlisted commands without a shell, bounded output, deadlines, and child-process cancellation. Fixture coverage includes full and partial runs, selective collection, timeout, cancellation, optional-source skipping, resolver symlinks, and lifecycle event order. The combined Core A+B CI run was `51928057835`.

**Core C:** typed route-query selectors, ordered collector progress, offline snapshot comparison, and validated offline snapshot diagnosis are implemented. PR #17 delivered the Core C operations; PR #18 fixed progress-before-completion event ordering. Both are merged into `master`; PR #18 CI run `51948319443` passed core and GUI formatting, Clippy, and tests. The Core D follow-up also hardens comparison semantics by requiring matching known scope for interface/address/route entities.

## 1. Product direction

DexInspector is to become an interactive Linux network inspection and diagnostics application, not a collection of shell commands wrapped in a window.

The core must let any frontend ask a clear question, receive structured results and progress, cancel work, inspect partial data, and explain why a conclusion was produced. The CLI and the future desktop application must use the same API and the same domain models.

The initial product remains **read-only**. Inspection, analysis, route explanation, and explicitly requested diagnostic checks may observe the system. They must not alter interfaces, routes, DNS, firewall rules, services, or network-manager configuration.

### Goals

- One reusable engine shared by CLI, GTK, and any future frontend.
- Accurate, evidence-backed snapshots with explicit data completeness.
- Independent collectors so a failed source does not discard unrelated results.
- Responsive interactive workflows: progress events, cancellation, targeted collection, and targeted lookups.
- Deterministic analysis that can run on a live or saved snapshot without touching the host.
- Testability without depending on the developer's actual network or service manager.
- A stable public API and versioned machine-readable output.

### Non-goals for the first core

- Applying or repairing network configuration.
- Running a background daemon or continuous monitor.
- Automatic LAN discovery, port scanning, packet capture, or throughput tests.
- Unrequested external connectivity probes.
- Making GTK, a terminal renderer, or a specific async runtime a dependency of the core.

## 2. Architectural layers

The core is divided by responsibility. These are logical module boundaries first; they do not require splitting the repository into multiple Cargo packages immediately.

### A. Domain model

Contains platform-neutral types that describe observations and results:

- Network entities: interfaces, addresses, routes, policy rules, DNS configuration, resolver ownership, and service states.
- Snapshot metadata: schema version, run identifier, start/end timestamps, and the set of requested collectors.
- Collection status: complete, partial, unavailable, unsupported, timed out, or skipped.
- Collection issues: stable code, source/collector identifier, severity, message, and optional remediation guidance.
- Evidence: what was observed, where it came from, and which entity or finding it supports.
- Findings: stable rule code, category, severity, confidence, summary, evidence references, and a cautious recommendation.
- Operation results: route lookup and future explicitly requested checks.

A missing value must never be indistinguishable from a value that was not collected. Every collector therefore reports its status separately from the data it could produce. A failed DNS source, for example, must not be represented as proof that there are no DNS servers.

The existing `Report`, `Diagnostic`, and `Finding` public types are the compatibility baseline. New richer snapshot/result types should be introduced additively first. Any unavoidable schema or API break must be deliberate, documented, and released as a semver-compatible major change rather than silently changing the published JSON contract.

### B. Inspection engine

The engine coordinates a single inspection run. It is responsible for:

1. Validating the request and selected collectors.
2. Creating run metadata and a cancellation context.
3. Running the requested collectors under bounded timeouts.
4. Emitting lifecycle and progress events.
5. Capturing each collector's status, output, and issues.
6. Building a deterministic snapshot even when optional sources fail.
7. Returning a typed fatal error only when a usable run cannot be started or completed at all.

A collector failure is normally a partial-result condition, not a reason to discard all successful data. Fatal errors are reserved for conditions such as an invalid request or an unusable required platform boundary.

The first implementation can remain synchronous and use only the Rust standard library. A frontend can run it on a worker thread and forward events to its own event loop. Internal parallel execution should be added only after collector isolation, cancellation, and deterministic result ordering are tested. The core must not require Tokio or GTK.

### C. Collectors

Each collector owns one bounded area of discovery and declares:

- A stable collector identifier and human-readable name.
- Its dependencies, if any.
- The data it produces.
- Its timeout and cancellation boundaries.
- The conditions under which it is unsupported or unavailable.
- Its test fixtures and parser contract.

Initial collector boundaries:

| Collector | Responsibility | Existing Linux source |
|---|---|---|
| Interfaces | Link identity and operational state | `/sys/class/net` |
| Addresses | IPv4/IPv6 addresses and scopes | `ip -j address show` |
| Routes | IPv4/IPv6 routes across tables | `ip -j route show table all` |
| Policy rules | IPv4/IPv6 policy selectors | `ip -j rule show` |
| DNS configuration | Nameserver, search, and resolver options | `/etc/resolv.conf` initially |
| DNS ownership | Resolver-file link and known owner evidence | filesystem metadata and known paths |
| Services | Network-manager, routing-helper, and resolver unit state | systemd when present |

Collectors must be independently testable. A failed service-manager query must not erase interface data; an unavailable IPv6 query must not be reported as an empty IPv6 routing table.

### D. Platform adapters

Collectors depend on narrow internal ports rather than calling operating-system APIs directly throughout the codebase.

The first Linux adapters are:

- A filesystem reader for sysfs and resolver metadata.
- A command executor for fixed, typed iproute2 and systemd requests.
- A clock for timestamps and elapsed durations.

The command executor must use argument arrays, never a shell. It must enforce a deadline, support cancellation, capture exit status and stderr, bound captured output, and distinguish missing executables, permission failures, timeouts, invalid output, and unsuccessful commands. Commands accepted from the frontend are not allowed; the engine maps typed requests to a fixed allowlist of executable/argument forms.

An internal fake implementation of each port should make it possible to test collectors against fixture data without touching the host. Public plugin registration is not required until there is a demonstrated third-party backend use case.

### E. Diagnostics engine

Diagnostics is a pure analysis layer over a snapshot. It must not run commands, access files, make network requests, or modify state.

Each rule returns zero or more structured findings. A finding must include:

- A stable, documented code.
- A category such as interface, addressing, routing, DNS, service ownership, or collection quality.
- Severity and confidence as separate concepts.
- The exact evidence that triggered the rule.
- A recommendation phrased as a next investigative step, not an automatic repair.

Rules must fail closed when required evidence is unavailable. No observed route is not the same as a failed route query; an empty resolver list is not the same as a resolver file that could not be read. Rules should be deterministic and have fixtures for normal, abnormal, and ambiguous cases.

The initial offline rules remain the baseline. Any future active diagnostic (for example, a DNS query or reachability test) is a separate operation, clearly labelled as active, with an explicit target, timeout, and user request. Active checks must never be silently run by ordinary inspection or by `diagnose`.

### F. Read-only operations

Operations are explicit, typed requests, not arbitrary commands.

The first operation is kernel route explanation. The current destination-only API remains as a convenience wrapper. The fuller request model should eventually allow relevant selectors such as source address, UID, firewall mark, input interface, and output interface, with validation that the selected IP families and interface names are consistent.

Future read-only operations may include targeted resolver queries or narrowly scoped connectivity checks. They must have clear side-effect descriptions, bounded timeouts, cancellation, and explicit user initiation. They are not part of the default snapshot collection.

### G. Frontend boundary

The core does not know about windows, widgets, keybindings, dialogs, visual themes, or terminal formatting.

The frontend contract consists of:

- A typed request.
- A cancellable run handle/token.
- A stream or callback of typed progress events.
- A final structured result, including partial collection status.
- Typed errors for failures that prevent a result.

A frontend may decide how to show progress, filters, tables, charts, warnings, and actions. It must not reimplement network discovery or parse human-readable CLI output.

## 3. Proposed public workflow

The exact Rust names may be refined during implementation, but the workflow should have this shape:

```rust
let inspector = Inspector::linux();
let request = InspectionRequest::default();
let cancellation = CancellationToken::new();

let result = inspector.run_with_observer(
    request,
    &cancellation,
    |event| {
        // Forward a typed event to the caller's event loop.
    },
)?;
```

The request should support:

- Full inspection or a selected set of collectors.
- An optional interface filter.
- Per-collector and command deadlines with safe defaults.
- Explicit inclusion of optional data sources.
- A run identifier generated by the engine.

The event model should cover run started, collector started, collector progress, collector completed, issue reported, run completed, and cancellation. Events must carry stable identifiers and completed/total work where that quantity is genuinely known; the engine must not invent percentage precision for work it cannot measure.

Cancellation is cooperative between collector steps and enforced for child processes by terminating the timed-out/cancelled child. A cancelled run returns an explicit cancelled/partial outcome rather than pretending that skipped collectors returned empty data.

## 4. Snapshot lifecycle and comparison

A snapshot is a point-in-time observation, not a live view. Each run has its own identity and timestamps. The engine does not silently refresh a snapshot in the background.

The core should provide a pure snapshot-comparison operation after the richer snapshot model is established. It should report additions, removals, and changes for supported entities, preserve the provenance of both observations, and avoid claiming causality. The UI may later use this for before/after diagnostics and change timelines; persistence and retention policy remain frontend/application concerns initially.

Saved JSON snapshots should be analyzable offline. Importing a snapshot must never trigger live collection. Export should support a documented schema version and an optional redaction policy for identifiers such as MAC and IP addresses. The application must not upload snapshots or telemetry by default.

## 5. Safety, privacy, and reliability invariants

1. The default inspection and diagnostics path is read-only.
2. No shell invocation, arbitrary executable input, or user-controlled command fragments.
3. No automatic privilege escalation; the initial core does not require root.
4. Every external command has a deadline, cancellation behavior, and bounded output.
5. A collector's failure is represented as an issue/status and does not fabricate an empty result.
6. Findings cite evidence and distinguish low confidence from high severity.
7. Active probes require a separate explicit request and visible target/timeout.
8. No LAN scan, port scan, packet capture, or continuous monitoring runs implicitly.
9. Snapshots remain local; no telemetry or upload occurs by default.
10. No network mutation API is added to the read-only engine.
11. A future controller is a separate package and security review, with ownership detection, dry-run, explicit confirmation, backup, verification, and rollback before any apply capability is considered.

## 6. Testing strategy

Testing is organized around boundaries rather than only around the happy path on one developer machine.

- **Domain tests:** serialization, schema compatibility, identifiers, status transitions, evidence references, and snapshot comparison.
- **Collector unit tests:** parser fixtures for valid, partial, malformed, empty, and ambiguous source output.
- **Port contract tests:** fake filesystem, fake command executor, fake clock, timeout and cancellation behavior.
- **Engine tests:** selected collectors, partial failures, event order, cancellation, stable result ordering, and fatal versus recoverable errors.
- **Diagnostics tests:** one fixture per rule, including unavailable evidence and intentional unusual configurations.
- **Linux integration tests:** optional tests using disposable network namespaces/VMs; never mutate the developer's active host networking as a test shortcut.
- **Distribution matrix:** recorded live host/VM validation includes Arch Linux, Ubuntu 24.04.5 LTS (systemd), and Alpine Linux v3.22.2 (OpenRC QEMU guest). Isolated NetworkManager and openresolv resolver-manager smoke profiles also passed on the Ubuntu CI host. The separate Alpine 3.22 container smoke remains a no-systemd degradation check. ConnMan live resolver validation is deferred and excluded from the supported matrix.

No ordinary unit test should require internet access, root, a running GUI, or a particular live network layout.

## 7. Implementation sequence and exit gates

The order is intentional: do not redesign the desktop experience while its underlying contracts are still moving.

### Core A — Contracts and fault model

**Status: implemented; CI validation passed on the Core A revision.**

- [x] Define typed request/result/error/status/event/cancellation models.
- [x] Define snapshot metadata and evidence/provenance rules.
- [x] Preserve current public functions as compatibility wrappers.
- [x] Add Serde deserialization for report models and a versioned snapshot envelope.
- [x] Add API, cancellation, validation, and JSON round-trip tests.
- [x] Verify formatting, Clippy, core tests, and GUI tests in CI on the Core A revision.

**Exit gate:** API and schema tests pass; missing, empty, unsupported, and failed sources are distinguishable. The actual collector-to-status mapping is completed in Core B.

### Core B — Collector and adapter isolation

**Status: implemented on `master`; combined CI passed (run `51928057835`).**

- [x] Split discovery into independent collectors for interfaces, addresses, routes, policy rules, DNS configuration, DNS ownership, and services.
- [x] Add an internal fakeable filesystem/command platform port and a Linux adapter.
- [x] Restrict subprocesses to typed allowlisted commands; never pass caller-provided raw commands or use a shell.
- [x] Add command deadlines, output caps, cooperative cancellation, and child-process termination.
- [x] Enforce per-collector deadlines and preserve unaffected report sections on recoverable failures.
- [x] Connect legacy `inspect` and `explain_route` APIs to the same engine/platform path.
- [x] Add fixture tests for full snapshots, selective execution, partial source failure, timeout, cancellation, and optional-source skip behavior.
- [x] Verify core/GUI formatting, Clippy, and tests on the combined Core A+B revision (CI run `51928057835`).
- [x] Validate the real Linux adapter on the maintainer's Arch desktop, including regular-file DNS ownership handling.
- [ ] Consider further clock/test-port refinements if Core D integration tests expose a concrete gap.

**Exit gate:** every collector is fixture-testable without reading the developer's host; command and collector deadlines are enforced; one failed optional source cannot discard successful data.

### Core C — Interactive operations

**Status: implemented on `master`; PR #17 delivered the operations and PR #18 corrected event order (CI run `51948319443`).**

- [x] Selected-collector requests and canonical collector ordering.
- [x] Typed lifecycle events and cancellable engine execution (implemented with Core B).
- [x] Emit exact run-level progress as completed/selected collector counts before the corresponding `CollectorFinished` event; do not invent intra-collector percentages.
- [x] Add validated route-query selectors for source address, UID, firewall mark, input interface, and output interface while preserving the destination-only compatibility wrapper.
- [x] Add pure snapshot comparison for interfaces, addresses, routes, policy rules, DNS, resolver ownership, and service state.
- [x] Preserve before/after run identifiers and collector evidence references in comparison results.
- [x] Omit comparisons for collectors that are not complete in both snapshots, preventing false removals from partial data.
- [x] Add validated offline snapshot diagnostics that include structured collection issues.
- [x] Add a non-GUI example showing lifecycle events, cancellation, partial-result inspection, offline diagnosis, and snapshot comparison.
- [x] Add focused unit and public-API tests for route selectors, comparison coverage, provenance, serialization, and offline analysis.

**Exit gate:** met. The non-GUI example exercises progress/lifecycle events, cancellation, partial results, offline diagnosis, and snapshot comparison through the public core API; PR #17 and its CI checks are complete.

### Core D — Diagnostic coverage and platform validation

**Status: implementation and the recorded validation matrix are in place; ConnMan live resolver validation is deferred.** Core D strengthens diagnostic quality rather than adding speculative rules. The detailed API covers all four existing rule codes; fixtures and the isolated namespace integration are implemented. The namespace run passed on Arch Linux; live validation passed on Ubuntu 24.04.5 LTS (systemd), isolated NetworkManager and openresolv resolver profiles on the Ubuntu CI host, and an Alpine Linux v3.22.2 OpenRC QEMU guest. The Alpine v3.22 container smoke remains a separate no-systemd degradation check.

#### D1. Evidence-linked findings and confidence

The public `Finding` remains unchanged and stores evidence as human-readable strings without explicit confidence. The additive API introduces `DetailedFinding`, `FindingCategory`, `FindingConfidence`, `FindingEvidenceRef`, and `diagnose_snapshot_detailed(&Snapshot)`. Detailed findings cover `DNS001`, `ROUTE001-IPV4`, `ROUTE001-IPV6`, and `INSPECT001`. Each finding stores the source snapshot RunId; every reference resolves to an evidence record in that same run, identifies its collector, and carries a field path and observed value. `DetailedFinding::validate_against` first verifies run identity, then validates the snapshot, evidence ID, collector ownership, field path, and current value.

Snapshots now retain optional `SnapshotScope`. A known unfiltered scope is distinct from a filtered scope; a missing scope on older serialized snapshots remains unknown. New snapshots also include individual collection-issue evidence records in addition to collector summaries. This makes route-absence and collection-quality findings traceable without changing the legacy `Finding` type.

- [x] Introduce the additive detailed-finding representation with category, stable code, severity, confidence, summary, recommendation, and evidence references.
- [x] Keep confidence independent from severity. A high-impact observation is not automatically high-confidence.
- [x] Bind detailed findings to the source snapshot RunId and validate evidence references against that exact run, including snapshot integrity, evidence ID, collector ownership, field path, and observed value.
- [x] Define confidence criteria from source quality: complete and internally consistent observations may support high confidence; the known empty-resolver partial result is medium confidence; unavailable or ambiguous evidence is suppressed.
- [x] Preserve the legacy `Finding`, `diagnose(&Report)`, and `diagnose_snapshot(&Snapshot)` compatibility surfaces.
- [x] Persist request scope in Snapshot. Known unfiltered scope may support host-wide route-absence findings; filtered and unknown scope must suppress them.
- [x] Make offline comparison scope-aware: interface/address/route entities are compared only when both snapshots have matching known scopes; mismatches and unknown legacy scopes are explicit omissions.
- [x] Add separate provenance records for structured collection issues so collection-quality findings can link to the exact issue.
- [x] Suppress findings when required collectors are unavailable, unsupported, skipped, timed out, cancelled, failed, or ambiguous. Route rules may use a family whose data completed when the only partial failure belongs to the other IP family.

#### D2. Rule contracts and catalog

The implemented rule contract is published in [diagnostic-rules.md](../diagnostics/diagnostic-rules.md), including stable codes, category, severity, confidence, source prerequisites, evidence paths, suppression conditions, exclusions, and recommendations.

- `DNS001`: no nameserver entries were observed in an available resolver source. This is informational and does not establish that DNS resolution is broken.
- `ROUTE001-IPV4` / `ROUTE001-IPV6`: a global address was observed but no default route for that family was found in the collected tables. This may be intentional, including LAN-only or policy-routed configurations.
- `INSPECT001`: one or more collection warnings mean the report may be incomplete; it is not a diagnosis of a network fault.

Add rule-specific fixtures for the positive case, a normal/intentional configuration, and each unavailable or ambiguous prerequisite. Add new rules only when the source evidence can distinguish the target condition from plausible alternatives.

#### D3. Fixture expansion

The current Core D fixtures cover:

- [x] systemd unit states: loaded/active, loaded/inactive, missing, and incomplete properties; service discovery on a non-systemd platform is explicitly Unsupported rather than an empty service list.
- [x] resolver owner hints for systemd-resolved, NetworkManager, ConnMan, and resolvconf/openresolv targets; relative resolver symlink resolution; regular resolver files and unknown targets.
- [x] policy-routing fields for source/destination prefixes, fwmark/fwmask, UID ranges, input/output interfaces, protocol, alternate tables, action values (lookup/unreachable/goto/blackhole), goto targets, and suppress-prefix-length selectors across IPv4 and IPv6 fixtures.
- [x] tunnel-style interface/address/route shapes such as `wg0` and `tun0`. These fixtures prove that the generic models parse those shapes; they do not claim comprehensive VPN detection or ownership.
- [x] Add fixtures for missing and unreadable resolver sources, empty files, multiple nameservers, duplicate removal, search domains, and resolver options.
- [x] Validate `systemd-resolved` on Ubuntu 24.04.5 LTS and isolated NetworkManager/openresolv resolver profiles on the Ubuntu CI host. These smoke profiles do not claim full native-distribution or cross-manager coverage.
- [ ] (Deferred; excluded from CI and the supported matrix) Live-validate ConnMan resolver ownership; current ConnMan target fixtures are not live validation.

Only observations represented by the current platform sources and public models may be claimed. A fixture validates the parser/model contract, not the behavior of a real manager on a particular distribution.

#### D4. Integration and distribution validation

- [x] Add an opt-in Linux integration test in `tests/netns.rs`. It creates a disposable namespace, raises loopback, adds a dummy interface and test-only address/default route inside that namespace, verifies a kernel route lookup, removes the route inside the namespace, and validates the detailed `ROUTE001-IPV4` evidence. It does not change host routes or DNS.
- [x] Add cleanup through a namespace guard and explicit skip reasons when iproute2, non-interactive sudo, or namespace creation is unavailable.
- [x] Expose the integration test through a separate manual GitHub Actions `workflow_dispatch` input named `run_netns_integration`; normal core tests remain rootless and do not run it.
- [x] Record a successful privileged namespace integration run on the maintainer's Arch Linux host (2026-12-26; 1 passed, 0 failed).
- [x] Live-test an additional systemd distribution: Ubuntu 24.04.5 LTS GitHub-hosted VM (2026-12-26).
- [x] Add a no-systemd smoke run inside an Alpine Linux v3.22 container (2026-12-26); this does not count as an OpenRC host test.
- [x] Live-test a real non-systemd/OpenRC VM: Alpine Linux v3.22.2 QEMU guest (2026-12-27; kernel `6.12.51-0-virt`; `init_system=openrc`; 1 passed, 0 failed).

Recorded live validation: Arch Linux on the maintainer's host (kernel `7.3.11-arch1-2`; all seven collectors complete; zero collection issues; systemd detected; resolver ownership correctly remains unknown for a regular `/etc/resolv.conf` without a recognized target). Ubuntu 24.04.5 LTS on a GitHub-hosted VM passed with systemd and `systemd-resolved` recognized; isolated NetworkManager and openresolv 3.17.4 resolver smoke profiles also passed on the Ubuntu CI host. Alpine Linux v3.22.2 passed as an OpenRC QEMU guest; the Alpine v3.22 container smoke remains separately classified as no-systemd degradation coverage. ConnMan live resolver validation is deferred and excluded from the supported matrix. See [core-d-validation.md](../validation/core-d-validation.md).

**Exit gate:** no high-confidence finding is produced from unavailable or ambiguous evidence; every detailed finding has valid evidence references and documented confidence criteria; fixture and isolated integration tests pass; and every environment described as validated has a recorded result in the validation matrix.

### UI/UX — After the core gates

Only after Core A–D are accepted should the GTK application receive a substantial interaction and visual redesign. The UI phase can then build on stable operations for progress/cancel, selective scans, interface and route exploration, evidence drill-down, snapshot comparison, and explicitly requested checks. The GUI remains a consumer of the core rather than a second implementation of its logic.

## 8. Compatibility and migration

The published `dex-inspector` 0.1.0 crate and release binaries remain valid historical releases. The current repository API is newer than that published crate. New core capabilities should first be additive and covered by public API tests.

The detailed finding types and functions are additive and preserve the legacy `Finding` and compatibility functions. `Snapshot` gains an optional `scope` field with a Serde default, and `SnapshotComparisonOmission` gains an optional `reason` with a Serde default: old serialized snapshots and comparison results remain readable. Omitted scope is treated as unknown. These changes do affect Rust source compatibility for downstream code that constructs `Snapshot` or `SnapshotComparisonOmission` with struct literals; the current published crate is pre-1.0 and predates the interactive snapshot API. These changes must be called out in release notes before publishing the next crate version. Downstream API tests cover the new public scope and comparison contracts, plus legacy snapshot JSON deserialization.

The initial implementation should stay in the existing root Rust library package. A multi-crate workspace split can be reconsidered only when a second platform adapter or an independently reusable core justifies the extra packaging and release complexity.
