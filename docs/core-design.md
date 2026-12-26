# DexInspector Core Design

**Status: target architecture with Core A and Core B implemented; combined CI passed.** Real-host validation and the next hardening refinements remain. The checklist below separates implemented behavior from remaining validation.

**Core A:** typed request/result/error/status/event/cancellation contracts, versioned snapshots, and validated JSON deserialization are implemented in `src/api.rs`.

**Core B implementation checkpoint:** the repository now has seven independent collectors in `src/collectors.rs`, an internal fakeable `Platform` boundary and Linux adapter in `src/platform.rs`, and the orchestration engine in `src/engine.rs`. `Inspector::linux`, `run`, and `run_with_observer` connect the request/event contracts to the Linux collectors. Legacy `inspect` and `explain_route` are compatibility wrappers over the same bounded platform path. Collectors return separate complete/partial/unavailable/unsupported/timed-out/skipped/cancelled/failed states; source issues do not erase successful sections. The adapter uses only typed allowlisted commands, no shell, output limits, command deadlines, and child-process cancellation. Fixture tests cover full snapshots, selective collectors, partial route-family failure, collector deadlines, cancellation, optional-source skipping, relative resolver symlinks, and event order. Combined CI passed on commit `c6e3da3` (run `51928057835`). Real-host smoke testing remains pending.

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
- **Distribution matrix:** Arch plus at least one other systemd distribution and one non-systemd environment before declaring broad support.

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

**Status: implemented on this PR; combined CI passed.**

- [x] Split discovery into independent collectors for interfaces, addresses, routes, policy rules, DNS configuration, DNS ownership, and services.
- [x] Add an internal fakeable filesystem/command platform port and a Linux adapter.
- [x] Restrict subprocesses to typed allowlisted commands; never pass caller-provided raw commands or use a shell.
- [x] Add command deadlines, output caps, cooperative cancellation, and child-process termination.
- [x] Enforce per-collector deadlines and preserve unaffected report sections on recoverable failures.
- [x] Connect legacy `inspect` and `explain_route` APIs to the same engine/platform path.
- [x] Add fixture tests for full snapshots, selective execution, partial source failure, timeout, cancellation, and optional-source skip behavior.
- [x] Verify core/GUI formatting, Clippy, and tests on the combined Core A+B revision (CI run `51928057835`).
- [x] Validate the real Linux adapter on the maintainer's Arch desktop, including regular-file DNS ownership handling.
- [ ] Refine monotonic-clock/test-port injection.

**Exit gate:** every collector is fixture-testable without reading the developer's host; command and collector deadlines are enforced; one failed optional source cannot discard successful data.

### Core C — Interactive operations

**Status: implemented on `master`; CI passed in PR #17 (run `51947317762`).**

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

- Improve evidence references, confidence, and rule documentation.
- Expand manager, VPN, policy-routing, resolver, and non-systemd fixtures.
- Add namespace/VM integration tests and cross-distro validation.

**Exit gate:** no high-confidence finding is produced from unavailable or ambiguous evidence; documented supported environments pass the validation matrix.

### UI/UX — After the core gates

Only after Core A–D are accepted should the GTK application receive a substantial interaction and visual redesign. The UI phase can then build on stable operations for progress/cancel, selective scans, interface and route exploration, evidence drill-down, snapshot comparison, and explicitly requested checks. The GUI remains a consumer of the core rather than a second implementation of its logic.

## 8. Compatibility and migration

The published `dex-inspector` 0.1.0 crate and release binaries remain valid historical releases. The current repository API is newer than that published crate. New core capabilities should first be additive and covered by public API tests.

Before changing public structs or serialized field meanings, decide whether the change is additive or breaking. Document the decision, update examples and README installation guidance, and publish a new crate version only after the release workflow and downstream API tests pass.

The initial implementation should stay in the existing root Rust library package. A multi-crate workspace split can be reconsidered only when a second platform adapter or an independently reusable core justifies the extra packaging and release complexity.
