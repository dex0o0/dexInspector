# Core D Validation Plan

This document records what is validated today and defines the evidence and environment matrix required to complete Core D. It deliberately separates fixture coverage, CI execution, and live-host validation.

## Current baseline

| Environment | Validation level | Recorded status | What this proves |
|---|---|---|---|
| Arch Linux on the maintainer's machine | Live host | Passed on 2026-12-26; all seven collectors complete, zero collection issues | Kernel `7.3.11-arch1-2`; service manager `systemd`; two nameservers were read from a regular `/etc/resolv.conf`. No recognized resolver path or stub indicator was present, so `owner_hint` correctly remained `unknown` with confidence `unknown`. DNS ownership collection itself completed successfully; this is not a collection failure. |
| GitHub Actions `ubuntu-latest` | CI | Passed on implementation commit `8f89768cd01b0f48b7f5f9948d103b0cce0ab0e4` (2026-12-26): core/GUI formatting, core/GUI Clippy, 87 library tests, 12 CLI tests, 5 public API tests, and 1 GTK test all passed. | This is automated CI validation, not a compatibility guarantee for every Ubuntu network-manager configuration. The namespace job was skipped in that default PR event; a separate privileged run passed on the maintainer's Arch Linux host. Later live platform smoke jobs also passed on Ubuntu 24.04.5 LTS and Alpine 3.22 (container). |
| Fake-platform and parser fixtures | Unit tests | Expanded in this PR | Includes detailed DNS/route/issue provenance rules, family-specific route coverage and issue ownership, unreadable/missing/empty resolver sources, multiple nameservers with search-domain/options parsing, systemd active/inactive/missing states, non-systemd degradation, policy-rule actions and IPv4/IPv6 selectors, and tunnel-style interface/route shapes. These remain model/parser fixtures, not live validation of the corresponding services. |
| Ubuntu 24.04.5 LTS GitHub Actions runner | Live VM smoke | Passed on 2026-12-26 (all 7 collectors complete; zero collection issues) | Kernel `7.0.0-1020-azure`; service manager `systemd`; `/etc/resolv.conf` links to `/run/systemd/resolve/stub-resolv.conf`; owner hint `systemd-resolved` at high confidence; observed nameserver `127.0.0.53`. This is an additional live systemd distribution/environment beyond the maintainer's Arch host. |
| Ubuntu 24.04.5 LTS with NetworkManager profile | Live manager smoke on GitHub Actions runner | Passed on 2026-12-27 | Kernel `7.0.0-1018-aws`; `systemd`; `NetworkManager.service` reported active; a dedicated test veth connection supplied `192.0.2.53`; `/run/NetworkManager/resolv.conf` was generated and linked for the read-only test; owner hint `NetworkManager` at high confidence. Runner interfaces were marked unmanaged and the test link had no default route. This verifies the manager-specific discovery path on an Ubuntu CI host, not a full native NetworkManager distribution matrix. |
| Ubuntu 24.04.5 LTS with openresolv 3.17.4 | Live resolver-manager smoke on GitHub Actions runner | Passed on 2026-12-27 | Kernel `7.0.0-1018-aws`; `systemd`; upstream `openresolv-3.17.4` archive pinned by SHA-256; generated `/run/resolvconf/resolv.conf` was linked for the read-only test; owner hint `resolvconf/openresolv` at high confidence. No long-running manager unit is expected for this profile. |
| Alpine Linux v3.22 container | Non-systemd container smoke | Passed on 2026-12-26 (6 collectors complete; network-services `Unsupported`) | Kernel `7.0.0-1020-azure` (the GitHub runner's shared host kernel); service manager `not_detected`; issue `SERVICE_MANAGER_UNAVAILABLE`; resolver source is a regular `/etc/resolv.conf` with owner hint `unknown`. This proves the explicit no-systemd degradation path inside an Alpine container, not OpenRC service-manager behavior on a real Alpine VM/host. |
| Alpine Linux v3.22.2 VM with OpenRC | Live VM smoke (QEMU on GitHub Actions) | Passed on 2026-12-27; `platform_live` 1 passed, 0 failed | Guest kernel `6.12.51-0-virt`; `init_system=openrc`; service manager detection remains `not_detected` and the network-services collector is explicitly `Unsupported`; resolver owner remains `unknown` because the guest's resolver source provides no recognized manager evidence. This is a real OpenRC guest VM, separate from the container smoke. |
| Disposable network namespace / VM integration | Isolated integration | Passed on the maintainer's Arch Linux host (2026-12-26; 1/1 passed) | `tests/netns.rs` created a disposable namespace and a dummy interface/address/default route, verified kernel route lookup, removed the test-only route inside the namespace, and validated `ROUTE001-IPV4` evidence. The user-reported run completed in 0.46s; a cleanup guard removes the namespace. It is not run in the default rootless test suite. |

Do not describe an environment as supported merely because the project compiles there or because fixture tests model its behavior. Record the exact distribution, release, kernel, service manager, relevant network stack, test date, and result when live validation is performed.

## Diagnostic evidence contract

The `Snapshot` stores evidence records with stable IDs, source kinds, optional subjects, observation timestamps, and descriptions. New collector summaries identify their collector in `subject`; new structured collection issues receive individual `CollectionIssue` evidence records. Legacy evidence without a subject remains supported through the stable collector evidence ID convention.

The detailed API adds `DetailedFinding`, `FindingCategory`, `FindingConfidence`, `FindingEvidenceRef`, and `diagnose_snapshot_detailed(&Snapshot)` while preserving the legacy `Finding` and compatibility functions. Each finding stores its source `RunId`; references carry an evidence ID, collector, report/issue field path, and observed value. `DetailedFinding::validate_against` first requires the exact source run ID, then validates the snapshot, evidence ID, collector ownership, path, and current value.

Snapshot request scope is retained in the optional `Snapshot.scope` field. New snapshots distinguish an unfiltered run from an interface-filtered run. Old serialized snapshots deserialize with unknown scope and cannot produce host-wide route-absence findings. Snapshot comparison also suppresses interface/address/route changes when either scope is unknown or the two scopes differ, and records the omission reason.

A detailed finding must:

- carry a stable rule code and documented severity;
- carry confidence separately from severity;
- reference one or more evidence IDs from the same validated snapshot;
- identify the rule prerequisites and the collectors that supplied them;
- avoid high confidence when a source is partial, unavailable, unsupported, skipped, timed out, cancelled, failed, stale, or ambiguous;
- preserve a clear distinction between “not observed” and “could not observe”;
- provide a cautious recommendation rather than an automatic repair.

Suggested confidence semantics:

| Confidence | Minimum interpretation |
|---|---|
| High | Direct, complete, internally consistent evidence; required collectors completed and no material ambiguity remains. |
| Medium | Relevant evidence is indirect or requires more than one observation to interpret, but plausible alternatives are constrained. |
| Low | Evidence is weak, indirect, or has plausible alternatives. It must not be presented as a confirmed fault. |

When a rule's required evidence is unavailable, the preferred result is no finding or an explicit indeterminate rule outcome, not a negative inference. A missing record is not evidence that the corresponding network configuration does not exist.

### Implemented detailed-rule coverage

- [x] Add `diagnose_snapshot_detailed(&Snapshot)` and additive detailed-finding types.
- [x] `DNS001`: require a complete resolver collector or the single known `DNS_NAMESERVERS_EMPTY` partial outcome, zero item count, consistent structured issue metadata, and resolver provenance. The known partial case is medium confidence.
- [x] `ROUTE001-IPV4` and `ROUTE001-IPV6`: require a complete address collector, a known unfiltered scope, and family-complete route coverage. A partial route collector may support one family only when the recorded failure is isolated to the other family.
- [x] `INSPECT001`: require every included quality issue to have a collector identity and a matching issue evidence record; `DNS_NAMESERVERS_EMPTY` is excluded only when it is represented by an emitted `DNS001`; if DNS prerequisites are inconsistent, the issue remains eligible for `INSPECT001` when its issue provenance is valid.
- [x] Bind each detailed finding to the source snapshot `RunId` and validate every evidence reference against that exact run, including identifier, collector, field path, and current observed value.
- [x] Retain optional request scope. Filtered or unknown scope suppresses route-absence findings; old JSON without the field remains readable.
- [x] Make offline comparison request-scope aware: interface, address, and route entities are compared only for matching known scopes; mismatches and unknown legacy scopes are explicit omissions.
- [x] Preserve the legacy `Finding`, `diagnose(&Report)`, and `diagnose_snapshot(&Snapshot)` API.
- [x] Expand service-manager state, known resolver targets, resolver read-failure/empty/multi-entry parsing, policy-routing selectors/actions across IPv4 and IPv6, tunnel-style address/routes, and non-systemd degradation fixtures.
- [x] Add an opt-in disposable network namespace integration test and a manual GitHub Actions job. It explicitly skips when the required tool or namespace privilege is unavailable.
- [x] Add focused fixtures for unreadable/missing resolver sources, empty files, multiple nameservers, search domains/options, and nameserver deduplication.
- [x] Validate the manager-specific resolver profiles included in the current matrix: `systemd-resolved` on Ubuntu 24.04.5, plus isolated NetworkManager and openresolv 3.17.4 smoke profiles on the Ubuntu 24.04.5 CI host. These are manager smoke tests, not a complete cross-manager or native-distribution matrix.
- [ ] (Deferred; excluded from CI and the validated matrix) Validate a live ConnMan resolver profile. Its fixture/parser coverage remains, but no live-support claim is made.
- [x] Live-test an additional systemd distribution: Ubuntu 24.04.5 LTS on a GitHub-hosted VM (2026-12-26).
- [x] Live-test a non-systemd distribution on a real VM: Alpine Linux v3.22.2 OpenRC guest (QEMU on GitHub Actions, 2026-12-27; kernel `6.12.51-0-virt`; `init_system=openrc`; 1 passed, 0 failed). Keep the Alpine container smoke separately classified.

The exact rule prerequisites and limitations are published in [diagnostic-rules.md](../diagnostics/diagnostic-rules.md).

## Detailed rule catalog

The detailed API currently supports the four rules described in [diagnostic-rules.md](../diagnostics/diagnostic-rules.md). The table below summarizes their required evidence and limitations.

| Rule code | Current observation | Required source coverage | Important limitation |
|---|---|---|---|
| `DNS001` | No nameserver entries were observed in the resolver source. | Resolver collector is complete, or partial solely due to `DNS_NAMESERVERS_EMPTY`, with a matching `ResolvConf` evidence record. | Complete source coverage is high confidence; the known empty-list partial outcome is medium confidence. This does not prove DNS resolution is unavailable; a local resolver or another configuration source may be in use. |
| `ROUTE001-IPV4` | A global IPv4 address exists but no IPv4 default route was observed. | Address collector complete; IPv4 route data complete; known unfiltered request scope. An IPv6-only route failure does not invalidate IPv4 coverage. | May be intentional for LAN-only or policy-routed hosts. |
| `ROUTE001-IPV6` | A global IPv6 address exists but no IPv6 default route was observed. | Address collector complete; IPv6 route data complete; known unfiltered request scope. An IPv4-only route failure does not invalidate IPv6 coverage. | May be intentional for LAN-only or policy-routed hosts. |
| `INSPECT001` | One or more structured collection-quality issues occurred. | Every included issue has collector identity and a matching issue evidence record in this snapshot. The known `DNS_NAMESERVERS_EMPTY` observation is excluded and represented by `DNS001`. | High confidence in the existence of the quality issue records, not in any inferred network fault. |

The exact implementation must use structured collector outcomes and issue codes wherever available. It must not rely solely on matching human-readable diagnostic messages when a typed status is available.

## Fixture matrix and current coverage

| Area | Covered by the current fixtures | Still required before broader claims |
|---|---|---|
| Network managers and service manager | Loaded/active, loaded/inactive, missing and incomplete unit-property parsing; non-systemd collection is explicitly Unsupported. | Live behavior across different service-manager versions and distributions; additional manager combinations. |
| VPN-related observations | Generic `wg0`/`tun0` interface addresses and routes plus alternate routing tables are parsed. | No VPN ownership or comprehensive VPN detection is implemented. Add such claims only with a dedicated supported source/model. |
| Policy routing | Source/destination prefixes, fwmark/fwmask, UID range, input/output interface, IP protocol, alternate-table parsing, lookup/unreachable/goto/blackhole actions, goto targets, and suppress-prefix-length parsing across IPv4 and IPv6 fixtures. | Representative live multi-table configurations on additional distributions. |
| Resolver configuration | Known systemd-resolved, NetworkManager, ConnMan, and resolvconf/openresolv target families; relative symlink normalization; regular files; missing and unreadable files; empty sources; multiple nameservers; search domains/options and deduplication. | Manager-specific live arrangements and additional cross-manager combinations. |
| Collection completeness | Complete, partial, unavailable, unsupported, skipped, timed out, cancelled, and failed outcomes; family-specific partial route coverage. | Additional cross-collector combinations beyond the contradictory-summary and invalid-envelope cases now covered. |
| Evidence integrity | Duplicate IDs and detailed-finding checks for dangling IDs, wrong collectors, wrong source kinds, wrong observed values, and missing or mismatched issue provenance. | Sustained fuzz campaigns; fixtures for any future explicit cross-version migration policy. |

Each detailed diagnostic rule must have a triggering fixture, a normal/intentional fixture, and fixtures for every missing or ambiguous prerequisite that could otherwise produce a false positive. The empty-resolver observation must produce `DNS001` without being repeated as `INSPECT001`.

## Snapshot import, generated-input, and fuzz coverage

The checked-in `tests/fixtures/snapshots/v1_without_scope.json` is a version-1
snapshot captured before the optional `scope` field existed. Import must retain
`scope = None`; it must not infer an unfiltered scope or rewrite the schema
version. Future or unsupported schema versions remain rejected by
`Snapshot::validate()`.

The API tests generate valid run identifiers and interface filters across
their documented length boundaries, serialize the resulting snapshots, and
verify that validation and JSON round-trips preserve the original values. The
Core D regression tests cover contradictory collector summaries, inconsistent
issue metadata, and invalid imported envelopes.

A separate libFuzzer target is available at
`fuzz/fuzz_targets/snapshot_import.rs`. It accepts arbitrary byte input,
attempts JSON deserialization, validates successfully decoded snapshots, and
checks detailed findings against the same source snapshot. Run it manually with:

```sh
rustup toolchain install nightly --component rust-src
cargo install cargo-fuzz --locked
cargo +nightly fuzz run snapshot_import -- -max_len=262144
```

Fuzz campaigns are intentionally outside the default CI job. Preserve every
minimized crash as a deterministic regression fixture before changing the
implementation. No fuzz campaign result is claimed by the presence of this
harness alone.

## Isolated integration strategy

Use disposable Linux network namespaces for tests that need real kernel route behavior. The current opt-in integration test does the following:

1. Checks for iproute2 and non-interactive sudo; it skips with a precise reason if tools or namespace privileges are unavailable.
2. Creates a uniquely named disposable network namespace and raises loopback.
3. Creates a dummy interface, assigns a documentation-only test address, and adds a test-only default route entirely inside that namespace.
4. Runs the inspector and a kernel route lookup from a child process inside the namespace.
5. Deletes that test-only route inside the namespace, runs the inspector again, and validates the detailed `ROUTE001-IPV4` evidence.
6. Removes the namespace with a cleanup guard on success or test failure.
7. Never changes host addresses, routes, resolver configuration, firewall, NetworkManager profile, or service state.

Run locally with `sudo -v` followed by `DEX_INSPECTOR_NETNS_TESTS=1 cargo test --test netns -- --nocapture`. The GitHub Actions workflow exposes this check as a manual `workflow_dispatch` input named `run_netns_integration`. Ordinary unit tests remain rootless, offline, deterministic, and independent of the live network. The maintainer ran this test on Arch Linux on 2026-12-26; the result was `1 passed; 0 failed` (0.46s). The namespace run did not record the Arch kernel version; the separate live platform run recorded `7.3.11-arch1-2`.

## Live platform and resolver validation harness

`tests/platform_live.rs` is an opt-in, read-only test for a real Linux environment. It runs the default inspection, validates the resulting snapshot, executes `diagnose_snapshot_detailed`, and validates every emitted finding against the exact source snapshot. Its JSON output records the distribution, kernel release, service-manager result and unit states, resolver symlink/canonical target, owner hint, detailed findings, and collection issues. Set `DEX_INSPECTOR_LIVE_VALIDATION=1` to enable it. Optional expectations turn observations into assertions:

- `DEX_INSPECTOR_EXPECT_SERVICE_MANAGER=systemd` asserts systemd discovery.
- `DEX_INSPECTOR_EXPECT_SERVICE_MANAGER=not_detected` asserts the explicit non-systemd degradation path.
- `DEX_INSPECTOR_EXPECT_DNS_OWNER` can assert `systemd-resolved`, `NetworkManager`, `ConnMan`, `resolvconf/openresolv`, or `unknown` for the resolver arrangement actually configured on that host.
- `DEX_INSPECTOR_EXPECT_NETWORK_MANAGER_UNIT` can require a specific reported unit, such as `NetworkManager.service` or `connman.service`; the unit must be present in the collected service list.
- `DEX_INSPECTOR_EXPECT_NETWORK_MANAGER_STATE` asserts that unit's `ActiveState` (for example `active` or `inactive`). It defaults to `active` when an expected unit is supplied.
- `DEX_INSPECTOR_EXPECT_INIT_SYSTEM` asserts the observed init system (`systemd` or `openrc`) in addition to the service-manager result.

Example on a target systemd host:

```sh
DEX_INSPECTOR_LIVE_VALIDATION=1 \\
DEX_INSPECTOR_EXPECT_SERVICE_MANAGER=systemd \\
DEX_INSPECTOR_EXPECT_DNS_OWNER=systemd-resolved \\
cargo test --test platform_live -- --nocapture
```

Use the DNS owner that matches the host's real configuration; do not copy the example value blindly. To validate manager-specific arrangements, run this test on separate hosts/VMs where each manager is actually configured. A passing test on one host proves only that host's observed arrangement, not every possible NetworkManager/systemd-resolved/ConnMan/openresolv combination. The test never rewrites `/etc/resolv.conf`, starts/stops services, or changes network settings.

For a host that actually runs NetworkManager and uses its resolver file:

```sh
DEX_INSPECTOR_LIVE_VALIDATION=1 \
DEX_INSPECTOR_EXPECT_SERVICE_MANAGER=systemd \
DEX_INSPECTOR_EXPECT_NETWORK_MANAGER_UNIT=NetworkManager.service \
DEX_INSPECTOR_EXPECT_NETWORK_MANAGER_STATE=active \
DEX_INSPECTOR_EXPECT_DNS_OWNER=NetworkManager \
cargo test --test platform_live -- --nocapture
```

Use the corresponding ConnMan unit and owner only on a host where ConnMan is
actually running and owns the resolver arrangement. For openresolv, assert
`DEX_INSPECTOR_EXPECT_DNS_OWNER=resolvconf/openresolv`; there may be no
long-running network-manager unit to assert. These are host assertions, not
synthetic fixture substitutions. The harness never starts, stops, or
reconfigures the named manager.

CI live smoke results: Ubuntu 24.04.5 LTS VM passed with `systemd-resolved` on 2026-12-26; manager-specific NetworkManager and openresolv 3.17.4 profiles passed on 2026-12-27, each producing a resolver file whose owner hint was validated at high confidence. The NetworkManager profile additionally asserted `NetworkManager.service` active. A separate Alpine Linux v3.22.2 QEMU guest passed on 2026-12-27 with `init_system=openrc`; the existing Alpine v3.22 container smoke also passed but remains separately classified. ConnMan live resolver validation is deferred after repeated CI environment/setup failures, removed from the CI matrix, and is not considered supported or validated. The maintainer's separate Arch Linux live test passed with all seven collectors complete and zero collection issues; DNS owner remained unknown because `/etc/resolv.conf` was a regular file without recognized ownership evidence.

## Completion checklist

- [x] Publish the detailed rule catalog with stable codes, prerequisites, confidence, evidence paths, limitations, and suppression conditions.
- [x] Add structured findings for all four current rule codes while preserving legacy APIs.
- [x] Validate detailed references against snapshot evidence IDs, collector ownership, field paths, and current values.
- [x] Persist request scope and suppress route-absence claims for filtered or legacy unknown-scope snapshots.
- [x] Add individual provenance records for structured collection issues and require them for `INSPECT001`.
- [x] Expand service-manager state, resolver target, policy-routing, tunnel-interface, and non-systemd fixtures.
- [x] Add an opt-in disposable namespace integration test with cleanup and an explicit skip path.
- [x] Expand missing/unreadable resolver file, empty-file, multi-nameserver, search-domain/options, and deduplication fixtures.
- [x] Run detailed diagnostics against live snapshots and validate every emitted evidence reference against its source snapshot.
- [x] Test imported legacy snapshots without `scope`: preserve safe DNS observations while suppressing host-wide route-absence findings.
- [x] Document snapshot, report, comparison, and detailed-diagnostic schema evolution for downstream consumers.
- [x] Validate the NetworkManager resolver arrangement with an active `NetworkManager.service` and generated resolver file on the Ubuntu 24.04.5 CI host (2026-12-27).
- [x] Validate the openresolv 3.17.4 resolver arrangement with its generated resolver file on the Ubuntu 24.04.5 CI host (2026-12-27).
- [ ] (Deferred; excluded from CI and the supported validation matrix) Validate a live ConnMan resolver arrangement. Existing target/parser fixtures do not constitute live validation.
- [x] Record an actual successful namespace integration run on the maintainer's Arch Linux host (2026-12-26; 1 passed, 0 failed).
- [x] Live-test Arch Linux on the maintainer's host (2026-12-26; kernel `7.3.11-arch1-2`): all seven collectors complete, zero collection issues, systemd detected, and DNS ownership conservatively left `unknown` for a regular resolver file without recognized evidence.
- [x] Live-test an additional systemd distribution: Ubuntu 24.04.5 LTS (GitHub Actions VM, 2026-12-26); all seven collectors complete, zero collection issues, `systemd-resolved` recognized at high confidence.
- [x] Live-test a non-systemd/OpenRC distribution on a real VM: Alpine Linux v3.22.2 QEMU guest (2026-12-27; kernel `6.12.51-0-virt`; `init_system=openrc`; 1 passed, 0 failed). The Alpine v3.22 container smoke remains a separate degradation check.
- [x] Record the available exact release/kernel, service manager, test date, and results for the Arch live platform run, Ubuntu VM, and Alpine container smoke. The earlier Arch namespace run did not capture its exact release/kernel.
- [x] Add a live platform validation harness and CI smoke jobs for Ubuntu 24.04 (systemd) and Alpine 3.22 (no systemd); keep their results distinct from full-host validation.

**Core D exit gate:** no high-confidence finding is produced from unavailable or ambiguous evidence; detailed findings resolve to valid evidence in their snapshot; all documented supported environments pass the recorded validation matrix.
