# Core D Validation Plan

This document records what is validated today and defines the evidence and environment matrix required to complete Core D. It deliberately separates fixture coverage, CI execution, and live-host validation.

## Current baseline

| Environment | Validation level | Recorded status | What this proves |
|---|---|---|---|
| Arch Linux on the maintainer's machine | Live host | Completed for the current seven-collector inspection | The Linux adapter successfully collected interfaces, addresses, routes, policy rules, DNS configuration, resolver ownership, and network-service state in the observed run. The run reported all seven collectors complete, zero collection issues, and no offline findings. |
| GitHub Actions `ubuntu-latest` | CI | Automated checks pass | Formatting, Clippy, core tests, and GTK tests pass in the CI environment. This is not a live compatibility test of multiple Ubuntu network-manager configurations. |
| Fake-platform and parser fixtures | Unit tests | Expanded in this PR | Includes detailed DNS/route/issue provenance rules, family-specific route coverage, systemd active/inactive/missing states, non-systemd degradation, known resolver target families, policy-rule selectors, and tunnel-style interface/route shapes. These remain model/parser fixtures, not live validation of the corresponding services. |
| Additional systemd distribution | Live VM/host | Not yet recorded | Required before claiming broader live support. Debian stable or Fedora are candidate targets, not yet validated. |
| Non-systemd distribution | Live VM/host | Not yet recorded | Required to verify service discovery degrades explicitly and collectors remain useful without systemd. Alpine with OpenRC is a candidate, not yet validated. |
| Disposable network namespace / VM integration | Isolated integration | Opt-in test implemented; live run not yet recorded | `tests/netns.rs` creates a disposable namespace and a dummy interface/address/default route inside it, runs the inspector in that namespace, and removes the namespace with a cleanup guard. It is not run in the default rootless test suite. |

Do not describe an environment as supported merely because the project compiles there or because fixture tests model its behavior. Record the exact distribution, release, kernel, service manager, relevant network stack, test date, and result when live validation is performed.

## Diagnostic evidence contract

The `Snapshot` stores evidence records with stable IDs, source kinds, optional subjects, observation timestamps, and descriptions. New collector summaries identify their collector in `subject`; new structured collection issues receive individual `CollectionIssue` evidence records. Legacy evidence without a subject remains supported through the stable collector evidence ID convention.

The detailed API adds `DetailedFinding`, `FindingCategory`, `FindingConfidence`, `FindingEvidenceRef`, and `diagnose_snapshot_detailed(&Snapshot)` while preserving the legacy `Finding` and compatibility functions. References carry an evidence ID, collector, report/issue field path, and observed value. `DetailedFinding::validate_against` validates the snapshot, evidence ID, collector ownership, path, and current value.

Snapshot request scope is retained in the optional `Snapshot.scope` field. New snapshots distinguish an unfiltered run from an interface-filtered run. Old serialized snapshots deserialize with unknown scope and cannot produce host-wide route-absence findings.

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
- [x] `INSPECT001`: require every issue to have a collector identity and a matching issue evidence record; confidence describes the existence of the recorded issues, not a network fault.
- [x] Validate each evidence reference against the same snapshot, including identifier, collector, field path, and current observed value.
- [x] Retain optional request scope. Filtered or unknown scope suppresses route-absence findings; old JSON without the field remains readable.
- [x] Preserve the legacy `Finding`, `diagnose(&Report)`, and `diagnose_snapshot(&Snapshot)` API.
- [x] Expand service-manager state, known resolver target, policy-routing selector, tunnel-style address/route, and non-systemd degradation fixtures.
- [x] Add an opt-in disposable network namespace integration test and a manual GitHub Actions job. It explicitly skips when the required tool or namespace privilege is unavailable.
- [ ] Expand remaining resolver-file layouts (unreadable/missing sources, multiple nameservers, and manager-specific live arrangements) with focused fixtures.
- [ ] Live-test another systemd distribution and a non-systemd distribution before claiming broader support.
- [ ] Live-test another systemd distribution and a non-systemd distribution before claiming broader support.

The exact rule prerequisites and limitations are published in [diagnostic-rules.md](diagnostic-rules.md).

## Detailed rule catalog

The detailed API currently supports the four rules described in [diagnostic-rules.md](diagnostic-rules.md). The table below summarizes their required evidence and limitations.

| Rule code | Current observation | Required source coverage | Important limitation |
|---|---|---|---|
| `DNS001` | No nameserver entries were observed in the resolver source. | Resolver collector is complete, or partial solely due to `DNS_NAMESERVERS_EMPTY`, with a matching `ResolvConf` evidence record. | Complete source coverage is high confidence; the known empty-list partial outcome is medium confidence. This does not prove DNS resolution is unavailable; a local resolver or another configuration source may be in use. |
| `ROUTE001-IPV4` | A global IPv4 address exists but no IPv4 default route was observed. | Address collector complete; IPv4 route data complete; known unfiltered request scope. An IPv6-only route failure does not invalidate IPv4 coverage. | May be intentional for LAN-only or policy-routed hosts. |
| `ROUTE001-IPV6` | A global IPv6 address exists but no IPv6 default route was observed. | Address collector complete; IPv6 route data complete; known unfiltered request scope. An IPv4-only route failure does not invalidate IPv6 coverage. | May be intentional for LAN-only or policy-routed hosts. |
| `INSPECT001` | One or more structured collection issues occurred. | Every issue has collector identity and a matching issue evidence record in this snapshot. | High confidence in the issue records, not in any inferred network fault. |

The exact implementation must use structured collector outcomes and issue codes wherever available. It must not rely solely on matching human-readable diagnostic messages when a typed status is available.

## Fixture matrix

| Area | Required cases |
|---|---|
| Network managers | NetworkManager and systemd-networkd present, active, inactive, missing, and unknown states; contradictory or incomplete unit properties. |
| VPN-related observations | Tunnel-style interfaces and routes, multiple routing tables, and available VPN service metadata. Do not claim comprehensive VPN detection unless the platform source and public model explicitly support it. |
| Policy routing | Multiple tables; source and destination selectors; fwmark/fwmask; UID ranges; input/output interface selectors; unreachable and non-default actions; IPv4/IPv6 separation. |
| Resolver configuration | Regular file; absolute and relative symlinks; missing or unreadable file; systemd-resolved stub; NetworkManager resolver target; resolvconf/openresolv target; multiple nameservers; empty nameserver list; unknown target. |
| Service manager | systemd present and usable; systemd command missing or failing; non-systemd host; service data unavailable. No-systemd must not be rendered as proof that every service is inactive. |
| Collection completeness | Complete, partial, unavailable, unsupported, skipped, timed out, cancelled, and failed collector outcomes; mixed successful and failed sources. |
| Evidence integrity | Duplicate IDs, dangling references, evidence from the wrong snapshot, missing source details, and imported evidence. |

Each diagnostic rule needs at least a triggering fixture, a normal/intentional fixture, and fixtures for every missing or ambiguous prerequisite that could otherwise produce a false positive.

## Isolated integration strategy

Use disposable Linux network namespaces or VMs for integration tests that need real kernel route behavior.

1. Check for required tools and privileges before starting; skip with a precise reason when unavailable.
2. Create a uniquely named disposable namespace and any veth links entirely inside the test setup.
3. Exercise read-only collection and route-query behavior against that isolated topology.
4. Keep all route/address/resolver mutations inside the disposable namespace or VM.
5. Clean up namespace and temporary resources on success, failure, and interruption.
6. Never change the host's active routes, DNS configuration, firewall, NetworkManager profile, or service state as a test shortcut.

The repository includes an opt-in `tests/netns.rs` integration test. Run it locally with `DEX_INSPECTOR_NETNS_TESTS=1 cargo test --test netns -- --nocapture` after authorizing non-interactive sudo (for example, `sudo -v`). The GitHub Actions workflow exposes a separate manual `workflow_dispatch` input named `run_netns_integration`. The test creates only a disposable network namespace and a dummy interface inside that namespace; cleanup is attempted by a drop guard. It skips with an explicit reason if iproute2, non-interactive sudo, or namespace creation is unavailable. Ordinary unit tests remain rootless, offline, deterministic, and independent of the live network.

## Completion checklist

- [x] Publish the detailed rule catalog with stable codes, prerequisites, confidence, evidence paths, limitations, and suppression conditions.
- [x] Add structured findings for all four current rule codes while preserving legacy APIs.
- [x] Validate detailed references against snapshot evidence IDs, collector ownership, field paths, and current values.
- [x] Persist request scope and suppress route-absence claims for filtered or legacy unknown-scope snapshots.
- [x] Add individual provenance records for structured collection issues and require them for `INSPECT001`.
- [x] Expand service-manager state, resolver target, policy-routing, tunnel-interface, and non-systemd fixtures.
- [x] Add an opt-in disposable namespace integration test with cleanup and an explicit skip path.
- [ ] Expand missing/unreadable resolver file and multi-nameserver fixtures.
- [ ] Record an actual successful namespace integration run.
- [ ] Expand manager, VPN-related, policy-routing, resolver, and non-systemd fixtures.
- [ ] Add isolated namespace/VM integration coverage with reliable cleanup.
- [ ] Live-test at least one additional systemd distribution.
- [ ] Live-test at least one non-systemd distribution.
- [ ] Record exact versions, service manager, test date, and results for each environment.
- [ ] Keep README, architecture notes, and roadmap synchronized with the actual tested matrix.

**Core D exit gate:** no high-confidence finding is produced from unavailable or ambiguous evidence; detailed findings resolve to valid evidence in their snapshot; all documented supported environments pass the recorded validation matrix.
