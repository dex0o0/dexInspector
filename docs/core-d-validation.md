# Core D Validation Plan

This document records what is validated today and defines the evidence and environment matrix required to complete Core D. It deliberately separates fixture coverage, CI execution, and live-host validation.

## Current baseline

| Environment | Validation level | Recorded status | What this proves |
|---|---|---|---|
| Arch Linux on the maintainer's machine | Live host | Completed for the current seven-collector inspection | The Linux adapter successfully collected interfaces, addresses, routes, policy rules, DNS configuration, resolver ownership, and network-service state in the observed run. The run reported all seven collectors complete, zero collection issues, and no offline findings. |
| GitHub Actions `ubuntu-latest` | CI | Automated checks pass | Formatting, Clippy, core tests, and GTK tests pass in the CI environment. This is not a live compatibility test of multiple Ubuntu network-manager configurations. |
| Fake-platform and parser fixtures | Unit tests | Existing coverage; Core D expansion pending | Covered inputs can be tested deterministically without inspecting or mutating the maintainer's host. |
| Additional systemd distribution | Live VM/host | Not yet recorded | Required before claiming broader live support. Debian stable or Fedora are candidate targets, not yet validated. |
| Non-systemd distribution | Live VM/host | Not yet recorded | Required to verify service discovery degrades explicitly and collectors remain useful without systemd. Alpine with OpenRC is a candidate, not yet validated. |
| Disposable network namespace / VM integration | Isolated integration | Not yet implemented as a recorded matrix | Required to exercise realistic route and policy-routing observations without touching the active host. |

Do not describe an environment as supported merely because the project compiles there or because fixture tests model its behavior. Record the exact distribution, release, kernel, service manager, relevant network stack, test date, and result when live validation is performed.

## Diagnostic evidence contract

The current `Snapshot` contains evidence records with an ID, source kind, optional subject, observation timestamp, and description. Engine-generated records remain collector-level summaries, but now identify the collector in `subject`. The legacy `Finding` type still contains human-readable evidence strings and does not expose confidence. The first Core D slice adds `DetailedFinding`, `FindingConfidence`, `FindingEvidenceRef`, and `diagnose_snapshot_detailed(&Snapshot)` without changing the legacy public model or serialized report shape. Each detailed reference carries the supporting report field path and observed value while pointing to a validated snapshot evidence ID. This is an additive bridge; future rules may require more granular, independently addressable observation records.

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

### First implementation slice

- [x] Add `diagnose_snapshot_detailed(&Snapshot)` and additive detailed-finding types.
- [x] Emit `DNS001` only when the resolver collector completed, or was partial solely due to `DNS_NAMESERVERS_EMPTY` being observed, and a matching resolver provenance record exists.
- [x] Mark the empty-nameserver partial case as medium confidence; do not convert unavailable, skipped, failed, or ambiguous resolver collection into a finding.
- [x] Include references to `report.dns.source` and `report.dns.nameservers`, each linked to the snapshot's resolver evidence ID.
- [ ] Persist request scope (especially `interface_filter`) before enabling detailed route-absence findings. A selected/filtered snapshot cannot establish that no default route exists elsewhere.
- [ ] Extend detailed evidence coverage to route and collection-quality rules, then expand field-level evidence generation for other collector observations.

The first API intentionally emits only `DNS001`. The legacy diagnosis API continues to expose the existing rule set.

## Initial rule catalog to formalize

The current implementation has a deliberately small set of rules. Core D should document and fixture-test these before expanding the catalog.

| Rule code | Current observation | Required source coverage | Important limitation |
|---|---|---|---|
| `DNS001` | No nameserver entries were observed in the resolver source. | Resolver collector is complete, or partial solely due to `DNS_NAMESERVERS_EMPTY`, with a matching `ResolvConf` evidence record. | Complete source coverage is high confidence; the known empty-list partial outcome is medium confidence. This does not prove DNS resolution is unavailable; a local resolver or another configuration source may be in use. |
| `ROUTE001-IPV4` | A global IPv4 address exists but no IPv4 default route was observed. | Address collection and IPv4 route collection must be complete. | May be intentional for LAN-only or policy-routed hosts. |
| `ROUTE001-IPV6` | A global IPv6 address exists but no IPv6 default route was observed. | Address collection and IPv6 route collection must be complete. | May be intentional for LAN-only or policy-routed hosts. |
| `INSPECT001` | Collection diagnostics indicate that some report data may be incomplete. | One or more collection issues/diagnostics are present. | Reports an inspection limitation, not a network fault. |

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

Integration tests are opt-in until CI has a suitably isolated runner and the cleanup behavior has been demonstrated. Ordinary unit tests must remain rootless, offline, deterministic, and independent of the live network.

## Completion checklist

- [ ] Publish the current rule catalog and document each rule's prerequisites, confidence, evidence, limitations, and stable code.
- [x] Add the initial additive structured finding result for `DNS001`, with validated evidence references and explicit confidence.
- [ ] Extend structured findings to the remaining rules only after their source coverage and request scope are represented explicitly.
- [ ] Ensure rules distinguish empty data from unavailable or incomplete collection.
- [ ] Expand manager, VPN-related, policy-routing, resolver, and non-systemd fixtures.
- [ ] Add isolated namespace/VM integration coverage with reliable cleanup.
- [ ] Live-test at least one additional systemd distribution.
- [ ] Live-test at least one non-systemd distribution.
- [ ] Record exact versions, service manager, test date, and results for each environment.
- [ ] Keep README, architecture notes, and roadmap synchronized with the actual tested matrix.

**Core D exit gate:** no high-confidence finding is produced from unavailable or ambiguous evidence; detailed findings resolve to valid evidence in their snapshot; all documented supported environments pass the recorded validation matrix.
