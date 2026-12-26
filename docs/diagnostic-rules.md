# Detailed Diagnostic Rule Catalog

This catalog is the contract for the snapshot-based detailed diagnostics API:
`diagnose_snapshot_detailed(&Snapshot)`. It is intentionally conservative and
offline. It does not test external reachability, query DNS, probe remote hosts,
or make configuration changes.

The legacy `diagnose(&Report)` and `diagnose_snapshot(&Snapshot)` APIs remain
available and preserve their existing `Finding` output. The detailed API adds
category, explicit confidence, field paths, observed values, and references to
the exact snapshot's evidence records.

## Confidence and severity

Severity describes the importance of an observation. Confidence describes how
strongly the snapshot supports it. They are independent.

| Confidence | Contract |
| --- | --- |
| High | Required source coverage is complete for the specific rule, metadata is internally consistent, and all referenced evidence resolves to the same snapshot. |
| Medium | The observation is directly supported, but the source reports a narrow, known partial condition that does not invalidate the observed value. |
| Low | Evidence is indirect or ambiguous. Low-confidence findings should remain informational and must not be described as confirmed faults. |

Missing or failed collection is not evidence of absence. The detailed API
suppresses a rule whenever its required source cannot establish the relevant
condition.

## Rule catalog

| Code | Category / severity | Observation | Required coverage and confidence | Evidence references | Important limitations |
| --- | --- | --- | --- | --- | --- |
| `DNS001` | DNS / Info | No nameserver entries were observed in the resolver source. | DNS collector is Complete with zero items and no issues (High), or Partial solely because of `DNS_NAMESERVERS_EMPTY` (Medium). Snapshot must contain the resolver collector evidence record. | `report.dns.source`; `report.dns.nameservers`; and, for the known partial case, `issues[index]` linked to its individual issue evidence. | Does not prove DNS resolution is unavailable. A local resolver, another source, or application-specific resolver may be in use. |
| `ROUTE001-IPV4` | Routing / Info | A global IPv4 address exists but no IPv4 default route was observed. | Address collector must be Complete. IPv4 route collection must be complete. A Partial route collector is acceptable only when the only route issue belongs to IPv6. Snapshot scope must explicitly represent an unfiltered interface view. High confidence. | Every matching global IPv4 address under `report.interfaces`; the IPv4 default-route absence under `report.routes[family=ipv4].default_route`. | May be intentional on LAN-only or policy-routed systems. The check includes collected routing tables but is not a reachability test. |
| `ROUTE001-IPV6` | Routing / Info | A global IPv6 address exists but no IPv6 default route was observed. | Address collector must be Complete. IPv6 route collection must be complete. A Partial route collector is acceptable only when the only route issue belongs to IPv4. Snapshot scope must explicitly represent an unfiltered interface view. High confidence. | Every matching global IPv6 address under `report.interfaces`; the IPv6 default-route absence under `report.routes[family=ipv6].default_route`. | May be intentional on LAN-only or policy-routed systems. The check includes collected routing tables but is not a reachability test. |
| `INSPECT001` | Collection quality / Warning when any quality issue is Warning or Error; otherwise Info | One or more structured collection-quality issues occurred. | Every included issue must have a collector identity and a matching `CollectionIssue` evidence record in the same snapshot. `DNS_NAMESERVERS_EMPTY` is excluded only when the issue is actually referenced by an emitted `DNS001`; if DNS rule prerequisites are inconsistent or its provenance cannot be validated, the issue remains eligible for `INSPECT001` when its own provenance is valid. High confidence in the existence of the remaining issue records, not in any inferred network fault. | Each included `issues[index]` entry, linked to its individual issue evidence record. | Reports an inspection limitation, not a network fault. It is suppressed when any included issue lacks traceable provenance. |

## Request-scope semantics

New snapshots record an optional `SnapshotScope`:

- `Some(SnapshotScope { interface_filter: None })` means the inspection was
  explicitly unfiltered and may support host-wide route-absence findings.
- `Some(SnapshotScope { interface_filter: Some(name) })` means the report is
  interface-filtered. The detailed route-absence rules are suppressed.
- `None` means the scope is unknown, which is how pre-Core-D snapshots are
  deserialized. Route-absence rules are suppressed for these snapshots.

The scope is serialized with a default for backward compatibility. Older JSON
snapshots that omit the field remain readable, but are not silently treated as
unfiltered. Snapshot comparison also requires the same known scope for
interfaces, addresses, and routes. A filtered/full or different-filter
comparison is emitted as omitted coverage with an explicit reason. DNS,
policy-rule, resolver-ownership, and service comparisons are not tied to the
interface filter.

## Evidence integrity

Every detailed finding also stores the source snapshot's `RunId`. Every
evidence reference contains:

- `evidence_id`: an identifier from the source snapshot's evidence array;
- `collector`: the collector expected to own the evidence;
- `field_path`: the stable report/issue path used by the rule;
- `observed_value`: the value used by the rule.

`DetailedFinding::validate_against` first requires the exact source run ID,
then validates snapshot validity, evidence-ID resolution, collector ownership,
field path, and the current snapshot value. It rejects validation against a
different snapshot run, dangling references, cross-collector references, and
value-mismatched references.

Engine-generated collector summary records identify their collector in
`Evidence.subject`. Each structured collection issue also receives an
individual evidence record with source `collection_issue`. Older collector
evidence without a subject remains supported through the stable legacy evidence
ID convention.

## Explicitly out of scope

The current rules do not claim comprehensive VPN detection, manager ownership,
service correctness, DNS reachability, or successful external connectivity.
Those require additional typed observations and fixtures. New rules should be
added only after their prerequisites, ambiguity cases, evidence references,
confidence criteria, and limitations can be documented and tested.
