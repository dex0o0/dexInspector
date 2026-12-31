# Snapshot and Diagnostic Schema Versioning

This document describes the serialized contracts exposed by DexInspector and
the compatibility guarantees consumers should apply when saving or importing
snapshots.

## Current versions

The repository currently declares these independent versions:

| Contract | Constant | Current value | Scope |
| --- | --- | ---: | --- |
| Embedded report | `REPORT_SCHEMA_VERSION` | 1 | The legacy `model::Report` serialized inside a snapshot and returned by compatibility APIs. |
| Snapshot envelope | `SNAPSHOT_SCHEMA_VERSION` | 1 | Snapshot metadata, request scope, collector results, issues, and evidence. |
| Snapshot comparison | `SNAPSHOT_COMPARISON_SCHEMA_VERSION` | 1 | Offline comparison results and coverage omissions. |

The detailed diagnostic result types are currently derived from a validated
snapshot and do not have an independent top-level schema-version field. Their
stable rule identifiers are documented in the
[diagnostic rule catalog](../diagnostics/diagnostic-rules.md).

## Import and validation

Deserialize a snapshot and validate it before using its contents:

```rust
let snapshot: dex_inspector::Snapshot = serde_json::from_slice(&bytes)?;
snapshot.validate()?;

let findings = dex_inspector::diagnose_snapshot_detailed(&snapshot)?;
for finding in &findings {
    finding.validate_against(&snapshot)?;
}
```

Deserialization and semantic validation are separate steps. Serde may accept
a syntactically valid document whose schema version is unsupported; consumers
must call `Snapshot::validate()`. The current implementation rejects unknown
snapshot and embedded-report versions instead of guessing how to interpret
them. It does not silently upgrade an unknown version.

## Legacy scope behavior

The `scope` field was added to snapshots with a serde default so older
serialized snapshots remain readable. For an imported snapshot that omits
`scope`, the decoded value is `None`, which means **unknown scope**.

Unknown scope must not be rewritten to an unfiltered scope. In particular:

- `ROUTE001-IPV4` and `ROUTE001-IPV6` are suppressed because a partial or
  filtered view cannot establish host-wide route absence.
- Snapshot comparison omits interface, address, and route comparisons when
  scope is unknown or differs between the two snapshots.
- Diagnostics that do not depend on interface scope may still be evaluated
  when their own collector coverage and evidence prerequisites are satisfied.

This is an intentional conservative compatibility rule, not a missing-data
migration bug. A consumer that wants to migrate legacy data must make that
decision explicitly and retain the original snapshot if the source scope
cannot be recovered.

### Checked-in pre-scope fixture

The repository keeps a version-1 compatibility sample at
`tests/fixtures/snapshots/v1_without_scope.json`. It represents a snapshot
created before the optional `scope` field was introduced. Importing it must
preserve `scope = None`, and serializing it again must not invent a scope.
This additive field did not require a schema-version bump because its absence
has an explicit conservative meaning.

## Diagnostic findings and evidence references

The detailed finding codes are stable rule identifiers, not user-facing
sentences. Consumers should branch on `code`, not on `title`, `summary`, or
recommendation text.

Each detailed finding is bound to the source `RunId`. Its evidence references
include an `evidence_id`, owning collector, `field_path`, and observed value.
Use `DetailedFinding::validate_against` before displaying or acting on
serialized finding data. Validation checks the exact run, evidence existence,
collector/source ownership, field path, and observed value.

Detailed findings are derived data. For durable storage, persist the source
snapshot and regenerate findings after upgrading DexInspector rather than
treating an old serialized finding as authoritative for a new rule-engine
version. Field paths are part of the documented diagnostic contract for the
snapshot version in which they appear; consumers should not assume they will
remain byte-for-byte identical across an incompatible schema change.

## Version-change policy

Keep the three schema versions independent:

- Bump `REPORT_SCHEMA_VERSION` when the serialized report shape or meaning
  changes incompatibly.
- Bump `SNAPSHOT_SCHEMA_VERSION` when the snapshot envelope, metadata,
  collector, issue, evidence, or scope representation changes incompatibly.
- Bump `SNAPSHOT_COMPARISON_SCHEMA_VERSION` when the serialized comparison
  result shape or meaning changes incompatibly.

An additive field is compatible only when old documents can be decoded with
an explicit, safe default and the default does not invent an observation.
Removing or renaming a field, changing its type or meaning, or changing the
interpretation of an existing value requires a versioning decision and
migration notes. Do not assume that adding a serde default makes every
semantic change backward-compatible.

For every schema change:

1. Update the corresponding version constant when required.
2. Add round-trip and legacy-import tests, including the behavior of diagnostics
   and comparisons on older data.
3. Update the public API and rule documentation.
4. Keep migrations explicit; never silently reinterpret an unknown future
   version as the current version.

The current crate does not provide automatic migrations between snapshot
versions. Downstream applications should reject unsupported versions or
implement a clearly isolated migration layer before constructing a current
`Snapshot`.
