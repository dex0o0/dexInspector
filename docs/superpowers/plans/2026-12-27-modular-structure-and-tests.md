# DexInspector Modular Structure and Tests Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Split DexInspector's large source files into responsibility-focused modules and move every embedded test suite into dedicated files under `tests/unit/`, without changing behavior or public APIs.

**Architecture:** Keep the root package and separate GTK package intact. Use facade modules and re-exports to preserve public paths, split internal implementation by domain, and load test files from `tests/unit/` as child unit-test modules so private access remains unchanged.

**Tech Stack:** Rust 2021, Cargo, existing serde/serde_json dependencies, GTK4 package. No additional crate is currently required.

**Spec:** `docs/superpowers/specs/2026-12-27-modular-structure-design.md`

## Global Constraints

- Preserve `#![forbid(unsafe_code)]`.
- Do not create a Cargo workspace; keep `gui/Cargo.toml` independent.
- Preserve `dex_inspector::api::...`, `dex_inspector::model::...`, and every existing crate-root re-export.
- Do not alter behavior, public signatures, serialized schemas, CLI output, or GUI behavior.
- Move existing in-source tests into `tests/unit/` and retain their unit-test visibility.
- Keep existing top-level integration tests in `tests/`.
- Add a crate only after reviewing maintenance, Rust/platform compatibility, license, security, and dependency-tree impact; this refactor currently needs none.

## Review Focus

- Public API compatibility: compile-time tests must continue to import all existing `api` and crate-root names.
- Snapshot and report compatibility: existing JSON round-trip/schema tests must remain green.
- Private test visibility: tests for private parser/helpers/platform behavior must compile without widening production visibility.
- Runtime behavior: collector selection, cancellation, timeout, route lookup, and command argument tests must remain unchanged.
- CLI/GUI behavior: parser/render tests and GUI finding-formatting test must continue to pass.

---

### Task 1: Split the public API module and extract its tests

**Files:**
- Create: `src/api/mod.rs`, `src/api/request.rs`, `src/api/collection.rs`, `src/api/snapshot.rs`, `src/api/events.rs`, `src/api/cancellation.rs`, `src/api/errors.rs`
- Create: `tests/unit/api.rs`
- Modify: `src/lib.rs`
- Remove after migration: `src/api.rs`

**Interfaces:**
- Preserve all current public names under `dex_inspector::api`.
- Preserve crate-root exports of `CancellationToken`, `CollectionIssue`, `CollectionIssueSeverity`, `CollectorId`, `CollectorResult`, `CollectorSelection`, `CollectorState`, `Evidence`, `EvidenceSource`, `InspectionError`, `InspectionEvent`, `InspectionOutcome`, `InspectionRequest`, `InspectionResult`, `RequestValidationError`, `RouteQuery`, `RouteQueryResult`, `RouteQueryValidationError`, `RunId`, `Snapshot`, `SnapshotMetadata`, `SnapshotScope`, `SnapshotValidationError`, and all five public schema/limit constants.
- Keep child implementation modules private unless an existing public path requires otherwise.

- [ ] Step 1: Move the existing API test module, unchanged, to `tests/unit/api.rs`; declare it from `api/mod.rs` with `#[cfg(test)] #[path = "../../tests/unit/api.rs"] mod tests;`.
- [ ] Step 2: Split request/route-query types and validation into `request.rs`; collection state/issues/evidence into `collection.rs`; snapshot/run-id/scope/metadata and validation into `snapshot.rs`; outcomes/events into `events.rs`; cancellation into `cancellation.rs`; error enums and display implementations into `errors.rs`.
- [ ] Step 3: Make `api/mod.rs` re-export the original API surface and keep the existing public constants at the same paths.
- [ ] Step 4: Run `cargo test --all-targets`; expect all API, CLI, library, and integration tests to pass with the same assertions.
- [ ] Step 5: Run `cargo clippy --all-targets --all-features -- -D warnings`.
- [ ] Step 6: Commit as `refactor(api): split public API into focused modules`.

### Task 2: Split collectors by source and extract collector tests

**Files:**
- Create: `src/collectors/mod.rs`, `interfaces.rs`, `addresses.rs`, `routes.rs`, `policy_rules.rs`, `dns.rs`, `services.rs`, `support.rs`, `parsers.rs`
- Create: `tests/unit/collectors.rs`
- Remove after migration: `src/collectors.rs`

**Interfaces:**
- Preserve the internal `Collector`, `CollectorContext`, `CollectorExecution`, and `built_in_collectors()` contract consumed by `engine`.
- Keep collector implementations and parser helpers private or `pub(super)` as needed; do not expose them publicly.

- [ ] Step 1: Move the current collector test module unchanged to `tests/unit/collectors.rs`; load it from `collectors/mod.rs` using `#[path = "../../tests/unit/collectors.rs"]`.
- [ ] Step 2: Move each collector implementation into its source-focused file; keep shared context, trait, execution type, and built-in collector registration in `mod.rs`.
- [ ] Step 3: Move shared execution/error helpers into `support.rs` and parsing functions into `parsers.rs`; retain the same parser inputs, outputs, error strings, and ordering.
- [ ] Step 4: Run `cargo test --all-targets`; expect the existing collector parsing and ownership tests to pass unchanged.
- [ ] Step 5: Run `cargo clippy --all-targets --all-features -- -D warnings`.
- [ ] Step 6: Commit as `refactor(collectors): split collectors by responsibility`.

### Task 3: Group analysis modules and extract their test suites

**Files:**
- Create: `src/analysis/mod.rs`, `src/analysis/comparison.rs`, `src/analysis/diagnostics/mod.rs`, `legacy.rs`, `detailed.rs`
- Create: `tests/unit/comparison.rs`, `tests/unit/diagnostics.rs`, `tests/unit/detailed_diagnostics.rs`
- Modify: `src/lib.rs`
- Remove after migration: `src/comparison.rs`, `src/diagnostics.rs`, `src/detailed_diagnostics.rs`

**Interfaces:**
- Preserve the current crate-root exports of `compare_snapshots`, all snapshot comparison types/constants, `diagnose`, `diagnose_snapshot`, `diagnose_snapshot_detailed`, and all detailed finding types.
- The `analysis` module remains private; its facade re-exports the same implementation items used by `lib.rs`.

- [ ] Step 1: Move the comparison, legacy diagnostics, and detailed diagnostics test modules unchanged into their matching `tests/unit/` files and attach each from its owning module using the correct relative `#[path]`.
- [ ] Step 2: Move comparison production code into `analysis/comparison.rs`, legacy diagnostics into `analysis/diagnostics/legacy.rs`, and detailed diagnostics into `analysis/diagnostics/detailed.rs`.
- [ ] Step 3: Add facade re-exports in `analysis/mod.rs` and update `lib.rs` without changing any public root export.
- [ ] Step 4: Run `cargo test --all-targets`; expect the existing comparison, evidence-validation, and diagnostic-suppression tests to pass unchanged.
- [ ] Step 5: Run `cargo clippy --all-targets --all-features -- -D warnings`.
- [ ] Step 6: Commit as `refactor(analysis): group comparison and diagnostics modules`.

### Task 4: Convert the inspection engine into a focused module and extract its tests

**Files:**
- Create: `src/engine/mod.rs`
- Create: `tests/unit/engine.rs`
- Modify: `src/lib.rs`
- Remove after migration: `src/engine.rs`

**Interfaces:**
- Preserve `pub struct Inspector`, `Inspector::linux`, `Inspector::run`, and `Inspector::run_with_observer`, including their current signatures and behavior.
- Preserve the `Platform` abstraction and collector execution contract.

- [ ] Step 1: Move the existing engine test module and fake platform fixture unchanged to `tests/unit/engine.rs`; load it from `engine/mod.rs` with `#[path = "../../tests/unit/engine.rs"]`.
- [ ] Step 2: Move the production engine implementation into `engine/mod.rs`, removing only the old inline test block.
- [ ] Step 3: Keep private helpers private and update only module imports needed by the new collector/platform paths.
- [ ] Step 4: Run `cargo test --all-targets`; expect collector ordering, event ordering, timeout, cancellation, and filtered-scope tests to pass unchanged.
- [ ] Step 5: Run `cargo clippy --all-targets --all-features -- -D warnings`.
- [ ] Step 6: Commit as `refactor(engine): move inspection engine into module directory`.

### Task 5: Split platform definitions, Linux I/O, and bounded process handling

**Files:**
- Create: `src/platform/mod.rs`, `src/platform/linux.rs`, `src/platform/process.rs`
- Create: `tests/unit/platform.rs`
- Modify: `src/lib.rs`
- Remove after migration: `src/platform.rs`

**Interfaces:**
- Preserve internal `AddressFamily`, `ServiceUnit`, `PlatformCommand`, `CommandOutput`, `PlatformError`, `Platform`, and `LinuxPlatform` names and their current visibility.
- Preserve typed command-to-argv mapping, bounded output collection, timeout/cancellation behavior, and error classification.

- [ ] Step 1: Move the existing platform test module unchanged to `tests/unit/platform.rs`; attach it from `platform/mod.rs` with `#[path = "../../tests/unit/platform.rs"]`.
- [ ] Step 2: Keep platform types, trait, and error definitions in `platform/mod.rs`; move `LinuxPlatform`'s trait implementation and filesystem operations into `linux.rs`.
- [ ] Step 3: Move bounded subprocess/readers helpers into `process.rs` and expose only the minimum `pub(super)` items required by `linux.rs`.
- [ ] Step 4: Run `cargo test --all-targets`; expect typed command, argument safety, output limit, cancellation, and symlink tests to pass unchanged.
- [ ] Step 5: Run `cargo clippy --all-targets --all-features -- -D warnings`.
- [ ] Step 6: Commit as `refactor(platform): separate Linux I/O and process handling`.

### Task 6: Convert discovery into a module and extract its tests

**Files:**
- Keep: `src/discovery.rs`
- Create: `tests/unit/discovery.rs`

**Interfaces:**
- Preserve `inspect`, `explain_route`, and `explain_route_query` public signatures and behavior.

- [ ] Step 1: Move the existing discovery test module unchanged to `tests/unit/discovery.rs`; load it from `discovery.rs` using `#[cfg(test)] #[path = "../tests/unit/discovery.rs"] mod tests;`.
- [ ] Step 2: Leave discovery production logic in the existing file; do not introduce a directory for a small module.
- [ ] Step 3: Run `cargo test --all-targets`; expect route parsing and unreachable-route tests to pass unchanged.
- [ ] Step 4: Commit as `test(discovery): move unit tests into tests directory`.

### Task 7: Group CLI parsing and terminal rendering; extract CLI tests

**Files:**
- Create: `src/cli/mod.rs`, `src/cli/parser.rs`, `src/cli/render.rs`
- Create: `tests/unit/cli/parser.rs`, `tests/unit/cli/render.rs`
- Modify: `src/main.rs`
- Remove after migration: `src/cli.rs`, `src/render.rs`

**Interfaces:**
- Preserve the CLI command variants, `parse`, `help_text`, `print_report`, `print_route_explanation`, and `print_findings` behavior.
- Keep the CLI private to the binary crate; do not add CLI modules to the library's public API.

- [ ] Step 1: Move parser and renderer test modules unchanged to `tests/unit/cli/parser.rs` and `tests/unit/cli/render.rs`, attached to their respective child modules.
- [ ] Step 2: Move parsing and help-text code into `cli/parser.rs`; move terminal output functions into `cli/render.rs`.
- [ ] Step 3: Add `cli/mod.rs` as the private facade and update `main.rs` to use `cli::render` without changing command dispatch.
- [ ] Step 4: Run `cargo test --all-targets`; expect option validation, route parsing, and text formatting tests to pass unchanged.
- [ ] Step 5: Run `cargo clippy --all-targets --all-features -- -D warnings`.
- [ ] Step 6: Commit as `refactor(cli): group parser and terminal renderer`.

### Task 8: Split the GTK application module and extract its test

**Files:**
- Create: `gui/src/app/mod.rs`, `state.rs`, `actions.rs`, `widgets.rs`, `views.rs`
- Create: `tests/unit/gui/app.rs`
- Remove after migration: `gui/src/app.rs`

**Interfaces:**
- Preserve `app::activate` and the existing GTK application startup behavior.
- Keep state and helpers private to the GUI crate; use `pub(super)` only for sibling-module sharing.

- [ ] Step 1: Move the existing GUI test unchanged to `tests/unit/gui/app.rs`; attach it from `app/mod.rs` with `#[path = "../../../tests/unit/gui/app.rs"]`.
- [ ] Step 2: Move `UiState` and `ReportViews` to `state.rs`; GTK event callbacks to `actions.rs`; reusable widget helpers to `widgets.rs`; report rendering and finding formatting to `views.rs`.
- [ ] Step 3: Keep `activate` in `app/mod.rs` and update imports/sibling visibility without changing widget hierarchy or text.
- [ ] Step 4: Run `cargo test --manifest-path gui/Cargo.toml --all-targets`; expect the finding-formatting test to pass unchanged.
- [ ] Step 5: Run `cargo clippy --manifest-path gui/Cargo.toml --all-targets -- -D warnings`.
- [ ] Step 6: Commit as `refactor(gui): split application state actions and views`.

### Task 9: Update architecture documentation and verify the complete refactor

**Files:**
- Modify: `docs/architecture/architecture.md`, `docs/architecture/core-design.md`, `docs/README.md` as needed to match the resulting tree.
- Verify: all source, unit-test, integration-test, and GUI paths.

- [ ] Step 1: Update architecture docs to show the final module boundaries and the `tests/unit/` convention; do not rewrite unrelated product documentation.
- [ ] Step 2: Run `cargo fmt --all -- --check`.
- [ ] Step 3: Run `cargo clippy --all-targets --all-features -- -D warnings`.
- [ ] Step 4: Run `cargo test --all-targets`.
- [ ] Step 5: Run `cargo fmt --manifest-path gui/Cargo.toml --all -- --check`.
- [ ] Step 6: Run `cargo clippy --manifest-path gui/Cargo.toml --all-targets -- -D warnings`.
- [ ] Step 7: Run `cargo test --manifest-path gui/Cargo.toml --all-targets`.
- [ ] Step 8: Review `git diff --check` and verify no production `#[cfg(test)] mod tests` blocks remain; only the short path declarations should remain.
- [ ] Step 9: Commit as `docs(architecture): document modular source and test layout`.

## Completion Criteria

- All previous in-source test bodies live in separate files below `tests/unit/`.
- Existing integration tests remain unchanged under `tests/`.
- All public paths and signatures remain compatible.
- No production behavior changes.
- Root and GUI formatting, clippy, and tests all pass.
- No dependency is added without a concrete justification.
