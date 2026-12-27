# Modular Source Structure and Test Layout

**Status:** Approved for implementation by the project owner on 2026-12-27.

## Intent

Restructure DexInspector's Rust source into focused modules and move embedded test suites into dedicated files under the repository's `tests/` directory. The current source files combine unrelated responsibilities and, in several cases, hundreds of lines of tests with production code. The goal is easier navigation, safer review, and a structure that can grow without turning large files into catch-all modules.

## Goals

- Replace large, mixed-responsibility source files with small modules grouped by domain.
- Move every existing in-source `#[cfg(test)]` test module into a separate file below `tests/unit/`.
- Preserve unit-test visibility: tests for private implementation details must remain unit tests in the logical module scope, not become public-API integration tests.
- Preserve all existing public Rust paths and re-exports, including `dex_inspector::api::...`, `dex_inspector::model::...`, and the crate-root re-exports.
- Preserve behavior, serialization formats, CLI output, and the GUI's current behavior.
- Keep the root library/CLI package and the separate GTK package as they are; do not introduce a Cargo workspace merely for organization.

## Non-goals

- No Network Controller implementation or behavior changes.
- No changes to the read-only nature of the inspection core.
- No redesign of the CLI or GTK interface.
- No renaming of public types or changing of their signatures.
- No broad visibility changes just to make tests compile.
- No new dependency solely for file organization.

## Approaches considered

1. **Modular source refactor with existing package boundaries — selected.** Split source by responsibility, preserve public facades with re-exports, keep the GTK crate separate, and move tests to dedicated files under `tests/unit/`. This directly addresses oversized files without changing the build/package architecture.
2. **Cargo workspace conversion.** This could make package boundaries more explicit, but it is unrelated to the immediate problem and would increase manifest/CI/release churn while the GTK crate already builds separately.
3. **Only rename files and leave tests embedded.** This would be a smaller diff but would not solve the test-file growth or responsibility boundaries.

The selected approach minimizes package-level risk while making source and test ownership explicit.

## Target source layout

```text
src/
  lib.rs
  main.rs
  api/
    mod.rs
    request.rs
    collection.rs
    snapshot.rs
    events.rs
    cancellation.rs
    errors.rs
  analysis/
    mod.rs
    comparison.rs
    diagnostics/
      mod.rs
      legacy.rs
      detailed.rs
  collectors/
    mod.rs
    interfaces.rs
    addresses.rs
    routes.rs
    policy_rules.rs
    dns.rs
    services.rs
    support.rs
    parsers.rs
  engine/
    mod.rs
  platform/
    mod.rs
    linux.rs
    process.rs
  cli/
    mod.rs
    parser.rs
    render.rs
  discovery.rs
  model.rs

tests/
  netns.rs
  platform_live.rs
  public_api.rs
  unit/
    api.rs
    collectors.rs
    comparison.rs
    diagnostics.rs
    detailed_diagnostics.rs
    discovery.rs
    engine.rs
    platform.rs
    cli.rs
    render.rs
    gui_app.rs

gui/
  src/
    main.rs
    app/
      mod.rs
      state.rs
      actions.rs
      widgets.rs
      views.rs
```

The existing top-level integration-test files remain in place. Files under `tests/unit/` are loaded as `#[cfg(test)]` child modules from their owning source modules using `#[path]`, so they retain access to private implementation details while their contents live outside `src/`. CLI tests are grouped in `tests/unit/cli/` (`parser.rs` and `render.rs`); GUI unit tests are grouped in `tests/unit/gui/` (`app.rs`) and use the same arrangement from the GUI crate. The nested `tests/unit/` files are not independent Cargo integration-test targets.

## Module responsibilities

- `api/`: request validation and selection, collection outcomes/evidence, snapshots, events/cancellation, and API errors. `api/mod.rs` is the compatibility facade and re-exports the same public names.
- `collectors/`: one collector implementation per focused module; shared execution/context/trait wiring in `mod.rs`; cross-collector helpers and parsers in support modules.
- `analysis/`: snapshot comparison and both existing diagnostic systems, grouped by concern.
- `engine/`: the inspection engine implementation; its tests live in `tests/unit/engine.rs`.
- `platform/`: platform contract and typed command/error definitions in `mod.rs`, Linux I/O in `linux.rs`, bounded subprocess handling in `process.rs`.
- `cli/`: argument parsing and terminal rendering under one private binary module.
- `gui/src/app/`: application state, actions, reusable widget helpers, and report views split without changing the GUI design.
- `discovery.rs` and `model.rs`: remain standalone because their current responsibilities and sizes do not justify additional nesting.

## Test organization and visibility

All embedded test modules currently found in `api.rs`, `collectors.rs`, `comparison.rs`, `detailed_diagnostics.rs`, `diagnostics.rs`, `discovery.rs`, `engine.rs`, `platform.rs`, `cli.rs`, `render.rs`, and `gui/src/app.rs` move into dedicated files under `tests/unit/`; CLI tests are placed in `tests/unit/cli/` and GUI tests in `tests/unit/gui/`. The source module keeps only a small `#[cfg(test)]` path declaration. The declaration must be nested inside the module it tests, preserving the existing unit-test relationship and private access.

Existing integration tests (`tests/netns.rs`, `tests/platform_live.rs`, and `tests/public_api.rs`) remain integration tests and are not moved into `tests/unit/`.

## Dependency policy

Third-party crates are allowed when they materially simplify or improve the implementation. Before adding one, check maintenance activity, compatibility with the project's Rust version and platforms, license, security posture, and dependency-tree impact. This structural refactor does not currently require an additional crate, so the dependency set should remain unchanged unless implementation uncovers a specific, justified need.

## Compatibility and validation constraints

- Keep `#![forbid(unsafe_code)]`.
- Keep the GTK package independent and preserve its path dependency on the root crate.
- Preserve all current public API paths, type names, and signatures.
- Preserve snapshot/report JSON schemas and CLI behavior.
- Preserve test coverage and test semantics while moving test source files.
- Run root formatting, clippy, and tests, plus the corresponding checks for `gui/Cargo.toml`.
