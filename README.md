<div align="center">
  <h1>DexInspector</h1>
  <p><strong>Know your network. Change nothing.</strong></p>
  <p>A read-only network intelligence toolkit for Linux — built with Rust.</p>
  <p>
    <a href="https://github.com/dex0o0/dexInspector/actions/workflows/ci.yml"><img src="https://github.com/dex0o0/dexInspector/actions/workflows/ci.yml/badge.svg?branch=master" alt="CI status"></a>
    <a href="https://crates.io/crates/dex-inspector"><img src="https://img.shields.io/crates/v/dex-inspector.svg" alt="crates.io version"></a>
    <a href="https://docs.rs/dex-inspector"><img src="https://docs.rs/dex-inspector/badge.svg" alt="docs.rs documentation"></a>
    <img src="https://img.shields.io/badge/platform-Linux-informational?logo=linux&logoColor=white" alt="Linux">
    <img src="https://img.shields.io/badge/Rust-stable-orange?logo=rust" alt="Rust stable">
    <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="MIT OR Apache-2.0">
  </p>
  <p>
    <a href="#what-it-shows">Explore capabilities</a> ·
    <a href="#quick-start">Quick start</a> ·
    <a href="#rust-library">Rust library</a> ·
    <a href="#releases">Releases</a> ·
    <a href="docs/README.md">Documentation</a> ·
    <a href="docs/validation/core-d-validation.md">Core D validation</a>
  </p>
</div>

---

> **The idea is simple:** get a clear picture of your Linux network without changing the network itself.

**Development status:** Core A–D are implemented on `master` for the documented supported validation matrix. The evidence-linked diagnostics, conservative snapshot import, generated boundary tests, and isolated libFuzzer target are in place. Live validation has passed on the maintainer's Arch Linux host, an Ubuntu 24.04.5 LTS systemd VM, isolated NetworkManager and openresolv resolver profiles on Ubuntu CI, and an Alpine Linux 3.22.2 OpenRC VM; the separate Alpine 3.22 container smoke also passes. ConnMan live resolver validation remains explicitly deferred and is not claimed as supported. CI builds the snapshot-import fuzz target and runs a short bounded smoke campaign; sustained fuzz campaigns are still outstanding. The GTK4 app is a read-only frontend with event-driven progress, cancellation, and selective collector inspection. Its build and runtime have been verified on the maintainer's Arch Linux desktop (2026-12-31), and GTK4 build/test coverage is active in CI. The GTK4 Diagnostics view supports evidence drill-down and filtering by finding severity and category. The Overview reports per-collector completeness, partial-result counts, issue codes, and collectors with no recorded result; collection issues retain their evidence links. The GUI also compares its two most recent in-memory snapshots with explicit change and omitted-coverage reporting. Snapshot history is intentionally limited to the current and immediately preceding inspection; it is cleared when the application exits. See the [roadmap](ROADMAP.md), [core design](docs/architecture/core-design.md), [diagnostic rule catalog](docs/diagnostics/diagnostic-rules.md), and [Core D validation plan](docs/validation/core-d-validation.md).

DexInspector gathers interface, route, policy-routing, DNS, and service information into one structured report. It can ask the kernel which route it would use for a destination and run conservative, evidence-based checks against the collected snapshot — without adding routes, changing DNS, or touching firewall rules.

One Rust core powers three interfaces: a lightweight CLI, a native GTK4 desktop app, and a reusable library API. The first diagnostics rules are intentionally modest: they highlight observations that deserve review, not definitive proof that the network is broken.

## What it shows

| Area | What you can inspect |
| --- | --- |
| **Interfaces** | Link state, carrier, interface index, MAC address, MTU, and IPv4/IPv6 addresses. |
| **Routes** | IPv4 and IPv6 routes across routing tables, including gateways, devices, tables, and metrics when available. |
| **Policy routing** | Rule priorities, selectors, and lookup actions for both address families. |
| **DNS** | Nameservers, search domains, resolver options, and <code>/etc/resolv.conf</code> source information. |
| **Service discovery** | Known network-manager, routing-helper, and resolver systemd units — observed, never controlled. |
| **Route explanation** | Kernel-backed IPv4/IPv6 lookups with optional source address, UID, firewall mark, input interface, and output interface selectors. |
| **Diagnostics** | Conservative observations for empty observed nameserver lists, global addresses without an observed default route, and incomplete snapshots. Findings are not connectivity tests or automatic repair instructions. |

The detailed `diagnose_snapshot_detailed(&Snapshot)` API now covers `DNS001`, `ROUTE001-IPV4`, `ROUTE001-IPV6`, and `INSPECT001`. It separates confidence from severity, includes field paths and observed values, and validates each reference against evidence in the same snapshot. When its evidence is complete, the empty-nameserver observation is represented by `DNS001` and not duplicated as an inspection-quality warning; inconsistent DNS metadata remains visible through `INSPECT001` when provenance is available. Route-absence findings require known, unfiltered request scope and complete coverage for the relevant address family. See the [rule catalog](docs/diagnostics/diagnostic-rules.md) for prerequisites, exclusions, and confidence semantics.

### One core, three ways to use it

| Interface | Best for | Entry point |
| --- | --- | --- |
| **CLI** | Scripts, terminal workflows, and JSON output. | <code>dex-inspector</code> |
| **GTK4 app** | Browsing the same report in a native desktop window. | <code>dex-inspector-gtk</code> |
| **Rust library** | Building another tool or frontend on top of structured report models. | <code>dex_inspector</code> |

The CLI and GUI consume the same library models. A frontend does not need to launch the CLI or parse terminal output.

## Quick start

### Install the published CLI

Install the crates.io release with Cargo:

```sh
cargo install dex-inspector --version 0.1.0 --locked
```

The published `0.1.0` crate predates the diagnostics API and CLI command now present on `master`. Build from this repository to use `diagnose`; a later crates.io release will make the new API available to dependency users. The GTK4 desktop executable is distributed separately through GitHub Releases.

### Requirements

- Linux with <code>/sys</code> mounted.
- <code>iproute2</code> (<code>ip</code>) for address, route, and policy-rule discovery.
- <code>systemd</code> is optional. Without it, service-state discovery is reported as unavailable.
- Rust stable and Cargo to build from source.

DexInspector does not require root privileges for its normal inspection workflow.

### Build the CLI

```sh
git clone https://github.com/dex0o0/dexInspector.git
cd dexInspector

cargo build --release --locked
```

Run a full report:

```sh
./target/release/dex-inspector
```

Run the first read-only diagnostics checks:

```sh
./target/release/dex-inspector diagnose
./target/release/dex-inspector diagnose --json
```

Or use focused commands:

```sh
# Machine-readable network snapshot
./target/release/dex-inspector inspect --json

# Inspect one interface
./target/release/dex-inspector inspect --interface wlan0

# Ask the kernel how it would route a destination
./target/release/dex-inspector route explain 8.8.8.8
./target/release/dex-inspector route explain 2001:4860:4860::8888

# Machine-readable route explanation
./target/release/dex-inspector route explain 8.8.8.8 --json
```

### Build the GTK4 desktop app

The desktop frontend is a separate package. GTK dependencies stay out of the CLI and library dependency graph.

On Arch Linux:

```sh
sudo pacman -S --needed gtk4 pkgconf
```

On Debian or Ubuntu:

```sh
sudo apt install libgtk-4-dev pkg-config
```

Then launch the app from the repository root:

```sh
cargo run --manifest-path gui/Cargo.toml
```

The GUI requires Rust 1.92 or newer with the current GTK bindings. It refreshes on demand; inspection and route lookups run on worker threads so the GTK main thread stays responsive. In the Interfaces and Routes views, compact entries can be expanded to inspect link metadata, addresses, and route table/protocol/scope details without filling the lists with every field by default. Entries start collapsed so large snapshots remain easy to scan.

## Rust library

The root package exposes a reusable library crate named <code>dex_inspector</code>:

```rust
use dex_inspector::inspect;

fn main() {
    let report = inspect(None).expect("network inspection failed");
    println!("interfaces found: {}", report.interfaces.len());
}
```

The package is published as **<code>dex-inspector</code> v0.1.0** on [crates.io](https://crates.io/crates/dex-inspector), with generated API documentation on [docs.rs](https://docs.rs/dex-inspector).

Add it to another Rust project:

```toml
[dependencies]
dex-inspector = "0.1.0"
```

The current repository API includes:

- <code>dex_inspector::inspect(Option<&str>)</code> for a structured network snapshot.
- <code>dex_inspector::explain_route(IpAddr)</code> for a destination-only route lookup.
- <code>dex_inspector::explain_route_query(RouteQuery)</code> for a selector-aware kernel route lookup.
- <code>dex_inspector::compare_snapshots(&Snapshot, &Snapshot)</code> for conservative offline change reports. Interface, address, and route comparisons require matching known request scopes; scope mismatches and unknown legacy scopes are reported as omitted coverage instead of false removals.
- <code>dex_inspector::diagnose_snapshot(&Snapshot)</code> for validated offline findings, including structured collection issues.
- <code>dex_inspector::diagnose_snapshot_detailed(&Snapshot)</code> for additive findings with explicit confidence and validated evidence references.
- <code>dex_inspector::diagnose(&Report)</code> for conservative findings derived from an existing snapshot.
- Public report, route-lookup, and finding models under <code>dex_inspector::model</code>.

The repository source also exposes the interactive inspection engine:

- <code>Inspector::linux()</code> creates the Linux engine.
- <code>Inspector::run(InspectionRequest)</code> executes selected collectors and returns a versioned <code>InspectionResult</code>, including partial outcomes.
- <code>Inspector::run_with_observer(...)</code> emits typed lifecycle and issue events; a shared <code>CancellationToken</code> lets the caller cancel an active run.
- <code>InspectionRequest</code> controls collector selection, interface filtering, per-collector and per-command deadlines, command-output limits, and optional sources.
- <code>Snapshot</code> retains the legacy <code>Report</code>, per-collector states, structured collection issues, evidence provenance, and optional request scope. Missing scope on an older imported snapshot remains unknown rather than being interpreted as unfiltered.

The interactive core also compares validated snapshots offline. A source is compared only when its collector completed in both snapshots; incomplete coverage is reported separately rather than converted into false removals. Route queries accept typed selectors and still use a fixed argument allowlist.

The engine uses seven independent Linux collectors behind an internal platform adapter. CLI/library entry points and the GTK4 frontend consume the same report models. The published crates.io <code>0.1.0</code> package predates the diagnostics and interactive-core APIs; dependency users need a later crates.io release to use those newer capabilities.

The library is read-only and has no terminal UI or GTK dependency. It is designed for other Rust applications to consume the report and finding models directly.

## Releases

Pushing a version tag that matches the root <code>Cargo.toml</code> version triggers the Linux release workflow.

```sh
git tag v0.1.0
git push origin v0.1.0
```

Each release is intended to include:

- <code>dex-inspector-linux-x86_64</code> — CLI executable.
- <code>dex-inspector-gtk-linux-x86_64</code> — GTK4 desktop executable.
- <code>SHA256SUMS</code> — checksums for release assets.
- <code>INSTALL.txt</code> and <code>gtk-runtime-dependencies.txt</code> — installation and runtime details.

The initial workflow targets Linux x86_64. The GTK4 executable dynamically links to system GTK4 libraries, so it is not a fully self-contained desktop bundle.

Browse the [GitHub Releases](https://github.com/dex0o0/dexInspector/releases) page for published builds. The current release is [v0.1.0](https://github.com/dex0o0/dexInspector/releases/tag/v0.1.0).

## Read-only by design

DexInspector is an observer, not a network manager.

- Reads interface metadata from <code>/sys</code> and network state through <code>ip</code> inspection commands.
- Uses <code>ip route get</code> only to ask the kernel for a destination lookup.
- Reads resolver configuration from <code>/etc/resolv.conf</code>.
- Uses <code>systemctl show</code> to inspect service properties; it does not start, stop, enable, disable, or reload units.
- Does not add, delete, or replace routes or policy rules.
- Does not edit DNS, firewall, NetworkManager, or interface configuration.
- Does not run a background daemon.
- Invokes subprocesses directly with argument arrays rather than through a shell.

DNS ownership is reported as evidence with a confidence-labelled hint. An active service alone is not treated as proof that it owns DNS. The `diagnose` command analyzes only the collected snapshot; it does not probe remote hosts or apply a repair.

DexInspector does not currently perform LAN host discovery, port scanning, packet capture, throughput testing, or automatic network repair. These are separate capabilities and are not implied by local network inspection.

## Development

Run the project checks from the repository root:

```sh
# Core and CLI
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets

# GTK4 frontend
cargo fmt --manifest-path gui/Cargo.toml --all -- --check
cargo clippy --manifest-path gui/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path gui/Cargo.toml --all-targets
```

Run the snapshot-import fuzz target (requires a nightly toolchain and a C++11 compiler):

```sh
rustup toolchain install nightly --profile minimal --component rust-src
cargo install --locked --version 0.12.0 cargo-fuzz
cargo +nightly fuzz run snapshot_import -- -max_total_time=300 -max_len=262144
```

Pull-request CI builds the target and runs a separate 30-second smoke campaign. That check is useful for compile/runtime regressions but does not replace longer fuzz campaigns.

Run the opt-in isolated kernel integration test (requires iproute2, non-interactive sudo, and network-namespace support):

```sh
sudo -v
DEX_INSPECTOR_NETNS_TESTS=1 cargo test --test netns -- --nocapture
```

The test creates a disposable network namespace with a dummy interface and test-only route, verifies the kernel lookup, then checks the detailed missing-default-route finding after deleting that route inside the namespace. It does not change host routes or DNS. The maintainer ran it successfully on Arch Linux on 2026-12-26 (`1 passed; 0 failed`). GitHub Actions exposes the same test as a manual `workflow_dispatch` option.

Run the opt-in live platform/resolver validation on a target machine:

```sh
# Optional: set the DNS owner to the value actually observed on this host.
DEX_INSPECTOR_LIVE_VALIDATION=1 \
DEX_INSPECTOR_EXPECT_SERVICE_MANAGER=systemd \
DEX_INSPECTOR_EXPECT_DNS_OWNER=systemd-resolved \
cargo test --test platform_live -- --nocapture
```

Use the service manager and resolver owner that actually match the target. The test records distribution, kernel, service-manager state, and resolver-file ownership evidence without changing network settings. CI runs it on an Ubuntu 24.04 systemd VM and inside an Alpine 3.22 no-systemd container; the latter is not equivalent to validation on a real OpenRC host.

## Project status

- **Core A–D:** implemented on `master` for the supported matrix. The shared core provides seven collectors, selector-aware route queries, partial-result/cancellation support, scope-aware snapshot comparison, and evidence-linked offline diagnostics.
- **Core D validation:** the privileged namespace integration passed on the maintainer's Arch Linux host. Live platform validation passed on Arch Linux, an Ubuntu 24.04.5 LTS systemd VM, and an Alpine Linux 3.22.2 OpenRC VM. Isolated NetworkManager and openresolv resolver profiles also passed on Ubuntu CI. ConnMan live resolver validation remains deferred and excluded from the supported matrix.
- **Live platform validation:** the maintainer's Arch Linux run (kernel `7.3.11-arch1-2`) completed all seven collectors with zero collection issues. Its regular `/etc/resolv.conf` had two nameservers but no recognized ownership evidence, so `owner_hint` correctly remained `unknown`; the ownership collector still completed successfully. Ubuntu 24.04.5 LTS passed with `systemd-resolved` identified at high confidence. Alpine 3.22.2 passed as a real OpenRC QEMU guest; a separate Alpine 3.22 container smoke remains useful for no-systemd degradation coverage.
- **CI:** formatting, Clippy, core tests, Ubuntu systemd validation, isolated NetworkManager/openresolv checks, Alpine container smoke, and the Alpine OpenRC VM smoke all passed on the merged #29 revision. The snapshot-import fuzz target is now built and exercised by a bounded 30-second CI smoke job in this change.
- **Fuzzing:** the snapshot-import libFuzzer target has a checked-in legacy snapshot seed. CI performs a short smoke campaign; sustained fuzz campaigns and any resulting minimized regression cases remain future work.
- **GTK4 desktop app:** the read-only frontend includes per-collector completeness and partial-data reporting, structured collection-issue provenance, evidence drill-down, finding filters by severity/category, and in-memory snapshot comparison. The maintainer's Arch desktop build/runtime validation was completed on 2026-12-31; interactive validation of these latest UI additions remains outstanding.
- **Tagged binaries and Rust library:** v0.1.0 is published for Linux x86_64 and on crates.io. That published version predates the current interactive-core and diagnostics APIs.
- **Network controller:** not implemented. Any future configuration-changing controller remains separate from this read-only core and requires its own safety design.

See the [roadmap](ROADMAP.md), [architecture notes](docs/architecture/architecture.md), and [Core D validation plan](docs/validation/core-d-validation.md) for implementation boundaries and validation status.

## License

DexInspector is dual-licensed under your choice of:

- [MIT](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

Unless you explicitly choose otherwise, you may use either license. See the license files for their terms.
