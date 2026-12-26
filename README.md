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
    <a href="#releases">Releases</a>
  </p>
</div>

---

> **The idea is simple:** get a clear picture of your Linux network without changing the network itself.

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
| **Route explanation** | A kernel-backed lookup for an IPv4 or IPv6 destination, with a structured <code>resolved</code> or <code>unreachable</code> result. |
| **Diagnostics** | Rule-based observations for missing nameserver entries, global addresses without an observed default route, and incomplete snapshots. Each finding includes evidence and a cautious next step. |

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

The published `0.1.0` CLI is the stable crates.io install. The GTK4 desktop executable is distributed separately through GitHub Releases. The new `diagnose` command and library analyzer in this pull request are not included in the already-published `0.1.0` package; they will ship in a subsequent crate release.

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

The GUI requires Rust 1.92 or newer with the current GTK bindings. It refreshes on demand; inspection and route lookups run on worker threads so the GTK main thread stays responsive.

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

The public API currently includes:

- <code>dex_inspector::inspect(Option<&str>)</code> for a structured network snapshot.
- <code>dex_inspector::explain_route(IpAddr)</code> for a destination route lookup.
**Available in the published <code>0.1.0</code> release:**

- <code>dex_inspector::inspect(Option<&str>)</code> for a structured network snapshot.
- <code>dex_inspector::explain_route(IpAddr)</code> for a destination route lookup.
- Public report and route-lookup models under <code>dex_inspector::model</code>.

**Upcoming, not yet published:**

- <code>dex_inspector::diagnose(&Report)</code> for conservative findings derived from an existing snapshot.
- Structured finding models under <code>dex_inspector::model</code>.

The diagnostics API is under review in [PR #12](https://github.com/dex0o0/dexInspector/pull/12) and will require a subsequent crates.io release before it is available through the published dependency.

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

## Project status

- **Network and DNS discovery:** implemented and validated on the maintainer's Arch Linux system.
- **Shared Rust core:** implemented; CLI and GTK4 frontend use the same public API.
- **GTK4 desktop app:** initial read-only frontend implemented; real-device validation and UI refinement continue.
- **Tagged binary releases:** v0.1.0 published for Linux x86_64.
- **Rust library:** v0.1.0 published on crates.io; API documentation is linked from docs.rs.
- **Read-only diagnostics:** initial rule-based analyzer and CLI command are under review; they will be included in a future crate/binary release, not the published v0.1.0 assets.
- **Network controller:** planned as a separate, explicitly opt-in layer; no network changes are currently supported.

See the [roadmap](ROADMAP.md) for upcoming work and [architecture notes](docs/architecture.md) for implementation boundaries.

## License

DexInspector is dual-licensed under your choice of:

- [MIT](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

Unless you explicitly choose otherwise, you may use either license. See the license files for their terms.
