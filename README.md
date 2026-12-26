# DexInspector

**A read-only Linux network inspection library, CLI, and GTK4 desktop application written in Rust.**

DexInspector collects a structured snapshot of local network state and asks the Linux kernel to resolve destination-only route lookups. Its reusable Rust library is the source of truth for the CLI and desktop frontend. The project does not modify interfaces, routes, policy rules, DNS configuration, firewall state, or services.

## Project status

- **Milestone 1 — Network and DNS discovery:** implemented and validated on the maintainer's Arch Linux system.
- **Milestone 2 — Shared Rust core:** merged. The CLI uses the public `dex_inspector` library API; a public API compile test and library example are included.
- **Milestone 3 — GTK4 desktop application:** initial read-only frontend merged; runtime validation and UI refinement remain in progress.
- **Tagged Linux binary releases:** workflow is prepared; the first release requires a matching version tag.
- **Milestone 4 — Cross-distribution validation and hardening:** planned.

See [ROADMAP.md](ROADMAP.md) for the current checklist and [docs/architecture.md](docs/architecture.md) for implementation boundaries.

## Current capabilities

- Discover interfaces from `/sys/class/net`.
- Read interface index, MAC address, MTU, operational state, carrier state, and assigned IPv4/IPv6 addresses.
- Inspect IPv4 and IPv6 routes across routing tables.
- List IPv4 and IPv6 policy-routing rules, including their selectors and lookup actions.
- Put default routes at the top of the route report for readability.
- Explain the kernel's selected route for an IPv4 or IPv6 destination using `ip route get`, including a structured unreachable result when the kernel reports no route.
- Read nameserver, search-domain, and resolver-option entries from `/etc/resolv.conf`.
- Inspect known network-manager, routing-helper, and DNS-resolver systemd units without changing service state.
- Report `/etc/resolv.conf` symlink evidence and a confidence-labelled resolver owner hint.
- Print a human-readable report or a versioned JSON document.
- Report unavailable tools and partial inspection failures as diagnostics where possible.
- Display the shared inspection report in a native GTK4 desktop interface with manual refresh.
- Explain an IPv4 or IPv6 destination route from the desktop interface using a kernel-backed read-only lookup.

## Requirements

### CLI and library

- Linux with a mounted `/sys` filesystem.
- iproute2 (the `ip` command) for address, route, and policy-rule inspection.
- systemd/`systemctl` for optional service-state discovery; non-systemd systems remain supported with this section reported as unavailable.
- Rust stable and Cargo to build from source.

### Optional GTK4 desktop application

- GTK 4 development libraries and `pkg-config`.
- Rust 1.92 or newer for the current GTK4 Rust bindings.

On Arch Linux, install the GUI build dependencies with:

```sh
sudo pacman -S gtk4 pkgconf
```

The GUI is a separate package. GTK dependencies are not part of the CLI or shared library dependency graph.

## Build and run

### CLI

```sh
cargo build --release

# Full report
./target/release/dex-inspector

# JSON report
./target/release/dex-inspector inspect --json

# One interface
./target/release/dex-inspector inspect --interface wlan0

# Explain IPv4 or IPv6 route selection
./target/release/dex-inspector route explain 8.8.8.8
./target/release/dex-inspector route explain 2001:4860:4860::8888

# JSON route result
./target/release/dex-inspector route explain 8.8.8.8 --json
```

### GTK4 desktop application

```sh
cargo run --manifest-path gui/Cargo.toml
```

The desktop application refreshes its snapshot on demand. System inspection and destination route lookups run on worker threads; GTK widgets are only accessed from the main thread.

## Tagged Linux releases

After the GTK4 frontend is merged, push a semantic version tag matching the root package version:

```sh
git tag v0.1.0
git push origin v0.1.0
```

The tag workflow builds two Linux x86_64 executables and creates a GitHub Release:

- `dex-inspector-linux-x86_64` — CLI.
- `dex-inspector-gtk-linux-x86_64` — GTK4 desktop interface.
- `SHA256SUMS`, `INSTALL.txt`, and `gtk-runtime-dependencies.txt` — integrity and runtime information.

The GUI executable dynamically links GTK4 system libraries; it is not a self-contained desktop bundle. Install the GTK4 runtime package on the target system before launching it. This initial workflow targets Linux x86_64 only.

The workflow verifies that the pushed tag matches the root Cargo package version and refuses to publish a release if the tagged commit does not contain the GUI package.

## Rust library API

The package exposes a library crate named `dex_inspector`:

- `dex_inspector::inspect(Option<&str>)` returns a structured `Report`.
- `dex_inspector::explain_route(IpAddr)` returns a structured `RouteLookup`.
- Public report and lookup models are available under `dex_inspector::model`.

Example:

```rust
use dex_inspector::inspect;

fn main() {
    let report = inspect(None).expect("network inspection failed");
    println!("interfaces: {}", report.interfaces.len());
}
```

The library performs read-only discovery and has no terminal UI or GTK dependency. Other Rust frontends can depend on the package and render the returned models directly; they should not spawn the CLI or parse its terminal output.

## Development checks

Run the same checks used by GitHub Actions:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets

cargo fmt --manifest-path gui/Cargo.toml --all -- --check
cargo clippy --manifest-path gui/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path gui/Cargo.toml --all-targets
```

## JSON contract

The inspection report includes `schema_version` so consumers can identify the report format. The initial schema version is 1. Its main fields are:

- `interfaces`: link metadata and assigned addresses.
- `routes`: IPv4 and IPv6 routes, including destination, gateway, device, table, and metric when available.
- `policy_rules`: IPv4 and IPv6 rule selectors and actions, ordered by family and priority.
- `dns`: nameservers, search domains, resolver options, and the resolver-file source.
- `network_services`: detected systemd network-manager, routing-helper, and resolver service units with load/active/sub-state values.
- `dns_ownership`: `/etc/resolv.conf` symlink metadata, resolved target, owner hint, confidence, and supporting evidence.
- `diagnostics`: component-level warnings when a source is unavailable or incomplete.

The route-explanation command also emits a schema-versioned JSON object with `--json`. Its `status` is `resolved` when the kernel returns a route or `unreachable` when it reports `Network is unreachable` or `No route to host`. In the latter case, `error` preserves the kernel message and route-detail fields are null. Other command failures remain application errors rather than being reported as unreachable routes.

The timestamp is Unix seconds in `generated_at_unix`. The schema is intended for programmatic use, but it is not yet a stability guarantee for a 1.0 release.

## Safety boundary

DexInspector is strictly observational:

- Uses `ip address show`, `ip route show`, `ip rule show`, and `ip route get` only.
- Uses `systemctl show` only to read service properties; it does not start, stop, enable, disable, or reload services.
- Does not run `ip route add/del/replace` or `ip rule add/del/flush`.
- Does not write under `/etc`, `/sys`, or `/proc`.
- Does not change firewall or NetworkManager configuration.
- Does not require privileged execution and does not run a daemon.
- Executes subprocesses directly with argument arrays; no shell is involved.
- Keeps the initial GTK4 frontend read-only; it exposes no network-configuration actions.

Application-specific routing, policy-rule management, persistent profiles, and automatic rollback are outside the current implementation. They require a separate design with explicit apply, backup, and rollback workflows.

## Project direction

The next GUI work is to refine the native GTK4 experience, improve presentation of partial/error states, and validate the frontend on the maintainer's Arch Linux desktop. Cross-distribution validation follows after the initial desktop flow is stable.
