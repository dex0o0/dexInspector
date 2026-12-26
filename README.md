# DexInspector

**A read-only Linux network inspection CLI written in Rust.**

DexInspector is being developed as a standalone project. Its first milestone gathers a clear snapshot of local network state without changing routes, firewall rules, DNS settings, interfaces, or services.

## First milestone

- Discover interfaces from `/sys/class/net`.
- Read link metadata such as interface index, MAC address, MTU, operational state, and carrier state.
- Read IPv4 and IPv6 addresses through the read-only `ip -j address show` command.
- Inspect IPv4 and IPv6 routes across routing tables through `ip -j route show table all`.
- Read nameserver, search-domain, and resolver-option entries from `/etc/resolv.conf`.
- Print a human-readable report or a versioned JSON document.
- Report unavailable tools and partial inspection failures instead of silently hiding them.

## Requirements

- Linux with a mounted `/sys` filesystem.
- `iproute2` (the `ip` command) for address and route inspection.
- Rust stable and Cargo to build from source.

The interface inventory and resolver-file inspection use the standard library. If `iproute2` is missing or a command fails, the report still includes the data that could be collected and adds a diagnostic.

## Build and run

```bash
cargo build --release
./target/release/dex-inspector
./target/release/dex-inspector inspect --json
./target/release/dex-inspector inspect --interface wlan0
```

Run the tests:

```bash
cargo test
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
```

## JSON contract

JSON output includes `schema_version` so other tools can consume it deliberately. The initial schema version is `1`; fields include:

- `interfaces`: link metadata and assigned addresses.
- `routes`: IPv4 and IPv6 routes, including destination, gateway, device, table, and metric when available.
- `dns`: nameservers, search domains, resolver options, and the resolver-file source.
- `diagnostics`: component-level warnings when a source is unavailable or incomplete.

The timestamp is Unix seconds in `generated_at_unix`. The schema is intended for programmatic use by projects such as DexFlux, but it is not yet a stability guarantee for a 1.0 release.

## Safety boundary

This milestone is strictly observational:

- No `ip route add/del/replace` or `ip rule` commands.
- No writes under `/etc`, `/sys`, or `/proc`.
- No firewall or NetworkManager changes.
- No privileged execution and no daemon.
- Commands are executed directly with argument arrays; no shell is involved.

Application-specific routing, policy-rule management, persistent profiles, and automatic rollback are future milestones. They will require a separate design and explicit user-facing apply/rollback workflows.

## Project direction

See [docs/architecture.md](docs/architecture.md) for the initial boundaries and staged roadmap.
