# DexInspector

**A read-only Linux network inspection CLI written in Rust.**

DexInspector is being developed as a standalone project. It gathers a clear snapshot of local network state and asks the kernel to resolve individual route lookups. It does not change routes, firewall rules, DNS settings, interfaces, or services.

## Current capabilities

- Discover interfaces from /sys/class/net.
- Read interface index, MAC address, MTU, operational state, carrier state, and assigned IPv4/IPv6 addresses.
- Inspect IPv4 and IPv6 routes across routing tables.
- List IPv4 and IPv6 policy-routing rules, including their selectors and lookup actions.
- Put default routes at the top of the route report.
- Explain the kernel's selected route for an IPv4 or IPv6 destination using ip route get, including a structured unreachable result when the kernel reports no route.
- Read nameserver, search-domain, and resolver-option entries from /etc/resolv.conf.
- Inspect known network-manager, routing-helper, and DNS-resolver systemd units without changing service state.
- Report /etc/resolv.conf symlink evidence and a confidence-labelled resolver owner hint.
- Print a human-readable report or a versioned JSON document.
- Report unavailable tools and partial inspection failures instead of silently hiding them.

## Requirements

- Linux with a mounted /sys filesystem.
- iproute2 (the ip command) for address, route, and policy-rule inspection.
- systemd/systemctl for optional service-state discovery; non-systemd systems remain supported with this section reported as unavailable.
- Rust stable and Cargo to build from source.

The interface inventory and resolver-file inspection use the standard library. If iproute2 is missing or a command fails, the report still includes the data that could be collected and adds a diagnostic.

## Build and run

- Build: cargo build --release
- Full report: ./target/release/dex-inspector
- JSON report: ./target/release/dex-inspector inspect --json
- One interface: ./target/release/dex-inspector inspect --interface wlan0
- Explain IPv4 route: ./target/release/dex-inspector route explain 8.8.8.8
- Explain IPv6 route: ./target/release/dex-inspector route explain 2001:4860:4860::8888
- JSON route result: ./target/release/dex-inspector route explain 8.8.8.8 --json

Run the checks with cargo test, cargo fmt --check, and cargo clippy --all-targets --all-features -- -D warnings.

## JSON contract

The inspection report includes schema_version so other tools can consume it deliberately. The initial schema version is 1; fields include:

- interfaces: link metadata and assigned addresses.
- routes: IPv4 and IPv6 routes, including destination, gateway, device, table, and metric when available.
- policy_rules: IPv4 and IPv6 rule selectors and actions, ordered by family and priority.
- dns: nameservers, search domains, resolver options, and the resolver-file source.
- network_services: detected systemd network-manager, routing-helper, and resolver service units with load/active/sub-state values.
- dns_ownership: /etc/resolv.conf symlink metadata, resolved target, owner hint, confidence, and supporting evidence.
- diagnostics: component-level warnings when a source is unavailable or incomplete.

The route-explanation command also emits a schema-versioned JSON object when --json is supplied. The `status` field is `resolved` when the kernel returns a route or `unreachable` when it reports `Network is unreachable` or `No route to host`. In the latter case, `error` preserves the kernel message and route-detail fields are null. Other command failures remain application errors rather than being reported as unreachable routes.

The timestamp is Unix seconds in generated_at_unix. The schema is intended for programmatic use by projects such as DexFlux, but it is not yet a stability guarantee for a 1.0 release.

## Safety boundary

This project is strictly observational:

- Uses ip address show, ip route show, ip rule show, and ip route get only.
- Uses systemctl show only to read service properties; no start, stop, enable, disable, or reload actions are invoked.
- No ip route add/del/replace or ip rule add/del/flush commands.
- No writes under /etc, /sys, or /proc.
- No firewall or NetworkManager changes.
- No privileged execution and no daemon.
- Commands are executed directly with argument arrays; no shell is involved.

Application-specific routing, policy-rule management, persistent profiles, and automatic rollback are future milestones. They will require a separate design and explicit user-facing apply/rollback workflows.

## Project direction

See docs/architecture.md for the boundaries and staged roadmap.
