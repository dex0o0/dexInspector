# DexInspector Architecture

## Goals

DexInspector is a standalone Linux network-inspection tool. It explains the machine's current network state before any future feature considers changing that state.

The current implementation consists of a reusable synchronous Rust library and a lightweight CLI. A native GTK4 frontend is planned as a separate consumer of the library; it is not implemented yet.

## Components

- **Library API:** exposes structured report models, `inspect`, and `explain_route` for Rust frontends.
- **CLI binary:** parses inspection and route-explanation commands and selects text or JSON output by calling the library.
- **Discovery:** reads link metadata from sysfs, address/route/policy-rule data from iproute2 JSON output, resolver configuration from `/etc/resolv.conf`, and optional service state from read-only systemctl queries.
- **Service detection:** reports known network-manager, routing-helper, and DNS-resolver unit states when systemd is present.
- **DNS ownership:** records resolv.conf link metadata and emits an evidence-backed owner hint with an explicit confidence level.
- **Model:** defines the versioned report structures shared by all output formats.
- **Renderer:** prints a human-readable summary in the CLI. JSON serialization uses the same model structures.

The discovery layer invokes `ip` and `systemctl` with fixed argument arrays through `std::process::Command`. It does not use a shell and does not accept arbitrary commands from the user. Route destinations are parsed as IP addresses before they are passed to `ip route get`. Argument parsing and terminal formatting remain in the CLI, so future frontends can consume the same models without depending on terminal output.

## Public library API

The package is named `dex-inspector`; its Rust library crate is `dex_inspector`.

- `inspect(Option<&str>) -> Result<Report, String>` collects the current system snapshot. An optional interface name filters the interface list and associated routes.
- `explain_route(IpAddr) -> Result<RouteLookup, String>` asks the kernel for a destination-only route lookup.
- Public report structures are exposed under `dex_inspector::model`.

The library has no GTK or terminal-rendering dependency. The CLI and future GUI should call this API directly rather than invoke the CLI as a subprocess or parse its output.

## Data sources

| Information | Source | Behavior |
|---|---|---|
| Interface list | `/sys/class/net` | Read directory entries |
| Link metadata | `/sys/class/net/NAME/*` | Read individual files when available |
| IP addresses | `ip -j address show` | Parse JSON |
| IPv4 routes | `ip -j -4 route show table all` | Parse JSON |
| IPv6 routes | `ip -j -6 route show table all` | Parse JSON |
| IPv4 policy rules | `ip -j -4 rule show` | Parse JSON |
| IPv6 policy rules | `ip -j -6 rule show` | Parse JSON |
| Route lookup | `ip -j -4/-6 route get ADDRESS` | Ask the kernel to resolve a destination-only lookup |
| DNS | `/etc/resolv.conf` | Parse nameserver, search/domain, and options directives |
| Resolver ownership evidence | symlink and canonical-path inspection of `/etc/resolv.conf` | Record link metadata and classify recognized resolver paths |
| Network-manager state | `systemctl show` | Read known unit load/active/sub states when systemd is available |
| Routing-helper state | `systemctl show` | Read optional routing-helper units, including the InterMux watcher |
| Resolver-service state | `systemctl show` | Read known resolver unit load/active/sub states when systemd is available |

Default routes are sorted before more-specific routes for human readability. This is presentation ordering only; it does not reproduce the kernel's complete route-selection process.

The route-explanation command delegates lookup to the kernel. It reports the returned route without attempting to infer a result from interface order, route metrics, or policy rules. The current query supplies only a destination; source address, firewall mark, UID, input interface, and other packet selectors are not specified. When the kernel reports `Network is unreachable` or `No route to host`, the command returns a normal lookup result with status `unreachable` and preserves the kernel message. Other command failures remain application errors.

A source may be unavailable or partially readable. Such cases are represented as diagnostics where possible; they should not discard otherwise valid information. Service discovery is skipped when systemd is not detected. Only loaded units are included in the report. DNS ownership is a hint: recognized symlink targets are high-confidence evidence, a systemd-resolved loopback stub address is medium-confidence evidence, and all other cases remain unknown. An active service alone is never treated as proof of DNS ownership.

## Safety invariants

1. Discovery is read-only; no network configuration is changed.
2. No command is invoked through a shell.
3. No privileged command or automatic privilege escalation is used.
4. A missing optional data source produces a diagnostic rather than an attempted installation or repair.
5. Route explanation uses the kernel's read-only lookup operation.
6. Service status is queried with `systemctl show` only; DexInspector never starts, stops, enables, disables, or reloads a service.
7. DNS ownership is reported as evidence and confidence, not inferred from service activity alone.
8. Future mutation features must be isolated from discovery and designed with dry-run, explicit apply, state backup, and rollback.
9. NetworkManager, systemd-networkd, firewalld/nftables, VPN clients, and third-party routing managers must be considered before any future rule-management feature is enabled.

## Current quality coverage

The repository CI workflow checks formatting, runs Clippy with warnings denied, and executes all targets' tests. The test suite includes CLI argument parsing, report parser behavior, route-lookup status handling, resolver ownership classification, systemd status parsing, route ordering, and a compile-time check of the public library API.

The maintainer has validated the discovery report on Arch Linux. Cross-distribution and non-systemd validation remain future work. A successful CI result for a given commit should be verified from that commit's GitHub Actions run rather than inferred from the presence of the workflow file.

## Roadmap

### Milestone 1 — Network and DNS discovery

**Implemented and validated on Arch Linux.** Includes interface/address discovery, IPv4/IPv6 routes and policy rules, DNS configuration, network-manager and resolver service discovery, InterMux routing-helper detection, and evidence-based DNS ownership hints.

### Milestone 2 — Shared Rust core

**Merged into `master`.** The library exposes report models and read-only inspection functions; the CLI consumes the library, and a public API test plus usage example are present.

### Milestone 3 — Native GTK4 desktop application

**Planned; not implemented.**

- Add a separate GUI package/binary depending on the shared library.
- Present interfaces, routes, policy rules, services, DNS ownership, and diagnostics.
- Add manual refresh and explicit loading, empty, partial-data, and error states.
- Keep long-running inspection work off the GTK main thread.
- Keep the first GUI release read-only and preserve the CLI as a first-class interface.

### Milestone 4 — Validation and distribution

Validate on additional distributions and service-manager configurations, expand fixtures for resolver edge cases, audit subprocess behavior and failure handling, and document packaging.

### Later research — Application-specific routing

Evaluate policy routing, packet marks, cgroup classification, and supported launch wrappers. Detect conflicts with NetworkManager, systemd-networkd, VPN clients, firewalls, and third-party routing managers such as InterMux. Any future mutation workflow requires dry-run, explicit apply, backup, and rollback.
