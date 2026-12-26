# Initial architecture

## Goals

DexInspector is a standalone Linux network-inspection tool. It should explain the machine's current network state before it ever attempts to change that state.

The implementation deliberately favors a small synchronous CLI over a daemon, desktop UI, or large asynchronous networking stack.

## Components

- **Library API:** exposes structured report models, `inspect`, and `explain_route` for any Rust frontend.
- **CLI binary:** parses inspection and route-explanation commands and selects text or JSON output by calling the library.
- **Discovery:** reads link metadata from sysfs, address/route/policy-rule data from iproute2 JSON output, resolver configuration from /etc/resolv.conf, and optional service state from read-only systemctl queries.
- **Service detection:** reports known network-manager, routing-helper, and DNS-resolver unit states when systemd is present.
- **DNS ownership:** records resolv.conf link metadata and emits an evidence-backed owner hint with an explicit confidence level.
- **Model:** defines the versioned report structures shared by all output formats.
- **Renderer:** prints a concise human-readable summary. JSON serialization uses the same model structures.

The library's discovery layer invokes ip and systemctl with std::process::Command and fixed arguments. It does not use a shell and does not accept arbitrary commands from the user. Route destinations are parsed as IP addresses before being passed to ip route get. Terminal formatting and argument parsing remain in the CLI binary, so future GUI frontends can consume the same models without depending on terminal output.

## Data sources

| Information | Source | Behavior |
|---|---|---|
| Interface list | /sys/class/net | Read directory entries |
| Link metadata | /sys/class/net/NAME/* | Read individual files when available |
| IP addresses | ip -j address show | Parse JSON |
| IPv4 routes | ip -j -4 route show table all | Parse JSON |
| IPv6 routes | ip -j -6 route show table all | Parse JSON |
| IPv4 policy rules | ip -j -4 rule show | Parse JSON |
| IPv6 policy rules | ip -j -6 rule show | Parse JSON |
| Route lookup | ip -j -4/-6 route get ADDRESS | Ask the kernel to resolve a destination-only lookup |
| DNS | /etc/resolv.conf | Parse nameserver/search/options directives |
| Resolver ownership evidence | readlink/canonicalize on /etc/resolv.conf | Record symlink target and classify known resolver paths |
| Network-manager state | systemctl show | Read known unit load/active/sub states when systemd is available |
| Routing-helper state | systemctl show | Read optional routing-helper units, such as InterMux watcher |
| Resolver-service state | systemctl show | Read known resolver unit load/active/sub states when systemd is available |

Default routes are sorted before more-specific routes for human readability. This is presentation ordering only; it does not claim to reproduce the kernel's complete route-selection process.

The route-explanation command delegates lookup to the kernel. It reports the returned route without attempting to infer a result from interface order, route metrics, or policy rules. The current query supplies only a destination; source address, firewall mark, UID, input interface, and other packet selectors are not specified. When the kernel reports `Network is unreachable` or `No route to host`, the command returns a normal lookup result with status `unreachable` and preserves the kernel message. Other command failures remain application errors.

A source may be unavailable or partially readable. Such cases are represented as diagnostics; they should not discard otherwise valid information. Service discovery is skipped when systemd is not detected. Only loaded units are included in the report. DNS ownership is a hint: recognized symlink targets are high-confidence evidence, a systemd-resolved loopback stub address is medium-confidence evidence, and all other cases remain unknown. An active service alone is never treated as proof of DNS ownership.

## Safety invariants

1. The discovery code is read-only.
2. No command is invoked through a shell.
3. No privileged command or automatic privilege escalation is used.
4. A missing optional data source produces a diagnostic rather than an attempted installation or repair.
5. Route explanation uses the kernel's read-only lookup operation.
6. Service status is queried with systemctl show only; DexInspector never starts, stops, enables, disables, or reloads a service.
7. DNS ownership is reported as evidence and confidence, not inferred from service activity alone.
8. Future mutation features must be isolated from discovery and designed with dry-run, explicit apply, state backup, and rollback.
9. NetworkManager, systemd-networkd, firewalld/nftables, VPN clients, and third-party routing managers must be detected before any future rule-management feature is enabled.

## Roadmap

### Milestone 1 — Read-only discovery

- [x] Interface inventory and link metadata.
- [x] IPv4/IPv6 address discovery.
- [x] IPv4/IPv6 route discovery across tables.
- [x] Resolver-file discovery.
- [x] Human-readable and versioned JSON output.
- [x] Parser unit tests for address and route JSON.
- [x] CI for formatting, Clippy, and tests.
- [x] Validate report on the maintainer's Arch Linux system.

### Milestone 2 — Explain network state

- [x] Put default routes first in the report.
- [x] Inspect IPv4 and IPv6 policy rules without changing them.
- [x] Add destination-only route explanation through the kernel route lookup.
- [ ] Identify resolver ownership and systemd-resolved state.
- [ ] Add reachability and DNS diagnostic commands with clear timeouts.
- [ ] Validate route lookup and rule output on additional Linux distributions.

### Milestone 3 — Application routing design

- [ ] Evaluate policy routing, packet marks, cgroup classification, and supported launch wrappers.
- [ ] Detect conflicts with existing routing managers, including InterMux.
- [ ] Define named, inspectable network profiles.
- [ ] Design dry-run, explicit apply, backup, and rollback before implementing mutation.

### Milestone 4 — Integration

- [ ] Publish the JSON schema and compatibility policy.
- [ ] Add an optional DexFlux integration through the stable CLI/JSON interface.
