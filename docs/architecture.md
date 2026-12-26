# Initial architecture

## Goals

DexInspector is a standalone Linux network-inspection tool. It should explain the machine's current network state before it ever attempts to change that state.

The initial implementation deliberately favors a small synchronous CLI over a daemon, desktop UI, or large asynchronous networking stack.

## Components

- **CLI:** parses a small set of arguments and selects text or JSON output.
- **Discovery:** reads link metadata from sysfs, address and route data from iproute2's JSON output, and resolver configuration from `/etc/resolv.conf`.
- **Model:** defines the versioned report structures shared by all output formats.
- **Renderer:** prints a concise human-readable summary. JSON serialization uses the same report model.

The discovery layer invokes `ip` with `std::process::Command` and fixed arguments. It does not use a shell and does not accept arbitrary commands from the user.

## Data sources

| Information | Source | Behavior |
|---|---|---|
| Interface list | `/sys/class/net` | Read directory entries |
| Link metadata | `/sys/class/net/NAME/*` | Read individual files when available |
| IP addresses | `ip -j address show` | Parse JSON |
| IPv4 routes | `ip -j -4 route show table all` | Parse JSON |
| IPv6 routes | `ip -j -6 route show table all` | Parse JSON |
| DNS | `/etc/resolv.conf` | Parse nameserver/search/options directives |

A source may be unavailable or partially readable. Such cases are represented as diagnostics; they should not discard otherwise valid information.

## Safety invariants

1. The discovery code is read-only.
2. No command is invoked through a shell.
3. No privileged command or automatic privilege escalation is used.
4. A missing optional data source produces a diagnostic rather than an attempted installation or repair.
5. Future mutation features must be isolated from discovery and designed with dry-run, explicit apply, state backup, and rollback.
6. NetworkManager, systemd-networkd, firewalld/nftables, VPN clients, and third-party routing managers must be detected before any future rule-management feature is enabled.

## Roadmap

### Milestone 1 — Read-only discovery

- [x] Interface inventory and link metadata.
- [x] IPv4/IPv6 address discovery.
- [x] IPv4/IPv6 route discovery across tables.
- [x] Resolver-file discovery.
- [x] Human-readable and versioned JSON output.
- [x] Parser unit tests for address and route JSON.
- [ ] Validate on the maintainer's Arch Linux / Hyprland system.
- [ ] Add CI for formatting, Clippy, and tests.

### Milestone 2 — Explain network state

- [ ] Identify the active default route and explain route selection inputs.
- [ ] Inspect routing policy rules without changing them.
- [ ] Inspect resolver ownership and systemd-resolved state.
- [ ] Add reachability and DNS diagnostic commands with clear timeouts.

### Milestone 3 — Application routing design

- [ ] Evaluate policy routing, packet marks, cgroup classification, and supported launch wrappers.
- [ ] Detect conflicts with existing routing managers, including InterMux.
- [ ] Define named, inspectable network profiles.
- [ ] Design dry-run, explicit apply, backup, and rollback before implementing mutation.

### Milestone 4 — Integration

- [ ] Publish the JSON schema and compatibility policy.
- [ ] Add an optional DexFlux integration through the stable CLI/JSON interface.
