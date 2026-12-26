# DexInspector Roadmap

DexInspector is a read-only Linux network inspection tool. The roadmap prioritizes trustworthy system discovery, a reusable Rust core, and an optional native desktop interface.

## Project principles

- **Read-only by default:** discovery must never change interfaces, routes, policy rules, DNS, firewall state, or services.
- **One source of truth:** CLI and GUI consume the same Rust core models and discovery functions.
- **Keep the CLI lightweight:** GTK dependencies belong only to the GUI application, never to the core library or CLI.
- **Evidence over guesses:** report the source and confidence of inferred ownership; do not claim a service controls DNS merely because it is running.
- **No background daemon in the initial desktop release:** refresh on demand and keep system inspection transparent.

## Baseline — CLI network inspection

- [x] Interface inventory and link metadata from sysfs.
- [x] IPv4 and IPv6 address discovery.
- [x] IPv4 and IPv6 route discovery across routing tables.
- [x] IPv4 and IPv6 policy-rule discovery.
- [x] Kernel-backed destination-only route explanation.
- [x] Structured `resolved` / `unreachable` route lookup results.
- [x] DNS configuration parsing from `/etc/resolv.conf`.
- [x] Human-readable and versioned JSON output.
- [x] CI for formatting, Clippy, and unit tests.
- [x] Initial validation on Arch Linux.

## Milestone 1 — Network Manager and DNS ownership discovery

**Status: Validated on Arch Linux**

- [x] Detect whether systemd is available before querying service state.
- [x] Inspect known network-management units without changing them:
  - NetworkManager
  - systemd-networkd
  - ConnMan
  - dhcpcd
  - netctl
  - wicked
- [x] Inspect the InterMux watcher separately as a routing helper, when installed.
- [x] Inspect common resolver services:
  - systemd-resolved
  - dnsmasq
  - unbound
  - BIND/named
  - Knot Resolver
  - dnscrypt-proxy and Stubby
- [x] Record unit load, active, and sub-state values; report inspection failures as diagnostics.
- [x] Inspect whether `/etc/resolv.conf` is a symlink, preserve its link target, and record its resolved target when available.
- [x] Identify known resolver targets (systemd-resolved, NetworkManager, ConnMan, resolvconf/openresolv) using explicit path evidence.
- [x] Use a loopback stub nameserver only as a lower-confidence hint; do not infer exact ownership from an active service alone.
- [x] Expose the results in both human-readable and JSON reports.
- [x] Add unit tests for recognized resolver paths, unknown/regular-file cases, missing units, and unavailable systemd.

**Exit criteria:** manager/service status and resolver-file evidence are visible in text and JSON; uncertain ownership remains explicitly unknown; CI passes; validated on Arch Linux.

## Milestone 2 — Extract the shared Rust core

- [ ] Move report models and read-only discovery APIs into a reusable library crate.
- [ ] Keep the CLI as a thin frontend over that library.
- [ ] Preserve existing command syntax and JSON behavior unless a documented schema change is required.
- [ ] Add public-API tests and document the library contract.
- [ ] Keep GTK and desktop dependencies out of the core and CLI dependency graph.

**Exit criteria:** CLI behavior remains covered by tests, and a second binary can consume the core without parsing CLI output or spawning the CLI.

## Milestone 3 — Native GTK4 desktop application

**UI technology:** GTK4 with the `gtk4-rs` Rust bindings.

- [ ] Add a separate GUI package/binary that depends on the shared core.
- [ ] Build a sidebar and overview page for interfaces, routes, policy rules, services, and DNS ownership.
- [ ] Add detail views for individual interfaces and route lookups.
- [ ] Display evidence and confidence for DNS ownership rather than presenting guesses as facts.
- [ ] Add manual refresh, loading, empty, partial-data, and error states.
- [ ] Keep refresh work off the GTK main thread where necessary.
- [ ] Preserve the CLI as a first-class interface.
- [ ] Do not add settings-changing controls in the initial GUI.

**Exit criteria:** GUI builds independently, displays the same core snapshot as the CLI, stays responsive during refresh, and performs no network configuration writes.

## Milestone 4 — Validation, hardening, and distribution

- [ ] Validate on more than one Linux distribution and service-manager configuration.
- [ ] Add fixtures for systemd and non-systemd environments and unusual resolver layouts.
- [ ] Audit subprocess invocation, timeouts, permissions, and partial-failure reporting.
- [ ] Document supported data sources and detection limitations.
- [ ] Add packaging/build instructions for the CLI and optional GTK application.

## Later research — Application routing

Application-specific routing is deliberately outside the first read-only milestones.

- [ ] Evaluate policy routing, packet marks, cgroup classification, and launch wrappers.
- [ ] Detect conflicts with NetworkManager, systemd-networkd, VPN clients, firewalls, and third-party routing managers such as InterMux.
- [ ] Design dry-run, explicit apply, state backup, and rollback before implementing any mutation.
