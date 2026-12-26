# DexInspector Roadmap

DexInspector is a read-only Linux network inspection tool with a reusable Rust core, CLI, and optional native desktop frontend. The roadmap prioritizes trustworthy system discovery, a shared core API, and a desktop interface that never silently changes system state.

## Project principles

- **Read-only by default:** discovery must never change interfaces, routes, policy rules, DNS, firewall state, or services.
- **One source of truth:** CLI and GUI consume the same Rust core models and discovery functions.
- **Keep the CLI lightweight:** GTK dependencies belong only to the separate GUI package, never to the core library or CLI.
- **Evidence over guesses:** report the source and confidence of inferred ownership; do not claim a service controls DNS merely because it is running.
- **No background daemon in the initial desktop release:** refresh on demand and keep system inspection transparent.

## Baseline — CLI network inspection

- [x] Interface inventory and link metadata from sysfs.
- [x] IPv4 and IPv6 address discovery.
- [x] IPv4 and IPv6 route discovery across routing tables.
- [x] IPv4 and IPv6 policy-rule discovery.
- [x] Kernel-backed destination-only route explanation.
- [x] Structured <code>resolved</code> / <code>unreachable</code> route lookup results.
- [x] DNS configuration parsing from <code>/etc/resolv.conf</code>.
- [x] Human-readable and versioned JSON output.
- [x] Diagnostics for unavailable tools and partial discovery failures.
- [x] CI workflow for formatting, Clippy, and tests.
- [x] Initial validation on the maintainer's Arch Linux system.

## Milestone 1 — Network manager and DNS ownership discovery

**Status: Implemented and validated on Arch Linux**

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
- [x] Inspect whether <code>/etc/resolv.conf</code> is a symlink, preserve its link target, and record its resolved target when available.
- [x] Identify known resolver targets (systemd-resolved, NetworkManager, ConnMan, resolvconf/openresolv) using path evidence.
- [x] Use a loopback stub nameserver only as a lower-confidence hint; do not infer exact ownership from an active service alone.
- [x] Expose the results in both human-readable and JSON reports.
- [x] Add unit tests for recognized resolver paths, unknown/regular-file cases, missing units, and unavailable systemd.

**Exit criteria:** manager/service status and resolver-file evidence are visible in text and JSON; uncertain ownership remains explicitly unknown; validated on Arch Linux.

## Milestone 2 — Shared Rust core

**Status: Merged into <code>master</code>**

- [x] Move report models and read-only discovery APIs into the <code>dex_inspector</code> library crate.
- [x] Keep the CLI as a frontend over that library.
- [x] Preserve the existing command interface and structured JSON models.
- [x] Add public-API compile coverage and a library usage example.
- [x] Keep GTK and desktop dependencies out of the core and CLI dependency graph.
- [x] Run formatting, Clippy, and test checks in CI for pull requests.

**Exit criteria:** a separate Rust frontend can consume the core without parsing CLI output or spawning the CLI.

## Milestone 3 — Native GTK4 desktop application

**Status: Initial read-only frontend implemented; validation and refinement in progress**

### Initial foundation
- [x] Add a separate <code>gui/</code> package depending on the shared library.
- [x] Add GTK4 navigation for overview, interfaces, routes, policy rules, services/DNS, and diagnostics.
- [x] Display the shared core snapshot directly without parsing CLI output.
- [x] Add manual refresh with explicit loading and error states.
- [x] Run inspection and route lookup work on background threads; update GTK only on the main thread.
- [x] Add destination-only IPv4/IPv6 route explanation using the shared library API.
- [x] Keep the GUI read-only and preserve the CLI as a first-class interface.
- [x] Add GTK development dependencies and GUI checks to CI.

### Follow-up work
- [ ] Validate build and runtime behavior on the maintainer's Arch Linux desktop.
- [ ] Refine density, layout, and detailed interface/route views after real-device feedback.
- [ ] Improve partial-data presentation and diagnostics filtering.
- [ ] Add focused UI/helper tests where they provide value without requiring a display server.

**Exit criteria:** GUI builds independently, displays the same core snapshot as the CLI, remains responsive during refresh, and performs no network-configuration writes.

## Milestone 4 — Validation, hardening, and distribution

- [ ] Validate on more than one Linux distribution and service-manager configuration.
- [ ] Add fixtures for systemd and non-systemd environments and unusual resolver layouts.
- [ ] Audit subprocess invocation, timeouts, permissions, and partial-failure reporting.
- [ ] Document supported data sources and detection limitations.
- [ ] Add packaging/build instructions for the CLI and optional GTK application.

## Tagged Linux binary releases

**Status: Workflow prepared; awaiting the first matching version tag.**

- [x] Trigger release builds when a <code>v*</code> tag is pushed.
- [x] Build separate CLI and GTK4 desktop executables for Linux x86_64.
- [x] Verify the tag matches the root Cargo package version.
- [x] Attach binaries, runtime notes, and SHA-256 checksums to a GitHub Release.
- [ ] Validate the first tagged release.
- [ ] Add other architectures or distributions after defining a reliable validation matrix.

## Later milestone — Publish the shared Rust package to crates.io

**Status: Package metadata and licensing prepared; publication not yet performed.**

- [x] Select the dual <code>MIT OR Apache-2.0</code> license.
- [x] Add both complete license texts and Cargo license metadata.
- [x] Exclude the separate GTK4 frontend from the root library/CLI crate archive.
- [ ] Review the published file set with <code>cargo package --list</code>.
- [ ] Verify package contents and compilation with <code>cargo publish --dry-run</code>.
- [ ] Publish the <code>dex-inspector</code> package, exposing the <code>dex_inspector</code> library crate.
- [ ] Document the library API and supported Linux data-source requirements for downstream consumers.

The root <code>dex-inspector</code> package contains the reusable library and CLI. The GTK4 frontend remains a separate package and is not required by library consumers.

## Later research — Application-specific routing

Application-specific routing is deliberately outside the initial read-only milestones.

- [ ] Evaluate policy routing, packet marks, cgroup classification, and supported launch wrappers.
- [ ] Detect conflicts with NetworkManager, systemd-networkd, VPN clients, firewalls, and third-party routing managers such as InterMux.
- [ ] Design dry-run, explicit apply, state backup, and rollback before implementing any mutation.
