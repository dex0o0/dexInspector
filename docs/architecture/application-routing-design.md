# Application-Specific Routing and Network Controller Design

**Status:** Architecture proposal; no controller or application-routing code is implemented.

**Scope:** Define the safety and implementation boundaries for assigning launched applications to selected Linux network paths. This document does not authorize or implement changes to the host network.

## 1. Repository audit: current boundary

The current `dex_inspector` core is intentionally read-only:

- `Inspector` executes seven independent collectors and produces evidence-backed snapshots.
- The Linux platform adapter accepts a closed `PlatformCommand` enum. Its current commands read addresses, routes, policy rules, route-query results, and selected systemd unit properties.
- The command runner uses `Command` with typed arguments, no shell, bounded output, deadlines, and cancellation. It has no generic caller-supplied executable/argument interface.
- `RouteQuery` can ask the kernel to evaluate a hypothetical lookup with selectors such as source address, UID, firewall mark, input interface, and output interface. It does not set marks or change routing state.
- There is no implementation for creating cgroups, nftables rules, policy-routing rules, custom route tables, privileged network operations, or an application launcher.

The read-only core must remain read-only. Do not add mutation commands to `Inspector`, collectors, `inspect`, or `diagnose`.

## 2. Product contract

The first useful application-routing release should support **launching a new process under a selected network policy**. Attaching an arbitrary already-running PID is deferred.

The initial contract is:

1. The user selects an executable, arguments, and a discovered network interface.
2. DexInspector validates the executable and builds a plan without changing the host.
3. The user explicitly approves applying the policy.
4. The application is started inside a managed execution boundary before it can create network sockets.
5. Its outbound traffic uses the selected interface for both IPv4 and IPv6, or the launch is rejected / the traffic fails closed.
6. Child processes inherit the policy boundary where the selected backend guarantees that behavior.
7. Closing the application removes only resources owned by that policy and leaves unrelated network state untouched.

The product must not claim "no traffic leaks" until DNS, IPv4, IPv6, local destinations, reconnects, and failure paths have been tested.

### Explicitly deferred

- Moving arbitrary existing applications between policies.
- Transparent routing of every process for a desktop user.
- Automatic network-manager takeover or repair.
- Editing global DNS or replacing the host's default route.
- A GUI for managing policies; the GTK work remains deferred until the core gates below pass.

## 3. Candidate process-routing backends

No backend is selected as final in this document. Two approaches must be compared in an isolated proof of concept before implementation is committed.

### Candidate A — cgroup v2 + nftables + fwmark + policy routing

Expected flow:

1. Launch the application inside a policy-specific cgroup v2 before executing the requested program.
2. Match locally generated packets by their socket's cgroup v2 path in a dedicated nftables output route chain.
3. Set only DexInspector-reserved packet-mark bits, preserving unrelated mark bits.
4. Use an `ip rule fwmark VALUE/MASK` entry to look up a dedicated routing table for that policy.
5. Populate that table with the selected interface's usable connected routes, source address, and gateway/default route.
6. Add a matching fail-closed rule after the table lookup so a missing route cannot silently fall through to the host's normal main table.

The nftables manual documents the `socket cgroupv2 level NUM` expression and describes it as matching the cgroup v2 path associated with a socket. The nftables route chain at the output hook can trigger a new route lookup when the packet mark changes. The Linux RPDB supports fwmark selectors and terminal actions such as `unreachable`.

**Important limitations to prove:**

- The cgroup-v2 socket expression must be available in the installed nftables/kernel combination. Runtime feature detection is mandatory.
- Socket matching must be tested for TCP, UDP, QUIC, IPv4, IPv6, child processes, and sockets created during process startup.
- A process that delegates networking to an external service or daemon may have its traffic originate outside the application's cgroup.
- The output route chain covers locally generated traffic; it is not a generic classifier for forwarded traffic.
- A packet-mark namespace must be allocated without corrupting marks owned by firewalls, VPN clients, InterMux, or other tools.

### Candidate B — per-policy network namespace + veth

Expected flow:

1. Create a dedicated network namespace for each active policy.
2. Launch the application inside that namespace so its descendants inherit the namespace.
3. Connect the namespace to the host with a dedicated veth pair.
4. Route traffic arriving from that veth through a host-side policy table associated with the selected physical interface.
5. Give the namespace a policy-specific resolver configuration rather than inheriting a host resolver stub whose upstream traffic is generated by a host resolver daemon.

This approach gives stronger separation of the application's network stack and makes per-policy resolver configuration more explicit. It also adds complexity: veth lifecycle, forwarding, NAT or source routing, access to host-local services, desktop integration, namespace cleanup, and IPv6 behavior all require tests.

### Backend decision gate

Build a throwaway namespace-based test topology and compare both candidates on the same acceptance cases. Prefer the least complex backend that can satisfy the full product contract without a DNS leak or fallback to another interface. If neither candidate passes, keep the feature unavailable rather than weakening the contract silently.

## 4. DNS is a release-blocking requirement

DNS cannot be treated as an ordinary socket-routing detail.

With a local stub resolver such as `systemd-resolved`, an application may send a query to a loopback stub. The outbound DNS request is then created by the resolver daemon, not by the original application. A classifier that only matches the application's socket cgroup may therefore fail to route the resolver's upstream packet with the application's policy.

Required behavior:

- Discover whether the application uses a direct nameserver, a local stub, a proxy, or another resolver path.
- Test UDP and TCP DNS, IPv4 and IPv6 nameservers, and common local resolver configurations.
- Ensure the DNS request and response follow the selected policy, or reject strict routing for that resolver configuration.
- Treat DoT/DoH as application traffic only when the connection is actually opened by the application process; do not infer DNS correctness from ordinary HTTPS connectivity.
- Include an explicit DNS-path result in the plan and active-policy status.
- Never report strict isolation as active when the DNS path is unknown or unverified.

A per-policy resolver/proxy or namespace-specific resolver setup may be necessary. The proof of concept must settle this before the public API is frozen.

## 5. Process lifecycle: launch first, attach later

The first implementation should create the execution boundary before `exec`:

- A launcher must not start the application and move it afterward; the process could open sockets before it is classified.
- Child processes should inherit the boundary. The cgroup v2 documentation describes forked children as being born into the cgroup of the forking process.
- For systemd hosts, a transient scope is a candidate integration. `systemd-run --scope` runs the command with the caller's environment while systemd manages its processes in a scope.
- For non-systemd hosts, direct cgroup v2 placement requires a correctly delegated and writable subtree. Do not write arbitrary host cgroup paths.
- If the required cgroup or namespace capability is unavailable, fail preflight with a precise unsupported reason.
- Existing-PID attachment is deferred because PID reuse, races with socket creation, and already-open connections make it a separate lifecycle problem.

## 6. Controller boundary and privilege model

The controller should be a separate crate or package (tentative name: `dex-inspector-controller`) that consumes read-only data from `dex_inspector`. The exact workspace layout can be chosen when the first implementation is planned.

The controller API should be typed and frontend-neutral. Its lifecycle should be explicit:

`Preflight -> Plan -> UserApproval -> Apply -> Verify -> Active -> Remove/Rollback`

Required properties:

- Read-only preflight and plan generation never need elevated privileges.
- Applying a plan requires a narrow privileged operation boundary. Do not run the whole GUI or the whole controller as root.
- The privileged side accepts structured, validated operations; it must not accept arbitrary executable paths, shell fragments, or raw command strings as privileged instructions.
- Use a dedicated resource namespace: owned nftables table/chains, a reserved mark mask, reserved routing-table IDs, and reserved rule priorities.
- Detect collisions before applying anything. If ownership of a conflicting rule, route, firewall chain, or manager is ambiguous, fail closed.
- Preserve unrelated fwmark bits and never flush the global nftables ruleset or main routing table.
- Capture the exact state of resources being changed. Remove or restore only resources carrying DexInspector ownership identity.
- Apply operations in a defined order, verify the resulting kernel state, and roll back only owned resources on any partial failure.
- Do not assume NetworkManager, systemd-networkd, firewalld, VPN clients, or InterMux will preserve externally added rules across reloads. Detect drift and report it; do not silently fight another manager.

## 7. Route and link lifecycle

A dedicated routing table cannot simply contain a default route copied once and then be forgotten.

The planner must determine, for each supported address family:

- the selected interface's usable addresses and connected prefixes;
- the gateway and route attributes needed to reach it;
- whether the selected interface currently has a usable default path;
- whether source-address selection is valid for the selected path;
- which local, link-scope, multicast, and special routes must remain reachable.

The controller must react safely to link down/up, address changes, DHCP renewals, gateway changes, interface renames, and process exit. If it cannot refresh a policy safely, it must suspend or fail closed rather than fall back to the main table.

The existing collector models may supply observed facts, but the controller must revalidate state immediately before applying a plan. A snapshot is evidence, not a lock on live network state.

## 8. Required proof-of-concept and integration tests

All mutation tests must run inside disposable network namespaces or virtual machines. Never use the developer's active host routes, DNS, firewall, or default interface as a test shortcut.

Minimum acceptance matrix:

- Two concurrently running test applications assigned to two distinct test egress interfaces.
- A third unassigned process that retains ordinary host routing.
- TCP, UDP, and QUIC-style UDP traffic; IPv4 and IPv6.
- Direct DNS and local-stub DNS, including a negative test that proves the controller rejects an unsupported leak-prone configuration.
- Child-process inheritance and application exit cleanup.
- Selected interface down, address/gateway change, and route-table disappearance.
- Existing fwmark, ip-rule priority, nftables table, and route-table collision cases.
- Apply failure at every stage, followed by verified rollback.
- Repeated apply/remove cycles and controller restart with stale owned resources.
- Proof that unrelated host and namespace rules remain byte-for-byte / semantically unchanged.

## 9. Implementation sequence and exit gates

### Phase 0 — Architecture and feasibility (current)

- [x] Audit the existing core and confirm its read-only boundary.
- [x] Identify the current RouteQuery API as query-only, not a route-application feature.
- [ ] Build isolated feasibility tests for Candidate A and Candidate B.
- [ ] Decide and document the first supported backend using measured results, including DNS behavior.

**Exit gate:** one backend proves process classification, route selection, DNS behavior, fail-closed handling, and cleanup in a disposable topology.

### Phase 1 — Typed controller contracts and read-only preflight

- [ ] Define typed policy request, capability report, conflict report, plan, and operation/result models.
- [ ] Detect cgroup version/delegation, nftables features, iproute2 capabilities, manager ownership, existing marks, rules, tables, and DNS topology.
- [ ] Build deterministic plan output without performing mutations.
- [ ] Add fixture and public API tests; no privileged operations in this phase.

**Exit gate:** the same inputs and observed snapshot produce a deterministic plan, and ambiguous ownership or unsupported DNS is rejected.

### Phase 2 — Narrow privileged executor and transactional apply/remove

- [ ] Define an allowlisted privileged operation protocol.
- [ ] Add owned nftables and routing resources without touching unrelated state.
- [ ] Verify each applied operation and roll back on partial failure.
- [ ] Test collision handling, idempotency, cleanup, and rollback in namespaces.

**Exit gate:** apply/remove cycles leave no stale owned resources and never modify unrelated host state.

### Phase 3 — Application launcher and process lifecycle

- [ ] Launch a process inside the selected policy boundary before exec.
- [ ] Preserve executable arguments, environment, working directory, stdio, and exit status.
- [ ] Track process/policy identity without relying on a bare reusable PID.
- [ ] Verify child inheritance and cleanup on normal exit, signal, crash, and controller shutdown.

**Exit gate:** two test processes use distinct egress paths concurrently, while unassigned processes are unaffected.

### Phase 4 — DNS, dynamic links, and supported-platform validation

- [ ] Prove no DNS path escapes the selected policy, or explicitly reject unsupported resolver layouts.
- [ ] Handle IPv4/IPv6 and link/gateway changes.
- [ ] Validate on Arch Linux first, then add other distributions/managers only with recorded live results.
- [ ] Document supported and unsupported configurations with exact evidence.

**Exit gate:** all strict-routing and no-leak acceptance tests pass.

### Phase 5 — Stable core API and UI readiness

- [ ] Stabilize the controller API and structured status/events.
- [ ] Document failure modes, required privileges, and recovery.
- [ ] Only after the core gates pass, resume GTK integration.

## 10. References

- Linux kernel, Control Group v2: https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html
- nftables manual, socket cgroup v2 expression: https://netfilter.org/projects/nftables/manpage.html
- nftables chain types and output route hook: https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains
- Linux `ip-rule(8)`, fwmark selectors and RPDB behavior: https://man7.org/linux/man-pages/man8/ip-rule.8.html
- systemd `systemd-run(1)`, transient scope behavior: https://www.freedesktop.org/software/systemd/man/latest/systemd-run.html
