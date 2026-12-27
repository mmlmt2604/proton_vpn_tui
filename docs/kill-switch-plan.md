# Strict session kill switch

Add an opt-in kill switch that blocks direct IPv4, IPv6, and DNS traffic across server switches, tunnel loss, and failed reconnects. Keep today's route protection as the default. Only a deliberate disconnect releases the block during the session. Reboot ends the session.

Land the following changes in order. Only KS1 starts on `main`. Each later PR waits for its predecessor to pass verification and merge. Include adjacent tests with each listed file.

| PR | Depends on | Files in scope | Operator review before merge |
| --- | --- | --- | --- |
| KS1. Enforce local output policy | None | `internal/vpn/netcfg/killswitch_linux.go`, `internal/integration/kill_switch_linux_test.go` | No interaction change |
| KS2. Own protection across tunnel changes | KS1 | `internal/vpn/{engine,session}.go`, `internal/helper/{proto,server,client}.go`, `cmd/pvpn/helper.go`, KS1 integration test | Required for recovery and helper behavior |
| KS3. Expose strict sessions | KS2 | `cmd/pvpn/{main,connect}.go`, `internal/tui/{app,cmds,msgs,dashboard}.go`, KS1 integration test, `README.md` | Required for CLI and TUI |

## Define what the switch protects

At `affd7d2`, [BuildRoutePlan](../internal/vpn/netcfg/routes.go) keeps an unreachable default but lets specific main-table routes win. [bringUpTunnel](../cmd/pvpn/connect.go) calls `Down` before `Up`. [teardownInterface](../internal/vpn/backend_exec.go) removes both families' policy rules. A guard tied to either backend would disappear during that interval. Give the privileged helper one guard for the whole session.

Target ordinary local IP traffic in the helper's Linux network namespace. This affects other users and can cut off SSH and LAN access. Warn before activation. Exclude forwarded traffic, [packet sockets that bypass Netfilter](https://man7.org/linux/man-pages/man8/wg-quick.8.html), privileged tampering, and protection across boot. Defer strict WSL2 support until its DNS and uplink paths pass independent tests. Leave standard WSL2 behavior intact.

For the first release, require an IPv4 WireGuard peer and a full IPv4 default in `AllowedIPs`. Accept an optional IPv6 default inside the tunnel. Block untunneled IPv6. Reject unsupported profiles before disturbing a working connection. This avoids broad exceptions for IPv6 neighbor discovery on the uplink. A network change or lease expiry can interrupt the VPN. Keep blocking until recovery or disconnect.

Resolve an endpoint hostname to one IPv4 address and prepare API credentials before arming. Tell the user that initial lookups and API requests precede protection. On a switch, prepare through the existing tunnel. Pass the same numeric endpoint to WireGuard and the filter. If offline, offer a numeric imported profile or disconnect. Never open a temporary DNS or API exception.

## KS1. Enforce local output policy

- [ ] Start on `main`. Add the Linux policy implementation and isolated network fixture listed above. Keep the production connection path unchanged.
- [ ] Model a closed policy and a tunnel policy. The latter carries the verified `pvpn0` interface index, selected nonzero mark, and peer `netip.AddrPort`. Provide apply, inspect, and remove operations. Use typed inputs and a fixed [nftables](https://netfilter.org/projects/nftables/manpage.html) batch on standard input. Reject foreign table collisions.
- [ ] Create a tagged `inet pvpn` table with a default-drop output chain. Allow loopback when closed. In tunnel mode also allow the tunnel interface and UDP matching **both** the [runtime WireGuard mark](https://www.wireguard.com/netns/) and exact peer IP and port. Apply each transition in one transaction. Never flush the host ruleset. Exempt no existing flows, LAN subnets, or direct resolvers.
- [ ] Verify the installed chain, hook, policy, and rules before reporting success. A rejected replacement must leave the previous policy active. Remove only the verified owned table. Repeat removal safely.
- [ ] Unit test invalid endpoints, changed marks, missing tools, wrong ownership, malformed inspection output, and failed batches. Run `go test ./internal/vpn/netcfg`.
- [ ] Live test in the KS1 worktree on a disposable Linux VM. Run `make test-integration` with an isolated network and mount namespace, a veth uplink, and a controlled WireGuard peer. Capture continuous TCP, UDP, DNS, and IPv6 probes on the peer side of the uplink. Prove direct probes arrive before arming and after release. During protection require zero direct probes, including pre-existing flows and a more-specific LAN route. Prove the tunnel carries data. Check that unmarked UDP to the peer is blocked and unrelated firewall rules survive.
- [ ] Measure tunnel throughput with five 10-second `iperf3` runs on `main` first, then on the same fixture with the guard. Fail if median throughput drops more than 10%.

## KS2. Own protection across tunnel changes

- [ ] After KS1, update the engine, helper protocol, startup, and integration test. Keep the existing engine lock. Serialize changes under `Engine.mu`.
- [ ] Add versioned `connect` and `disconnect` operations. A strict request to an old helper must fail before mutation. Reject legacy mutating requests during a strict session. Separate explicit release from internal teardown, EOF, shutdown, and signal handling.
- [ ] Track `Protection` independently of `ConnState`. Use `standard`, `armed`, `blocked`, and `unknown`. Report `armed` only for a verified tunnel policy and matching interface. Report `blocked` only for verified denial of direct traffic without a usable tunnel. Report `unknown` on lost evidence. Keep status available when WireGuard stats fail.
- [ ] Persist session identity, controlling UID, and phase by atomic rename in a root-only file under `/run/pvpn`. Match its identity to the table tag. Restrict recovery to that UID or root. Keep it separate from [the tunnel journal](../internal/vpn/engine.go), which ordinary cleanup deletes. Store no keys.
- [ ] Validate prerequisites and record intent. Install and verify the closed policy before touching the old tunnel. If initial installation fails, report that protection was never confirmed. Keep an existing guard on a failed switch. Never downgrade an armed session.
- [ ] Tear down the old tunnel under the block. Select the free table and actual mark, configure the backend, routes, and DNS, then commit the tunnel policy. Trigger traffic and check handshake progress separately from firewall status. On setup or rollback failure, retain the block and offer retry or disconnect.
- [ ] On restart inspect the marker and live table before stale tunnel cleanup. Follow the recovery table below. Keep status and recovery reachable even if cleanup fails. Document administrator recovery for a corrupt marker.
- [ ] On deliberate disconnect close the policy, restore DNS and routes, and stop the backend. Record release intent, remove the owned table last, verify absence, then clear the marker. Make retries safe even without a tunnel. Retain the block on cleanup failure.
- [ ] Run `go test -race ./internal/vpn/... ./internal/helper ./cmd/pvpn`. Inject failures at each persistence and firewall boundary. Cover old peers, concurrent clients, canceled calls, duplicate disconnects, and stale journal versions.
- [ ] Live test in the KS2 worktree using the KS1 capture and the real helper socket. Switch between peers with both kernel WireGuard and `wireguard-go`. Force a mark collision, DNS failure, lost handshake, interface deletion, EOF, SIGTERM, and SIGKILL. Restart the helper and retry disconnect. Require zero direct probes until release and restored connectivity afterward. Review recovery behavior with the operator.
- [ ] Time 20 switches between local peers on `main` first, then in strict mode. Measure request to first successful tunneled echo. Fail if the 95th percentile increases by more than 500 ms.

### Recover after interruption

| Marker and observed rules | Helper action |
| --- | --- |
| Both absent | Use existing standard recovery. |
| Installing or active, matching table | Atomically restrict output to loopback before cleaning the stale tunnel. Stay blocked. |
| Installing or active, table absent | Report a possible protection gap. Reinstall and verify the closed policy before cleanup. Show unknown until verified. |
| Releasing, matching table | Resume the recorded disconnect after checking cleanup succeeded. |
| Releasing, table absent | Verify teardown and clear the marker. |
| Unreadable state, unmatched ownership, or failed inspection | Preserve existing rules. Report unknown and refuse new connects until recovery. |

## KS3. Expose strict sessions

- [ ] After KS2, update the CLI, TUI, integration test, and README. Offer `pvpn connect --kill-switch NL` and `pvpn tui --kill-switch`. Apply the option to imported profiles and API servers. Show the selected mode before connecting. Keep the preference local to the invocation. Subsequent clients inherit active strict protection.
- [ ] Use the helper's single connect operation for strict sessions. Remove the client-side down/up and rollback sequence from this path. Add `nft` availability to `pvpn doctor`. Fail explicitly if strict mode is unsupported.
- [ ] Read helper status on TUI startup before public IP checks. Show protection separately from tunnel health and leak diagnostics. Show **Traffic blocked** with retry and disconnect actions even without a connected dashboard. On lost helper contact, show **Protection unknown** and make `pvpn status` return a failure.
- [ ] Reserve `d` and `pvpn disconnect` for deliberate release. Make `pvpn disconnect` able to restart a missing helper via `helper.Ensure`. Keep strict sessions attached to the helper on quit, including Ctrl+C. Prevent automatic exit cleanup and the dashboard's `q` alias from releasing protection. Document the exact standard and strict exit behavior.
- [ ] Run `make test`, `make lint`, and `make test-integration` on Linux. Cover stale TUI events, legacy helpers, unsupported platforms, missing nftables, and default mode without nftables.
- [ ] Live test in the KS3 worktree. Build with `make build`. Drive the real CLI and TUI from a VM console. Connect, switch with `s`, quit, reopen, break the link, reconnect, and disconnect with `d`. Repeat recovery with the helper stopped and `pvpn disconnect`. Match every displayed state to the capture and live rules. Require the operator to review the interaction before merge.
- [ ] Time 30 warm `pvpn status` calls against a running helper on `main` first, then with strict mode armed. Fail if the 95th percentile increases by more than 50 ms.

The performance limits are proposed budgets. Save each baseline, candidate result, redacted capture summary, and failure trace with its PR. The current [integration test](../internal/integration/e2e_test.go) checks only the environment flag. A passing target without packet evidence cannot establish protection.
