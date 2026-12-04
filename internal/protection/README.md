# Protection integration reference

`protection.New()` constructs a manager with these defaults.

| Setting | Value |
| --- | --- |
| Durable intent | `/etc/pvpn/protection.json` |
| Cross-process operation lock | `/run/pvpn/protection.lock` |
| Owned firewall table | `inet pvpn_protection` |
| Tunnel interface | `pvpn0` |
| Subprocess timeout | Five seconds per invocation |

The configuration contains only `{"version":1,"enabled":true}` or disabled intent. Endpoint exceptions are runtime firewall state. The configuration is separate from the tunnel journal and survives removal of `/run`. Writes use a temporary file, file synchronization, atomic rename, and directory synchronization.

## Manager methods

| Method | Caller and behavior |
| --- | --- |
| `Enable(ctx)` | Explicit opt-in command. Persist enabled intent, then install protection. Preserve a valid existing policy on retries. |
| `Disable(ctx)` | Explicit opt-out and recovery command. Persist disabled intent, then remove only the owned table. This repairs malformed configuration. |
| `Restore(ctx)` | Early boot and helper startup. Reconcile intent and remove stale endpoint exceptions. Missing nft is a no-op when intent is disabled. Malformed intent attempts a conservative block and returns an error. |
| `SetEndpoint(ctx, endpoint, mark)` | Before backend `Up`. When enabled, validate a literal IP and UDP port and atomically replace the sole bootstrap exception. When disabled, return without parsing or changing firewall state. |
| `Block(ctx)` | After backend disconnect and failed `Up`. Revoke the endpoint exception while retaining requested protection. |
| `Requested(ctx)` | Read durable intent without an nft subprocess. Configuration errors remain errors. |
| `Status(ctx)` | Inspect the actual table, policies, chains, and expressions. Report requested intent separately from enforcement. |

`Runner`, `ConfigPath`, `LockPath`, `Timeout`, and `TunnelUp` can be set before manager use. The runner accepts context, stdin bytes, and nft arguments. It must honor context cancellation. The default runner uses fixed executable paths and never invokes a shell. Every nft command has its own timeout. The file lock respects caller cancellation.

## Status and errors

`Status.State` is `disabled`, `blocked`, `connected`, or `enforcement-error`. `Requested` records durable intent. `ConfigValid` distinguishes unreadable or malformed intent. `TablePresent` reports observed table existence. `Enforced` requires an exact supported policy, including both drop policies and every allow expression. `InspectionAvailable` is false when inspection fails. Disabled mode with missing nft reports disabled intent, unavailable inspection, and an explicit limitation.

`connected` means `pvpn0` exists and is up. It does not prove a WireGuard handshake. An injected `TunnelUp` can use stronger helper-owned evidence. `Enforced` describes the distribution packet policy and does not certify WSL host DNS or boot protection.

Callers can branch with `errors.Is` against `ErrUnavailable`, `ErrEnforcement`, `ErrConfiguration`, `ErrOwnership`, and `ErrPreResolutionRequired`. An unsuccessful enable leaves enabled intent for a later retry. An unsuccessful disable can leave the old blocks in place with disabled intent. Report the failure and retry. Do not interpret either failure as successful enforcement or cleanup.

## Firewall policy

One JSON transaction sent to `nft -j -f -` replaces only `inet pvpn_protection`. The transaction deletes that table if present and creates its complete replacement. Kernel batch rejection preserves the preceding policy. Cleanup never flushes the ruleset or another table.

The `output` and `forward` filter chains use priority `-200` and default drop for both address families. Output permits loopback, `oifname pvpn0`, and at most one exact destination IP plus UDP port, matched only when the packet carries the tunnel's WireGuard fwmark. Ordinary unmarked UDP to that address stays blocked. Forward permits only `oifname pvpn0`. nft's UDP payload expression supplies its protocol dependency. There is no general established-connection exception, LAN exception, physical-interface DNS exception, or DHCP exception. Systems that require DHCP renewals or IPv6 neighbor discovery on a physical interface require separate live validation and deliberate policy design. Other firewall tables can still block permitted tunnel traffic.

A hostname must be resolved before enabling protection, then supplied as an IPv4 `IP:port` or bracketed IPv6 `[IP]:port` literal. Port zero, zones, loopback, multicast, unspecified addresses, and link-local addresses are rejected. IPv4-mapped IPv6 endpoints normalize to IPv4.

## Table ownership

Distributions that share a network namespace share the one `inet pvpn_protection` table. Each installation creates a random identity in `/etc/pvpn/protection.json.owner` and stamps it on the table's loopback rule. A manager refuses to replace or delete a table whose stamp is missing or differs, and returns `ErrOwnership`. Disable protection from the distribution that enabled it. If that distribution no longer exists, `wsl.exe --shutdown` discards the in-memory table. A cloned or exported distribution carries the same identity and is treated as the same installation.

## Boot integration

The companion unit is `packaging/systemd/pvpn-protection.service`. It runs `/usr/local/bin/pvpn protection restore` before `network-pre.target`, remains active after its oneshot completes, and has no `ExecStop`. Stopping the unit must not disable protection.

The CLI integration must supply the `protection restore` command. Installing this unit does not demonstrate traffic-free startup. The target distribution's network units must honor `network-pre.target`, and their behavior after restore failure needs live verification. The unit's `WantedBy` relationship alone is not a guarantee that every network manager waits or stops after an enforcement failure.

`BootProtection` remains `unverified`. Without systemd and an installed early-boot service, reboot protection is unsupported by this implementation. Do not edit `/etc/wsl.conf` automatically. Preserve existing WSL boot commands. Do not advertise an always-on guarantee until packet observation proves startup ordering on the supported configuration.

WSL host DNS tunneling and host-proxied loopback traffic can bypass distribution IP hooks. Windows applications and other distributions are outside this package's scope. Disabling host DNS tunneling or changing Windows networking is an explicit host configuration decision outside this package.

## Recovery commands

After CLI integration, the recovery entry point from a local Windows terminal is:

```powershell
wsl.exe -d <distribution> -u root -- /usr/local/bin/pvpn protection disable
```

That command persists disabled intent and removes only the owned table. It also replaces corrupt configuration. nftables must be installed for removal to be verified. Repeating the command is safe.

If the binary cannot run, use a root shell in that distribution. Persist valid disabled intent before deleting the table. Do not use `nft flush ruleset`.

```sh
install -d -m 0700 /etc/pvpn
umask 077
printf '%s\n' '{"version":1,"enabled":false}' > /etc/pvpn/.protection-recovery.json
sync /etc/pvpn/.protection-recovery.json
mv /etc/pvpn/.protection-recovery.json /etc/pvpn/protection.json
sync /etc/pvpn
nft delete table inet pvpn_protection
```

The final command can report that the table does not exist. Other errors require inspection. Stop the helper before manual recovery so it cannot race with these operations. The manual `nft delete` skips the ownership check, so confirm that no other distribution enabled the table first. The normal CLI command uses the shared lock and durable write implementation.

For uninstall, run the normal disable command and verify status first. Then disable `pvpn-protection.service`, remove its unit and binary, and reload systemd. Removing only the binary or unit does not remove an active firewall table.

## Verification

Run portable failure, retry, cancellation, endpoint, and tamper tests with:

```sh
go test -race ./internal/protection
```

Run real nft transactions only in a disposable Docker namespace with:

```sh
PVPN_PROTECTION_SMOKE_IMAGE=pvpn-verification:local scripts/protection-smoke.sh
```

The image must already exist and contain nftables. The script compiles tests for the image architecture, mounts only the compiled binary, disables container networking, drops other capabilities, and adds `NET_ADMIN` inside the container. It runs no host firewall commands. Its integration test validates IPv4 and IPv6 transaction syntax, observed policy, endpoint revocation, restart restoration, idempotence, and unrelated-table preservation.

This smoke test passed against nftables 1.0.6 in an isolated Linux container. It does not prove packet filtering under load, host gateway handling, WSL NAT or mirrored networking, systemd boot ordering, Windows DNS tunneling, sleep and resume, or traffic behavior during WSL restart. Those remain the parent integration's live acceptance work.
