# Verify pvpn

Verify the automated checks first, then run the WSL2 acceptance matrix. A Linux container run does not establish WSL2 compatibility or restart protection.

## Start on a WSL2 machine

The work is on the `feat/wsl2-upgrade` branch. Clone it into the Linux filesystem, such as your home directory, not under `/mnt/c`.

```sh
sudo apt update
sudo apt install -y git make build-essential iproute2 wireguard-tools nftables python3
git clone --branch feat/wsl2-upgrade https://github.com/mmlmt2604/proton_vpn_tui.git
cd proton_vpn_tui
```

The package command is for Debian and Ubuntu. Install Go 1.27.4 or newer from [go.dev](https://go.dev/dl/), because distribution packages can be older. `build-essential` supplies the C compiler that race tests need.

Work in this order and stop at the first failure.

1. Run `make verify`. It changes no host networking.
2. If Docker is available, build the verification image as shown below. Then run `make verify-firewall`, `make verify-cli`, `make verify-tui`, and `make verify-keyring`.
3. Run `make build`, install the binary as described in [WSL2 setup](wsl2.md), and complete the acceptance matrix with persistent protection off.
4. Run the persistent protection, recovery, and restart rows last. Read the recovery steps in [WSL2 setup](wsl2.md) first and keep them open outside the distribution.

Enabling persistent protection can cut networking for every distribution that shares the network namespace.

## Run automated checks

1. On Linux, run `make verify`.
2. On macOS, run `make verify-portable` for internal race tests and Linux cross-compilation. The CLI uses Linux-only peer credential APIs.
3. To run full Linux checks in Docker, use:

```sh
docker build -f scripts/verification.Dockerfile -t pvpn-verification:local .
docker run --rm -v "$PWD":/src -v pvpn-verify-modules:/go/pkg/mod -v pvpn-verify-build:/root/.cache/go-build pvpn-verification:local
```

Full verification checks formatting, module integrity, race tests, coverage, vet, native CLI build and command rejection, and amd64/arm64 compilation. Integration-tagged compilation is separate from integration execution. No coverage percentage proves leak protection.

Run `make verify-keyring` from the host to test migration, reuse, clearing, and locked-collection refusal against a throwaway gnome-keyring in a container. It does not prove Secret Service behavior on WSL2.

Run `make verify-vulnerabilities` on Linux to scan reachable symbols with the pinned govulncheck tool. Run `make verify-cli` and `make verify-tui` from the host after building the verification image to test real commands and terminal behavior in isolated containers. The TUI probe requires Python 3 on the host and uses only fixture paths, without credentials or external networking.

The old `TestE2ERequiresExplicitEnv` in `internal/integration/e2e_test.go` only checks an opt-in variable. Passing `make test-integration` does not establish a working VPN.

## Test nftables in isolation

The smoke script changes the namespace's firewall. Run it only in a disposable container with no external network. Never run it on your workstation or a distribution you rely on.

```sh
bash scripts/protection-smoke.sh
```

Require successful transaction application, exact status inspection, endpoint restriction, block/restore/disable behavior, and preservation of unrelated nftables tables. This test needs no Proton credentials. It does not prove WSL DNS tunneling or boot ordering.

## Prepare WSL2 acceptance

Use a disposable WSL2 distribution and retain access through Windows Terminal for recovery. Import a real Proton WireGuard profile. Never record its private key or unredacted contents.

1. In PowerShell, record `wsl.exe --version`, `wsl.exe --status`, and `wsl.exe --list --verbose`.
2. Inside WSL2, record `uname -r`, distribution version, `pvpn doctor`, and `pvpn storage status`.
3. Record systemd enabled or disabled, NAT or mirrored networking, DNS tunneling configuration, and kernel WireGuard or userspace backend.
4. Record existing IPv4 and IPv6 rules, relevant route tables, resolver ownership, and any existing firewall configuration before connecting.
5. Obtain baseline public IPv4 and IPv6 results from an endpoint you control or trust. Record whether IPv6 actually works before testing it.

Do not assume routing table 51820. `DefaultFwMark` is currently 51820, but pvpn selects a free table dynamically. The route rule priorities are 5200 and 5210. Discover the selected table from `ip -4 rule show` and `ip -6 rule show` before inspecting it.

## Run WSL2 scenarios

For each row, save commands and redacted evidence. Record PASS, FAIL, or INCONCLUSIVE. A family without baseline connectivity cannot establish absence of leaks by request failure alone.

| Scenario | Required observable result |
| --- | --- |
| Diagnostics | Report matches PID 1, resolver ownership, available tools, interop, and networking mode. Unknown fields remain explicit. |
| Profile import | Paste a path under `/mnt/c` containing spaces and Unicode. Preview redacts keys. Saved files and directories have restricted modes. |
| Connect | A real peer handshake occurs. Egress changes to the VPN. Both family rules and selected route tables match the profile policy. |
| Intentional disconnect, persistent protection off | Interface and pvpn-owned policy routes disappear. DNS returns to its baseline. Other applications' routes and firewall tables remain. |
| Interface removal | In the disposable distribution, remove `pvpn0` while connected. Capture on physical egress to establish no public traffic bypasses the retained route protection. |
| Helper SIGKILL | Kill only the recorded helper PID. Inspect traffic separately from interface removal; killing the process need not delete the kernel tunnel. Restart with `pvpn tui`, which starts the helper and reconciles stale state. |
| Persistent protection | Enable, disconnect, retry enable, and inspect status. Public IPv4, IPv6, and non-tunnel DNS packets must remain blocked. Allowed tunnel endpoint UDP is the only physical bootstrap exception. |
| Protection recovery | Disable normally, then exercise `sudo pvpn protection disable --offline` with helper stopped. Repeat the operation. Ordinary connectivity returns without unrelated firewall changes. |
| DNS | Check systemd-resolved, generated resolv.conf, and DNS tunneling separately. Capture ordinary DNS and test host proxy paths. An in-app resolver diagnostic is not sufficient evidence for tunneling. |
| Credentials | Verify Secret Service persistence, unavailable/locked services, explicit file fallback, verified migration, and restart reuse. A storage error must not create a replacement signing seed. |
| Windows Terminal | Test resize, small windows, paste, login, switching, disconnect, and Ctrl+C. Terminal restores. Confirm the documented tunnel ownership behavior after quit. |
| Sleep/resume | Suspend and resume Windows. Inspect routes, resolver state, enforcement, handshake recovery, and unexpected egress. |
| WSL restart | With the early-boot unit installed, run `wsl.exe --terminate <distribution>` and `wsl.exe --shutdown` in separate trials. Observe traffic from startup before opening pvpn. Persisted configuration is insufficient evidence. |
| Security boundary | Document Windows applications and other distributions as outside the protection claim. Check host-proxied loopback traffic explicitly. |

`pvpn status` reads a running helper; it does not start one to perform recovery. Do not treat a read-only status invocation as a crash-recovery test.

## Evaluate the release matrix

Run the applicable rows with NAT and mirrored networking, systemd on and off, and each DNS mode the release claims to support. Record architecture and WireGuard backend separately. Native Linux connection and cleanup remain a compatibility check.

Without systemd, automatic restart protection is unsupported by this version. With systemd, the provided unit is a startup mechanism whose ordering still needs WSL2 evidence. Status must continue to report restart protection as unverified until that evidence exists.

For performance comparisons, use the same host and profile, alternate baseline and candidate runs, retain failures, and report variation. Connection and first-frame budgets are 20 percent; throughput and latency budgets are 5 percent. These are proposed acceptance thresholds, not measured improvements.

## Record results

| Revision | WSL version | Distribution | Networking | DNS | systemd | Scenario | Verdict | Evidence |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| | | | | | | | | |

An unresolved failure or inconclusive result remains open. Do not convert a Docker pass into a WSL2 release pass.
