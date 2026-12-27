# pvpn

An experimental terminal interface for using Proton VPN on Linux and WSL2, written in Go with [Bubble Tea](https://github.com/charmbracelet/bubbletea).

![pvpn dashboard showing connection, security, network, and log panels](docs/screenshot.png)

> [!IMPORTANT]
> **This is an unofficial, community-built project.** It is not affiliated with, maintained by, sponsored by, or endorsed by Proton AG. “Proton VPN” is a trademark of Proton AG. For the official applications and support, visit [protonvpn.com](https://protonvpn.com/).

The safest and recommended workflow is to import a WireGuard configuration generated on the Proton VPN website. This does not require entering your Proton Account password into `pvpn`.

The project is under active development. Its route-based leak protection has not completed real-world testing on every supported environment, and it should not yet be treated as a replacement for an official VPN client. Use it at your own risk.

## Features

- Full-screen terminal UI for importing profiles, selecting servers, connecting, and viewing connection status
- Live dashboard with server details, load, uptime, handshake age, latency, jitter, packet loss, throughput, and an event log
- Import of standard Proton VPN WireGuard configurations
- Kernel WireGuard support with a `wireguard-go` fallback
- IPv4 and IPv6 policy routing
- Route-based kill switch that fails closed if the tunnel interface disappears
- Opt-in strict session kill switch (`--kill-switch`) backed by nftables on native Linux that blocks direct IPv4, IPv6, and DNS across server switches, tunnel loss, and helper restarts until explicit disconnect
- Leak checks for public IP, DNS resolver ownership, and IPv6, re-runnable on demand
- DNS configuration through `systemd-resolved` or a managed `resolv.conf` fallback
- Privileged helper so the TUI itself can run as your normal user
- Optional, experimental account login and live-server discovery

## Platform support

| Platform | Status | Notes |
| --- | --- | --- |
| Linux | Experimental | Uses kernel WireGuard when available, otherwise `wireguard-go` |
| WSL2 | Experimental | Tunnels the WSL distribution only, not the Windows host |
| WSL1 | Unsupported | Does not provide the required WireGuard kernel or TUN support |
| macOS / Windows | Unsupported | The networking implementation currently targets Linux |

## Requirements

- Linux or WSL2
- Go 1.26.4 or newer to build from source
- `ip` from iproute2
- `wg` from wireguard-tools
- `nft` from nftables (optional; required only for `--kill-switch` strict mode on native Linux)
- `sudo`
- Either kernel WireGuard support or `wireguard-go`
- `resolvectl` when using systemd-resolved
- A Proton VPN account and a WireGuard configuration generated from that account

Package names vary by distribution. Run `pvpn doctor` after building to inspect the detected environment and available tools.

## Build

```sh
git clone https://github.com/mmlmt2604/proton_vpn_tui.git
cd proton_vpn_tui
make build
```

This produces `./pvpn`. To install it somewhere on your `PATH`, for example:

```sh
sudo install -m 0755 pvpn /usr/local/bin/pvpn
```

## Quick start

Launch the TUI as your normal user:

```sh
pvpn tui
```

On first use:

1. Choose **Import WireGuard profile**.
2. Press `o` to open Proton VPN's downloads page, or visit <https://account.protonvpn.com/downloads> yourself.
3. Sign in on Proton's website and generate a WireGuard configuration.
4. Enter the downloaded configuration's path in the TUI.
5. Review the redacted preview, save the profile, then select it to connect.

`pvpn` requests administrator permission before opening the TUI when its privileged helper is not already running. The helper configures the WireGuard interface, routes, and DNS. Do not run the entire TUI with `sudo` unless you are troubleshooting.

Imported profiles are shown first on later launches. Press `enter` on a profile to connect.

Exit and disconnect behavior:

- **Standard mode** (`pvpn tui`): on the dashboard, `d` or `q` disconnects, `s` switches server, `l` re-runs leak checks, and exiting the TUI (`ctrl+c` or `esc`) runs best-effort disconnect cleanup after restoring the terminal.
- **Strict kill-switch mode** (`pvpn tui --kill-switch` or `pvpn connect --kill-switch <target>`): only `d` or `pvpn disconnect` releases the kill switch. Quitting the TUI (`ctrl+c`, `esc`, or `q` on the dashboard) leaves strict protection attached to the helper.

## Commands

```text
pvpn tui [--kill-switch]                       Open the terminal UI
pvpn doctor                                    Show platform and dependency diagnostics
pvpn status                                    Show the current tunnel and protection status
pvpn disconnect                                Disconnect the active tunnel (and release strict kill switch)

pvpn login                                     Experimental Proton API login
pvpn servers                                   List servers available to the account
pvpn connect [--kill-switch] <country|server>  Connect by country code or exact server name
pvpn genconf <server>                          Generate a WireGuard configuration
pvpn helper                                    Run the privileged helper manually
```

For example, `pvpn connect NL` selects the least-loaded accessible server in the Netherlands, while `pvpn connect 'NL#42'` requests an exact logical server.

## Experimental API mode

The account-login and live-server commands are an advanced, unofficial feature:

```sh
pvpn login
pvpn servers
pvpn connect NL
```

This mode communicates with undocumented Proton VPN API endpoints and presents an official-client-style application version header to pass client gating. It may stop working without notice, may be blocked by Proton, and may violate Proton's terms. The API request shapes have not been verified against every account type. Prefer imported WireGuard profiles.

## Security and privacy considerations

- **Kill-switch scope:**
  - **Standard (default):** while a tunnel is active, policy routing retains an unreachable fallback if the WireGuard interface disappears. An intentional disconnect removes those rules.
  - **Strict (`--kill-switch`, native Linux only):** installs a helper-owned `inet pvpn` nftables output drop policy before mutating the tunnel. Only loopback, the verified `pvpn0` tunnel interface, and WireGuard-marked UDP to the resolved numeric IPv4 peer are permitted; direct IPv4, IPv6, DNS, LAN, and SSH traffic are blocked until deliberate `pvpn disconnect` (or `d` in the TUI). Initial DNS lookups and API requests precede protection. Strict mode does not persist across reboot and currently excludes WSL2, split-tunnel profiles, and IPv6 WireGuard endpoints.
  - **Administrator recovery:** if the helper reports **Protection unknown** (for example due to a corrupt `/run/pvpn/killswitch.json` marker or foreign `inet pvpn` table), inspect live rules with `sudo nft list table inet pvpn`, confirm ownership, then run `sudo nft delete table inet pvpn` and remove `/run/pvpn/killswitch.json` before restarting the helper.
- **Profile secrets:** imported profiles contain a WireGuard private key. They are stored in `~/.config/pvpn/profiles/` (or `$XDG_CONFIG_HOME/pvpn/profiles/`) with directory mode `0700` and file mode `0600`.
- **API credentials:** experimental API sessions and the WireGuard key seed are stored as `0600` plaintext files under `~/.config/pvpn/`. The project does not currently use an operating-system keyring.
- **Split address families:** IPv4 and IPv6 are routed independently. If an imported full-tunnel profile omits `0.0.0.0/0` or `::/0`, the omitted family is blocked while connected instead of falling back to the physical default route. API-generated configurations use both families when the selected server advertises IPv6 support.
- **Leak checks are diagnostic:** an inability to inspect resolver ownership or routes is reported as inconclusive; it is not proof that DNS or IPv6 is safe.
- **WSL2 scope:** the tunnel covers traffic originating inside that WSL distribution, not traffic from Windows applications.

Review the source and the imported configuration before trusting the project with sensitive traffic.

## How it works

`pvpn` creates a `pvpn0` WireGuard interface and configures wg-quick-style policy routes. It prefers the in-kernel WireGuard implementation and falls back to `wireguard-go`. DNS is applied with `resolvectl` on systemd-resolved hosts or by temporarily managing `resolv.conf` elsewhere.

All tunnel-control commands, including commands launched as root, use one privileged helper that listens on `/run/pvpn/helper.sock` (override with `PVPN_HELPER_SOCKET`). A machine-wide lock at `/run/pvpn/engine.lock` prevents alternate socket paths from creating competing network owners. The helper validates the connecting user's UID with `SO_PEERCRED`, and the tunnel remains active after the CLI exits.

Running `sudo pvpn helper` starts the helper in the background and returns once the socket is ready. To stop the helper, run `sudo pkill -f '[p]vpn helper'`. Stopping the helper can drop an active tunnel.

## Development

Run the unit test suite and static checks with:

```sh
make test
make lint
```

Unit tests do not require root access or a network connection. Integration tests require Linux, root privileges, a real Proton account, and an explicit opt-in:

```sh
sudo PROTON_VPN_TUI_E2E=1 go test -tags=integration ./...
```

## Contributing

Real-device verification is still needed for all Linux and WSL2 variants, especially tunnel recovery, DNS restoration, crash cleanup, and the experimental Proton API flow. Bug reports and focused pull requests are welcome.

Please:

- run `make test` and `make lint` before opening a pull request;
- include your distribution, kernel version, and `pvpn doctor` output in bug reports;
- **never** include credentials, tokens, private keys, or unredacted WireGuard configurations in issues or pull requests.

## License

Licensed under the [MIT License](LICENSE).

## Disclaimer

This software is provided without warranty. It is an independent open-source project and is not an official Proton VPN client. Proton AG has not reviewed or approved it. Use of Proton services remains subject to Proton's applicable terms and policies.
