# pvpn

An experimental terminal interface for Proton VPN, prioritizing WSL2 with native Linux compatibility. Written in Go with [Bubble Tea v2](https://github.com/charmbracelet/bubbletea).

See the [WSL2 setup and recovery guide](docs/wsl2.md) and the [verification checklist](docs/verification.md).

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
- Opt-in persistent nftables protection with explicit enable, disable, status, and emergency recovery
- Secret Service storage for API credentials and signing seeds, with explicit plaintext-file selection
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
- Go 1.27.4 or newer to build from source
- `ip` from iproute2
- `wg` from wireguard-tools
- `sudo`
- Either kernel WireGuard support or `wireguard-go`
- `resolvectl` when using systemd-resolved
- `nft` from nftables for opt-in persistent protection
- A running, unlocked Secret Service keyring for API credential writes, or explicit `PVPN_SECRET_STORE=file` selection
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

Imported profiles are shown first on later launches. Press `enter` on a profile to connect. On the dashboard, `d` disconnects, `s` switches server, `l` re-runs the leak checks, and `ctrl+c` quits while leaving the tunnel up.

## Commands

```text
pvpn tui                         Open the terminal UI
pvpn doctor                      Show platform and dependency diagnostics
pvpn status                      Show the current tunnel status
pvpn disconnect                  Disconnect the active tunnel
pvpn protection enable           Block disconnected distribution traffic
pvpn protection disable          Remove persistent protection
pvpn protection status           Inspect intent and actual firewall rules
pvpn protection restore          Restore persisted policy (root, boot service)
pvpn storage status              Report API credential storage policy
pvpn storage migrate             Verify migration to Secret Service

pvpn login                       Experimental Proton API login
pvpn servers                     List servers available to the account
pvpn connect <country|server>    Connect by country code or exact server name
pvpn genconf <server>            Generate a WireGuard configuration
pvpn helper                      Run the privileged helper manually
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

- **Kill-switch scope:** ordinary tunnel protection retains an unreachable fallback if the interface disappears and removes its policy routes on disconnect. Opt-in `pvpn protection enable` adds an independent nftables block that survives disconnect and helper exit. Restart protection and WSL host DNS tunneling remain unverified. The early-boot service is optional; automatic restoration without systemd is unsupported. See [WSL2 setup](docs/wsl2.md).
- **Profile secrets:** imported profiles contain a WireGuard private key. They are stored in `~/.config/pvpn/profiles/` (or `$XDG_CONFIG_HOME/pvpn/profiles/`) with directory mode `0700` and file mode `0600`.
- **API credentials:** new writes use Secret Service by default. Set `PVPN_SECRET_STORE=file` explicitly to use `0600` plaintext files under `~/.config/pvpn/`. Existing legacy files remain readable and are removed only after an explicit, verified `pvpn storage migrate`. Locked or unavailable keyrings never authorize replacing a signing seed. Imported profile private keys retain their separate file storage policy.
- **Split address families:** IPv4 and IPv6 are routed independently. If an imported full-tunnel profile omits `0.0.0.0/0` or `::/0`, the omitted family is blocked while connected instead of falling back to the physical default route. API-generated configurations use both families when the selected server advertises IPv6 support.
- **Leak checks are diagnostic:** an inability to inspect resolver ownership or routes is reported as inconclusive; it is not proof that DNS or IPv6 is safe.
- **WSL2 scope:** the tunnel covers traffic originating inside that WSL distribution, not traffic from Windows applications.

Review the source and the imported configuration before trusting the project with sensitive traffic.

## How it works

`pvpn` creates a `pvpn0` WireGuard interface and configures wg-quick-style policy routes. It prefers the in-kernel WireGuard implementation and falls back to `wireguard-go`. DNS is applied with `resolvectl` on systemd-resolved hosts or by temporarily managing `resolv.conf` elsewhere.

All tunnel-control commands, including commands launched as root, use one privileged helper that listens on `/run/pvpn/helper.sock` (override with `PVPN_HELPER_SOCKET`). A machine-wide lock at `/run/pvpn/engine.lock` prevents alternate socket paths from creating competing network owners. The helper validates the connecting user's UID with `SO_PEERCRED`, and the tunnel remains active after the CLI exits.

## Development

Run the full automated verification on Linux with:

```sh
make verify
```

Use `make verify-portable` for internal race tests and Linux compilation checks from macOS. The [verification guide](docs/verification.md) includes isolated nftables tests and the required WSL2 acceptance matrix.

Unit tests need no root privileges or external service connection. The integration-tagged suite currently contains an opt-in placeholder; it does not establish a working VPN. Real tunnel acceptance requires WSL2 or Linux, administrator privileges, and a real profile. The placeholder can be invoked with:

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
