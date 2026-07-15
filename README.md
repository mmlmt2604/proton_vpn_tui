# proton_vpn_tui

`proton_vpn_tui` is a Go Bubble Tea terminal UI for Proton VPN. The recommended setup imports a WireGuard configuration generated from Proton's website, so Proton Account credentials do not need to be entered in the TUI. The code is organized so Proton API calls, WireGuard operations, DNS, routes, key storage, helper IPC, and environment detection are behind interfaces and can be tested without root or network access.

> **Unofficial.** This project is not affiliated with or endorsed by Proton AG. It talks to the undocumented Proton VPN API and identifies itself with an official-client app-version header to pass Proton's client gating; using it may violate Proton's terms of service, and Proton may change or block the API at any time. Use at your own risk with your own account.

On WSL2 this VPNs the WSL environment only, not the Windows host.

## Security notes

- **Imported profile storage**: imported WireGuard profiles are stored under `~/.config/pvpn/profiles/` (or `$XDG_CONFIG_HOME/pvpn/profiles/`). The directory is forced to `0700` and each profile file to `0600`. Profiles contain a WireGuard private key, so anyone with access to your user account can still read and use them.
- **Advanced API credential storage**: when the advanced/unofficial login is used, API session tokens and the WireGuard key seed are stored as plaintext files with `0600` permissions under `~/.config/pvpn/` (no OS keyring — headless Linux and WSL often lack Secret Service). Anyone with access to your user account can read them.
- **No kill switch**: if the tunnel drops, traffic falls back to the normal network path.
- **Dual-stack routing**: imported configurations preserve all IPv4 and IPv6 interface addresses. IPv4 and IPv6 policy routing are enabled independently when the profile includes `0.0.0.0/0` and `::/0`, respectively. Traffic for a family that is not present in `AllowedIPs` is not tunneled; use the dashboard leak check to verify the result on your host.

## Build

```sh
make build
```

## Run

The recommended flow is:

1. Start `./pvpn tui` and choose **Import WireGuard profile**.
2. Press `o` to open `https://account.protonvpn.com/downloads`, or copy that exact URL into a browser.
3. Sign in on Proton's website, generate and download a WireGuard configuration, then paste its path into the TUI.
4. Review the secret-safe preview, save the profile, and select it from the imported-profile list to connect.

On later launches the TUI opens imported profiles first when any exist. With no imported profiles it opens the live server list when a usable advanced API session exists; otherwise it opens the setup-method chooser. Imported profiles and API sessions are independent, and the method chooser remains reachable from either list.

The older account-login and live-server flow remains available as **Advanced / unofficial**:

```sh
./pvpn doctor
./pvpn login
./pvpn servers
./pvpn genconf NL#42 > /tmp/pvpn0.conf
./pvpn connect NL              # least-loaded NL server; or an exact name like NL#42
./pvpn status
./pvpn disconnect
./pvpn tui
```

The advanced `connect` command resolves the target (exact logical name, or a country code picking the least-loaded online server within your plan tier), registers your WireGuard key, and brings the tunnel up. When not run as root it spawns a privileged helper via `sudo pvpn helper`; the helper stays resident on a unix socket (`/run/pvpn/helper.sock`, override with `PVPN_HELPER_SOCKET`) and only accepts commands from the spawning UID (checked via `SO_PEERCRED`). The tunnel survives the CLI exiting; if a client dies between `up` and detaching, the helper tears the tunnel down.

Run `./pvpn tui` as your normal user. Before entering full-screen mode it checks for the privileged helper; when the helper is missing, the normal terminal displays a short permission explanation and an interactive sudo password prompt, then waits for the helper to become ready before opening the TUI. Root launches and later launches while the helper is already running skip the prompt. Starting `sudo pvpn helper` manually remains available for troubleshooting but is not required. In the TUI, `enter` on an imported profile or live API server connects, and the dashboard shows uptime, handshake age, and transfer rates with `d` to disconnect.

The kernel backend drives the in-kernel WireGuard module and the userspace fallback drives `wireguard-go` (which must be installed); both configure the device with `wg`/`ip` and wg-quick-style policy routing. DNS goes through `resolvectl` on systemd-resolved systems and a resolv.conf swap elsewhere.

The dashboard's DNS safety diagnostic follows the kernel-selected route for each effective resolver. Proton's IPv4 (`10.2.0.1`) and IPv6 (`2a07:b944::2:1`) resolvers, as well as custom resolvers, are considered safe when that route uses `pvpn0`; they are reported as leaks when the route uses another interface. On systemd-resolved systems, `pvpn0` must also own the `~.` routing domain so the diagnostic can identify its effective upstream resolvers. A failure to inspect resolver ownership, upstream servers, or kernel routes is inconclusive and is reported as an inspection error, not as proof that DNS is safe or leaking.

The imported-profile flow does not log in through the Proton API and does not store Proton API access or refresh tokens. `login`, `servers`, `genconf`, `connect`, and the TUI's advanced live-server mode use the unofficial Proton VPN API paths centralized in `internal/api/endpoints.go`. Those live endpoint shapes still need verification against a real Proton account before relying on the client for production use.

## Tests

```sh
make test
make test-integration
```

Integration tests are skipped by default and require Linux, root privileges, a real Proton account, and `PROTON_VPN_TUI_E2E=1`.

```sh
sudo PROTON_VPN_TUI_E2E=1 go test -tags=integration ./...
```

## WSL Notes

WSL1 is unsupported because it has neither the WireGuard kernel module nor `/dev/net/tun`. WSL2 NAT and mirrored modes are detected at runtime. NAT mode only tunnels traffic from the WSL distro.

## Compatibility

| Platform | WireGuard backend | Privilege approach | DNS handling | Known limitations |
|---|---|---|---|---|
| Native Linux | Kernel preferred; userspace fallback | Helper via sudo/pkexec path | systemd-resolved or resolv.conf swap | Live tunnel gate requires Linux/root testing |
| WSL2 NAT | Runtime kernel/userspace decision | sudo helper path | resolv.conf swap with reassert helper | VPNs the WSL distro only, not Windows host traffic |
| WSL2 mirrored | Runtime kernel/userspace decision | sudo helper path | resolv.conf swap with reassert helper | Best-effort until platform signoff |
| WSL1 | Unsupported | n/a | n/a | exits with a clear unsupported-platform message |

## Current Verification Gaps

The unit suite does not hit the real Proton network and does not require root. Manual gates still needed on Linux/WSL2:

- Confirm accepted `x-pm-appversion`, auth/certificate request fields, feature bits, and current base URL.
- Confirm session-mode certificates survive without Proton's local-agent handshake, or add that helper hook.
- Confirm real kernel/userspace WireGuard setup, DNS restore, and crash teardown on target systems.

## License

MIT — see [LICENSE](LICENSE).
