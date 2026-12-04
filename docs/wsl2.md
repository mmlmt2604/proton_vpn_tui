# Set up pvpn on WSL2

pvpn prioritizes WSL2. Protection covers IP traffic inside the distribution running pvpn. Windows applications, other distributions, and host-proxied traffic are outside the verified scope. Rules operate in the current Linux network namespace. Other distributions or containers sharing that namespace may also lose connectivity when protection is enabled. Real WSL2 acceptance remains required before a release.

## Check the environment

1. In PowerShell, run `wsl.exe --list --verbose` and confirm version 2 for your distribution.
2. Install Go 1.27.4 or newer, iproute2, wireguard-tools, and sudo inside the distribution.
3. Build with `make build` and install the binary at a root-owned path:

```sh
sudo install -m 0755 pvpn /usr/local/bin/pvpn
pvpn doctor
```

4. Review the reported WireGuard backend, PID 1/systemd status, resolver owner, Secret Service availability, interop, and networking mode. Missing evidence produces `unknown` rather than a guessed safe configuration.
5. Import a WireGuard profile through `pvpn tui`. A Windows-mounted path such as `/mnt/c/Users/Example/Downloads/Proton VPN.conf` can be pasted into the path field. Generate profiles through Proton's website and retain their private keys only on your machine.

The normal profile workflow does not require API login or a keyring. WSL2 can run systemd, but systemd does not imply that a user Secret Service keyring exists.

## Select API credential storage

API sessions and the signing seed use a separate storage policy from imported WireGuard profile files.

- `PVPN_SECRET_STORE=auto` is the default. Writes require Secret Service. Existing legacy files remain readable if the service is unavailable.
- `PVPN_SECRET_STORE=keyring` requires a usable keyring. It does not switch to plaintext after a service error.
- `PVPN_SECRET_STORE=file` explicitly permits plaintext session and seed files with restricted permissions. This is useful for headless WSL installations where you accept that storage policy.

Inspect the policy with:

```sh
pvpn storage status
```

For an explicit file-based login:

```sh
PVPN_SECRET_STORE=file pvpn login
PVPN_SECRET_STORE=file pvpn servers
```

Set the same policy on later commands that need those credentials. A locked keyring produces an actionable error without an unlock prompt that can hang the TUI. Unlock it using your desktop's keyring tools, then retry.

To migrate existing files after configuring a working Secret Service:

```sh
PVPN_SECRET_STORE=keyring pvpn storage migrate
```

Migration copies and reads back both credentials before removing source files. Conflicts and interrupted operations preserve recoverable state. Ordinary login does not automatically delete your legacy files. Windows Credential Manager is not accessed by this Linux backend.

## Enable persistent distribution protection

Install nftables inside WSL2 before enabling this optional feature. For Debian or Ubuntu distributions, the package is named `nftables`.

Enabling protection blocks disconnected traffic, including traffic needed to download packages or call the experimental account API. Import a profile with a literal IP endpoint before enabling it.

```sh
pvpn protection enable
pvpn protection status
pvpn tui
```

The privileged helper requests sudo if needed. Protection owns only `inet pvpn_protection`. Its output and forward chains drop traffic by default. Output allows loopback, the `pvpn0` interface, and one validated UDP endpoint tuple while connecting. The endpoint exception matches only packets carrying the tunnel's WireGuard fwmark. Disconnect revokes the endpoint exception while retaining the block. Unrelated firewall tables remain intact.

With protection enabled, endpoint hostnames must be resolved in advance and replaced with a literal IP in the profile while protection is disabled. pvpn does not open unrestricted DNS to bootstrap a connection. This version does not persist broad account API or hostname exceptions.

WSL2 distributions share one network namespace, so only the distribution that enabled protection can change or remove it. Another distribution reports an ownership conflict and leaves the rules in place. Its pvpn helper does not start while the conflict lasts. Run `pvpn protection disable` in the owning distribution. If it no longer exists, `wsl.exe --shutdown` discards the rules.

The CLI and dashboard distinguish persistent enforcement from restart protection. A running interface is not proof of a peer handshake. An enabled setting is not proof the firewall was applied.

WSL DNS tunneling and host loopback proxies can bypass ordinary distribution packet hooks. Those paths remain unverified. The policy does not add DHCP or physical-interface IPv6 neighbor-discovery exceptions. Configurations that require them need further testing. Do not interpret the feature as verified protection for every WSL2 networking mode.

## Restore protection on systemd startup

The early-boot unit is a restoration mechanism. WSL startup ordering, DNS tunneling, and traffic before the unit runs remain unverified. Status deliberately reports `boot_protection` as `unverified`.

On a systemd-enabled distribution, install the unit after installing the binary at `/usr/local/bin/pvpn`:

```sh
sudo install -m 0644 packaging/systemd/pvpn-protection.service /etc/systemd/system/pvpn-protection.service
sudo systemctl daemon-reload
sudo systemctl enable pvpn-protection.service
```

The unit invokes `pvpn protection restore` before `network-pre.target`. It does not remove rules when stopped. Do not run `systemctl start` against an already running helper; the shared network-owner lock rejects concurrent ownership. The next distribution start restores enabled intent without an endpoint exception.

Without systemd, automatic restart protection is unsupported. pvpn does not overwrite `/etc/wsl.conf` or existing boot commands. Manually starting pvpn later cannot prove the preceding startup interval was protected.

## Disable and recover

Disable through a working helper:

```sh
pvpn protection disable
```

If helper startup is broken and no helper owns the network lock, recover from a local Windows Terminal session:

```sh
sudo pvpn protection disable --offline
```

This command does not need an external network connection. If it reports an active helper, use the normal disable command. If necessary, identify the pvpn helper process, stop that specific process, and retry offline recovery. Never kill unrelated processes or flush the entire firewall.

After persistent protection is disabled, run `pvpn disconnect` through a working helper to remove an active tunnel and restore its DNS state. Disable removes the persistent firewall table; it does not tear down a live tunnel.

Before uninstalling the feature:

1. Disable persistent protection and confirm `pvpn protection status` reports disabled.
2. Disconnect any live tunnel.
3. Disable the startup unit with `sudo systemctl disable pvpn-protection.service`.
4. Remove the unit and binary only after recovery is confirmed.

Do not delete the binary before disabling the rules. Use the [verification guide](verification.md) to test restart, sleep/resume, NAT, mirrored networking, and resolver restoration.
