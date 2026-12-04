# Upgrade plan

The upcoming version prioritizes WSL2. It upgrades dependencies, adds OS keyring storage and persistent leak protection, and migrates the deprecated UI libraries. Native Linux remains supported, but WSL2 acceptance is the release gate.

The supported security boundary is the WSL distribution running pvpn. Do not claim protection for Windows applications, other distributions, or host-proxied traffic without evidence. Gating experimental API mode remains outside this version.

## Implementation status

The code for all five changes is implemented on `feat/wsl2-upgrade`. It is not merged. The checklists below retain release and WSL2 evidence requirements; an unchecked live item is not satisfied by a container test.

| Change | Local evidence | Remaining release evidence |
| --- | --- | --- |
| PR-1 | Updated dependencies, Go 1.27.4, native Linux verification, both Linux architecture compilation checks, vulnerability scan | Real WSL2 baseline and performance comparison |
| PR-2 | Capability diagnostics and fixtures, bounded subprocess tests | Compare report against real WSL2 configurations |
| PR-3 | Keyring policy, migration, locked/unavailable behavior, process deadline tests, real Secret Service round trip in an isolated container | Live Secret Service and WSL restart reuse |
| PR-4 | Owned nftables policy, helper integration, real IPv4/IPv6 packet captures, crash and recovery CLI smoke, startup unit | WSL boot ordering, host DNS tunneling, NAT/mirrored matrix; no-systemd automatic restart unsupported |
| PR-5 | Native v2 migration, input tests, real terminal startup/paste/resize/quit smoke | Windows Terminal and WSL2 performance comparison |

The required toolchain was raised to Go 1.27.4 after govulncheck identified standard-library findings with Go 1.27.0. The transitive Proton crypto/CIRCL dependencies were also refreshed. This is evidence-driven scope beyond the original four module updates.

## Delivery order and dependencies

The identifiers below are planned changes, not existing pull requests.

| Change | Depends on | Files it may touch |
| --- | --- | --- |
| PR-1 WSL2 baseline and dependency upgrades | Trunk | go.mod, go.sum, cmd/pvpn/helper.go, scripts/verify.sh, docs/verification.md |
| PR-2 WSL2 environment diagnostics | PR-1 | internal/platform/*, cmd/pvpn/main.go, cmd/pvpn/main_test.go, README.md |
| PR-3 WSL2 credential storage | PR-2 | internal/store/*, cmd/pvpn/main.go, go.mod, go.sum, README.md |
| PR-4 Persistent WSL2 kill switch | PR-2 | internal/vpn/*, internal/vpn/netcfg/*, internal/helper/*, cmd/pvpn/*, internal/platform/*, new service/install files, README.md |
| PR-5 UI library migration | PR-4, then rebase onto PR-3 | internal/tui/*, cmd/pvpn/main.go, go.mod, go.sum |

PR-3 and PR-4 can be developed independently after PR-2. Integrate shared CLI and dependency changes sequentially. The UI migration follows the networking work so it can preserve the final connection and protection states. Prioritize correctness on WSL2 over a cosmetic refresh.

Each change requires automated checks and a real WSL2 scenario. A Linux container proves Linux tests, not WSL2 networking. Performance thresholds below are proposed acceptance budgets, not measured results. Capture a repeatable baseline before changing the relevant code.

## PR-1 WSL2 baseline and dependency upgrades

- [ ] Start from trunk and inspect the existing uncommitted verification work before reusing it.
- [ ] Recheck available dependency releases, compatibility requirements, and vulnerability advisories. A newer version is not evidence that a vulnerability affects this project.
- [ ] Update x/crypto, x/sys, x/term, and x/ansi in go.mod and go.sum. These are minor-version updates, not patch-only changes.
- [ ] Include the existing unix.Dup2 arm64 compilation fix after checking the current diff.
- [ ] Run make verify on Linux and inside the target WSL2 distribution. Retain amd64 and arm64 compilation checks. Record actual runtime architectures separately.
- [ ] Correct docs/verification.md before using it as a release checklist. Route priorities are currently 5200 and 5210. The routing table is selected dynamically, so do not assume table 51820. Separate helper SIGKILL from interface removal. Confirm which commands actually start the helper and reconcile stale state.
- [ ] Record Windows version, WSL version and kernel, distribution, networking mode, systemd state, DNS mode, firewall tools, and WireGuard backend.
- [ ] Live gate. Import a profile from a path with spaces under /mnt/c, connect, inspect real routes and DNS, disconnect, and confirm restoration. Keep secrets redacted.
- [ ] Performance gate. Compare connect and disconnect duration with the same profile and host against trunk. Investigate any repeated regression above 20 percent before landing.

Result. Dependency upgrades have a reproducible WSL2 baseline and a trustworthy acceptance checklist.

## PR-2 WSL2 environment diagnostics

- [ ] Depend on PR-1.
- [ ] Extend platform detection and pvpn doctor to describe available capabilities, including PID 1/systemd, session D-Bus/Secret Service, Windows interop, TUN, kernel WireGuard, and resolver ownership.
- [ ] Detect capabilities rather than infer them from the WSL label. WSL2 can run systemd. Secret Service availability is a separate question.
- [ ] Identify generated resolv.conf, systemd-resolved, and host DNS tunneling where observable. Report unknown states explicitly. Do not overwrite WSL configuration automatically.
- [ ] Describe NAT versus mirrored networking where reliable detection is possible. Otherwise include a documented host-side check.
- [ ] Unit gate. Use fixtures for systemd enabled and disabled, resolver variants, missing tools, WSL1 rejection, and unavailable interop.
- [ ] Live gate. Check doctor output against the real WSL configuration with systemd enabled and disabled. Capture evidence for NAT and mirrored networking on hosts that support each mode.
- [ ] Performance gate. Measure doctor duration against trunk and bound every new subprocess probe with a timeout. Accept no new interactive prompt or unbounded wait.

Result. Users can see which WSL2 capabilities are available and what setup they need.

## PR-3 WSL2 credential storage

- [ ] Depend on PR-2. Review the existing Store interface before changing signatures or callers.
- [ ] Prototype Linux Secret Service inside WSL2, including locked and unavailable services. Select a maintained library only after confirming its behavior in that environment.
- [ ] Use Secret Service when available. Do not assume a Linux keyring library automatically accesses Windows Credential Manager.
- [ ] Keep the existing file backend for WSL installations without a usable keyring. Make the selected backend visible and require explicit consent before newly storing secrets in plaintext. Provide a noninteractive configuration option.
- [ ] Distinguish missing entries from a locked or failed keyring. Do not interpret transient errors as permission to write secrets to files or generate a replacement seed.
- [ ] Migrate existing session and seed values by copying, reading back, and verifying before removing old files. Preserve the existing identity and leave recoverable state on failure.
- [ ] Keep imported profile private keys in the scope documented by the current profile store. This change covers API sessions and the key seed, not all profile storage.
- [ ] Unit gate. Test round trips, missing and locked entries, interrupted migration, partial clear failures, backend selection, and redacted errors.
- [ ] Live gate. Verify credential reuse after restarting WSL, keyring unlock failure, explicit file fallback, and absence of new session/seed plaintext files in keyring mode.
- [ ] Performance gate. Bound keyring discovery and operations. With the service absent, startup must return a clear result within five seconds rather than hang.
- [ ] Review gate. Review migration, fallback, deletion, and secret handling before merge.

Result. WSL2 has an explicit storage choice without silently weakening credential storage.

## PR-4 Persistent WSL2 kill switch

- [ ] Depend on PR-2. Complete the WSL2 prototype below before finalizing the implementation design.
- [ ] Define the data model first. Persist requested protection mode separately from tunnel recovery state. Represent disabled, enabled-and-blocked, enabled-and-connected, and enforcement-error states explicitly.
- [ ] Add explicit enable, disable, and status commands. Protection is opt-in. Disconnect keeps enabled protection active. Only an explicit disable removes it.
- [ ] Prototype an owned nftables ruleset, or another demonstrated enforcement mechanism, in a disposable WSL2 distribution. Test IPv4 and IPv6, DNS tunneling, NAT, mirrored networking, and coexistence with unrelated firewall rules.
- [ ] Permit only required traffic, including tunnel endpoint bootstrap and any deliberately supported local access. Resolve endpoint/DNS bootstrap without broadly permitting physical-interface DNS or public traffic. Test host gateways and DNS proxy paths explicitly.
- [ ] Establish packet-observation evidence. A timed-out curl or an in-app leak report alone does not prove the physical interface emitted no forbidden packets.
- [ ] Verify helper crash and stale-tunnel cleanup preserve persistent protection. Scope every cleanup operation to pvpn-owned state. Never flush unrelated firewall tables.
- [ ] For systemd-enabled WSL2, prototype enforcement ordering before network availability. Configuration persistence alone does not prove protection during startup.
- [ ] For WSL2 without systemd, prototype a WSL boot command or another startup mechanism. Preserve existing boot commands. If startup ordering cannot prevent leakage, report persistent protection as unsupported for that setup and block the always-on claim.
- [ ] Persist settings outside /run. Test wsl.exe --terminate and wsl.exe --shutdown followed by a fresh distribution start. Observe traffic before launching pvpn or connecting.
- [ ] Provide documented recovery and uninstall commands usable from a local Windows terminal. Disabling restores only pvpn-owned state. Repeated enable and disable converge safely.
- [ ] Unit gate. Test transitions, partial enforcement failures, retries, corrupted configuration, endpoint changes, and cleanup ownership. Run make verify.
- [ ] Live gate. Observe traffic before connection, during connect, after disconnect, after interface deletion, after helper SIGKILL, after Windows sleep/resume, and after WSL restart. Test both address families and DNS paths. Verify tunnel traffic works and Windows host scope remains accurately described.
- [ ] Performance gate. Compare tunnel throughput and latency against the same WSL2 baseline using repeated samples. Investigate a throughput decrease or latency increase above 5 percent. Do not treat normal server variability as a proven regression.
- [ ] Review gate. Review protection semantics, evidence of boot ordering, and recovery behavior before merge.

Result. Persistent protection is advertised only for WSL2 configurations where startup and runtime enforcement are demonstrated. Unsupported configurations get an explicit limitation.

## PR-5 UI library migration

- [ ] Depend on PR-4 and integrate PR-3. Recheck current v2 releases and their migration guides before selecting versions.
- [ ] Replace deprecated Bubble Tea and Lip Gloss imports with charm.land/bubbletea/v2 and charm.land/lipgloss/v2. Adapt model views, input messages, renderer configuration, and tests to the actual v2 APIs.
- [ ] Preserve profile import, authentication, connection, credential-backend reporting, and persistent-protection states.
- [ ] Unit gate. Run the existing TUI and CLI tests and make verify. Derive test counts from the suite rather than assume a count.
- [ ] Live gate. In Windows Terminal, test paste of Windows-mounted paths, Unicode, small windows, resize, profile import, connect, switching, disconnect, quit, and terminal restoration. Confirm quitting retains the documented tunnel behavior.
- [ ] Performance gate. Measure time to first usable frame against the same WSL2 host baseline, excluding helper permission prompts. Investigate repeated regressions above 20 percent.
- [ ] Review gate. Review actual WSL2 screens and keyboard behavior before merge.

Result. Supported UI libraries preserve the WSL2 workflows and protection semantics.

## Release gate

- [ ] Complete the WSL2 matrix for NAT and mirrored networking, systemd enabled and disabled, and the resolver configurations the release claims to support.
- [ ] Mark untested combinations as unverified. Do not infer their results from Linux container tests.
- [ ] Retest native Linux connection and cleanup as a compatibility check.
- [ ] Update README support claims, storage behavior, persistent-protection limits, and recovery instructions to match evidence.
- [ ] Record remaining failures and inconclusive results before deciding whether to release.

## Current evidence and limits

The implementation passes automated Linux checks in Docker and isolated runtime probes. It does not establish real WSL2 networking, live keyring use, startup ordering, or Windows DNS tunneling. Secret Service uses github.com/zalando/go-keyring behind bounded noninteractive worker processes. Persistent protection uses an owned nftables table and the provided systemd restoration unit. Restart protection remains unverified; automatic restart without systemd is unsupported.
