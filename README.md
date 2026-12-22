# dnscomplex

`dnscomplex` is a Debian 13 one-arm split-gateway installer for RouterOS 7 upstream networks. It builds a policy-routed gateway VM that keeps RouterOS as the main LAN gateway, then selectively diverts client traffic through the VM for DNS filtering, AI/CN domain-based split routing, IPsec, SOCKS egress, and operational monitoring.

## What It Does

- Offers optional [regional routing and site groups](docs/regions.md) with local DNS suggestions, HAR review and [PureVPN session management](docs/purevpn-selector.md).

- Installs and manages `sing-box`, `Xray-core`, `SmartDNS`, `AdGuard Home`, `strongSwan`, `nftables`, and the dnscomplex web/metrics services.
- Supports IPv4 and IPv6 default traffic, with AI/CN profiles forced to IPv4 over either IPsec or an Xray sidecar.
- Uses `sing-geosite` AI rule sets and curated CN video sources for policy splitting.
- Supports AI/CN egress switching between `ipsec` and `xray`; Xray URI import supports `vless://`, `vmess://`, `trojan://`, and `ss://`.
- Keeps `SmartDNS` as the single DNS cache authority while `AdGuard Home` handles ad filtering, query logging, and statistics.
- Exposes a management web UI for service state, traffic, AI/CN domains/geosite/SRS, SOCKS, IPsec, Xray egress, installation wizard, release/update channels, support bundles, and Prometheus-style metrics.
- Generates RouterOS 7 policy-routing templates. The single-node template uses Scheduler for VM reachability, with an optional per-client probe for DNS and forwarding failures.

## Current Scope

- Supported OS: `Debian 13`
- Upstream router: `RouterOS 7`
- Deployment modes:
  - `routeros-policy`: recommended one-arm mode for a VM behind RouterOS
  - `vlan-gateway`: transit/LAN VLAN mode
- Included example config: `examples/routeros-policy.config.env`

Current version: **v0.5.0**. See the [release and upgrade notes](docs/releases/v0.5.0.md).

## Repository Layout

- `install.sh`: main installer and runtime renderer
- `tests/`: installer, runtime, configuration, routing and recovery regression tests
- `tools/`: bounded profile data-plane probe and public regression / VM acceptance collectors
- `docs/releases/`: public, deployment-independent release notes
- `examples/routeros-policy.config.env`: non-interactive example config

## Quick Start

1. Review and copy the example config.
2. Replace the example VPN server names, remote ID, LAN addresses and all placeholder secrets such as `AI_IPSEC_USERNAME`, `AI_IPSEC_PASSWORD`, `CN_IPSEC_USERNAME`, and `CN_IPSEC_PASSWORD`.
3. New users can generate a starter config with the runtime wizard after installation, or use the example file before installation:

```bash
dnscomplex wizard > config.env
dnscomplex validate-config config.env
```

4. Run a dry-run first:

```bash
bash install.sh --dry-run --config examples/routeros-policy.config.env
```

5. Run the real install on the Debian 13 VM:

```bash
sudo bash install.sh --yes --config /etc/dnscomplex/config.env
```

## Runtime Management

The installer writes `/usr/local/sbin/dnscomplex`. Common commands:

```bash
dnscomplex status
dnscomplex doctor
dnscomplex health --json
dnscomplex test
dnscomplex trace-domain chatgpt.com
dnscomplex set-egress ai xray
dnscomplex set-xray-uri ai '<redacted-xray-uri>'
dnscomplex test-xray ai
dnscomplex refresh-nftsets
dnscomplex routeros-print
dnscomplex metrics-sample
dnscomplex soak --duration 60 --clients 50 --dns-qps 20 --profiles ai,cn,default
dnscomplex validate-config /etc/dnscomplex/config.env
dnscomplex render-config
dnscomplex update-software --channel stable
dnscomplex update-software --channel pinned --version v1.2.3
dnscomplex support-bundle --include-logs standard
```

Default service endpoints:

- Web UI: `https://<management-ip>:8443`
- Under **常用設定 → SmartDNS 自訂解析**, enter one exact name per line, for example `nas.example.com = 192.0.2.10` or `home.example.com = 2001:db8::10`. Remove a line to delete its rule and click **套用自訂解析**. This restarts SmartDNS briefly. Up to 256 unique names are supported, with one IP per name. Subdomains stay independent, IPv6 policy still applies, and `.local` and CN auto-refresh names are reserved. The installer stores these mappings as space-separated `SMARTDNS_ADDRESSES='nas.example.com=192.0.2.10 home.example.com=2001:db8::10'`.
- AdGuard Home: open the **AdGuard** tab in the Web UI and sign in with an AdGuard account. The embedded interface shares the management page's browser origin and uses a separate login session. Direct access to `127.0.0.1:3000` is also available through the existing SOCKS/VPN management path. On a new installation or a legacy installation with no users, username `admin` starts with the current `DNSCOMPLEX_WEB_PASSWORD` (8–72 UTF-8 bytes, as required for initialization). Existing AdGuard accounts and password hashes are preserved on reinstall and runtime updates; their independent passwords do not constrain the web password. Later dnscomplex password changes do not reset AdGuard.
- Metrics and RouterOS health probe: `http://<vm-ip>:9108/metrics`
- Health probe JSON: `http://<vm-ip>:9108/healthz`
- SOCKS in `routeros-policy` mode: `<vm-ip>:10800` (the configured LAN address only)

Before using the Web UI, set `DNSCOMPLEX_WEB_ACCESS_CIDRS` to trusted management client addresses or networks. The default Caddy proxy uses an internal CA. Export its public root from the VM console, verify it through that trusted path, and install it on the management client before logging in. The managed service stores this public root at `/var/lib/dnscomplex-web-tls/caddy/pki/authorities/local/root.crt`. Port `8088` is the private loopback upstream. For a LAN listener, the legacy address redirects browser navigation to HTTPS and does not accept login or API writes.

Installation and configuration updates migrate saved IPsec credentials, Xray URI/JSON values and the bootstrap Web password into owner-only immutable files in `/etc/dnscomplex/secrets`. `config.env` stores `secret://FIELD/ID` references. Existing literal inputs remain supported and migration requires no re-entry. `render-config --raw` exposes these saved references, while normal exports mask sensitive fields. A private `backup` archive includes the references and secret files together. Restore that complete archive with the matching release when recovering or downgrading. Older installers do not resolve the new references, so a standalone exported `config.env` cannot be used to downgrade.

Set `DNSCOMPLEX_WEB_TLS_MODE=external` when retaining the dedicated PureVPN HTTPS relay or another trusted reverse proxy. Set its upstream to `127.0.0.1:<DNSCOMPLEX_WEB_PORT>`, preserve the configured HTTPS authority, and set `X-Forwarded-Proto` to `https` at the proxy. Verify TLS access with the VM console available before changing the old listener. Preserve the existing relay and credentials in the migration snapshot.

Metrics HTTP endpoints and the dashboard read cached health and readiness data. See the validation guide for probe budgets and cache expiry.

AdGuard passwords are stored as BCrypt hashes in `/etc/AdGuardHome/AdGuardHome.yaml` (mode `0600`). For an independent password reset, follow [AdGuard's password-reset procedure](https://github.com/AdguardTeam/AdGuardHome/wiki/Configuration#password-reset): stop AdGuard first, replace only the intended user's hash using a local BCrypt tool, and restart. Do not use an online hash generator or paste passwords into command arguments.

AI/CN Xray mode carries TCP/UDP through local Xray SOCKS inbounds. ICMP for AI/CN nftset destinations is blocked in Xray mode instead of falling back to default routing, so `ping` may fail by design.

## Reliability and Verification

Persistent web changes now run as durable operations. The API returns an operation ID; completion is reported only after validation, application and post-checks. A disconnected browser does not cancel or resubmit the operation. Failed recovery keeps its private backup and blocks conflicting changes.

AI/CN routing remains domain-based. CN defaults cover the configured Chinese video domains, not every Chinese service. AI/CN readiness is checked separately and IPv6 bypass remains closed for those profiles; default traffic may use working IPv4 and IPv6.

Run the main regression suite from a clean checkout:

```bash
bash -n install.sh
bash tests/install_contract_test.sh
python3 tests/web_operation_lifecycle_test.py
python3 tests/web_operation_contract_test.py
python3 tests/soak_resource_limits_test.py
```

Local dry-runs and authentication regression tests require Python 3 with PyYAML and bcrypt. Debian installation provisions these packages.

The installer contract includes runtime reliability tests. Native namespace/wire tests require Linux, privileges and the binaries/versions described in their source; they are not represented as passing on other hosts. Historical one-off deployment helpers, their version-pinned acceptance tests, private baselines and captures are not distributed; they are not part of the installer or public regression suite.

For a single regression entry point with per-command logs, exit codes, source identity and explicit PASS/FAIL/SKIP reporting:

```bash
python3 tools/validate.py --suite core --output output/core-run-001
```

The Debian 13 GitHub Actions workflow uses this same entry point. Its optional native job is manual and runs only on a disposable hosted runner. VM reboot/recovery acceptance is collected separately and requires a designated disposable VM; the collector never initiates a reboot or fault injection. See [validation scope, prerequisites and VM procedures](docs/validation.md).

`trace-domain` separates expected domain policy from observed nftset membership, including shared CDN IPs. It preserves the existing profile/outbound fields and reports DNS, readiness-gate and missing-evidence diagnostics. Actual client egress remains `unknown` until independently probed; this read-only diagnostic does not repair services.

## Updates and Support Bundles

The daily update timer refreshes domain/geosite/SRS data. It does not update Debian packages, proxy cores, or the dnscomplex installer/runtime itself.

### Optional single-client RouterOS failover

A single-node `routeros-policy` install includes `/usr/local/lib/dnscomplex-routeros/client.py`.
Use it with RouterOS 7.24 and a dedicated, enabled IPv4 prerouting rule that
matches one client's source IP and MAC. The rule's routing table must send the
selected traffic through the dnscomplex VM. Keep this client out of the shared
`dnscomplex-clients` group and other DNS interception rules. RouterOS must be
reachable from the client and able to answer the client's UDP and TCP DNS when
the VM path fails. Keep the client probe running while the profile is installed. Confirm the probe destination stays routed via RouterOS. If an ICMP redirect changes that route, correct the redirect behavior before enabling the profile.

Generate the RouterOS files on the VM. Replace the addresses and rule/table
names with the actual client and routing policy. Choose an IPv4 HTTPS
destination with a matching hostname that is reachable both through the VM and
through the RouterOS fallback.

```bash
python3 /usr/local/lib/dnscomplex-routeros/client.py render \
  --client 192.168.50.22 --mac 02:00:00:00:00:22 \
  --rule my-client-policy --table my-client-table \
  --target "$HTTPS_IPV4" --host example.com --output ./routeros-client
```

Copy that same `client.py` to the selected client and start the probe there.
Use the same client, target, hostname and port as in the render command. Import
`install.rsc` on RouterOS after verifying the existing rule and route.

```bash
python3 client.py probe --client 192.168.50.22 \
  --target "$HTTPS_IPV4" --host example.com
```

The client reserves source ports 46400–46591 for the UDP DNS, TCP DNS and HTTPS
probes and reports results on TCP 19119. The report binds to the configured
client IPv4 address and only accepts the configured RouterOS IPv4 address.
The Scheduler requires both the VM's health and a fresh client report. A
failed probe, stopped agent or sample older than six seconds causes fallback
at the next poll. The probes continue to use the VM while in fallback, and two
successful rounds are required before the client reports recovery.

For a shared RouterOS gateway, render separately for each client with
`--group-member` and its own dedicated IP-and-MAC routing rule. Use a fixed
DHCP reservation and run the probe on each enrolled client. Each Scheduler
changes only its own route and DNS rules. Exclude enrolled clients from the
shared `dnscomplex-clients` address list so its VM-only rules cannot take over
when a client's own path fails. Set `--report-port` to the same TCP port on
the renderer and probe. Run the generated `return-route.sh install` as root on
the VM before importing `install.rsc` on RouterOS. Use `--vm-interface` if the
RouterOS-facing interface differs from `ens18`. The script owns one /32 via
RouterOS and rejects an existing route for that address. This preserves the
client IP and sends the return TCP handshake through RouterOS connection
tracking. Run the installation-specific `REMOVE_COMMAND` printed by the RouterOS
import before running `return-route.sh remove`.

For a timed trial, render fresh files with `--trial-seconds 180`. Both
devices arm their own expiry when installed. To retain a verified deployment,
run the printed `COMMIT_COMMAND` and `return-route.sh commit` before the timers expire.
If either step fails, remove both sides and regenerate the trial files.

Each import of `install.rsc` receives a new installation serial, including reuse
of the same file. Save its printed `REMOVE_COMMAND` and, for a trial,
`COMMIT_COMMAND`. The generated `remove.rsc` and `commit.rsc` target the first
import serial only. After a reimport, use the newly printed commands. Run the
current removal command to stop the Scheduler and restore the original enabled
client policy, then stop the probe on the client.

Keep the `dc-import-*` ledger scripts after removing a profile. They preserve
used serials across subsequent imports and prevent old artifacts from acquiring
ownership again. Deleting a ledger resets that protection for its saved file.
For a bounded test, `render --test-ports 46900-46905` restricts normal DNS
interception to those source ports, and `probe --lifetime 170` stops the agent
automatically. A test can route just the HTTPS probe destination via RouterOS
and send the DNS probes directly to RouterOS, keeping the client's default
gateway and system DNS unchanged.

### GitHub-managed components

Clean installs use checksum-verified Debian amd64/arm64 assets for sing-box 1.14.0, SmartDNS Release48.4, AdGuard Home v1.0.2 and Xray v26.3.27. The installer rejects an unsupported architecture or a checksum mismatch before installing the affected asset.

`update-software` updates `sing-box`, `SmartDNS`, `AdGuard Home`, and `Xray-core`. Run it as root only after reviewing the selected upstream releases:

```bash
sudo dnscomplex update-software --allow-unverified-release-assets --channel stable
```

`--allow-unverified-release-assets` is required on every invocation because these assets are not covered by a uniform trusted signature chain. It acknowledges that limitation; it does not enable signature verification. Omitting it stops the update before component changes.

`DNSCOMPLEX_UPDATE_CHANNEL` controls explicit runtime updates:

- `stable`: use latest non-prerelease GitHub releases.
- `beta`: allow the newest non-draft GitHub release, including prereleases.
- `pinned`: request the exact `DNSCOMPLEX_PINNED_VERSION` tag from each of the four upstream repositories. `--version TAG` also selects pinned mode. This is one shared tag, not a per-component version map or the dnscomplex release version; upstream tag formats differ, so do not use a placeholder such as `v1.2.3` as a working upgrade recipe. Confirm that the tag and required assets exist in all four repositories before using pinned mode.

`--channel` overrides the configured channel. Without an explicit channel, `GITHUB_RELEASE_POLICY=pinned` also forces pinned selection. `update-software` backs up configuration and component binaries, validates configuration, restarts changed component services, and checks readiness and health. On failure it attempts application rollback; incomplete rollback is reported as failure and requires operator recovery. It does not run `apt` or upgrade dnscomplex itself. Logs are written under `/var/log/dnscomplex/update-*.log` and `update-latest.log`.

### Debian packages

Create and verify an external VM snapshot and console access before updating Debian packages, then run:

```bash
sudo dnscomplex system-update --acknowledge-no-os-rollback
```

This separate command runs `apt-get update` and `apt-get upgrade -y --with-new-pkgs`, followed by dnscomplex tests. It does not update the GitHub-managed components or provide OS rollback. A failed package upgrade may be partially applied; inspect apt/dpkg state or restore the external snapshot. It does not reboot the VM automatically.

### dnscomplex installer/runtime

To upgrade dnscomplex itself, review the target release notes and installer checksum, retain the existing configuration and a usable backup, and follow the installer dry-run and installation steps above with that release's `install.sh`. Reinstallation may restart services and briefly interrupt traffic. Neither `update-software` nor `system-update` downloads a new dnscomplex installer.

On a release that provides the binding migration, run `sudo dnscomplex update-software --ipsec-bindings` to migrate AI and CN from fixed IPv4 VIPs to interface binding. This mode saves the current sing-box configuration at `/var/lib/dnscomplex/ipsec-bindings-before-upgrade.json` and uses one guarded sing-box restart. Existing connections can close during that restart. Run `sudo dnscomplex restore --ipsec-bindings` to restore the saved configuration. The saved fixed VIPs must still match the active tunnels, and the remaining sing-box settings must still match the snapshot. The command removes the snapshot after verifying a successful restore.

### Support bundles

`support-bundle` creates a redacted `.tar.gz` for GitHub issues. It removes IPsec passwords, Xray URIs/UUIDs, GitHub tokens, private IPv4/IPv6 addresses, `.local` hostnames, cookies, and session-like secrets before packaging.

## Open Source Notes

- This repo intentionally ignores `output/` because it contains local test artifacts and captures.
- Do not publish real IPsec credentials, private LAN details, or production backups.
- Review generated RouterOS commands before applying them.

## License

This project is licensed under the Apache License 2.0. See `LICENSE`.

### Optional PureVPN node picker

The installer ships the PureVPN picker for the AI/CN routing page. Enable its private HTTPS portal after installation to collect IKEv2 nodes, filter by region and city, test individual nodes or the full list, and apply a verified result to one profile. See [setup and verification](docs/purevpn-selector.md).
