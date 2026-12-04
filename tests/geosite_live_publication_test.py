"""Exercise the real staged geosite transaction with controlled build and service inputs."""
from pathlib import Path
import json
import os
import subprocess
import tempfile
import unittest

SOURCE = (Path(__file__).resolve().parents[1] / "install.sh").read_text()
MANAGER = SOURCE.split("<<'MANAGER'\n", 1)[1].split("\nMANAGER", 1)[0]

class GeositeLivePublicationTest(unittest.TestCase):
    def render_installer_outputs(self, tmp):
        root = Path(tmp) / "root"
        config = Path(tmp) / "config.env"
        config.write_text("\n".join((
            "DNSCOMPLEX_NONINTERACTIVE=1", "WAN_IFACE=eth0", "TRANSIT_VLAN_ID=10",
            "LAN_VLAN_ID=20", "ROUTEROS_TRANSIT_IPV4=10.255.10.1",
            "LINUX_TRANSIT_IPV4=10.255.10.2", "TRANSIT_IPV4_CIDR=10.255.10.2/30",
            "ROUTEROS_TRANSIT_IPV6=fd00:10::1", "LINUX_TRANSIT_IPV6=fd00:10::2",
            "TRANSIT_IPV6_CIDR=fd00:10::2/64", "LAN_IPV4_CIDR=192.168.88.1/24",
            "LAN_DHCP_START=192.168.88.100", "LAN_DHCP_END=192.168.88.250",
            "LAN_IPV6_PREFIX=fd00:88::/64", "SINGBOX_SOCKS_LISTEN=192.168.88.1",
            "SINGBOX_SOCKS_PORT=2080", "AI_IPSEC_USERNAME=ai-user",
            "AI_IPSEC_PASSWORD=ai-pass", "CN_IPSEC_USERNAME=cn-user",
            "CN_IPSEC_PASSWORD=cn-pass", "",
        )))
        proc = subprocess.run(
            ["bash", str(Path(__file__).resolve().parents[1] / "install.sh"),
             "--dry-run", "--config", str(config)],
            text=True, capture_output=True, timeout=30,
            env=dict(os.environ, DNSCOMPLEX_ROOT=str(root)),
        )
        return proc, root

    def run_update(self, adguard_changed=False, fail=False, sing_box_version="1.14.0",
                   fail_handoff_finish_once=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manager = root / "manager"
            manager.write_text(MANAGER)
            for name, content in (("etc/sing-box/config.json", "{}"),
                                  ("etc/AdGuardHome/AdGuardHome.yaml", "old"),
                                  ("var/lib/dnscomplex/geosite/geosite-cn-video.srs", "old")):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            config = root / "etc/AdGuardHome/AdGuardHome.yaml"
            inode = config.stat().st_ino
            script = r'''
source "$MANAGER"
sync_geosite_sources_from_config() { :; }
sync_domain_seed_files_from_config() { :; }
write_config_cmd() { :; }
download_sing_geosite_ai_rule_sets() { :; }
download_geosite_source() { :; }
compile_profile() { if [[ "$1" == cn-video ]]; then printf new >"$GEO_DIR/geosite-cn-video.srs"; fi; }
install_domain_files() { :; }
render_adguard_runtime() {
  if [[ "$CHANGE_ADGUARD" == 1 ]]; then printf new >"$FS_ROOT/etc/AdGuardHome/AdGuardHome.yaml"; fi
}
geosite_candidate_config() { cp "$1" "$3"; }
sing-box() { if [[ "$1" == version ]]; then printf 'sing-box version %s\n' "$SING_BOX_VERSION"; fi; }
validate_smartdns_config_cmd() { :; }
geosite_artifact_manifest() {
  printf '%s\n' etc/AdGuardHome/AdGuardHome.yaml var/lib/dnscomplex/geosite/geosite-cn-video.srs
}
systemctl() { echo "$1 $2"; }
geosite_dns_handoff_start() { echo handoff-start; }
geosite_dns_handoff_finish() {
  HANDOFF_FINISH_CALLS=$((HANDOFF_FINISH_CALLS + 1))
  if [[ "$FAIL_HANDOFF_FINISH_ONCE" == 1 && "$HANDOFF_FINISH_CALLS" == 1 ]]; then
    echo handoff-finish-failed
    return 1
  fi
  if [[ "$FAIL_HANDOFF_FINISH_ONCE" == 1 ]]; then echo handoff-finish-recovered; else echo handoff-finish; fi
}
wait_upgrade_dns_drain() { echo "drain-$1"; }
restart_dns_stack() { echo stack-restart; }
wait_dns_ready() {
  echo dns-ready
  if [[ "$FAIL" == 1 && $(cat "$FS_ROOT/etc/AdGuardHome/AdGuardHome.yaml") == new ]]; then return 1; fi
}
refresh_nftsets_cmd() { echo refresh; }
geosite_update_transaction
'''
            # Replace only the external AdGuard configuration validator with a fixture.
            script = script.replace('source "$MANAGER"', r'''
source "$MANAGER"
eval "$(declare -f geosite_update_transaction | sed 's|/opt/AdGuardHome/AdGuardHome|true|')"
''')
            proc = subprocess.run(["bash", "-c", script], text=True, capture_output=True, timeout=10,
                                  env=dict(os.environ, DNSCOMPLEX_FS_ROOT=tmp, MANAGER=str(manager),
                                           CHANGE_ADGUARD=str(int(adguard_changed)), FAIL=str(int(fail)),
                                           SING_BOX_VERSION=sing_box_version,
                                           FAIL_HANDOFF_FINISH_ONCE=str(int(fail_handoff_finish_once)),
                                           HANDOFF_FINISH_CALLS="0"))
            srs = root / "var/lib/dnscomplex/geosite/geosite-cn-video.srs"
            return proc, config.read_text(), srs.read_text(), config.stat().st_ino == inode

    def test_ruleset_update_keeps_dns_and_proxy_running(self):
        proc, config, srs, same_inode = self.run_update()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), ["dns-ready", "refresh"])
        self.assertEqual((config, srs, same_inode), ("old", "new", True))

    def test_changed_adguard_config_only_restarts_adguard(self):
        proc, config, srs, _ = self.run_update(adguard_changed=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), ["handoff-start", "drain-53", "restart AdGuardHome", "dns-ready", "handoff-finish", "refresh"])
        self.assertEqual((config, srs), ("new", "new"))

    def test_failed_dns_readiness_restores_both_files(self):
        proc, config, srs, _ = self.run_update(adguard_changed=True, fail=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.splitlines(), ["handoff-start", "drain-53", "restart AdGuardHome", "dns-ready",
                                                     "restart AdGuardHome", "dns-ready", "handoff-finish"])
        self.assertEqual((config, srs), ("old", "old"))

    def test_old_sing_box_restarts_to_load_local_rulesets(self):
        proc, config, srs, _ = self.run_update(sing_box_version="1.9.9")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), ["restart sing-box", "dns-ready", "refresh"])
        self.assertEqual((config, srs), ("old", "new"))

    def test_installer_emits_the_handoff_helper_used_by_geosite_manager(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, root = self.render_installer_outputs(tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            helper = (root / "usr/local/lib/dnscomplex-config/dns-handoff.sh").read_text()
            manager = (root / "usr/local/sbin/dnscomplex").read_text()
            syntax = subprocess.run(["bash", "-n", str(root / "usr/local/lib/dnscomplex-config/dns-handoff.sh")],
                                    text=True, capture_output=True)
            self.assertEqual(syntax.returncode, 0, syntax.stderr)
            for function in ("start_upgrade_dns_handoff", "wait_upgrade_dns_drain",
                             "finish_upgrade_dns_handoff", "cleanup_upgrade_dns_handoff"):
                self.assertIn(function, helper)
            self.assertIn("/usr/local/lib/dnscomplex-config/dns-handoff.sh", manager)
            self.assertIn("start_upgrade_dns_handoff", manager)

    def test_primary_probe_failure_keeps_standby_routes_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, root = self.render_installer_outputs(tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            helper = root / "usr/local/lib/dnscomplex-config/dns-handoff.sh"
            state = Path(tmp) / "state"
            script = r'''
source "$HELPER"
dns_handoff="$HANDOFF_ROOT"
dns_handoff_active=1
dns_handoff_pids=()
log() { :; }
warn() { :; }
nft() { echo "$*" >>"$STATE"; cat >/dev/null; }
upgrade_dns_answer_ready() { return 1; }
sleep() { SECONDS=$((SECONDS + 1)); }
SECONDS=0
if finish_upgrade_dns_handoff; then exit 8; fi
printf 'active=%s\n' "$dns_handoff_active"
'''
            result = subprocess.run(
                ["bash", "-c", script], text=True, capture_output=True, timeout=10,
                env=dict(os.environ, HELPER=str(helper), HANDOFF_ROOT=tmp, STATE=str(state),
                         LINUX_TRANSIT_IPV4="192.0.2.2", DEPLOY_MODE="routeros-policy"),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "active=1")
            self.assertFalse(state.exists(), "primary failure must not change nft routing")

    def test_tcp_drain_timeout_is_reported_without_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, root = self.render_installer_outputs(tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            helper = root / "usr/local/lib/dnscomplex-config/dns-handoff.sh"
            script = r'''
source "$HELPER"
ss() { printf 'ESTAB\n'; }
sleep() { :; }
if wait_upgrade_dns_drain 15353; then exit 9; fi
printf 'drain-timeout\n'
'''
            result = subprocess.run(
                ["bash", "-c", script], text=True, capture_output=True, timeout=10,
                env=dict(os.environ, HELPER=str(helper)),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "drain-timeout")

    def test_tcp_drain_succeeds_after_established_connections_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, root = self.render_installer_outputs(tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            helper = root / "usr/local/lib/dnscomplex-config/dns-handoff.sh"
            script = r'''
source "$HELPER"
SS_CALLS=0
ss() {
  SS_CALLS=$((SS_CALLS + 1))
  (( SS_CALLS < 3 )) && printf 'ESTAB\n'
}
sleep() { :; }
wait_upgrade_dns_drain 15353
printf 'drained-after=%s\n' "$SS_CALLS"
'''
            result = subprocess.run(
                ["bash", "-c", script], text=True, capture_output=True, timeout=10,
                env=dict(os.environ, HELPER=str(helper)),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("drained-after=", result.stdout)

    def test_finish_defers_standby_cleanup_until_tcp_connections_drain(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, root = self.render_installer_outputs(tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            helper = root / "usr/local/lib/dnscomplex-config/dns-handoff.sh"
            script = r'''
source "$HELPER"
dns_handoff="$HANDOFF_ROOT"
dns_handoff_active=1
dns_handoff_pids=()
log() { :; }
warn() { :; }
upgrade_dns_answer_ready() { return 0; }
wait_handoff_adguard_dns() { return 0; }
switch_upgrade_dns_routes() { printf '%s\n' "$1" >"$dns_handoff/route-mode"; }
wait_upgrade_dns_drain() { return 1; }
cleanup_upgrade_dns_handoff() { echo cleanup >>"$STATE"; return 0; }
finish_upgrade_dns_handoff
printf 'active=%s mode=%s\n' "$dns_handoff_active" "$(cat "$dns_handoff/route-mode")"
'''
            handoff_root = Path(tmp) / "handoff"
            handoff_root.mkdir()
            (handoff_root / "primary.address").write_text("192.0.2.1\n")
            state = Path(tmp) / "state"
            result = subprocess.run(
                ["bash", "-c", script], text=True, capture_output=True, timeout=10,
                env=dict(os.environ, HELPER=str(helper), HANDOFF_ROOT=str(handoff_root), STATE=str(state)),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "active=1 mode=primary")
            self.assertFalse(state.exists(), "standby must remain until old TCP sessions drain")

    def test_guard_waits_through_systemd_restart_before_declaring_standby_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, root = self.render_installer_outputs(tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            helper = root / "usr/local/lib/dnscomplex-config/dns-handoff.sh"
            script = r'''
source "$HELPER"
ACTIVE_CALLS=0
systemctl() {
  if [[ "$1" == is-active ]]; then
    ACTIVE_CALLS=$((ACTIVE_CALLS + 1))
    (( ACTIVE_CALLS >= 3 ))
  else
    printf 'activating\n'
  fi
}
sleep() { :; }
wait_upgrade_dns_standby example-standby.service
printf 'active-after-restarts=%s\n' "$ACTIVE_CALLS"
'''
            result = subprocess.run(
                ["bash", "-c", script], text=True, capture_output=True, timeout=10,
                env=dict(os.environ, HELPER=str(helper)),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "active-after-restarts=3")

    def test_guard_keeps_standby_route_during_transient_restart_with_primary_down(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, root = self.render_installer_outputs(tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            helper = root / "usr/local/lib/dnscomplex-config/dns-handoff.sh"
            directory = Path(tmp) / "handoff"
            directory.mkdir()
            (directory / "route-mode").write_text("standby\n")
            (directory / "recovery-required").unlink(missing_ok=True)
            state = Path(tmp) / "state"
            script = r'''
source "$HELPER"
upgrade_dns_handoff_process_start() { return 1; }
ACTIVE_CALLS=0
PRIMARY_CALLS=0
systemctl() {
  if [[ "$1" == is-active ]]; then
    ACTIVE_CALLS=$((ACTIVE_CALLS + 1))
    (( ACTIVE_CALLS >= 2 ))
  else
    printf 'activating\n'
  fi
}
nft() { return 0; }
wait_handoff_adguard_dns() {
  PRIMARY_CALLS=$((PRIMARY_CALLS + 1))
  (( PRIMARY_CALLS >= 2 ))
}
switch_upgrade_dns_routes() {
  printf 'switch-%s-after-active=%s\n' "$1" "$ACTIVE_CALLS" >>"$STATE"
  printf '%s\n' "$1" >"$HANDOFF_ROOT/route-mode"
}
ss() { :; }
cleanup_upgrade_dns_handoff() {
  printf 'cleanup-mode=%s-after-primary=%s\n' \
    "$(cat "$HANDOFF_ROOT/route-mode")" "$PRIMARY_CALLS" >>"$STATE"
  return 0
}
sleep() { :; }
watch_upgrade_dns_handoff "$HANDOFF_ROOT" 99999:1 192.0.2.1
'''
            result = subprocess.run(
                ["bash", "-c", script], text=True, capture_output=True, timeout=10,
                env=dict(os.environ, HELPER=str(helper), HANDOFF_ROOT=str(directory), STATE=str(state)),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            actions = state.read_text().splitlines()
            self.assertEqual(actions, ["switch-primary-after-active=3", "cleanup-mode=primary-after-primary=2"])
            self.assertFalse((directory / "recovery-required").exists())

    def test_guard_preserves_recovery_assets_when_both_dns_paths_are_down(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, root = self.render_installer_outputs(tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            helper = root / "usr/local/lib/dnscomplex-config/dns-handoff.sh"
            directory = Path(tmp) / "handoff"
            directory.mkdir()
            (directory / "handoff.nft").write_text("standby rules\n")
            state = Path(tmp) / "state"
            script = r'''
source "$HELPER"
upgrade_dns_handoff_process_start() { return 1; }
wait_upgrade_dns_standby() { return 1; }
nft() { return 0; }
wait_handoff_adguard_dns() { return 1; }
remove_upgrade_dns_handoff_rules() { echo routes-removed >>"$STATE"; }
systemctl() { echo "$*" >>"$STATE"; }
sleep() { :; }
warn() { echo "$*" >>"$STATE"; }
watch_upgrade_dns_handoff "$HANDOFF_ROOT" 99999:1 192.0.2.1
'''
            result = subprocess.run(
                ["bash", "-c", script], text=True, capture_output=True, timeout=10,
                env=dict(os.environ, HELPER=str(helper), HANDOFF_ROOT=str(directory), STATE=str(state)),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((directory / "handoff.nft").exists())
            self.assertTrue((directory / "recovery-required").is_file())
            self.assertIn("stop handoff-standby.service", state.read_text())
            self.assertIn("routes-removed", state.read_text())

    def test_primary_handoff_failure_rolls_back_and_reprobes_primary(self):
        proc, config, srs, _ = self.run_update(adguard_changed=True, fail_handoff_finish_once=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.splitlines(), [
            "handoff-start", "drain-53", "restart AdGuardHome", "dns-ready",
            "handoff-finish-failed", "restart AdGuardHome", "dns-ready", "handoff-finish-recovered",
        ])
        self.assertEqual((config, srs), ("old", "old"))

    def test_standby_dns_returns_the_first_answer_while_retaining_measurement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            standby = root / "standby"
            standby.mkdir()
            smartdns = root / "smartdns.conf"
            original = (
                "bind 127.0.0.1:6053 -group default\n"
                "bind 127.0.0.1:6054 -group ai -nftset #4:inet#dnscomplex#ai4\n"
                "bind 127.0.0.1:6055 -group cn -nftset #4:inet#dnscomplex#cn4\n"
                "speed-check-mode ping,tcp:443\n"
                "response-mode first-ping\n"
            )
            smartdns.write_text(original)
            (root / "config.json").write_text(json.dumps({
                "inbounds": [{"tag": "dns-in-udp"}, {"tag": "dns-in-tcp"}],
                "route": {},
                "dns": {"servers": [
                    {"type": "udp", "server": "127.0.0.1", "server_port": port}
                    for port in (6053, 6054, 6055)
                ]},
            }))
            (root / "AdGuardHome.yaml").write_text("dns: {}\n")
            handoff = SOURCE.split("\nstart_upgrade_dns_handoff() {", 1)[1]
            embedded = handoff.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
            for original_path, filename in (
                ("/etc/smartdns/smartdns.conf", "smartdns.conf"),
                ("/etc/sing-box/config.json", "config.json"),
                ("/etc/AdGuardHome/AdGuardHome.yaml", "AdGuardHome.yaml"),
            ):
                embedded = embedded.replace(f'"{original_path}"', repr(str(root / filename)))
            proc = subprocess.run(
                ["python3", "-c", embedded, str(standby), "eth0", "routeros-policy",
                 "6053", "6054", "6055"],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(smartdns.read_text(), original)
            standby_config = (standby / "smartdns.conf").read_text().splitlines()
            self.assertEqual([line for line in standby_config if line.startswith("response-mode ")],
                             ["response-mode fastest-response"])
            self.assertIn("speed-check-mode ping,tcp:443", standby_config)
            self.assertIn("bind 127.0.0.1:26054 -group ai -nftset #4:inet#dnscomplex#ai4", standby_config)
            self.assertIn("bind 127.0.0.1:26055 -group cn -nftset #4:inet#dnscomplex#cn4", standby_config)

    def test_geosite_handoff_waits_for_slow_udp_and_tcp(self):
        # Run the real startup barrier, with the three backup SmartDNS groups
        # ready and the two AdGuard transports opening at different times.
        readiness_loop = "  for probe in "
        handoff = SOURCE.split("\nstart_upgrade_dns_handoff() {", 1)[1]
        startup = readiness_loop + handoff.split("\n" + readiness_loop, 1)[1].split("\n}", 1)[0]
        helpers = SOURCE.split("\nupgrade_dns_answer_ready() {", 1)[1]
        helpers = helpers.split("\nclear_upgrade_dns_udp()", 1)[0]
        script = "\nupgrade_dns_answer_ready() {" + helpers + r'''
upgrade_dns_answer_ready() {
  case "$1:${3:-}" in
    26053:example.com|26054:openai.com|26055:youku.com) return 0;;
    15353:|15353:example.com) ;;
    *) echo "unexpected probe on port $1 for ${3:-default}" >&2; exit 3;;
  esac
  case "$2" in
    +notcp) (( SECONDS >= 4 ));;
    +tcp) (( SECONDS >= 5 ));;
  esac
}
nft() {
  (( SECONDS >= 5 )) || exit 2
  echo standby-bound
}
start_upgrade_dns_handoff_guard() { :; }
systemctl() { :; }
flock() { :; }
clear_upgrade_dns_udp() { :; }
log() { :; }
die() { echo "$*" >&2; exit 1; }
dns_handoff=$1
SECONDS=0
''' + startup
        script = script.replace("/run/lock/dnscomplex-dns-handoff.lock", "/dev/null")
        with tempfile.TemporaryDirectory() as temp:
            proc = subprocess.run(["bash", "-ec", script, "standby-test", temp],
                                  text=True, capture_output=True, timeout=12)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "standby-bound")
            self.assertEqual((Path(temp) / "route-mode").read_text().strip(), "standby")

if __name__ == "__main__":
    unittest.main()
