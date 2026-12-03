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
    def run_update(self, adguard_changed=False, fail=False):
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
sing-box() { :; }
validate_smartdns_config_cmd() { :; }
geosite_artifact_manifest() {
  printf '%s\n' etc/AdGuardHome/AdGuardHome.yaml var/lib/dnscomplex/geosite/geosite-cn-video.srs
}
systemctl() { echo "$1 $2"; }
geosite_dns_handoff_start() { echo handoff-start; }
geosite_dns_handoff_finish() { echo handoff-finish; }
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
                                           CHANGE_ADGUARD=str(int(adguard_changed)), FAIL=str(int(fail))))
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
    15353:) ;;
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
SECONDS=0
''' + startup.replace("/run/lock/dnscomplex-dns-handoff.lock", "/dev/null")
        proc = subprocess.run(["bash", "-ec", script], text=True, capture_output=True, timeout=12)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "standby-bound")

    def test_failed_dns_readiness_restores_both_files(self):
        proc, config, srs, _ = self.run_update(adguard_changed=True, fail=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.splitlines(), ["handoff-start", "drain-53", "restart AdGuardHome", "dns-ready",
                                                     "restart AdGuardHome", "dns-ready", "handoff-finish"])
        self.assertEqual((config, srs), ("old", "old"))

if __name__ == "__main__":
    unittest.main()
