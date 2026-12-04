#!/usr/bin/env python3
import shlex
import subprocess
import tempfile
import re
import unittest
from pathlib import Path


INSTALLER = (Path(__file__).resolve().parents[1] / 'install.sh').read_text()


def unit(name):
    declaration = f'write_file /etc/systemd/system/{name} <<'
    return INSTALLER.split(declaration, 1)[1].split('\n', 1)[1].split('\nEOF\n', 1)[0]


class BootLifecycleTest(unittest.TestCase):
    def test_default_dry_run_creates_private_output_root(self):
        parse_args = re.search(r'(?ms)^parse_args\(\) \{\n.*?^\}', INSTALLER).group()
        with tempfile.TemporaryDirectory() as folder:
            common = 'die() { return 2; }; DRY_RUN=0; DNSCOMPLEX_ROOT=$2\n'
            command = common + parse_args + '\nTMPDIR=$1; parse_args --dry-run || exit $?; printf "%s\\n" "$DNSCOMPLEX_ROOT"'
            default = subprocess.run(['bash', '-c', command, '_', folder, ''],
                                     check=True, capture_output=True, text=True)
            output = Path(default.stdout.strip())
            self.assertEqual(output.parent, Path(folder))
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)
            live = subprocess.run(['bash', '-c', command, '_', folder, '/'],
                                  capture_output=True, text=True)
            self.assertEqual(live.returncode, 2)

    def test_interface_service_orders_active_strongswan_backend(self):
        text = unit('dnscomplex-ipsec-ifaces.service')
        before = next(line for line in text.splitlines() if line.startswith('Before='))
        self.assertIn('strongswan-starter.service', before.removeprefix('Before=').split())

    def test_interface_service_deletes_links_only_when_systemd_is_not_shutting_down(self):
        text = unit('dnscomplex-ipsec-ifaces.service')
        stop = next(line for line in text.splitlines() if line.startswith('ExecStop='))
        argv = shlex.split(stop.removeprefix('ExecStop=').replace('$$', '$'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = root / 'calls'
            for state, expected in [('stopping', False), ('', False), ('running', True), ('degraded', True)]:
                with self.subTest(state=state):
                    systemctl = root / 'systemctl'
                    systemctl.write_text(f'#!/bin/sh\nprintf "%s\\n" {shlex.quote(state)}\nexit {0 if state == "running" else 1}\n')
                    manager = root / 'dnscomplex'
                    manager.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" > {shlex.quote(str(calls))}\n')
                    for script in (systemctl, manager):
                        script.chmod(0o700)
                    calls.unlink(missing_ok=True)
                    command = [a.replace('/usr/bin/systemctl', str(systemctl)).replace('/usr/local/sbin/dnscomplex', str(manager)) for a in argv]
                    subprocess.run(command, check=True, capture_output=True, timeout=5)
                    self.assertEqual(calls.exists(), expected)
                    if expected:
                        self.assertEqual(calls.read_text().strip(), 'ipsec-ifaces down')

    def test_metrics_timer_arms_initial_sample_without_persistent_stamp(self):
        timer = unit('dnscomplex-metrics-sample.timer').splitlines()
        self.assertIn('OnActiveSec=5s', timer)
        self.assertIn('OnUnitActiveSec=60s', timer)
        self.assertNotIn('OnBootSec=5s', timer)
        self.assertNotIn('Persistent=true', timer)

    def test_installer_retries_initial_geosite_only_when_submission_is_busy(self):
        entrypoint = '\nmain "$@"'
        self.assertTrue(INSTALLER.rstrip().endswith(entrypoint.strip()))
        with tempfile.TemporaryDirectory() as directory:
            installer = Path(directory)/'definitions.sh'
            installer.write_text(INSTALLER.rsplit(entrypoint, 1)[0])
            attempts = Path(directory)/'attempts'
            cases = ((3, '', 2, 0), (3, 'operation_id='+'a'*32, 1, 3),
                     (1, '', 1, 1), (0, '', 1, 0))
            for first, announcement, expected_calls, expected_status in cases:
                with self.subTest(first=first, announcement=announcement):
                    attempts.write_text('')
                    bootstrap = '''
source "$1"
for stage in parse_args load_config collect_interactive_config validate_config require_debian13 \
    require_root acquire_installer_maintenance_lock validate_adguard_bootstrap_password \
    close_existing_lan_alias_before_render install_packages render_all validate_rendered_install \
    release_installer_maintenance_lock enable_services start_installer_timers \
    start_upgrade_dns_handoff finish_upgrade_dns_handoff log; do
  eval "$stage() { return 0; }"
done
installer_live_dataplane_matches() { return 1; }
DNSCOMPLEX_WEB_TLS_MODE=external
first=$2
announcement=$3
attempts=$4
sleep() { return 0; }
dnscomplex() {
  if [[ "$*" == update-geosite ]]; then
    if [[ ! -s "$attempts" ]]; then
      printf '%s\\n' 'activation' >> "$attempts"
      if [[ -n "$announcement" ]]; then printf '%s\\n' "$announcement"; fi
      return "$first"
    fi
    printf '%s\\n' 'activation' >> "$attempts"
  fi
  return 0
}
main
'''
                    result = subprocess.run(['bash', '-c', bootstrap, 'test', str(installer), str(first),
                                             announcement, str(attempts)],
                                            capture_output=True, text=True, timeout=15)
                    self.assertEqual((attempts.read_text().splitlines().count('activation'), result.returncode),
                                     (expected_calls, expected_status), result.stderr)
                    if announcement:
                        self.assertIn(announcement, result.stdout)

    def test_compatible_install_does_not_restart_the_live_dataplane(self):
        enable = re.search(r"(?ms)^enable_services\(\) \{\n.*?^\}", INSTALLER).group()
        functions = r"""
apply_systemd_ssh_generator_disable() { :; }
apply_runtime_network_settings() { :; }
journalctl() { :; }
reload_installer_firewall() { echo reload-firewall; }
systemctl() { echo "systemctl $*"; }
warn() { :; }
DRY_RUN=0
DEPLOY_MODE=routeros-policy
keep_live_dataplane=1
enable_services
"""
        proc = subprocess.run(["bash", "-ec", enable + "\n" + functions],
                              text=True, capture_output=True, check=True)
        self.assertNotIn("reload-firewall", proc.stdout)
        for line in proc.stdout.splitlines():
            if line.startswith("systemctl restart "):
                for unit in ("sing-box", "strongswan-starter", "dnscomplex-routing",
                             "dnscomplex-ipsec-ready", "xray-dnscomplex"):
                    self.assertNotIn(unit, line.split())
        self.assertIn("systemctl restart smartdns AdGuardHome", proc.stdout)

    def test_compatible_restore_pauses_application_supervision_before_quiescing(self):
        restore = re.search(r"(?ms)^restore_v2_backup\(\) \(\n.*?^\)", INSTALLER).group()
        choose = restore.index("live_dataplane_archive_matches")
        pause = restore.index("pause_restore_application_supervision", choose)
        stop = restore.index("quiesce_restore_services", pause)
        start = restore.index("restore_service_state", stop)
        resume = restore.index("resume_restore_application_supervision", start)
        self.assertLess(choose, pause)
        self.assertLess(pause, stop)
        self.assertLess(start, resume)

    def test_restore_resumes_transitional_readiness_without_declaring_it_active(self):
        for function in ("restore_service_state", "restore_service_state_file"):
            definition = re.search(r"(?ms)^" + function + r"\(\) \{\n.*?^\}", INSTALLER).group()
            for unit in ("dnscomplex-ipsec-ready.service", "dnscomplex-routing.service"):
                for state, enqueue, expected in (("activating", 0, 0), ("activating", 1, 1), ("active", 0, 1)):
                    with self.subTest(function=function, unit=unit, state=state, enqueue=enqueue):
                        script = r"""
warn() { printf '%s\n' "$*"; }
die() { exit 1; }
validate_service_state_snapshot() { :; }
service_state_supported() { :; }
service_unit_allowed() { :; }
restore_service_units_in_order() {
  printf '%s\n' dnscomplex-ipsec-ready.service dnscomplex-routing.service smartdns.service
}
systemctl() {
  if [[ "$1" == show ]]; then printf 'activating\n'; return 0; fi
  printf 'systemctl %s\n' "$*"
  case "$1" in
    start) return 1 ;;
    --no-block) return "$enqueue_result" ;;
  esac
}
    """ + definition + f'\nenqueue_result={enqueue}\n{function} "$1"\n'
                        with tempfile.TemporaryDirectory() as folder:
                            snapshot = Path(folder) / "service-state.tsv"
                            snapshot.write_text(
                                f"{unit}\tenabled\t{state}\n"
                                "smartdns.service\tenabled\tactive\n"
                            )
                            result = subprocess.run(
                                ["bash", "-c", script, "_", str(snapshot)],
                                text=True, capture_output=True, timeout=8,
                            )
                        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                        if state == "activating":
                            self.assertIn(f"systemctl --no-block start {unit}", result.stdout)
                            self.assertIn("systemctl restart smartdns.service", result.stdout)
                            self.assertNotIn(f"systemctl start {unit}", result.stdout)
                        else:
                            self.assertIn(f"systemctl start {unit}", result.stdout)
                            self.assertIn("systemctl restart smartdns.service", result.stdout)

    def test_startup_waits_for_both_ipsec_profiles_before_opening(self):
        manager = re.search(r"(?ms)^routes_cmd\(\) [({]\n.*?^[)}]$", INSTALLER).group()
        startup = re.findall(
            r"(?ms)^ipsec_startup_[a-z_]+\(\) \{\n.*?^\}", INSTALLER
        )
        script = "\n".join(startup) + "\n" + manager + "\n"
        with tempfile.TemporaryDirectory() as directory:
            script += r"""
IFS=$'\n\t'
RUN_DIR=$1
HA_MODE=single
fail_cn=$2
round=0
need_root() { :; }
flock() { :; }
warn() { :; }
log() { :; }
profile_uses_ipsec() { return 0; }
profile_egress_gate_clear() { :; }
clear_selected_ipsec_egress_gates() { :; }
profile_egress_gate_verify_closed() { :; }
profile_dataplane_clear_evidence() { rm -f "$RUN_DIR/$1.success"; }
profile_dataplane_success_path() { printf '%s/%s.success\n' "$RUN_DIR" "$1"; }
profile_egress_gate_set() { printf '%s4 %s6\n' "$1" "$1"; }
profile_egress_gate_is_open() { :; }
ensure_policy_route_profile() { :; }
sync_ipsec_nat() { :; }
sync_singbox_ipsec_bind_addresses() { :; }
watchdog_budget_start() { :; }
watchdog_timeout_value() { printf '%s.000\n' "$1"; }
watchdog_capture() { shift; "$@"; }
swanctl() { :; }
ipsec_profile_sa_ready() { IPSEC_STATE_READY_VIP="$1-vip"; }
ipsec_profile_dataplane_identity() { printf '%s-id\n' "$1"; }
lan_alias_reconcile_cmd() { printf 'default-ready\n'; }
repair_policy_routes_if_needed() {
    round=$((round+1))
    printf 'round %s %s\n' "$round" "${1:-immediate}"
    for profile in ai cn; do
        if [[ "$profile" == cn && "$fail_cn" == yes && "$round" == 2 ]]; then
            return 1
        fi
        printf '%s-vip %s-id %s\n' "$profile" "$profile" "$round" >"$RUN_DIR/$profile.success"
    done
}
nft() {
    [[ "$1" == -f && "$2" == - ]] || return 1
    cat
}
routes_cmd up
"""
            result = subprocess.run(
                ['bash', '-c', script, 'startup-test', directory, 'yes'],
                capture_output=True, text=True, timeout=8,
            )
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertEqual(result.stdout.splitlines(), ['default-ready', 'round 1 defer', 'round 2 defer'])
            pending = Path(directory) / 'ipsec-startup.pending'
            self.assertTrue(pending.exists())
            result = subprocess.run(
                ['bash', '-c', script, 'startup-test', directory, 'no'],
                capture_output=True, text=True, timeout=8,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), [
                'default-ready', 'round 1 defer', 'round 2 defer',
                'add element inet dnscomplex ai4 { 0.0.0.0/0 }',
                'add element inet dnscomplex cn4 { 0.0.0.0/0 }',
            ])
            self.assertFalse(pending.exists())

    def test_restore_joins_existing_network_readiness_jobs(self):
        units = ('dnscomplex-ipsec-ready.service', 'dnscomplex-routing.service', 'sing-box.service')
        with tempfile.TemporaryDirectory() as folder:
            snapshot = Path(folder) / 'service-state.tsv'
            snapshot.write_text(''.join(f'{unit}\tenabled\tactive\n' for unit in units))
            for function in ('restore_service_state', 'restore_service_state_file'):
                with self.subTest(function=function):
                    definition = re.search(r'(?ms)^' + function + r'\(\) \{\n.*?^\}', INSTALLER).group()
                    fixture = r'''
warn() { :; }
validate_service_state_snapshot() { :; }
service_state_supported() { :; }
service_unit_allowed() { :; }
restore_service_units_in_order() { printf '%s\n' dnscomplex-ipsec-ready.service dnscomplex-routing.service sing-box.service; }
systemctl() { printf '%s\n' "$*"; }
'''
                    result = subprocess.run(['bash', '-c', fixture + definition + f'\n{function} "$1"',
                                             '_', str(snapshot)], text=True, capture_output=True, check=True, timeout=5)
                    self.assertEqual(result.stdout.splitlines()[-3:], [
                        'start dnscomplex-ipsec-ready.service',
                        'start dnscomplex-routing.service',
                        'restart sing-box.service',
                    ])

    def test_firewall_reload_recognizes_the_active_standby_unit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            handoff = root / 'dnscomplex-dns-upgrade.test'
            handoff.mkdir()
            rules = handoff / 'handoff.nft'
            rules.write_text('standby dns rules\n')
            firewall = root / 'nftables.conf'
            firewall.write_text('primary firewall rules\n')
            snapshot = root / 'service-state.tsv'
            snapshot.write_text('nftables.service\tenabled\tactive\n')
            for function in ('reload_installer_firewall', 'restore_service_state', 'restore_service_state_file'):
                definition = re.search(r'(?ms)^' + function + r'\(\) \{\n.*?^\}', INSTALLER).group()
                definition = definition.replace('/etc/nftables.conf', shlex.quote(str(firewall)))
                definition = definition.replace('/run/lock/dnscomplex-dns-handoff.lock', '/dev/null')
                for standby_active in ('yes', 'no'):
                    with self.subTest(function=function, standby_active=standby_active):
                        fixture = r'''
dns_handoff=$2
dns_handoff_active=1
DNSCOMPLEX_RESTORE_HANDOFF_RULES=$dns_handoff/handoff.nft
warn() { :; }
validate_service_state_snapshot() { :; }
service_state_supported() { :; }
service_unit_allowed() { :; }
restore_service_units_in_order() { printf '%s\n' nftables.service; }
flock() { :; }
systemctl() {
  case "$1" in
    is-active) [[ "$3" == "${dns_handoff##*/}-standby.service" && "$standby_active" == yes ]];;
    restart) printf 'unexpected firewall restart\n'; return 1;;
  esac
}
nft() { cat; }
standby_active=$3
'''
                        proc = subprocess.run(['bash', '-c', fixture + definition + f'\n{function} "$1"',
                                               '_', str(snapshot), str(handoff), standby_active],
                                              capture_output=True, text=True, timeout=5)
                        if standby_active == 'yes':
                            self.assertEqual(proc.returncode, 0, proc.stderr)
                            self.assertEqual(proc.stdout, 'primary firewall rules\nstandby dns rules\n')
                        else:
                            self.assertNotEqual(proc.returncode, 0)
                            self.assertEqual(proc.stdout, '')

    def test_restore_dns_handoff_survives_apply_and_rollback(self):
        function = INSTALLER.split("restore_v2_backup() (\n", 1)[1].split("\n)\n", 1)[0]
        resume = re.search(
            r"(?ms)^resume_restore_application_supervision\(\) \{\n.*?^\}", INSTALLER
        ).group()
        script = resume + "\nrestore_v2_backup() (\n" + function + "\n)\n" + r"""
root=$1
fail_apply=$2
stage=$root/stage
mkdir -p "$stage/.dnscomplex-backup"
touch "$stage/.dnscomplex-backup/manifest.tsv"
warn() { :; }
validate_backup_manifest() { :; }
verify_restore_recovery_helper() { :; }
restore_state_directory() { echo "$root/state"; }
snapshot_service_state() { touch "$1"; }
durable_sync_path() { :; }
restore_dns_handoff_start() { echo standby-start; dns_handoff="$root/standby"; dns_handoff_active=1; }
finish_upgrade_dns_handoff() { echo standby-finish; dns_handoff=""; dns_handoff_active=0; }
cleanup_upgrade_dns_handoff() { echo standby-cleanup; dns_handoff=""; }
quiesce_restore_services() { echo stop-primary; }
restore_service_state() { echo start-restored-primary; [[ "$fail_apply" != yes ]]; }
run_restore_recovery() {
    if [[ -f "$1/committed" ]]; then echo commit; else echo recover-old-primary; fi
}
restore_v2_backup "$stage"
"""
        for failure in ("no", "yes"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                result = subprocess.run(
                    ["bash", "-ec", script, "handoff", directory, failure],
                    capture_output=True, text=True, timeout=5,
                )
                if failure == "no":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.splitlines(), [
                        "standby-start", "stop-primary", "start-restored-primary", "standby-finish", "commit",
                    ])
                else:
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.splitlines(), [
                        "standby-start", "stop-primary", "start-restored-primary", "recover-old-primary", "standby-finish",
                    ])


if __name__ == '__main__':
    unittest.main()
