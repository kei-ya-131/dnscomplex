#!/usr/bin/env python3
"""Exercise the real handoff state machine with controlled service operations."""

import copy
import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from pathlib import Path

INSTALLER = (Path(__file__).resolve().parents[1] / "install.sh").read_text()
START = "  write_file /usr/local/lib/dnscomplex/binding-restore.py <<'BINDING_RESTORE'\n"


class Host:
    def __init__(self, outcomes=None):
        self.outcomes = outcomes or {}
        self.calls = []

    def __getattr__(self, name):
        def call(*args):
            self.calls.append((name, *args))
            queue = self.outcomes.get(name)
            result = queue.pop(0) if queue else True
            if isinstance(result, Exception):
                raise result
            return result
        return call


class ParallelRestoreTest(unittest.TestCase):
    def setUp(self):
        self.assertIn(START, INSTALLER, "installer has no durable binding handoff controller")
        source = INSTALLER.split(START, 1)[1].split("\nBINDING_RESTORE\n", 1)[0]
        self.code = {"__name__": "binding_restore"}
        exec(compile(source, "binding-restore.py", "exec"), self.code)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name) / "state.json"

    def run_restore(self, host, boot="first"):
        return self.code["run"](self.state, boot, host)

    @staticmethod
    def calls(host, *names):
        return [call for call in host.calls if call[0] in names]

    def test_live_restore_dispatches_to_parallel_runtime(self):
        restore = INSTALLER.split("restore_ipsec_bindings_cmd() (", 1)[1].split("\n)", 1)[0]
        self.assertIn('binding-restore.py', restore)
        self.assertLess(restore.index('binding-restore.py'), restore.index('switch_ipsec_bindings_cmd'))

    def test_restore_passes_ipv6_prefix_only_for_forwarded_ipv6(self):
        restore = INSTALLER.split("restore_ipsec_bindings_cmd() (", 1)[1].split("\n)", 1)[0]
        restore = restore.replace("helper=/usr/local/lib/dnscomplex/binding-restore.py",
                                  'helper="$BASE/record-args.py"')
        script = """
        need_root() { :; }
        acquire_maintenance_lock() { :; }
        require_resolved_operations() { :; }
        fs_path() { printf '%s\\n' "$1"; }
        systemctl() { :; }
        die() { printf '%s\\n' "$*" >&2; exit 1; }
        """
        script += "\nrestore_ipsec_bindings_cmd() (\n" + restore + "\n)\nrestore_ipsec_bindings_cmd"
        base = self.state.parent
        (base / "ipsec-bindings-before-upgrade.json").write_text("{}")
        (base / "record-args.py").write_text("import json, sys; print(json.dumps(sys.argv[1:]))")
        for mode, default, prefix, expected in (
            ("routeros-policy", "auto", "", False),
            ("routeros-policy", "auto", "2001:db8:211::/64", True),
            ("routeros-policy", "off", "2001:db8:211::/64", False),
            ("router", "auto", "", None),
            ("router", "auto", "2001:db8:211::/64", True),
        ):
            with self.subTest(mode=mode, default=default, prefix=prefix):
                environment = dict(os.environ, BASE=str(base), FS_ROOT="",
                    DEPLOY_MODE=mode, DEFAULT_IPV6_MODE=default, LAN_IPV6_PREFIX=prefix,
                    WAN_IFACE="eth0", LAN_VLAN_ID="10", LAN_CLIENT_IPV4_CIDR="192.0.2.0/24",
                    LAN_IPV4_CIDR="192.0.2.0/24", LINUX_LAN_IPV4="192.0.2.10",
                    SINGBOX_DNS_PORT="1053")
                result = subprocess.run(["bash", "-ec", script], env=environment,
                                        capture_output=True, text=True, timeout=5)
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("explicit LAN IPv6 prefix", result.stderr)
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                args = json.loads(result.stdout)
                self.assertEqual("--lan6" in args, expected)
                if expected:
                    self.assertEqual(args[args.index("--lan6") + 1], prefix)

    def test_uses_two_new_path_checks_and_waits_for_both_drains(self):
        host = Host({"main_drained": [False, True], "companion_drained": [False, True]})
        self.assertEqual(self.run_restore(host), 75)
        self.assertEqual(self.calls(host, "probe", "select", "replace_main"),
                         [("probe", "companion"), ("probe", "companion"), ("select", "companion")])
        self.assertEqual(self.run_restore(host), 75)
        self.assertEqual(self.calls(host, "probe", "select", "replace_main")[-4:],
                         [("replace_main",), ("probe", "main"), ("probe", "main"), ("select", "main")])
        self.assertNotIn(("finish",), host.calls)
        self.assertEqual(self.run_restore(host), 0)
        self.assertFalse(self.state.exists())

    def test_failed_second_probe_leaves_primary_selected(self):
        host = Host({"probe": [True, False]})
        self.assertEqual(self.run_restore(host), 1)
        self.assertEqual(self.calls(host, "select", "replace_main"), [])
        self.assertIn(("abandon_unselected",), host.calls)
        self.assertFalse(self.state.exists())

    def test_companion_start_failure_leaves_primary_selected(self):
        host = Host({"start_companion": [False]})
        self.assertEqual(self.run_restore(host), 1)
        self.assertEqual(self.calls(host, "select", "replace_main"), [])
        self.assertIn(("abandon_unselected",), host.calls)

    def test_startup_exception_cleans_only_unselected_candidate(self):
        host = Host({"start_companion": [RuntimeError("service failed to start")]})
        self.assertEqual(self.run_restore(host), 1)
        self.assertEqual(host.calls, [("start_companion",), ("abandon_unselected",)])
        self.assertFalse(self.state.exists())

    def test_egress_probe_binds_socket_to_candidate_device(self):
        runner = self.code["subprocess"]
        sockets = self.code["socket"]
        stream = MagicMock()
        stream.__enter__.return_value = stream
        context = MagicMock()
        sample = MagicMock()
        sample.stdout = ('0 0 198.18.1.2%ipsec-ai:45000 192.0.2.10:443 '
                         'users:(("sing-box",pid=241,fd=8))\n')
        with patch.object(sockets, "socket", return_value=stream), \
             patch.object(sockets, "SO_MARK", 36, create=True), \
             patch.object(sockets, "SO_BINDTODEVICE", 25, create=True), \
             patch.object(runner, "run", side_effect=[MagicMock(stdout=""), sample]):
            self.assertTrue(self.code["prove_tls"](241, 0x20000000, "openai.com",
                            "198.18.1.2", "192.0.2.10", "dc-fixed0", context=context))
        calls = stream.method_calls
        from unittest.mock import call
        self.assertLess(calls.index(call.setsockopt(sockets.SOL_SOCKET, 25, b"dc-fixed0\0")),
                        calls.index(call.connect(("192.0.2.10", 443))))

    def test_failed_primary_restart_keeps_selected_companion(self):
        host = Host({"replace_main": [False]})
        self.assertEqual(self.run_restore(host), 75)
        self.assertEqual(self.calls(host, "select"), [("select", "companion")])
        self.assertNotIn(("finish",), host.calls)
        self.assertTrue(self.state.exists())

    def test_boot_change_restarts_preparation_only_with_original_main(self):
        host = Host({"main_drained": [False], "recover_boot": [None, "original"]})
        self.assertEqual(self.run_restore(host), 75)
        host.calls.clear()
        old_state = self.state.read_text()
        self.assertEqual(self.run_restore(host, "next"), 75)
        self.assertEqual(host.calls, [("recover_boot", "companion-selected")])
        self.assertEqual(self.state.read_text(), old_state)
        host.calls.clear()
        self.assertEqual(self.run_restore(host, "next"), 75)
        self.assertEqual(host.calls, [("recover_boot", "companion-selected")])
        self.assertEqual(self.code["json"].loads(self.state.read_text()),
                         {"boot": "next", "phase": "preparing"})

    def test_boot_change_requires_fresh_fixed_main_proof_before_cleanup(self):
        host = Host({"companion_drained": [False], "recover_boot": ["fixed", "fixed"]})
        self.assertEqual(self.run_restore(host), 75)
        old_state = self.state.read_text()
        host.calls.clear()
        host.outcomes["probe"] = [True, False]
        self.assertEqual(self.run_restore(host, "next"), 75)
        self.assertEqual(host.calls, [("recover_boot", "main-selected"),
                                      ("probe", "main"), ("probe", "main")])
        self.assertEqual(self.state.read_text(), old_state)
        host.calls.clear()
        self.assertEqual(self.run_restore(host, "next"), 0)
        self.assertEqual(host.calls, [("recover_boot", "main-selected"),
                                      ("probe", "main"), ("probe", "main"), ("finish",)])
        self.assertFalse(self.state.exists())

    def test_automatic_resume_keeps_journal_when_ipsec_is_still_starting(self):
        boot = "second"
        self.code["save"](self.state, boot, "preparing")
        host = Host({"probe": [False]})
        self.assertEqual(self.code["run"](self.state, boot, host, retry_preparation=True), 75)
        self.assertTrue(self.state.exists())
        self.assertNotIn(("select", "companion"), host.calls)
        self.assertIn(("abandon_unselected",), host.calls)

    def test_interrupted_cut_rechecks_the_standby_before_retry(self):
        interrupted = Host({"select": [False]})
        self.assertEqual(self.run_restore(interrupted), 75)
        retry = Host({"probe": [True, False]})
        self.assertEqual(self.run_restore(retry), 75)
        self.assertEqual(self.calls(retry, "probe", "select"),
                         [("probe", "companion"), ("probe", "companion")])
        self.assertTrue(self.state.exists())

    def test_companion_config_keeps_fixed_outbounds_but_no_automatic_hooks(self):
        original = {
            "inbounds": [
                {"type": "tun", "tag": "tun-in", "interface_name": "dnscomplex0",
                 "address": ["172.31.255.1/30", "fd00:dc::1/126"],
                 "auto_route": True, "auto_redirect": True, "strict_route": True,
                 "auto_redirect_output_mark": 8228, "auto_redirect_input_mark": 8227,
                 "include_interface": ["ens18"], "route_exclude_address": ["192.0.2.0/24"]},
                {"type": "direct", "tag": "dns-in-udp", "listen": "127.0.0.1",
                 "listen_port": 1053},
                {"type": "direct", "tag": "dns-in-tcp", "listen": "127.0.0.1",
                 "listen_port": 1053},
                {"type": "socks", "tag": "socks-in", "listen_port": 10800},
            ],
            "outbounds": [
                {"type": "direct", "tag": "ai-ipsec", "bind_interface": "ipsec-ai",
                 "inet4_bind_address": "198.18.1.2"},
                {"type": "direct", "tag": "cn-ipsec", "bind_interface": "ipsec-cn",
                 "inet4_bind_address": "198.18.2.2"},
                {"type": "direct", "tag": "default"},
            ],
        }
        saved = copy.deepcopy(original)
        config = self.code["companion_config"](original, "dc-fixed0", 11053)
        self.assertEqual(original, saved)
        self.assertEqual(config["outbounds"], saved["outbounds"])
        tun, udp, tcp = config["inbounds"]
        self.assertEqual(tun["interface_name"], "dc-fixed0")
        self.assertFalse(tun["auto_redirect"])
        self.assertFalse(tun["auto_route"])
        self.assertEqual(tun["stack"], "gvisor")
        self.assertNotIn("include_interface", tun)
        self.assertEqual(udp["listen_port"], 11053)
        self.assertEqual(tcp["listen_port"], 11053)
        self.assertEqual({udp["tag"], tcp["tag"]}, {"dns-in-udp", "dns-in-tcp"})

    def test_dual_stack_companion_is_created_in_its_own_namespace(self):
        config = {
            "inbounds": [
                {"type": "tun", "tag": "tun-in", "address": ["172.31.255.1/30", "fd00:dc::1/126"]},
                *({"type": "direct", "tag": tag, "listen": "127.0.0.1"}
                  for tag in ("dns-in-udp", "dns-in-tcp")),
            ],
        }
        ns = "/run/netns/dc-binding-1234567890abcdef"
        tun = self.code["companion_config"](config, "dc-fixed0", 11053, namespace=ns)["inbounds"][0]
        self.assertEqual(tun["netns"], ns)
        self.assertEqual(tun["dns_mode"], "disabled")
        self.assertEqual(tun["address"], ["172.30.252.1/30", "fd00:dc:2::1/126"])
        with self.assertRaises(ValueError):
            self.code["companion_config"](config, "dc-fixed0", 11053, namespace="/proc/1/ns/net")

    def test_dual_stack_steering_is_scoped_to_ipv6_lan(self):
        batch = self.code["steering_batch"](
            "ens18", "192.0.2.0/24", ["198.51.100.0/24"], 0x2024,
            lan6=["2001:db8:20::/64"], exclusions6=["2001:db8:30::/64"])
        scope = 'iifname "ens18" ip6 saddr 2001:db8:20::/64'
        self.assertIn(scope + ' ip6 daddr != {', batch)
        self.assertIn('2001:db8:30::/64', batch)
        self.assertIn(scope + ' ct label 127 counter dnat ip6 to ip6 daddr', batch)
        self.assertIn(scope + ' ct label 127 meta mark set 0x20000000', batch)
        self.assertNotIn("ip6 saddr ::/0", batch)
        with self.assertRaises(ValueError):
            self.code["steering_batch"]("ens18", "192.0.2.0/24", [], 0x2024, lan6=["::/0"])

    def test_ipv6_proof_matches_bracketed_socket_endpoints(self):
        sockets = ('0 0 [2001:db8:1::2%ens18]:45000 [2001:db8:2::10]:443 '
                   'users:(("sing-box",pid=241,fd=8))\n')
        verify = self.code["owns_egress"]
        self.assertTrue(verify(sockets, 241, "2001:db8:1::2", "2001:db8:2::10"))
        self.assertFalse(verify(sockets, 241, "2001:db8:1::3", "2001:db8:2::10"))
        self.assertFalse(verify(sockets, 241, "2001:db8:1::2", "2001:db8:2::11"))
        self.assertTrue(verify(sockets.replace("[2001:db8:1::2%ens18]", "[2001:db8:1::2]%ens18"),
                               241, "2001:db8:1::2", "2001:db8:2::10"))

    def test_steering_rules_keep_dnat_priority_and_label_scope(self):
        batch = self.code["steering_batch"](
            "ens18", "192.0.2.0/24", ["192.0.2.0/24", "198.51.100.0/24"], 0x2024)
        self.assertIn('type filter hook prerouting priority -199', batch)
        self.assertIn('type nat hook prerouting priority -112', batch)
        self.assertIn('ct label 127 counter dnat ip to ip daddr', batch)
        self.assertIn('type filter hook prerouting priority -96', batch)
        self.assertIn('ip saddr 192.0.2.0/24 ct label 127 meta mark set 0x20000000', batch)
        self.assertIn('jump select_fixed', batch)
        self.assertNotIn('tcp dport 443', batch)
        with self.assertRaises(ValueError):
            self.code["steering_batch"]('ens18"; flush ruleset', "192.0.2.0/24", [], 0x2024)

    def test_egress_requires_the_candidate_pid_and_expected_vip(self):
        verify = self.code["owns_egress"]
        sockets = ('0 0 198.18.1.2%ipsec-ai:45000 192.0.2.10:443 '
                   'users:(("sing-box",pid=241,fd=8))\n')
        self.assertTrue(verify(sockets, 241, "198.18.1.2", "192.0.2.10"))
        self.assertFalse(verify(sockets, 24, "198.18.1.2", "192.0.2.10"))
        self.assertFalse(verify(sockets, 241, "198.18.1.3", "192.0.2.10"))
        self.assertFalse(verify(sockets, 241, "198.18.1.2", "192.0.2.11"))


if __name__ == "__main__":
    unittest.main()
