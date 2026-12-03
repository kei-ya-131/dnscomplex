import re
import unittest
from pathlib import Path

INSTALLER = (Path(__file__).resolve().parents[1] / "install.sh").read_text()


class RouterOSClientPathContractTest(unittest.TestCase):
    def test_client_observer_is_scheduled_independently_of_http_health(self):
        scheduler = INSTALLER.split("# dnscomplex-primary-health dnscomplex-fail-open", 1)[1]
        scheduler = scheduler.split("/system scheduler add name=dnscomplex-primary-health", 1)[0]
        self.assertNotIn("/system script run dnscomplex-observe-client-path", scheduler)
        observer = INSTALLER.split("# BEGIN dnscomplex-observe-client-path", 1)[1]
        observer = observer.split("# END dnscomplex-observe-client-path", 1)[0]
        self.assertIn("on-event=dnscomplex-observe-client-poll", observer)
        self.assertIn("[:jobname]", observer)
        self.assertIn(":while (true) do={", observer)
        self.assertNotIn(":global", observer)
        self.assertIn('[/ip route get $primary disabled]', observer)
        self.assertIn(":delay 250ms", observer)
        self.assertIn("[:len $confirmedFailures] >= 2", observer)
        self.assertIn('tcp-state") = "syn-sent"', observer)
        self.assertIn('orig-packets', observer)
        self.assertIn('dst-address', observer)
        self.assertNotIn('/tool fetch', observer)

    def test_evidence_is_scoped_to_the_client_cycle_and_lan_return_paths(self):
        observer = INSTALLER.split("# BEGIN dnscomplex-observe-client-path", 1)[1]
        observer = observer.split("# END dnscomplex-observe-client-path", 1)[0]
        self.assertIn('[/interface vrrp find where interface=$lan and disabled=no]', observer)
        self.assertIn('dst-address=$client dst-address-list=dnscomplex-observed-down', observer)
        self.assertIn('tcp-flags=ack,!syn,!rst packet-size=128-65535 connection-state=established', observer)
        self.assertIn('connection-mark=$generation action=add-src-to-address-list', observer)
        self.assertIn('print as-value where list=$proofList', observer)
        self.assertIn('[:len $recovery] >= 2', observer)

    def test_recovery_retires_all_previous_primary_attempts(self):
        observer = INSTALLER.split("# BEGIN dnscomplex-observe-client-path", 1)[1]
        self.assertIn(':set ($previousFailures->[:tostr $client]) $previousPrimary', observer)
        self.assertLess(observer.index(':set ($previousPrimary->$id) true'),
                        observer.index('($row->"tcp-state") = "syn-sent"'))

    def test_device_fallback_only_grants_approved_default_and_preserves_primary(self):
        captive = INSTALLER.split("# BEGIN dnscomplex-observe-client-path", 1)[1]
        captive = captive.split("# END dnscomplex-observe-client-path", 1)[0]
        mangle = [line for line in captive.splitlines() if "/ip/firewall/mangle/add" in line]
        backup, primary = [next(line for line in mangle if f"comment={name}" in line)
                           for name in ("dnscomplex-observed-backup", "dnscomplex-observed-primary")]
        self.assertIn("dst-address-list=dnscomplex-maintenance-default", backup)
        self.assertIn("new-connection-mark=dnscomplex-fallback", backup)
        self.assertIn("connection-mark=!dnscomplex-fallback", primary)
        self.assertIn("new-routing-mark=dnscomplex-observed", primary)
        self.assertIn("routing-table=dnscomplex-observed distance=254", captive)
        self.assertEqual(len(re.findall(r"chain=dstnat .*src-address-list=dnscomplex-observed-down", captive)), 2)


if __name__ == "__main__":
    unittest.main()
