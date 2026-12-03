import re
import unittest
from pathlib import Path


class RestoreXrayOrderTest(unittest.TestCase):
    def test_xray_precedes_routes_in_both_recovery_paths(self):
        installer = (Path(__file__).resolve().parents[1] / "install.sh").read_text()
        orders = re.findall(
            r"^restore_service_units_in_order\(\) \{\n  cat <<'EOF'\n(.*?)\nEOF$",
            installer, re.M | re.S,
        )
        self.assertEqual(len(orders), 2)
        for order in orders:
            units = order.splitlines()
            self.assertLess(
                units.index("xray-dnscomplex.service"),
                units.index("dnscomplex-routing.service"),
            )


if __name__ == "__main__":
    unittest.main()
