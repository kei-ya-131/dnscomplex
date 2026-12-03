import importlib.util
import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("purevpn_probe", ROOT / "tools/purevpn_probe.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class PureVpnProbeTest(unittest.TestCase):
    def call_services(self, profile, services, responses):
        calls = []

        def fetch(url):
            calls.append(url)
            return responses[url]

        result = probe.verify_services(fetch, profile, services)
        return result, calls

    @staticmethod
    def response(url, status, body):
        return {"status": status, "final_url": url, "body": body, "latency_ms": 12}

    def test_cn_requires_cloudflare_mainland_location_and_public_ipv4(self):
        responses = {probe.GEO_URL: self.response(probe.GEO_URL, 200,
                                                   "ip=1.1.1.1\nloc=CN\ncolo=HKG\n")}
        result, calls = self.call_services("cn", [], responses)
        self.assertTrue(result["passed"])
        self.assertEqual(result["country"], "CN")
        self.assertEqual(result["exit_ip"], "1.1.1.1")
        self.assertEqual(calls, [probe.GEO_URL])

    def test_cn_rejects_hong_kong_even_if_hostname_suggests_cn(self):
        responses = {probe.GEO_URL: self.response(probe.GEO_URL, 200,
                                                   "ip=1.1.1.1\nloc=HK\n")}
        result, _ = self.call_services("cn", [], responses)
        self.assertFalse(result["passed"])
        self.assertEqual(result["reason"], "cn_rejected_hk_exit")

    def test_cn_rejects_private_exit_ip(self):
        responses = {probe.GEO_URL: self.response(probe.GEO_URL, 200,
                                                   "ip=10.0.0.2\nloc=CN\n")}
        result, _ = self.call_services("cn", [], responses)
        self.assertFalse(result["passed"])
        self.assertEqual(result["reason"], "invalid_public_ipv4")

    def test_openai_accepts_only_model_list_or_structured_missing_auth_error(self):
        geo = self.response(probe.GEO_URL, 200, "ip=1.1.1.1\nloc=US\n")
        api = probe.SERVICE_URLS["openai"]
        good = self.response(api, 401,
                             '{"error":{"message":"Missing bearer or basic authentication in header"}}')
        result, _ = self.call_services("ai", ["openai"], {probe.GEO_URL: geo, api: good})
        self.assertTrue(result["passed"])
        generic = self.response(api, 401, '{"error":{"message":"Unauthorized"}}')
        result, _ = self.call_services("ai", ["openai"], {probe.GEO_URL: geo, api: generic})
        self.assertFalse(result["passed"])
        self.assertEqual(result["reason"], "service_stability_below_threshold")
        self.assertEqual(sum(item.get("service") == "openai" and item.get("passed") is True
                             for item in result["attempts"]), 0)

    def test_generic_cdn_403_and_cross_origin_redirect_are_not_success(self):
        geo = self.response(probe.GEO_URL, 200, "ip=1.1.1.1\nloc=JP\n")
        api = probe.SERVICE_URLS["openai"]
        blocked = self.response(api, 403, "Forbidden")
        result, _ = self.call_services("ai", ["openai"], {probe.GEO_URL: geo, api: blocked})
        self.assertFalse(result["passed"])
        redirect = {**blocked, "status": 200, "final_url": "https://example.net/", "body": '{"data":[]}'}
        result, _ = self.call_services("ai", ["openai"], {probe.GEO_URL: geo, api: redirect})
        self.assertFalse(result["passed"])
        self.assertEqual(result["reason"], "service_stability_below_threshold")
        self.assertEqual(sum(item.get("reason") == "unexpected_final_url"
                             for item in result["attempts"]), 3)

    def test_ai_service_needs_two_of_three_independent_checks_and_reports_median(self):
        api = probe.SERVICE_URLS["openai"]
        calls = []

        def fetch(url):
            calls.append(url)
            if url == probe.GEO_URL:
                return self.response(url, 200, "ip=1.1.1.1\nloc=US\n")
            status = (401, 503, 401)[len([call for call in calls if call == api]) - 1]
            body = ('{"error":{"code":"missing_api_key"}}' if status == 401 else "unavailable")
            return {**self.response(url, status, body), "latency_ms": (25, 300, 50)[
                len([call for call in calls if call == api]) - 1]}

        result = probe.verify_services(fetch, "ai", ["openai"])
        self.assertTrue(result["passed"])
        self.assertEqual(result["successes"], ["geo:US", "openai", "openai"])
        self.assertEqual(len(calls), 4)
        self.assertEqual(sum(item.get("passed") is True and item.get("service") == "openai"
                             for item in result["attempts"]), 2)
        self.assertEqual(result["latency_ms"], 50)

    def test_hostname_is_limited_to_collected_catalog_suffixes(self):
        self.assertEqual(probe._validate_host("us1.pointtoserver.com."), "us1.pointtoserver.com")
        for host in ("localhost", "pointtoserver.com.evil.test", "vpn.internal", "127.0.0.1"):
            with self.subTest(host=host), self.assertRaises(probe.ProbeError):
                probe._validate_host(host)


if __name__ == "__main__":
    unittest.main()
