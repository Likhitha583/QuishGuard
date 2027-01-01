import unittest

from security.brand_detection import analyze_brand
from security.ip_intelligence import analyze_ip_intelligence
from detection.risk_scoring import score_url


class TestBrandDetection(unittest.TestCase):
    def test_paypal_typosquat(self):
        result = analyze_brand("https://paypa1.com/login")
        self.assertTrue(result["suspicious"])
        self.assertEqual(result["matched_brand"], "paypal")

    def test_legitimate_paypal_domain(self):
        result = analyze_brand("https://paypal.com/login")
        self.assertFalse(result["suspicious"])


class TestIpIntelligence(unittest.TestCase):
    def test_direct_private_ip_not_malicious(self):
        result = analyze_ip_intelligence("http://127.0.0.1/admin")
        self.assertIn(result["ip_type"], ("loopback", "private"))
        self.assertFalse(result["malicious"])
        self.assertEqual(result["ip_addresses"], ["127.0.0.1"])


class TestAdvancedCheckboxFlow(unittest.TestCase):
    def test_disabled_options_not_stored(self):
        result = score_url("https://example.com", dns_check=False, ssl_check=False)
        self.assertEqual(result["advanced_options"]["dns"], False)
        self.assertEqual(result["advanced_options"]["ssl"], False)
        self.assertEqual(result["advanced_analysis"], {})

    def test_only_dns_and_ssl_options_are_enabled(self):
        result = score_url("https://example.com", dns_check=True, ssl_check=True)
        self.assertTrue(result["advanced_options"]["dns"])
        self.assertTrue(result["advanced_options"]["ssl"])
        self.assertFalse(result["advanced_options"]["ip"])
        self.assertFalse(result["advanced_options"]["brand"])

    def test_private_target_has_safety_blocked_results(self):
        result = score_url(
            "http://127.0.0.1/test",
            ping_check=True,
            http_check=True,
            redirect_check=True,
        )
        self.assertEqual(result["status"], "blocked")
        advanced = result["advanced_analysis"]
        self.assertTrue(advanced["ping"]["blocked"])
        self.assertTrue(advanced["http"]["blocked"])
        self.assertTrue(advanced["redirects"]["blocked"])


class TestUiStateDefaults(unittest.TestCase):
    def test_advanced_defaults_are_initialized_before_widgets(self):
        with open("app.py", "r", encoding="utf-8") as source_file:
            app_source = source_file.read()
        for key in (
            "live_threat_intel",
            "advanced_ip",
            "advanced_dns",
            "advanced_ping",
            "advanced_http",
            "advanced_ssl",
            "advanced_redirect",
            "advanced_domain",
            "advanced_brand",
        ):
            self.assertIn(f'"{key}": True', app_source)

    def test_five_vertical_result_sections_are_present(self):
        with open("dashboard/ui.py", "r", encoding="utf-8") as source_file:
            ui_source = source_file.read()
        for key in (
            '"ip_dns_group"',
            '"network_group"',
            '"http_section"',
            '"domain_ssl_group"',
            '"redirect_brand_group"',
        ):
            self.assertIn(key, ui_source)


if __name__ == "__main__":
    unittest.main()
