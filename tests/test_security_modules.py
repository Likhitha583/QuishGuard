from contextlib import nullcontext
from pathlib import Path
import unittest
from unittest.mock import patch

from dashboard.ui import _provider_text, _render_advanced_sections, _render_provider_results
from detection.risk_scoring import score_url
from security.brand_detection import analyze_brand
from security.ip_intelligence import analyze_ip_intelligence
from url_analysis.domain_analysis import analyze_domain


class TestBrandDetection(unittest.TestCase):
    def test_character_substitution_and_edit_distance(self):
        result = analyze_brand("https://paypa1.com/login")
        self.assertTrue(result["suspicious"])
        self.assertEqual(result["matched_brand"], "paypal")
        self.assertIn("character_substitution", result["similarity_indicators"])
        self.assertGreater(result["confidence"], 80)

        missing_character = analyze_brand("https://paypl.com")
        self.assertTrue(missing_character["suspicious"])
        self.assertIn("edit_distance", missing_character["similarity_indicators"])

        extra_character = analyze_brand("https://paypall.com")
        self.assertTrue(extra_character["suspicious"])

    def test_legitimate_domains_and_subdomains_are_not_flagged(self):
        for url in (
            "https://paypal.com/login",
            "https://login.paypal.com",
            "https://mail.google.com",
            "https://google.co.uk",
            "https://googleusercontent.com",
        ):
            with self.subTest(url=url):
                self.assertFalse(analyze_brand(url)["suspicious"])

    def test_hyphenated_brand_lure_and_misleading_subdomain(self):
        hyphenated = analyze_brand("https://paypal-secure.com")
        self.assertTrue(hyphenated["suspicious"])
        self.assertIn("hyphenated_brand", hyphenated["similarity_indicators"])
        self.assertIn("suspicious_brand_keyword", hyphenated["similarity_indicators"])

        concatenated_lure = analyze_brand("https://paypallogin.com")
        self.assertTrue(concatenated_lure["suspicious"])
        self.assertIn("suspicious_brand_keyword", concatenated_lure["similarity_indicators"])

        deceptive_subdomain = analyze_brand("https://paypal.com.evil.com")
        self.assertTrue(deceptive_subdomain["suspicious"])
        self.assertEqual(deceptive_subdomain["scanned_domain"], "evil.com")
        self.assertIn("misleading_subdomain", deceptive_subdomain["similarity_indicators"])

        brand_subdomain = analyze_brand("https://paypal.evil.com")
        self.assertTrue(brand_subdomain["suspicious"])

        lookalike_subdomain = analyze_brand("https://paypa1.evil.example")
        self.assertTrue(lookalike_subdomain["suspicious"])
        self.assertIn("character_substitution", lookalike_subdomain["similarity_indicators"])
        self.assertIn("misleading_subdomain", lookalike_subdomain["similarity_indicators"])

    def test_idn_homograph_and_url_path_are_handled_separately(self):
        homograph = analyze_brand("https://xn--ypal-43d9g.com")
        self.assertTrue(homograph["suspicious"])
        self.assertIn("idn_homograph", homograph["similarity_indicators"])

        unicode_homograph = analyze_brand("https://\u0440\u0430ypal.com")
        self.assertTrue(unicode_homograph["suspicious"])
        self.assertIn("idn_homograph", unicode_homograph["similarity_indicators"])

        path_only = analyze_brand("https://example.com/paypal-login")
        self.assertFalse(path_only["suspicious"])
        self.assertEqual(path_only["explanation"], "No strong impersonation match.")

    def test_brand_check_is_connected_to_url_scanning(self):
        result = score_url("https://paypa1.com", brand_check=True)
        self.assertTrue(result["advanced_options"]["brand"])
        self.assertTrue(result["advanced_analysis"]["brand"]["suspicious"])

    def test_shared_similarity_does_not_flag_unrelated_domains(self):
        self.assertFalse(analyze_domain("https://example.com")["lookalike"]["is_lookalike"])
        self.assertFalse(analyze_domain("https://paypal.com")["lookalike"]["is_lookalike"])
        self.assertTrue(analyze_domain("https://paypa1.com")["lookalike"]["is_lookalike"])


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

    def test_four_result_groups_use_responsive_columns(self):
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
        self.assertIn("st.columns(len(groups), gap=\"small\")", ui_source)

        with open("app.py", "r", encoding="utf-8") as source_file:
            app_source = source_file.read()
        self.assertIn("grid-template-columns: repeat(2, minmax(0, 1fr))", app_source)

    def test_advanced_results_wrap_text_without_breaking_words(self):
        with open("app.py", "r", encoding="utf-8") as source_file:
            app_source = source_file.read()
        self.assertIn("overflow-wrap: break-word;", app_source)
        self.assertIn("word-break: normal;", app_source)
        self.assertNotIn("word-break: break-all;", app_source)
        self.assertIn("@media (max-width: 600px)", app_source)
        self.assertIn("grid-template-columns: minmax(0, 1fr);", app_source)

    def test_sidebar_checkboxes_are_fixed_square_and_centered(self):
        with open("app.py", "r", encoding="utf-8") as source_file:
            app_source = source_file.read()
        self.assertIn('t(selected_language, "advanced_scan_options")', app_source)
        self.assertIn("aspect-ratio: 1 / 1;", app_source)
        self.assertIn("width: 16px !important;", app_source)
        self.assertIn("height: 16px !important;", app_source)
        self.assertIn("flex: 0 0 16px !important;", app_source)
        self.assertIn("align-items: center;", app_source)
        self.assertIn("top: 50%;", app_source)
        self.assertIn("transform: translateY(-50%);", app_source)


class TestAdvancedResultsLayout(unittest.TestCase):
    def _mock_streamlit(self):
        return (
            patch("dashboard.ui.st.columns"),
            patch("dashboard.ui.st.container", side_effect=lambda **kwargs: nullcontext()),
            patch("dashboard.ui.st.expander", side_effect=lambda *args, **kwargs: nullcontext()),
            patch("dashboard.ui.st.markdown"),
            patch("dashboard.ui.st.write"),
            patch("dashboard.ui.st.caption"),
            patch("dashboard.ui._status_badge"),
        )

    def test_all_enabled_features_render_four_equal_columns(self):
        mocks = self._mock_streamlit()
        with mocks[0] as columns, mocks[1], mocks[2] as expander, mocks[3], mocks[4], mocks[5], mocks[6]:
            columns.return_value = [nullcontext() for _ in range(4)]
            _render_advanced_sections({
                "advanced_options": {
                    "ip": True, "dns": True, "ping": True, "http": True,
                    "domain": True, "ssl": True, "redirect": True, "brand": True,
                },
                "advanced_analysis": {},
            }, "en")
            columns.assert_called_once_with(4, gap="small")
            expanders = [call.args[0] for call in expander.call_args_list]
            self.assertIn("Network Reachability", expanders)
            self.assertIn("HTTP Availability", expanders)

    def test_disabled_features_do_not_create_result_groups(self):
        mocks = self._mock_streamlit()
        with mocks[0] as columns, mocks[1], mocks[2] as expander, mocks[3], mocks[4], mocks[5], mocks[6]:
            columns.return_value = [nullcontext()]
            _render_advanced_sections({
                "advanced_options": {
                    "ip": False, "dns": False, "ping": False, "http": False,
                    "domain": False, "ssl": False, "redirect": False, "brand": True,
                },
                "advanced_analysis": {"brand": {"suspicious": False}},
            }, "en")
            columns.assert_called_once_with(1, gap="small")
            self.assertEqual(
                [call.args[0] for call in expander.call_args_list],
                ["Brand Impersonation Analysis"],
            )

    def test_http_only_renders_in_network_group_without_ping_details(self):
        mocks = self._mock_streamlit()
        with mocks[0] as columns, mocks[1], mocks[2] as expander, mocks[3], mocks[4], mocks[5], mocks[6]:
            columns.return_value = [nullcontext()]
            _render_advanced_sections({
                "advanced_options": {
                    "ip": False, "dns": False, "ping": False, "http": True,
                    "domain": False, "ssl": False, "redirect": False, "brand": False,
                },
                "advanced_analysis": {
                    "ping": {"status": "ok"},
                    "http": {"status_code": 200},
                },
            }, "en")
            columns.assert_called_once_with(1, gap="small")
            self.assertEqual(
                [call.args[0] for call in expander.call_args_list],
                ["HTTP Availability"],
            )

    def test_ping_only_renders_without_http_details(self):
        mocks = self._mock_streamlit()
        with mocks[0] as columns, mocks[1], mocks[2] as expander, mocks[3], mocks[4], mocks[5], mocks[6]:
            columns.return_value = [nullcontext()]
            _render_advanced_sections({
                "advanced_options": {
                    "ip": False, "dns": False, "ping": True, "http": False,
                    "domain": False, "ssl": False, "redirect": False, "brand": False,
                },
                "advanced_analysis": {
                    "ping": {"status": "ok"},
                    "http": {"status_code": 200},
                },
            }, "en")
            columns.assert_called_once_with(1, gap="small")
            self.assertEqual(
                [call.args[0] for call in expander.call_args_list],
                ["Network Reachability"],
            )

    def test_provider_results_are_readable_and_html_is_removed(self):
        with patch("dashboard.ui.st.markdown") as markdown:
            _render_provider_results([{
                "provider": "<b>VirusTotal</b>",
                "status": "<span>ok</span>",
                "error": "<p>Lookup failed</p><script>secret()</script>",
            }])

        rendered = "\n".join(call.args[0] for call in markdown.call_args_list)
        self.assertIn("VirusTotal", rendered)
        self.assertIn("**Status:** ok", rendered)
        self.assertIn("**Error:** Lookup failed", rendered)
        self.assertNotIn("<b>", rendered)
        self.assertNotIn("<span>", rendered)
        self.assertNotIn("<p>", rendered)
        self.assertNotIn("secret()", rendered)
        self.assertEqual(_provider_text("&lt;span&gt;blocked&lt;/span&gt;"), "blocked")
        self.assertEqual(_provider_text("Unbroken technical value"), "Unbroken technical value")


class TestUrlScanButtonLifecycle(unittest.TestCase):
    def test_scan_disables_until_url_or_scan_option_changes(self):
        from streamlit.testing.v1 import AppTest

        def fake_score(url, **kwargs):
            options = {
                name: bool(kwargs.get(name + "_check", False))
                for name in ("ip", "dns", "ping", "http", "domain", "ssl", "redirect", "brand")
            }
            return {
                "url": url,
                "final_url": url,
                "status": "ok",
                "risk_score": 0,
                "verdict": "Safe",
                "rule_hits": [],
                "intel_summary": {"status": "off", "freshness": "mocked"},
                "advanced_analysis": {},
                "advanced_options": options,
                "ml_signal": {"available": False},
            }

        app_path = Path(__file__).resolve().parent.parent / "app.py"

        with (
            patch("detection.risk_scoring.score_url", side_effect=fake_score) as score,
            patch("ml_model.predict.predict_phishing", return_value={"available": False, "prob_phishing": 0.0}),
            patch("genai.explanation.generate_explanation", return_value={"explanation": "test", "recommendations": []}),
            patch("database.history.init_db"),
            patch("database.history.save_scan"),
            patch("database.history.get_recent_scans", return_value=[]),
        ):
            app = AppTest.from_file(str(app_path)).run()
            self.assertTrue(app.button(key="analyze_url_button").disabled)
            app.text_area(key="url_security_check").set_value("https://first.example").run()
            self.assertFalse(app.button(key="analyze_url_button").disabled)

            app.button(key="analyze_url_button").click().run()
            self.assertEqual(score.call_count, 1)
            self.assertTrue(app.button(key="analyze_url_button").disabled)

            app.run()
            self.assertEqual(score.call_count, 1)
            self.assertTrue(app.button(key="analyze_url_button").disabled)

            app.session_state["advanced_brand"] = False
            app.run()
            self.assertFalse(app.button(key="analyze_url_button").disabled)
            self.assertEqual(score.call_count, 1)

            app.text_area(key="url_security_check").set_value("https://second.example").run()
            self.assertFalse(app.button(key="analyze_url_button").disabled)
            self.assertEqual(score.call_count, 1)


if __name__ == "__main__":
    unittest.main()