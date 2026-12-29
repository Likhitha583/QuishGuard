"""
tests/test_rule_engine.py
=========================
Regression tests for the extended QuishGuard rule engine.
"""
import json
import tempfile
import unittest
from pathlib import Path

from detection.rule_engine import evaluate_rules, RULE_WEIGHTS


def _make_domain_info(
    registered_domain: str = "example.com",
    suffix: str = "com",
    domain: str = "example",
    subdomain_count: int = 0,
    is_punycode: bool = False,
    lookalike: dict | None = None,
) -> dict:
    return {
        "registered_domain": registered_domain,
        "suffix": suffix,
        "domain": domain,
        "subdomain_count": subdomain_count,
        "is_punycode": is_punycode,
        "lookalike": lookalike or {"is_lookalike": False, "similarity": 0.0, "matched_brand": ""},
    }


class TestRiskyExtension(unittest.TestCase):

    def test_exe_in_path(self):
        result = evaluate_rules(
            "https://example.com/download/setup.exe",
            _make_domain_info(),
        )
        self.assertIn("risky_extension", result["rule_hits"])

    def test_ps1_script(self):
        result = evaluate_rules(
            "https://example.com/scripts/install.ps1",
            _make_domain_info(),
        )
        self.assertIn("risky_extension", result["rule_hits"])

    def test_apk_file(self):
        result = evaluate_rules(
            "https://cdn.example.com/app.apk",
            _make_domain_info(),
        )
        self.assertIn("risky_extension", result["rule_hits"])

    def test_pdf_no_risky_extension(self):
        result = evaluate_rules(
            "https://example.com/report.pdf",
            _make_domain_info(),
        )
        self.assertNotIn("risky_extension", result["rule_hits"])


class TestDoubleExtension(unittest.TestCase):

    def test_pdf_exe(self):
        result = evaluate_rules(
            "https://evil.com/invoice.pdf.exe",
            _make_domain_info("evil.com", "com", "evil"),
        )
        self.assertIn("double_extension", result["rule_hits"])

    def test_zip_js(self):
        result = evaluate_rules(
            "https://evil.com/setup.zip.js",
            _make_domain_info("evil.com", "com", "evil"),
        )
        self.assertIn("double_extension", result["rule_hits"])

    def test_single_extension_no_hit(self):
        result = evaluate_rules(
            "https://example.com/setup.msi",
            _make_domain_info(),
        )
        self.assertNotIn("double_extension", result["rule_hits"])


class TestMalwareLureKeyword(unittest.TestCase):

    def test_crack_in_path(self):
        result = evaluate_rules(
            "https://evil.com/software/crack/setup.exe",
            _make_domain_info("evil.com", "com", "evil"),
        )
        self.assertIn("malware_lure_keyword", result["rule_hits"])

    def test_keygen(self):
        result = evaluate_rules(
            "https://evil.com/keygen-photoshop.zip",
            _make_domain_info("evil.com", "com", "evil"),
        )
        self.assertIn("malware_lure_keyword", result["rule_hits"])

    def test_ransomware_in_query(self):
        result = evaluate_rules(
            "https://evil.com/files?name=ransomware-removal",
            _make_domain_info("evil.com", "com", "evil"),
        )
        self.assertIn("malware_lure_keyword", result["rule_hits"])

    def test_benign_path_no_hit(self):
        result = evaluate_rules(
            "https://example.com/products/antivirus",
            _make_domain_info(),
        )
        # "antivirus" alone is not in MALWARE_KEYWORDS (fake-antivirus is)
        self.assertNotIn("malware_lure_keyword", result["rule_hits"])


class TestAllowlist(unittest.TestCase):

    def test_allowlisted_domain_zero_score(self):
        # github.com is in the default allowlist
        result = evaluate_rules(
            "https://github.com/user/repo",
            _make_domain_info("github.com", "com", "github"),
        )
        self.assertTrue(result["allowlisted"], result)
        self.assertEqual(result["rule_points"], 0, result)
        self.assertIn("allowlisted", result["rule_hits"])

    def test_allowlisted_does_not_flag_exe(self):
        # Even if the path has .exe, an allowlisted domain returns zero score
        result = evaluate_rules(
            "https://github.com/releases/setup.exe",
            _make_domain_info("github.com", "com", "github"),
        )
        self.assertTrue(result["allowlisted"])
        self.assertEqual(result["rule_points"], 0)


class TestDenylist(unittest.TestCase):
    """
    We inject a temporary denylist to test without modifying the real file.
    """

    def _write_denylist(self, domains: list, tmp_dir: Path) -> None:
        (tmp_dir / "denylist.json").write_text(
            json.dumps(domains), encoding="utf-8"
        )

    def test_denylisted_domain_score_100(self):
        import detection.rule_engine as re_mod
        import detection.rule_engine

        original_path = detection.rule_engine._DENYLIST_PATH
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            self._write_denylist(["evil-phish.tk"], tmp)
            detection.rule_engine._DENYLIST_PATH = tmp / "denylist.json"
            # Reset cache
            detection.rule_engine._denylist_cache = (0.0, set())
            try:
                result = evaluate_rules(
                    "https://evil-phish.tk/login",
                    _make_domain_info("evil-phish.tk", "tk", "evil-phish"),
                )
                self.assertTrue(result["denylisted"])
                self.assertEqual(result["rule_points"], 100)
            finally:
                detection.rule_engine._DENYLIST_PATH = original_path
                detection.rule_engine._denylist_cache = (0.0, set())


class TestOpenRedirectParam(unittest.TestCase):

    def test_redirect_param_with_absolute_url(self):
        result = evaluate_rules(
            "https://legit.com/sso?redirect=https://evil.com/harvest",
            _make_domain_info("legit.com", "com", "legit"),
        )
        self.assertIn("open_redirect_param", result["rule_hits"])

    def test_next_param_with_absolute_url(self):
        result = evaluate_rules(
            "https://legit.com/login?next=http://evil.com/steal",
            _make_domain_info("legit.com", "com", "legit"),
        )
        self.assertIn("open_redirect_param", result["rule_hits"])

    def test_relative_next_no_hit(self):
        result = evaluate_rules(
            "https://legit.com/login?next=/dashboard",
            _make_domain_info("legit.com", "com", "legit"),
        )
        self.assertNotIn("open_redirect_param", result["rule_hits"])


class TestHighEntropyToken(unittest.TestCase):

    def test_high_entropy_path_segment(self):
        # 32-char hex-like token with high entropy
        result = evaluate_rules(
            "https://evil.com/d/aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV",
            _make_domain_info("evil.com", "com", "evil"),
        )
        self.assertIn("high_entropy_token", result["rule_hits"])

    def test_short_token_no_hit(self):
        result = evaluate_rules(
            "https://example.com/products/abc123",
            _make_domain_info(),
        )
        self.assertNotIn("high_entropy_token", result["rule_hits"])


class TestUnusualTld(unittest.TestCase):

    def test_tk_tld(self):
        result = evaluate_rules(
            "https://something.tk/page",
            _make_domain_info("something.tk", "tk", "something"),
        )
        self.assertIn("unusual_tld", result["rule_hits"])

    def test_xyz_tld(self):
        result = evaluate_rules(
            "https://something.xyz/page",
            _make_domain_info("something.xyz", "xyz", "something"),
        )
        self.assertIn("unusual_tld", result["rule_hits"])

    def test_com_no_unusual_tld(self):
        result = evaluate_rules(
            "https://example.com/page",
            _make_domain_info(),
        )
        self.assertNotIn("unusual_tld", result["rule_hits"])


class TestCredentialHarvestPath(unittest.TestCase):

    def test_wp_login(self):
        result = evaluate_rules(
            "https://evil.com/wp-login.php",
            _make_domain_info("evil.com", "com", "evil"),
        )
        self.assertIn("credential_harvest_path", result["rule_hits"])

    def test_reset_password(self):
        result = evaluate_rules(
            "https://evil.com/reset-password?token=abc",
            _make_domain_info("evil.com", "com", "evil"),
        )
        self.assertIn("credential_harvest_path", result["rule_hits"])

    def test_about_page_no_hit(self):
        result = evaluate_rules(
            "https://example.com/about-us",
            _make_domain_info(),
        )
        self.assertNotIn("credential_harvest_path", result["rule_hits"])


class TestRuleWeightsPresent(unittest.TestCase):

    def test_all_new_rules_have_weights(self):
        new_rules = [
            "risky_extension", "double_extension", "malware_lure_keyword",
            "credential_harvest_path", "open_redirect_param", "high_entropy_token",
            "unusual_tld", "mixed_script_domain",
        ]
        for rule in new_rules:
            self.assertIn(rule, RULE_WEIGHTS, f"Missing weight for rule: {rule}")
            self.assertGreater(RULE_WEIGHTS[rule], 0)


if __name__ == "__main__":
    unittest.main()
