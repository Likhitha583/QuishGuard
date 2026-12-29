
import unittest
from unittest.mock import patch
from genai.explanation import generate_explanation


class TestGenAI(unittest.TestCase):

    def test_fallback_when_api_fails(self):
        score_result = {
            "verdict": "Dangerous",
            "risk_score": 85,
            "rule_hits": ["Suspicious URL pattern"],
            "intel_summary": {"malicious_hit": True}
        }

        with patch(
            "genai.explanation.client.models.generate_content",
            side_effect=Exception("API failure")
        ):
            result = generate_explanation(score_result)

        self.assertIn("explanation", result)
        self.assertIn("recommendations", result)
        self.assertGreater(len(result["recommendations"]), 0)


if __name__ == "__main__":
    unittest.main()
