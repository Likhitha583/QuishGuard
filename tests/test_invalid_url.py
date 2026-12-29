
import unittest
from detection.risk_scoring import score_url


class TestInvalidURL(unittest.TestCase):

    def test_non_url_input(self):
        result = score_url("upi://pay?pa=merchant@bank")

        self.assertEqual(result["status"], "non_url")
        self.assertEqual(result["verdict"], "Suspicious")
        self.assertEqual(result["risk_score"], 45)
        self.assertEqual(result["rule_hits"], [])


if __name__ == "__main__":
    unittest.main()
