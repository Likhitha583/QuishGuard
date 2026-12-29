
import unittest
from database.history import init_db, save_scan, get_recent_scans


class TestDatabase(unittest.TestCase):

    def test_database_save_and_read(self):
        init_db()

        save_scan(
            "https://example.com",
            "https://example.com",
            "completed",
            10,
            "Safe"
        )

        scans = get_recent_scans()

        self.assertGreater(len(scans), 0)
        self.assertEqual(scans[0]["url"], "https://example.com")
        self.assertEqual(scans[0]["verdict"], "Safe")


if __name__ == "__main__":
    unittest.main()
