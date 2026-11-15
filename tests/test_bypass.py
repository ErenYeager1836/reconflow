"""Unit tests for 403 Forbidden bypass scanner."""

import unittest
from reconflow.bypass import check_forbidden_hosts, check_url_bypass


class TestBypassScanner(unittest.TestCase):
    def test_header_bypass_detection(self):
        def mock_probe(url, headers=None, timeout=5):
            # Simulate a server that allows X-Forwarded-For: 127.0.0.1
            if headers and headers.get("X-Forwarded-For") == "127.0.0.1":
                return 200, 1500, "<h1>Admin Dashboard</h1>"
            return 403, 200, "Forbidden"

        results = check_url_bypass(
            "https://example.com/admin",
            original_status=403,
            delay=0,
            request_fn=mock_probe,
        )
        self.assertGreater(len(results), 0)
        found_xff = any(
            r["type"] == "header" and "X-Forwarded-For: 127.0.0.1" in r["technique"]
            for r in results
        )
        self.assertTrue(found_xff)
        self.assertEqual(results[0]["bypass_status"], 200)

    def test_path_mutation_bypass(self):
        def mock_probe(url, headers=None, timeout=5):
            if url.endswith("/admin/."):
                return 200, 1200, "<h1>Admin Access Granted</h1>"
            return 403, 100, "Access Denied"

        results = check_url_bypass(
            "https://example.com/admin",
            original_status=403,
            delay=0,
            request_fn=mock_probe,
        )
        self.assertGreater(len(results), 0)
        found_path = any(r["type"] == "path_mutation" for r in results)
        self.assertTrue(found_path)

    def test_check_forbidden_hosts_filter(self):
        hosts_data = [
            {"url": "https://example.com/login", "status_code": 200},
            {"url": "https://example.com/secret", "status_code": 403},
        ]

        def mock_probe(url, headers=None, timeout=5):
            if headers and headers.get("X-Custom-IP-Authorization") == "127.0.0.1":
                return 200, 500, "Secret Page"
            return 403, 100, "Forbidden"

        findings = check_forbidden_hosts(hosts_data, delay=0, request_fn=mock_probe)
        self.assertGreater(len(findings), 0)
        self.assertEqual(findings[0]["url"], "https://example.com/secret")


if __name__ == "__main__":
    unittest.main()
