"""Unit tests for URL decluttering and parameter extraction."""

import unittest
from reconflow.mining import declutter_urls, extract_parameters_from_urls


class TestUrlDecluttering(unittest.TestCase):
    def test_strip_static_noise(self):
        urls = [
            "https://example.com/logo.png",
            "https://example.com/banner.JPG",
            "https://example.com/style.css",
            "https://example.com/font.woff2",
            "https://example.com/video.mp4",
            "https://example.com/document.pdf",
            "https://example.com/api/users",
            "https://example.com/app.js",
            "https://example.com/index.php",
        ]
        res = declutter_urls(urls)
        self.assertIn("https://example.com/api/users", res)
        self.assertIn("https://example.com/app.js", res)
        self.assertIn("https://example.com/index.php", res)
        self.assertNotIn("https://example.com/logo.png", res)
        self.assertNotIn("https://example.com/style.css", res)
        self.assertNotIn("https://example.com/font.woff2", res)
        self.assertNotIn("https://example.com/document.pdf", res)

    def test_strip_default_ports_and_fragments(self):
        urls = [
            "http://example.com:80/path#section",
            "https://example.com:443/path#frag",
        ]
        res = declutter_urls(urls)
        self.assertEqual(res, ["http://example.com/path", "https://example.com/path"])

    def test_collapse_redundant_parameter_variants(self):
        # 10 paginated variants
        urls = [f"https://example.com/items?page={i}&sort=asc" for i in range(1, 11)]
        res = declutter_urls(urls, max_param_variants=2)
        # Should retain at most 2 variants
        self.assertLessEqual(len(res), 2)
        self.assertGreaterEqual(len(res), 1)

    def test_extract_parameters(self):
        urls = [
            "https://example.com/search?q=test&lang=en",
            "https://example.com/search?q=hello&debug=true",
            "https://example.com/profile?id=123",
        ]
        params = extract_parameters_from_urls(urls)
        self.assertIn("https://example.com/search", params)
        self.assertIn("q", params["https://example.com/search"])
        self.assertIn("lang", params["https://example.com/search"])
        self.assertIn("debug", params["https://example.com/search"])
        self.assertEqual(params["https://example.com/profile"], ["id"])


if __name__ == "__main__":
    unittest.main()
