"""Unit tests for cloud bucket discovery and auditing."""

import unittest
from reconflow.cloud import (
    extract_buckets_from_cnames,
    extract_buckets_from_urls,
    generate_bucket_permutations,
    scan_cloud_assets,
)


class TestCloudAssetRecon(unittest.TestCase):
    def test_extract_buckets_from_cnames(self):
        cnames = [
            "assets.example.com.s3.amazonaws.com",
            "cdn.example.com.storage.googleapis.com",
            "corpdata.blob.core.windows.net",
            "normal.cloudflare.net",
        ]
        buckets = extract_buckets_from_cnames(cnames)
        self.assertEqual(len(buckets), 3)
        self.assertEqual(buckets[0]["provider"], "AWS S3")
        self.assertEqual(buckets[0]["name"], "assets.example.com")
        self.assertEqual(buckets[1]["provider"], "Google Cloud Storage")
        self.assertEqual(buckets[2]["provider"], "Azure Blob")

    def test_extract_buckets_from_urls(self):
        urls = [
            "https://target-media.s3.amazonaws.com/avatar.png",
            "https://storage.googleapis.com/target-data/report.pdf",
            "https://example.com/api/v1/users",
        ]
        buckets = extract_buckets_from_urls(urls)
        self.assertEqual(len(buckets), 2)
        self.assertEqual(buckets[0]["name"], "target-media")
        self.assertEqual(buckets[1]["name"], "target-data")

    def test_generate_bucket_permutations(self):
        perms = generate_bucket_permutations("example.com")
        self.assertGreater(len(perms), 5)
        names = [p["name"] for p in perms]
        self.assertIn("example-assets", names)
        self.assertIn("example-backup", names)

    def test_scan_cloud_assets_mocked(self):
        def mock_probe(url, timeout=5):
            if "example-assets" in url:
                return 200, "public_listing"
            elif "example-backup" in url:
                return 403, "protected"
            return 404, "not_found"

        results = scan_cloud_assets(
            "example.com",
            check_permutations=True,
            delay=0,
            request_fn=mock_probe,
        )
        self.assertGreaterEqual(len(results), 2)
        names = [r["name"] for r in results]
        self.assertIn("example-assets", names)
        self.assertIn("example-backup", names)


if __name__ == "__main__":
    unittest.main()
