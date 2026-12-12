"""Regression tests for bugs found by adversarial testing.

Each test here failed before its fix. The docstring of each test names the
bug it pins down.
"""

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from reconflow import db
from reconflow.diff import compare
from reconflow.mining import mine_js_content
from reconflow.scope import can_scan_domain, is_in_scope, load_scope


def _scope(text):
    tmp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
    tmp.write(text)
    tmp.close()
    try:
        return load_scope(tmp.name)
    finally:
        Path(tmp.name).unlink()


class TestScopeExclusionsFailClosed(unittest.TestCase):
    """Out-of-scope lines written the way programs publish them must still exclude."""

    def test_inline_comment_on_exclusion(self):
        s = _scope("*.example.com\n!admin.example.com  # production admin, do not test\n")
        self.assertFalse(is_in_scope("admin.example.com", s))
        self.assertTrue(is_in_scope("www.example.com", s))

    def test_inline_comment_on_cidr_exclusion(self):
        s = _scope("10.0.0.0/8\n!10.1.0.0/16 # VPN range\n")
        self.assertFalse(is_in_scope("10.1.2.3", s))
        self.assertTrue(is_in_scope("10.2.0.1", s))

    def test_wildcard_exclusion_written_as_url(self):
        for line in (
            "!https://*.staging.example.com",
            "!https://*.staging.example.com/",
            "!*.staging.example.com/",
            "!*.staging.example.com:443",
        ):
            with self.subTest(line=line):
                s = _scope(f"*.example.com\n{line}\n")
                self.assertFalse(is_in_scope("api.staging.example.com", s))
                self.assertTrue(is_in_scope("api.example.com", s))

    def test_wildcard_inclusion_written_as_url(self):
        s = _scope("https://*.example.com\n")
        self.assertTrue(is_in_scope("api.example.com", s))
        self.assertFalse(is_in_scope("example.org", s))

    def test_backslash_userinfo_confusion_is_rejected(self):
        """WHATWG URL parsers treat '\\' as '/', so the real host here is evil.test."""
        s = _scope("*.example.com\n")
        self.assertFalse(is_in_scope("http://evil.test\\@api.example.com/", s))
        self.assertFalse(is_in_scope("evil.test\\@api.example.com", s))

    def test_bare_tld_is_not_a_scannable_parent(self):
        s = _scope("api.example.com\n")
        allowed, _ = can_scan_domain("com", s)
        self.assertFalse(allowed)
        allowed, _ = can_scan_domain("example.com", s)
        self.assertTrue(allowed)


class TestDistinctFindingsKept(unittest.TestCase):
    """Findings that share template, host and matcher but differ in location are distinct."""

    def _two_buckets(self):
        base = {
            "template_id": "public-cloud-bucket",
            "name": "Public AWS S3 Bucket",
            "severity": "high",
            "host": "example.com",
            "matcher_name": "list",
        }
        return [
            dict(base, matched_at="https://backups.s3.amazonaws.com"),
            dict(base, matched_at="https://logs.s3.amazonaws.com"),
        ]

    def test_db_stores_both(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.db"
            db.save_findings(path, "example.com", "run1", self._two_buckets())
            self.assertEqual(len(db.get_findings(path, "example.com", "run1")), 2)

    def test_db_migrates_old_unique_constraint(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.db"
            conn = sqlite3.connect(str(path))
            conn.executescript("""
                CREATE TABLE findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL, template_id TEXT NOT NULL, name TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'info', host TEXT NOT NULL,
                    matched_at TEXT NOT NULL, matcher_name TEXT DEFAULT '',
                    description TEXT DEFAULT '', run_id TEXT NOT NULL,
                    discovered_at TEXT NOT NULL,
                    UNIQUE(domain, template_id, host, matcher_name, run_id)
                );
                INSERT INTO findings (domain, template_id, name, host, matched_at,
                    run_id, discovered_at)
                VALUES ('example.com', 't', 'n', 'example.com', 'https://a', 'old', 'x');
            """)
            conn.close()
            db.save_findings(path, "example.com", "run1", self._two_buckets())
            self.assertEqual(len(db.get_findings(path, "example.com", "run1")), 2)
            self.assertEqual(len(db.get_findings(path, "example.com", "old")), 1)

    def test_diff_reports_new_bucket(self):
        old_b, new_b = self._two_buckets()
        res = compare({"findings": [old_b]}, {"findings": [old_b, new_b]})
        self.assertEqual([f["matched_at"] for f in res["new_findings"]], [new_b["matched_at"]])


class TestDistinctSecretsKept(unittest.TestCase):
    def test_two_aws_keys_in_one_file(self):
        js = 'a="AKIAAAAAAAAAAAAAAAAA"; b="AKIABBBBBBBBBBBBBBBB"; c="AKIAAAAAAAAAAAAAAAAA";'
        secrets = mine_js_content(js, "https://app.example.com/main.js")["secrets"]
        self.assertEqual(len(secrets), 2)
        for s in secrets:
            self.assertNotIn("AAAAAAAAAAAAAAAA", s["masked"])
            self.assertNotIn("BBBBBBBBBBBBBBBB", s["masked"])
        self.assertNotEqual(secrets[0]["fingerprint"], secrets[1]["fingerprint"])


class TestNucleiKeepsEarlierFindings(unittest.TestCase):
    """The vulns stage used to replace bypass/cloud findings instead of adding to them."""

    @patch("reconflow.scan.check_tools")
    @patch("reconflow.scan.find_subdomains", return_value=["target.test"])
    @patch("reconflow.scan.detect_wildcard", return_value=set())
    @patch("reconflow.scan.filter_wildcard", side_effect=lambda subs, *a, **k: subs)
    @patch(
        "reconflow.scan.probe_hosts",
        return_value=(
            ["https://target.test [403]"],
            [{"url": "https://target.test", "status_code": 403}],
        ),
    )
    def test_bypass_finding_survives_vulns_stage(self, *_mocks):
        bypass = [{
            "type": "header",
            "technique": "X-Original-URL",
            "url": "https://target.test/admin",
            "original_status": 403,
            "bypass_status": 200,
        }]
        nuclei_finding = {
            "template_id": "tech-detect",
            "name": "Tech",
            "severity": "info",
            "host": "target.test",
            "matched_at": "https://target.test",
        }
        nuclei = MagicMock()
        nuclei.is_installed.return_value = True
        nuclei.run_command_safe.return_value = (0, "", "")
        nuclei.parse_output.return_value = [nuclei_finding]
        with tempfile.TemporaryDirectory() as tmp, \
                patch("reconflow.bypass.check_forbidden_hosts", return_value=bypass), \
                patch("reconflow.plugins.NucleiPlugin", return_value=nuclei):
            args = MagicMock(
                domain="target.test", output=tmp, threads=5, timeout=2,
                keep_wildcard=False, json_report=False, csv=False, screenshots=False,
                scope=None, stages="subdomains,dns,http,bypass,vulns", skip=None,
                rate=None, dry_run=False, resume=False, intrusive=False, all_vulns=False,
                silent=True, axfr=False, dns_sec=False, full_audit=False, permute=False,
                params=False, cache_audit=False, jwt=False, cve_correlate=False,
                github_leaks=False, audits=False, cloud=False, bypass_403=False,
            )
            from reconflow.scan import run as run_scan
            res = run_scan(args)
        ids = {f["template_id"] for f in res["findings"]}
        self.assertIn("forbidden-bypass", ids)
        self.assertIn("tech-detect", ids)


class TestCollectedUrlsReachAnalyzers(unittest.TestCase):
    """--params and --jwt used to ignore crawled URLs (they expected dicts, got strings)
    and the crawler was fed live.txt display lines instead of bare URLs."""

    @patch("reconflow.scan.check_tools")
    @patch("reconflow.scan.find_subdomains", return_value=["target.test"])
    @patch("reconflow.scan.detect_wildcard", return_value=set())
    @patch("reconflow.scan.filter_wildcard", side_effect=lambda subs, *a, **k: subs)
    @patch(
        "reconflow.scan.probe_hosts",
        return_value=(
            ["https://target.test [200] [Home] [nginx]"],
            [{"url": "https://target.test", "status_code": 200}],
        ),
    )
    def test_params_sees_crawled_urls(self, *_mocks):
        crawled = "https://target.test/login?redirect=/home"
        katana = MagicMock()
        katana.name = "katana"
        katana.is_installed.return_value = True
        katana.run_command_safe.return_value = (0, "", "")
        katana.parse_output.return_value = [{"url": crawled}]
        missing = MagicMock()
        missing.is_installed.return_value = False
        with tempfile.TemporaryDirectory() as tmp, \
                patch("reconflow.plugins.KatanaPlugin", return_value=katana), \
                patch("reconflow.plugins.GauPlugin", return_value=missing), \
                patch("reconflow.plugins.WaybackurlsPlugin", return_value=missing), \
                patch("reconflow.params_analyzer.analyze_parameters") as analyze:
            args = MagicMock(
                domain="target.test", output=tmp, threads=5, timeout=2,
                keep_wildcard=False, json_report=False, csv=False, screenshots=False,
                scope=None, stages="subdomains,dns,http,urls", skip=None,
                rate=None, dry_run=False, resume=False, intrusive=False, all_vulns=False,
                silent=True, axfr=False, dns_sec=False, full_audit=False, permute=False,
                params=True, cache_audit=False, jwt=False, cve_correlate=False,
                github_leaks=False, audits=False, cloud=False, bypass_403=False,
            )
            from reconflow.scan import run as run_scan
            run_scan(args)
            target_file = katana.build_command.call_args[0][0]
            self.assertEqual(
                Path(target_file).read_text(encoding="utf-8").split(),
                ["https://target.test"],
            )
        analyzed = analyze.call_args[0][1]
        self.assertTrue(any(u.startswith("https://target.test/login?redirect=") for u in analyzed))


class TestFindingDedupe(unittest.TestCase):
    def test_exact_repeats_dropped_distinct_kept(self):
        from reconflow.scan import _dedupe_findings

        a = {"template_id": "t", "host": "h", "matched_at": "https://h/a"}
        b = {"template_id": "t", "host": "h", "matched_at": "https://h/b"}
        self.assertEqual(_dedupe_findings([a, b, dict(a)]), [a, b])


if __name__ == "__main__":
    unittest.main()
