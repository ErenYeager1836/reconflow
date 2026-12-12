"""Unit tests for the DNS permutation/alteration stage plugin (--stages permutations).

Covers:
  - New alteration patterns (numeric suffixes, typo/character substitution,
    hyphenation/concatenation variants) on top of the existing environment
    keyword mutations.
  - Strict scope enforcement: every generated candidate must be filtered
    through reconflow.scope BEFORE it is handed off for DNS resolution or
    HTTP probing (issue #22 acceptance criteria).
  - `--stages permutations` / `--stages permute` resolve to the same stage.
  - End-to-end wiring: `reconflow scan ... --stages permutations,dns,http`
    actually generates, scope-filters, and queues permutation candidates for
    the existing live-host-probing pipeline (not just the dry-run planner).
"""

import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from reconflow.cli import build_parser
from reconflow.permutation import (
    _char_substitution_variants,
    _numeric_suffix_variants,
    generate_permutations,
)
from reconflow.pipeline import filter_in_scope_targets, normalize_stage_name, resolve_stages
from reconflow.scope import load_scope


class TestPermutationAlterationPatterns(unittest.TestCase):
    """New alteration strategies required by issue #22 beyond basic word mutation."""

    def test_numeric_suffix_variants(self):
        variants = _numeric_suffix_variants("api")
        self.assertIn("api1", variants)
        self.assertIn("api-01", variants)
        self.assertIn("api2024", variants)

    def test_char_substitution_variants(self):
        variants = _char_substitution_variants("login")
        # 'o' -> '0' and 'i' -> '1' are both plausible single-char typos.
        self.assertIn("l0gin", variants)
        self.assertIn("log1n", variants)
        # Original label itself must never be returned as a "variant".
        self.assertNotIn("login", variants)

    def test_generated_set_includes_numeric_and_typo_candidates(self):
        subs = ["login.example.com"]
        perms = generate_permutations(subs, "example.com", max_permutations=2000)
        self.assertIn("login1.example.com", perms)
        self.assertIn("l0gin.example.com", perms)

    def test_generated_set_includes_hyphenation_and_concatenation_variants(self):
        subs = ["api.example.com"]
        perms = generate_permutations(subs, "example.com", max_permutations=2000)
        self.assertIn("dev-api.example.com", perms)
        self.assertIn("dev.api.example.com", perms)
        self.assertIn("devapi.example.com", perms)

    def test_all_candidates_remain_strictly_subdomains_of_target(self):
        subs = ["api.example.com", "admin.example.com"]
        perms = generate_permutations(subs, "example.com", max_permutations=500)
        for p in perms:
            self.assertTrue(p.endswith(".example.com"))
            self.assertNotEqual(p, "example.com")


class TestPermutationScopeEnforcement(unittest.TestCase):
    """Strict scope filtering of generated permutation candidates (core of #22)."""

    def test_in_scope_permutation_candidates_pass(self):
        """Generated candidates under an in-scope wildcard must survive the gate."""
        with tempfile.NamedTemporaryFile("w+", delete=False, encoding="utf-8") as f:
            f.write("*.example.com\n")
            f.flush()
            scope_data = load_scope(f.name)

        perms = generate_permutations(["api.example.com"], "example.com", max_permutations=500)
        kept = filter_in_scope_targets(perms, scope_data)

        self.assertTrue(kept)
        self.assertIn("dev-api.example.com", kept)
        for host in kept:
            self.assertTrue(host.endswith(".example.com"))

    def test_clearly_out_of_scope_candidates_rejected(self):
        """A domain entirely outside scope must never survive filtering."""
        with tempfile.NamedTemporaryFile("w+", delete=False, encoding="utf-8") as f:
            f.write("*.example.com\n")
            f.flush()
            scope_data = load_scope(f.name)

        candidates = [
            "dev-api.example.com",       # in scope
            "dev-api.evil.com",          # unrelated domain, clearly out of scope
            "staging.notexample.com",    # lookalike domain, not a subdomain
        ]
        kept = filter_in_scope_targets(candidates, scope_data)

        self.assertIn("dev-api.example.com", kept)
        self.assertNotIn("dev-api.evil.com", kept)
        self.assertNotIn("staging.notexample.com", kept)

    def test_out_of_scope_wildcard_branch_excludes_nested_permutations(self):
        """Permutations nested under an explicitly excluded branch must be dropped,
        while sibling-level permutations of the same label remain in scope."""
        with tempfile.NamedTemporaryFile("w+", delete=False, encoding="utf-8") as f:
            f.write("*.example.com\nexample.com\n!*.admin.example.com\n")
            f.flush()
            scope_data = load_scope(f.name)

        perms = generate_permutations(["admin.example.com"], "example.com", max_permutations=2000)
        kept = filter_in_scope_targets(perms, scope_data)

        # Nested under the excluded admin.example.com branch -> must be dropped.
        self.assertNotIn("dev.admin.example.com", kept)
        self.assertNotIn("staging.admin.example.com", kept)
        # Sibling, single-level permutation of the same label -> still in scope.
        self.assertIn("dev-admin.example.com", kept)

    def test_lookalike_domain_permutation_rejected(self):
        """A permutation that looks related by substring but isn't a real
        subdomain of the target must be rejected (lookalike domain safety)."""
        with tempfile.NamedTemporaryFile("w+", delete=False, encoding="utf-8") as f:
            f.write("*.example.com\nexample.com\n")
            f.flush()
            scope_data = load_scope(f.name)

        candidates = [
            "dev-api.example.com",
            "dev-api.example.com.evil.org",
            "dev-api.notexample.com",
        ]
        kept = filter_in_scope_targets(candidates, scope_data)

        self.assertEqual(kept, ["dev-api.example.com"])

    def test_no_scope_file_defaults_to_domain_and_subdomains_only(self):
        """Without an explicit --scope file, the default scope (domain + *.domain)
        must still gate permutation candidates (fail-safe, not fail-open)."""
        from reconflow.scope import make_default_scope

        scope_data = make_default_scope("example.com")
        candidates = ["dev-api.example.com", "dev-api.otherdomain.com"]
        kept = filter_in_scope_targets(candidates, scope_data)

        self.assertEqual(kept, ["dev-api.example.com"])


class TestPermutationStageResolution(unittest.TestCase):
    """--stages permutations / permute / alterx must all resolve to the same stage."""

    def test_stage_name_aliases(self):
        self.assertEqual(normalize_stage_name("permutations"), "permute")
        self.assertEqual(normalize_stage_name("permutation"), "permute")
        self.assertEqual(normalize_stage_name("permute"), "permute")
        self.assertEqual(normalize_stage_name("alterx"), "permute")

    def test_resolve_stages_preserves_canonical_order(self):
        active = resolve_stages("http,permutations,subdomains,dns")
        self.assertEqual(active, ["subdomains", "permute", "dns", "http"])


class TestPermutationScanIntegration(unittest.TestCase):
    """End-to-end: `scan --stages permutations,dns,http` must actually run the
    stage (not just display it in --dry-run) and feed scope-filtered candidates
    into the existing DNS/HTTP probing pipeline."""

    @patch("reconflow.scan.check_tools")
    @patch("reconflow.scan.probe_hosts")
    @patch("reconflow.scan.detect_wildcard")
    @patch("reconflow.scan.find_subdomains")
    def test_permute_stage_feeds_scope_filtered_candidates_into_probing(
        self, mock_find_subdomains, mock_detect_wildcard, mock_probe_hosts, mock_check_tools
    ):
        from reconflow.scan import run as run_scan

        mock_find_subdomains.return_value = ["admin.example.com"]
        mock_detect_wildcard.return_value = set()
        mock_probe_hosts.return_value = ([], [])

        with tempfile.NamedTemporaryFile("w+", delete=False, encoding="utf-8") as sf:
            sf.write("*.example.com\nexample.com\n!*.admin.example.com\n")
            sf.flush()
            scope_file = sf.name

        with tempfile.TemporaryDirectory() as tmpdir:
            parser = build_parser()
            args = parser.parse_args([
                "scan",
                "example.com",
                "-o", tmpdir,
                "--scope", scope_file,
                "--stages", "subdomains,permutations,dns,http",
            ])
            with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
                result = run_scan(args)
                stdout_text = mock_stdout.getvalue()

            self.assertIn("Running stage: permute", stdout_text)

            # Scope-filtered permutation candidates must have been merged into
            # subdomains.txt (and therefore available to the dns/http stages).
            subs_txt = Path(tmpdir) / "example.com" / "subdomains.txt"
            content = subs_txt.read_text(encoding="utf-8").strip().splitlines()

            self.assertIn("admin.example.com", content)
            self.assertIn("dev-admin.example.com", content)
            # Nested under the excluded *.admin.example.com branch: must never
            # have reached subdomains.txt (and therefore never DNS/HTTP probed).
            self.assertNotIn("dev.admin.example.com", content)
            self.assertNotIn("staging.admin.example.com", content)

            # probe_hosts (the HTTP stage) must only ever see the subdomains
            # file that already had scope filtering applied.
            self.assertTrue(mock_probe_hosts.called)
            probed_file = mock_probe_hosts.call_args[0][0]
            self.assertEqual(Path(probed_file), subs_txt)
            self.assertEqual(result["domain"], "example.com")

    @patch("reconflow.scan.check_tools")
    @patch("reconflow.scan.probe_hosts")
    @patch("reconflow.scan.detect_wildcard")
    @patch("reconflow.scan.find_subdomains")
    def test_permute_stage_skipped_when_not_requested(
        self, mock_find_subdomains, mock_detect_wildcard, mock_probe_hosts, mock_check_tools
    ):
        """Default stage set (no --stages) must NOT run permute, preserving
        existing default scan behavior."""
        from reconflow.scan import run as run_scan

        mock_find_subdomains.return_value = ["api.example.com"]
        mock_detect_wildcard.return_value = set()
        mock_probe_hosts.return_value = ([], [])

        with tempfile.TemporaryDirectory() as tmpdir:
            parser = build_parser()
            args = parser.parse_args(["scan", "example.com", "-o", tmpdir])
            with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
                run_scan(args)
                stdout_text = mock_stdout.getvalue()

            self.assertNotIn("Running stage: permute", stdout_text)


if __name__ == "__main__":
    unittest.main()
