"""Unit tests for subdomain permutation generator."""

import unittest
from reconflow.permutation import generate_permutations


class TestPermutationGenerator(unittest.TestCase):
    def test_basic_permutations(self):
        subs = ["api.example.com", "admin.example.com"]
        perms = generate_permutations(subs, "example.com", max_permutations=50)
        self.assertGreater(len(perms), 0)
        for p in perms:
            self.assertTrue(p.endswith(".example.com"))
            self.assertNotEqual(p, "example.com")
            # Must not contain original subs
            self.assertNotIn(p, subs)

        # Check for expected mutations
        has_dev_api = any("dev" in p and "api" in p for p in perms)
        self.assertTrue(has_dev_api)

    def test_empty_subdomains_fallback(self):
        perms = generate_permutations([], "example.com", max_permutations=20)
        self.assertGreater(len(perms), 0)
        for p in perms:
            self.assertTrue(p.endswith(".example.com"))

    def test_max_permutations_cap(self):
        subs = ["app.example.com", "service.example.com"]
        perms = generate_permutations(subs, "example.com", max_permutations=10)
        self.assertEqual(len(perms), 10)


if __name__ == "__main__":
    unittest.main()
