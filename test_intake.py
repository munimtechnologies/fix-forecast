# SPDX-License-Identifier: Apache-2.0
import unittest

import intake


class TestIntake(unittest.TestCase):
    def test_link_next(self):
        h = ('<https://api.github.com/advisories?after=abc&per_page=100>; rel="next", '
             '<https://api.github.com/advisories?before=xyz>; rel="prev"')
        self.assertEqual(intake.parse_link_next(h),
                         "https://api.github.com/advisories?after=abc&per_page=100")
        self.assertIsNone(intake.parse_link_next('<https://x>; rel="prev"'))
        self.assertIsNone(intake.parse_link_next(None))

    def test_fix_refs(self):
        refs = [
            "https://github.com/acme/lib/commit/ABCDEF1234567890abcdef1234567890abcdef12",
            "https://github.com/acme/lib/commit/abcdef1234567890abcdef1234567890abcdef12",
            "https://github.com/acme/lib/pull/42",
            "https://github.com/acme/lib/pull/42/files",
            "https://github.com/advisories/GHSA-2222-3333-4444",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-1",
            None,
        ]
        out = intake.extract_fix_refs(refs)
        self.assertEqual([o["kind"] for o in out], ["commit", "pull"])
        self.assertEqual(out[0]["diff_url"],
                         "https://github.com/acme/lib/commit/abcdef1234567890abcdef1234567890abcdef12.diff")
        self.assertEqual(out[1]["diff_url"], "https://github.com/acme/lib/pull/42.diff")

    def test_followup_positive(self):
        t = ("This vulnerability exists because of an incomplete fix for CVE-2026-1111. "
             "See also GHSA-2c3f-4g5h-6j7m.")
        m = intake.followup_markers(t, ["GHSA-q57w-g8rw-8595", "CVE-2026-9999"])
        self.assertTrue(m["is_followup"])
        self.assertIn("incomplete fix", m["followup_phrases"])
        self.assertEqual(m["other_ids"], ["CVE-2026-1111", "GHSA-2C3F-4G5H-6J7M"])

    def test_followup_bypass_phrases(self):
        for t in ["A bypass of the previous fix allows ...",
                  "This is a patch bypass of CVE-2026-40287.",
                  "The fix for CVE-2025-1 was incomplete and ..."]:
            self.assertTrue(intake.followup_markers(t, [])["is_followup"], t)

    def test_followup_negative(self):
        t = "An attacker can bypass authentication by sending a crafted header. Fixed in 1.2.3."
        m = intake.followup_markers(t, ["CVE-2026-2"])
        self.assertFalse(m["is_followup"])
        self.assertEqual(m["other_ids"], [])

    def test_own_id_excluded(self):
        m = intake.followup_markers("CVE-2026-2222 affects foo", ["CVE-2026-2222", None])
        self.assertEqual(m["other_ids"], [])

    def test_diffstat(self):
        d = ("diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,2 +1,3 @@\n"
             " keep\n-old\n+new\n+check()\n"
             "diff --git a/y.py b/y.py\n--- a/y.py\n+++ b/y.py\n@@ -1 +1 @@\n-a\n+b\n")
        self.assertEqual(intake.diffstat(d), {"files": 2, "added": 3, "removed": 2})

    def test_slim(self):
        adv = {"ghsa_id": "GHSA-2222-3333-4444", "cve_id": None, "severity": "high",
               "summary": "Path traversal", "description": "Incomplete fix for CVE-2026-5555.",
               "cwes": [{"cwe_id": "CWE-22", "name": "x"}],
               "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "foo"},
                                    "vulnerable_version_range": "< 2.0",
                                    "first_patched_version": "2.0"}],
               "references": ["https://github.com/a/b/commit/1234567"]}
        r = intake.slim(adv)
        self.assertEqual(r["cwes"], ["CWE-22"])
        self.assertEqual(r["packages"][0]["name"], "foo")
        self.assertEqual(len(r["fix_refs"]), 1)
        self.assertTrue(r["is_followup"])
        self.assertEqual(r["other_ids"], ["CVE-2026-5555"])


if __name__ == "__main__":
    unittest.main()
