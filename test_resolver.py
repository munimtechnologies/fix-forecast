# SPDX-License-Identifier: Apache-2.0
"""Offline tests for resolver.py (no network)."""
import json
import os
import tempfile
import unittest

import resolver as R

ITEM_GHSA = "GHSA-2g46-22mc-6gwp"
ITEM_U = ITEM_GHSA.upper()  # the resolver keeps ids upper-case
ITEM_CVE = "CVE-2026-85393"


def cohort_line(**kw):
    rec = {
        "ghsa_id": ITEM_GHSA, "cve_id": ITEM_CVE, "published_at": "2026-12-01T17:53:12Z",
        "cwes": ["CWE-347"], "source_code_location": "https://github.com/digitalbazaar/forge",
        "packages": [{"ecosystem": "npm", "name": "node-forge",
                      "vulnerable_version_range": "<= 1.4.0", "first_patched_version": "1.4.1"}],
    }
    rec.update(kw)
    return rec


def gh_adv(**kw):
    adv = {
        "ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": None, "identifiers": [],
        "summary": "node-forge: something", "description": "", "references": [],
        "published_at": "2027-02-01T00:00:00Z", "updated_at": "2027-02-01T00:00:00Z",
        "withdrawn_at": None, "source_code_location": "https://github.com/digitalbazaar/forge",
        "cwes": [{"cwe_id": "CWE-20"}], "html_url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
        "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "node-forge"},
                             "vulnerable_version_range": "<= 1.4.5", "first_patched_version": "1.4.6"}],
    }
    adv.update(kw)
    return adv


class Helpers(unittest.TestCase):
    def test_repo_key(self):
        self.assertEqual(R.repo_key("https://github.com/DigitalBazaar/forge.git"), "digitalbazaar/forge")
        self.assertEqual(R.repo_key("https://github.com/isaacs/node-tar/commit/abc"), "isaacs/node-tar")
        self.assertIsNone(R.repo_key("https://gitlab.com/a/b"))
        self.assertIsNone(R.repo_key("https://github.com/advisories/GHSA-aaaa-bbbb-cccc"))
        self.assertIsNone(R.repo_key(None))

    def test_parse_time_variants(self):
        a = R.parse_time("2026-12-01")
        b = R.parse_time("2026-12-01T00:00:00Z")
        c = R.parse_time("2026-12-01T00:00:00.123456789Z")
        self.assertEqual(a, b)
        self.assertEqual(c.year, 2026)
        self.assertIsNotNone(c.tzinfo)

    def test_ids_and_phrases(self):
        self.assertEqual(R.ids_in("see ghsa-2g46-22mc-6gwp and CVE-2026-85393"),
                         {ITEM_U, ITEM_CVE})
        self.assertIn("incomplete fix", R.phrases_in("This is an Incomplete fix for X"))
        self.assertIn("due to an incomplete", R.phrases_in("due to an incomplete patch"))
        self.assertIn("bypass of the previous fix", R.phrases_in("A bypass of the previous fix"))
        self.assertEqual(R.phrases_in("plain bug"), [])


class Records(unittest.TestCase):
    def test_from_github(self):
        rec = R.from_github(gh_adv(description=f"Bypass of the fix for {ITEM_CVE}.",
                                   references=[f"https://github.com/advisories/{ITEM_GHSA}"]))
        self.assertEqual(rec["mentioned_ids"], {ITEM_CVE, ITEM_U})
        self.assertEqual(rec["repo"], "digitalbazaar/forge")
        self.assertEqual(rec["cwes"], {"CWE-20"})
        self.assertTrue(rec["phrases"])

    def test_from_osv(self):
        v = {"id": "GHSA-zzzz-yyyy-xxxx", "aliases": ["CVE-2027-1"], "related": [ITEM_CVE],
             "summary": "s", "details": "d", "published": "2027-01-05T00:00:00Z",
             "modified": "2027-01-06T00:00:00.5Z",
             "affected": [{"package": {"ecosystem": "npm", "name": "node-forge"},
                           "ranges": [{"type": "GIT", "repo": "https://github.com/digitalbazaar/forge"}]}],
             "database_specific": {"cwe_ids": ["CWE-347"]}}
        rec = R.from_osv(v)
        self.assertEqual(rec["own_ids"], {"GHSA-ZZZZ-YYYY-XXXX", "CVE-2027-1"})
        self.assertEqual(rec["mentioned_ids"], {ITEM_CVE})
        self.assertEqual(rec["packages"][0]["ecosystem"], "npm")
        self.assertEqual(rec["repo"], "digitalbazaar/forge")
        self.assertEqual(R.canonical_id(rec), "GHSA-ZZZZ-YYYY-XXXX")


class Matching(unittest.TestCase):
    def items(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "a.jsonl")
            with open(p, "w", encoding="utf-8") as f:
                f.write(json.dumps(cohort_line()) + "\n")
                f.write(json.dumps(cohort_line(ghsa_id="GHSA-cf2h-pxjq-68xw", cve_id=None)) + "\n")
            return R.load_items(p, {ITEM_U})

    def test_load_items_only_sealed(self):
        its = self.items()
        self.assertEqual([i["ghsa_id"] for i in its], [ITEM_U])

    def test_id_reference(self):
        rec = R.from_github(gh_adv(description=f"Incomplete fix for {ITEM_CVE}."))
        rows = R.match(self.items(), [rec])
        self.assertEqual([r["rule"] for r in rows], ["id_reference"])
        self.assertTrue(rows[0]["same_target"])
        self.assertIn("incomplete fix", rows[0]["phrases"])

    def test_followup_same_target_without_id(self):
        rec = R.from_github(gh_adv(description="A bypass of the earlier patch."))
        rows = R.match(self.items(), [rec])
        self.assertEqual([r["rule"] for r in rows], ["followup_same_target"])

    def test_same_target_same_cwe(self):
        rec = R.from_github(gh_adv(cwes=[{"cwe_id": "CWE-347"}]))
        rows = R.match(self.items(), [rec])
        self.assertEqual([r["rule"] for r in rows], ["same_target_same_cwe"])
        self.assertEqual(rows[0]["cwe_overlap"], ["CWE-347"])

    def test_unrelated_package_ignored(self):
        rec = R.from_github(gh_adv(source_code_location="https://github.com/other/thing",
                                   vulnerabilities=[{"package": {"ecosystem": "npm", "name": "other"}}],
                                   cwes=[{"cwe_id": "CWE-347"}], description="incomplete fix"))
        self.assertEqual(R.match(self.items(), [rec]), [])

    def test_window_bounds(self):
        before = R.from_github(gh_adv(published_at="2026-11-30T00:00:00Z",
                                      description=f"incomplete fix for {ITEM_CVE}"))
        late = R.from_github(gh_adv(published_at="2027-12-02T00:00:00Z",
                                    description=f"incomplete fix for {ITEM_CVE}"))
        edge = R.from_github(gh_adv(ghsa_id="GHSA-cccc-dddd-ffff", published_at="2027-12-01T17:53:12Z",
                                    description=f"incomplete fix for {ITEM_CVE}"))
        rows = R.match(self.items(), [before, late, edge])
        self.assertEqual([r["candidate"] for r in rows], ["GHSA-CCCC-DDDD-FFFF"])

    def test_withdrawn_candidate_ignored(self):
        rec = R.from_github(gh_adv(withdrawn_at="2027-03-01T00:00:00Z",
                                   description=f"incomplete fix for {ITEM_CVE}"))
        self.assertEqual(R.match(self.items(), [rec]), [])

    def test_range_changed_on_item_itself(self):
        same = R.from_github(gh_adv(ghsa_id=ITEM_GHSA, cve_id=ITEM_CVE,
                                    vulnerabilities=[{"package": {"ecosystem": "npm", "name": "node-forge"},
                                                      "vulnerable_version_range": "<= 1.4.0",
                                                      "first_patched_version": "1.4.1"}]))
        self.assertEqual(R.match(self.items(), [same]), [])
        widened = R.from_github(gh_adv(ghsa_id=ITEM_GHSA, cve_id=ITEM_CVE, updated_at="2027-03-01T00:00:00Z"))
        rows = R.match(self.items(), [widened])
        self.assertEqual([r["rule"] for r in rows], ["range_changed"])
        self.assertIn("1.4.6", json.dumps(rows[0]["after"]))

    def test_item_withdrawn_reported(self):
        rec = R.from_github(gh_adv(ghsa_id=ITEM_GHSA, cve_id=ITEM_CVE, withdrawn_at="2027-01-01T00:00:00Z",
                                   vulnerabilities=[{"package": {"ecosystem": "npm", "name": "node-forge"},
                                                     "vulnerable_version_range": "<= 1.4.0",
                                                     "first_patched_version": "1.4.1"}]))
        self.assertEqual([r["rule"] for r in R.match(self.items(), [rec])], ["item_withdrawn"])

    def test_github_and_osv_copies_collapse(self):
        gh = R.from_github(gh_adv(description=f"incomplete fix for {ITEM_CVE}"))
        osv = R.from_osv({"id": "GHSA-aaaa-bbbb-cccc", "aliases": [], "details": f"incomplete fix for {ITEM_CVE}",
                          "published": "2027-02-01T00:00:00Z", "modified": "2027-02-01T00:00:00Z",
                          "affected": [{"package": {"ecosystem": "npm", "name": "node-forge"}}]})
        rows = R.match(self.items(), [gh, osv])
        self.assertEqual(len(rows), 1)

    def test_summary_counts(self):
        rec = R.from_github(gh_adv(description=f"Incomplete fix for {ITEM_CVE}."))
        its = self.items()
        rows = R.match(its, [rec])
        s = R.summarise(its, rows, 1, 0, "2026-12-01", "2027-01-01", [])
        self.assertEqual(s["candidates_by_rule"], {"id_reference": 1})
        self.assertEqual(s["items_with_explicit_followup"], [ITEM_U])


class EndToEndOffline(unittest.TestCase):
    def test_main_without_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            cohort = os.path.join(tmp, "advisories.jsonl")
            with open(cohort, "w", encoding="utf-8") as f:
                f.write(json.dumps(cohort_line()) + "\n")
            com = os.path.join(tmp, "c0-b1.jsonl")
            with open(com, "w", encoding="utf-8") as f:
                f.write(json.dumps({"batch": "c0-b1", "ghsa_id": ITEM_GHSA, "sha256": "0" * 64}) + "\n")
            out = os.path.join(tmp, "out")
            rc = R.main(["--cohort", cohort, "--commitments", com, "--since", "2026-12-01",
                         "--until", "2026-12-27", "--out-dir", out, "--no-github", "--no-osv"])
            self.assertEqual(rc, 0)
            s = json.load(open(os.path.join(out, "summary.json")))
            self.assertEqual(s["items_resolved"], 1)
            self.assertEqual(s["candidates"], 0)

    def test_real_commitment_file_if_present(self):
        here = os.path.dirname(os.path.abspath(__file__))
        p = os.path.join(here, "commitments", "c0-b1.jsonl")
        if not os.path.exists(p):
            self.skipTest("no commitments file in this checkout")
        ids = R.committed_ids([p])
        self.assertEqual(len(ids), 20)


if __name__ == "__main__":
    unittest.main()
