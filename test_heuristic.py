# SPDX-License-Identifier: Apache-2.0
import unittest

import heuristic as H


def adv(gid, cwes=(), repo="https://github.com/o/r"):
    return {"ghsa_id": gid, "cwes": list(cwes), "source_code_location": repo}


class HeuristicTests(unittest.TestCase):
    def test_base_only(self):
        self.assertAlmostEqual(H.score(adv("A", ["CWE-787"]), None, 1), 0.08)

    def test_all_factors(self):
        self.assertAlmostEqual(H.score(adv("A", ["CWE-22"]), 2, 3), 0.08 * 1.5 * 1.5 * 1.25)

    def test_narrow_threshold(self):
        self.assertAlmostEqual(H.score(adv("A"), 3, 0), 0.12)
        self.assertAlmostEqual(H.score(adv("A"), 4, 0), 0.08)

    def test_min_files_ignores_failed_and_empty(self):
        rows = [{"http": 200, "files": 9}, {"http": 404, "files": 1}, {"http": 200, "files": 0}, {"http": 200, "files": 2}]
        self.assertEqual(H.min_files(rows), 2)
        self.assertIsNone(H.min_files([]))

    def test_score_all_counts_repos(self):
        advs = [adv("A", ["CWE-79"]), adv("B"), adv("C"), adv("D", repo="https://github.com/x/y")]
        stats = [{"ghsa_id": "A", "http": 200, "files": 1}]
        got = {r["ghsa_id"]: r["h"] for r in H.score_all(advs, stats)}
        self.assertAlmostEqual(got["A"], 0.08 * 1.5 * 1.5 * 1.25)
        self.assertAlmostEqual(got["B"], 0.08 * 1.25)
        self.assertAlmostEqual(got["D"], 0.08)

    def test_cap(self):
        old = H.BASE
        try:
            H.BASE = 0.4
            self.assertEqual(H.score(adv("A", ["CWE-22"]), 1, 5), 0.5)
        finally:
            H.BASE = old


if __name__ == "__main__":
    unittest.main()
