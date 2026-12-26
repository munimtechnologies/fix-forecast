# SPDX-License-Identifier: Apache-2.0
# fix-forecast frozen no-LLM baseline: MV2, Munim, Inc. -- made with AI agents.
"""Frozen heuristic baseline for "will this security fix need a second fix
within 12 months?". Frozen on 2026-12-26, before any outcome is observable.
Inputs are only the public cohort files (advisories.jsonl, diffstats.jsonl).

    h = 0.08                                  (published base rate, ~7-9%)
      * 1.5  if any CWE is in BYPASS_PRONE     (classes known for bypasses)
      * 1.5  if the smallest fetched fix diff changes <= 3 files (narrow fix)
      * 1.25 if the same source repo has >= 3 advisories in the cohort
    capped at 0.5.
An advisory with no fetched diff gets the narrow-fix factor 1.0.
"""
import argparse
import json
import sys
from collections import Counter

BASE = 0.08
CAP = 0.5
BYPASS_PRONE = {
    # path traversal / link following
    "CWE-22", "CWE-23", "CWE-59",
    # injection
    "CWE-77", "CWE-78", "CWE-88", "CWE-94", "CWE-95",
    # XSS
    "CWE-79", "CWE-80",
    # SSRF
    "CWE-918",
    # prototype pollution
    "CWE-1321",
    # authorization
    "CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863",
    # resource exhaustion / ReDoS
    "CWE-400", "CWE-407", "CWE-770", "CWE-1333",
}


def repo_key(adv):
    loc = (adv.get("source_code_location") or "").strip().rstrip("/").lower()
    return loc or None


def min_files(diffstats_rows):
    vals = [r["files"] for r in diffstats_rows if r.get("http") == 200 and r.get("files", 0) > 0]
    return min(vals) if vals else None


def score(adv, files_min, repo_count):
    h = BASE
    if set(adv.get("cwes") or []) & BYPASS_PRONE:
        h *= 1.5
    if files_min is not None and files_min <= 3:
        h *= 1.5
    if repo_count >= 3:
        h *= 1.25
    return round(min(h, CAP), 6)


def score_all(advisories, diffstats):
    by_id = {}
    for row in diffstats:
        by_id.setdefault(row["ghsa_id"], []).append(row)
    repos = Counter(k for k in (repo_key(a) for a in advisories) if k)
    out = []
    for a in advisories:
        k = repo_key(a)
        out.append({"ghsa_id": a["ghsa_id"],
                    "h": score(a, min_files(by_id.get(a["ghsa_id"], [])), repos[k] if k else 0)})
    return out


def read_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--advisories", required=True)
    ap.add_argument("--diffstats", required=True)
    a = ap.parse_args(argv)
    for row in score_all(read_jsonl(a.advisories), read_jsonl(a.diffstats)):
        print(json.dumps(row, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
