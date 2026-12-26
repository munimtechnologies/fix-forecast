# SPDX-License-Identifier: Apache-2.0
# fix-forecast intake (cohort 0): MV2, Munim, Inc. -- made with AI agents.
"""Collect GitHub-reviewed security advisories published in a window, the fix
commits / pull requests they reference, and the raw diffs, so that forecasts
of "will this fix need a second fix?" can be written BEFORE any follow-up is
known. Standard library only. No credentials are used or needed.

Outputs (in --out-dir):
  advisories.jsonl   one line per advisory (ids, ecosystem, packages, CWEs,
                     fix refs, follow-up markers)
  diffs/<GHSA>/<n>.diff   raw diffs of fix commits / PRs (capped)
  diffstats.jsonl    per diff: files changed, lines added/removed, truncated
  summary.json       counts used by the proposal's feasibility check
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

UA = "fix-forecast-intake/0.1 (+https://github.com/munimtechnologies)"
API = "https://api.github.com/advisories"
ECOSYSTEMS = ["pip", "npm", "go", "rust", "maven", "rubygems", "composer", "nuget"]

COMMIT_RE = re.compile(
    r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/commit/([0-9a-fA-F]{7,40})")
PULL_RE = re.compile(
    r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)")
ID_RE = re.compile(r"\b(CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b")
FOLLOWUP_RE = re.compile(
    r"(incomplete (?:security )?(?:fix|patch|mitigation|remediation)"
    r"|insufficient (?:fix|patch)"
    r"|patch bypass|fix bypass"
    r"|bypass(?:es|ed|ing)? (?:of |for )?(?:the )?(?:previous |prior |original |earlier )?(?:fix|patch|mitigation)"
    r"|(?:fix|patch) for (?:CVE|GHSA)-\S+ (?:was|is) incomplete"
    r"|due to an incomplete)",
    re.IGNORECASE)


def parse_link_next(link_header):
    """Return the rel="next" URL from a GitHub Link header, or None."""
    if not link_header:
        return None
    for part in link_header.split(","):
        m = re.match(r'\s*<([^>]+)>\s*;\s*rel="([^"]+)"', part)
        if m and m.group(2) == "next":
            return m.group(1)
    return None


def extract_fix_refs(references):
    """Deduplicated fix commits and pull requests from advisory references."""
    out, seen = [], set()
    for url in references or []:
        if not isinstance(url, str):
            continue
        m = COMMIT_RE.search(url)
        if m:
            owner, repo, sha = m.group(1), m.group(2), m.group(3).lower()
            repo = repo[:-4] if repo.endswith(".git") else repo
            key = ("commit", owner.lower(), repo.lower(), sha)
            if key not in seen:
                seen.add(key)
                out.append({"kind": "commit", "owner": owner, "repo": repo, "ref": sha,
                            "diff_url": f"https://github.com/{owner}/{repo}/commit/{sha}.diff"})
            continue
        m = PULL_RE.search(url)
        if m:
            owner, repo, num = m.group(1), m.group(2), m.group(3)
            key = ("pull", owner.lower(), repo.lower(), num)
            if key not in seen:
                seen.add(key)
                out.append({"kind": "pull", "owner": owner, "repo": repo, "ref": num,
                            "diff_url": f"https://github.com/{owner}/{repo}/pull/{num}.diff"})
    return out


def followup_markers(text, own_ids):
    """Phrases saying this advisory is a follow-up to an incomplete fix, and
    other advisory ids mentioned in the text."""
    text = text or ""
    phrases = sorted({m.group(0).lower() for m in FOLLOWUP_RE.finditer(text)})
    own = {i.upper() for i in own_ids if i}
    others = sorted({i.upper() for i in ID_RE.findall(text)} - own)
    return {"followup_phrases": phrases, "other_ids": others,
            "is_followup": bool(phrases)}


def diffstat(diff_text):
    files, added, removed = 0, 0, 0
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            files += 1
        elif line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
    return {"files": files, "added": added, "removed": removed}


def slim(adv):
    """Keep only the fields the forecasting protocol uses."""
    vulns = adv.get("vulnerabilities") or []
    pkgs = []
    for v in vulns:
        p = v.get("package") or {}
        pkgs.append({"ecosystem": p.get("ecosystem"), "name": p.get("name"),
                     "vulnerable_version_range": v.get("vulnerable_version_range"),
                     "first_patched_version": v.get("first_patched_version")})
    own_ids = [adv.get("ghsa_id"), adv.get("cve_id")]
    text = (adv.get("summary") or "") + "\n" + (adv.get("description") or "")
    rec = {
        "ghsa_id": adv.get("ghsa_id"),
        "cve_id": adv.get("cve_id"),
        "published_at": adv.get("published_at"),
        "severity": adv.get("severity"),
        "summary": adv.get("summary"),
        "source_code_location": adv.get("source_code_location"),
        "cwes": [c.get("cwe_id") for c in (adv.get("cwes") or []) if isinstance(c, dict)],
        "packages": pkgs,
        "fix_refs": extract_fix_refs(adv.get("references")),
        "description_chars": len(adv.get("description") or ""),
    }
    rec.update(followup_markers(text, own_ids))
    return rec


def http_get(url, accept, max_bytes=None, tries=4):
    """GET with retries. Returns (status, headers, body_bytes, truncated)."""
    last = None
    for attempt in range(tries):
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                if max_bytes:
                    body = r.read(max_bytes + 1)
                    trunc = len(body) > max_bytes
                    return r.status, dict(r.headers), body[:max_bytes], trunc
                return r.status, dict(r.headers), r.read(), False
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (403, 429):
                reset = e.headers.get("X-RateLimit-Reset")
                retry_after = e.headers.get("Retry-After")
                wait = 60
                if retry_after and retry_after.isdigit():
                    wait = int(retry_after)
                elif reset and reset.isdigit():
                    wait = max(5, int(reset) - int(time.time()) + 2)
                if wait > 1500:
                    return e.code, dict(e.headers), b"", False
                print(f"rate limited on {url}; sleeping {wait}s", flush=True)
                time.sleep(wait)
                continue
            if e.code in (404, 410, 422):
                return e.code, dict(e.headers), b"", False
            time.sleep(5 * (attempt + 1))
        except Exception as e:  # network hiccup
            last = e
            time.sleep(5 * (attempt + 1))
    print(f"giving up on {url}: {last}", flush=True)
    return 0, {}, b"", False


def fetch_advisories(since, until, ecosystem, page_cap=30):
    url = (f"{API}?type=reviewed&ecosystem={ecosystem}&published={since}..{until}"
           f"&per_page=100&sort=published&direction=asc")
    items, pages = [], 0
    while url and pages < page_cap:
        status, headers, body, _ = http_get(url, "application/vnd.github+json")
        pages += 1
        if status != 200:
            print(f"advisories {ecosystem}: HTTP {status}", flush=True)
            break
        batch = json.loads(body.decode("utf-8"))
        items.extend(batch)
        url = parse_link_next(headers.get("Link") or headers.get("link"))
        time.sleep(1.0)
    return items


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", required=True)
    ap.add_argument("--until", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--max-diffs", type=int, default=600)
    ap.add_argument("--max-diff-bytes", type=int, default=400_000)
    a = ap.parse_args(argv)
    os.makedirs(os.path.join(a.out_dir, "diffs"), exist_ok=True)

    seen, records = set(), []
    per_eco = {}
    for eco in ECOSYSTEMS:
        advs = fetch_advisories(a.since, a.until, eco)
        per_eco[eco] = 0
        for adv in advs:
            gid = adv.get("ghsa_id")
            if not gid or gid in seen or adv.get("withdrawn_at"):
                continue
            seen.add(gid)
            per_eco[eco] += 1
            records.append(slim(adv))
    records.sort(key=lambda r: (r.get("published_at") or "", r["ghsa_id"]))

    with open(os.path.join(a.out_dir, "advisories.jsonl"), "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, sort_keys=True) + "\n")

    fetched, failed, consecutive_fail = 0, 0, 0
    stats_path = os.path.join(a.out_dir, "diffstats.jsonl")
    with open(stats_path, "w", encoding="utf-8") as sf:
        for r in records:
            for n, ref in enumerate(r["fix_refs"]):
                if fetched + failed >= a.max_diffs or consecutive_fail >= 15:
                    break
                status, _, body, trunc = http_get(ref["diff_url"], "text/plain",
                                                  max_bytes=a.max_diff_bytes)
                row = {"ghsa_id": r["ghsa_id"], "n": n, "kind": ref["kind"],
                       "diff_url": ref["diff_url"], "http": status, "truncated": trunc}
                if status == 200 and body:
                    text = body.decode("utf-8", errors="replace")
                    d = os.path.join(a.out_dir, "diffs", r["ghsa_id"])
                    os.makedirs(d, exist_ok=True)
                    with open(os.path.join(d, f"{n}.diff"), "w", encoding="utf-8") as df:
                        df.write(text)
                    row.update(diffstat(text))
                    fetched += 1
                    consecutive_fail = 0
                else:
                    failed += 1
                    consecutive_fail += 1
                sf.write(json.dumps(row, sort_keys=True) + "\n")
                time.sleep(1.2)

    with_refs = sum(1 for r in records if r["fix_refs"])
    followups = [r for r in records if r["is_followup"]]
    summary = {
        "window": [a.since, a.until],
        "retrieved_at_unix": int(time.time()),
        "advisories_total": len(records),
        "advisories_by_ecosystem_query": per_eco,
        "advisories_with_fix_refs": with_refs,
        "severity": {s: sum(1 for r in records if r.get("severity") == s)
                     for s in ("critical", "high", "medium", "low")},
        "diffs_fetched": fetched,
        "diffs_failed": failed,
        "followup_advisories": len(followups),
        "followup_examples": [{"ghsa_id": r["ghsa_id"], "cve_id": r["cve_id"],
                               "phrases": r["followup_phrases"],
                               "other_ids": r["other_ids"][:5]} for r in followups[:40]],
    }
    with open(os.path.join(a.out_dir, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, sort_keys=True)
    print(json.dumps({k: v for k, v in summary.items() if k != "followup_examples"}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
