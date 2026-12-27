# SPDX-License-Identifier: Apache-2.0
# fix-forecast resolver: MV2, Munim, Inc. -- made with AI agents.
"""Find candidate follow-ups for sealed cohort items (monthly job).

The resolver never reads forecasts. It takes the frozen cohort snapshot and the
PUBLIC commitment files, and resolves only items that are already sealed. For
each such item it looks for later records that may make it resolve YES under
PREREG.md, and writes them as candidates for rubric review:

  id_reference        a later record names the item's GHSA or CVE id
  followup_same_target a later record for the same package or repository
                      calls itself an incomplete fix / bypass / regression /
                      variant, without naming the item
  same_target_same_cwe a later record for the same package or repository with
                      an overlapping CWE (the rubric's "same CWE class and same
                      function/sink" check is then done by a reviewer)
  range_changed       the item's own advisory now lists different affected or
                      patched versions than the snapshot
  item_withdrawn      the item's own advisory was withdrawn (reported only)

A candidate is not a YES. Each one is graded by the fixed rubric at the
interim (2027-06-30) and final (2027-12-31) grades.

Sources: GitHub's reviewed advisory database (REST, no credentials) and OSV
(api.osv.dev, no credentials). Standard library only.

Outputs (in --out-dir):
  candidates.jsonl   one line per (item, candidate record, rule)
  summary.json       window, counts by rule and source, items with candidates
"""
import argparse
import datetime as dt
import glob
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

UA = "fix-forecast-resolver/0.1 (+https://github.com/munimtechnologies/fix-forecast)"
GH_API = "https://api.github.com/advisories"
OSV_API = "https://api.osv.dev/v1"
ECOSYSTEMS = ["pip", "npm", "go", "rust", "maven", "rubygems", "composer", "nuget"]
OSV_ECOSYSTEM = {"pip": "PyPI", "npm": "npm", "go": "Go", "rust": "crates.io",
                 "maven": "Maven", "rubygems": "RubyGems", "composer": "Packagist",
                 "nuget": "NuGet"}
FROM_OSV_ECOSYSTEM = {v.lower(): k for k, v in OSV_ECOSYSTEM.items()}
WINDOW_DAYS = 365

ID_RE = re.compile(r"\b(CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b", re.IGNORECASE)
# Broad on purpose: these only nominate candidates for rubric review.
FOLLOWUP_RE = re.compile(
    r"(incomplete (?:security )?(?:fix|patch|mitigation|remediation)"
    r"|insufficient (?:fix|patch|mitigation)"
    r"|(?:patch|fix) bypass"
    r"|bypass(?:es|ed|ing)? (?:of |for )?(?:the )?(?:previous |prior |original |earlier |initial )?"
    r"(?:fix|patch|mitigation|protection)"
    r"|(?:fix|patch) for (?:CVE|GHSA)-\S+ (?:was|is) (?:incomplete|insufficient)"
    r"|due to an incomplete"
    r"|not (?:fully|completely) (?:fixed|patched|resolved|addressed)"
    r"|(?:security )?regression"
    r"|variant of"
    r"|re-?introduc(?:ed|es|ing))",
    re.IGNORECASE)
GH_REPO_RE = re.compile(r"github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.IGNORECASE)


# ---------------------------------------------------------------- helpers

def parse_time(s):
    if not s:
        return None
    s = s.strip()
    if len(s) == 10:  # a bare date
        s += "T00:00:00Z"
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)  # OSV may give nanoseconds
    t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def repo_key(url):
    """'owner/repo' (lowercase) for a GitHub URL, else None."""
    if not url or not isinstance(url, str):
        return None
    m = GH_REPO_RE.search(url)
    if not m:
        return None
    owner, repo = m.group(1).lower(), m.group(2).lower()
    if repo.endswith(".git"):
        repo = repo[:-4]
    if owner in ("advisories", "orgs", "users") or not repo:
        return None
    return f"{owner}/{repo}"


def ids_in(*texts):
    out = set()
    for t in texts:
        if t:
            out.update(i.upper() for i in ID_RE.findall(t))
    return out


def phrases_in(text):
    return sorted({m.group(0).lower() for m in FOLLOWUP_RE.finditer(text or "")})


def _range_set(packages):
    return sorted((p.get("ecosystem") or "", (p.get("name") or "").lower(),
                   p.get("vulnerable_version_range") or "",
                   p.get("first_patched_version") or "") for p in packages)


# ---------------------------------------------------------------- records

def from_github(adv):
    """Normalise a GitHub global-advisory object."""
    own = {i.upper() for i in (adv.get("ghsa_id"), adv.get("cve_id")) if i}
    for ident in adv.get("identifiers") or []:
        if isinstance(ident, dict) and ident.get("value"):
            own.add(ident["value"].upper())
    refs = [r for r in (adv.get("references") or []) if isinstance(r, str)]
    text = (adv.get("summary") or "") + "\n" + (adv.get("description") or "")
    pkgs = []
    for v in adv.get("vulnerabilities") or []:
        p = v.get("package") or {}
        pkgs.append({"ecosystem": p.get("ecosystem"), "name": p.get("name"),
                     "vulnerable_version_range": v.get("vulnerable_version_range"),
                     "first_patched_version": v.get("first_patched_version")})
    return {
        "id": adv.get("ghsa_id"),
        "source": "github",
        "own_ids": own,
        "mentioned_ids": ids_in(text, " ".join(refs)) - own,
        "published": adv.get("published_at"),
        "modified": adv.get("updated_at") or adv.get("published_at"),
        "withdrawn": bool(adv.get("withdrawn_at")),
        "packages": pkgs,
        "repo": repo_key(adv.get("source_code_location")),
        "cwes": {c.get("cwe_id") for c in (adv.get("cwes") or []) if isinstance(c, dict) and c.get("cwe_id")},
        "summary": adv.get("summary") or "",
        "phrases": phrases_in(text),
        "url": adv.get("html_url") or "",
    }


def from_osv(v):
    """Normalise an OSV vulnerability object."""
    own = {i.upper() for i in [v.get("id")] + list(v.get("aliases") or []) if i}
    refs = [r.get("url") for r in (v.get("references") or []) if isinstance(r, dict) and r.get("url")]
    text = (v.get("summary") or "") + "\n" + (v.get("details") or "")
    related = {i.upper() for i in (v.get("related") or []) if i}
    pkgs, repo = [], None
    for a in v.get("affected") or []:
        p = a.get("package") or {}
        eco = FROM_OSV_ECOSYSTEM.get((p.get("ecosystem") or "").split(":")[0].lower())
        if eco and p.get("name"):
            pkgs.append({"ecosystem": eco, "name": p.get("name"),
                         "vulnerable_version_range": None, "first_patched_version": None})
        for r in a.get("ranges") or []:
            if r.get("type") == "GIT" and not repo:
                repo = repo_key(r.get("repo"))
    if not repo:
        for r in v.get("references") or []:
            if isinstance(r, dict) and r.get("type") in ("PACKAGE", "REPOSITORY"):
                repo = repo_key(r.get("url"))
                if repo:
                    break
    cwes = set((v.get("database_specific") or {}).get("cwe_ids") or [])
    return {
        "id": v.get("id"),
        "source": "osv",
        "own_ids": own,
        "mentioned_ids": (ids_in(text, " ".join(refs)) | related) - own,
        "published": v.get("published"),
        "modified": v.get("modified") or v.get("published"),
        "withdrawn": bool(v.get("withdrawn")),
        "packages": pkgs,
        "repo": repo,
        "cwes": cwes,
        "summary": v.get("summary") or (v.get("details") or "")[:200],
        "phrases": phrases_in(text),
        "url": f"https://osv.dev/vulnerability/{v.get('id')}",
    }


def canonical_id(rec):
    """Prefer a GHSA id so GitHub and OSV copies of one advisory collapse."""
    ghsa = sorted(i for i in rec["own_ids"] if i.startswith("GHSA-"))
    if ghsa:
        return ghsa[0]
    cve = sorted(i for i in rec["own_ids"] if i.startswith("CVE-"))
    return cve[0] if cve else (rec["id"] or "").upper()


# ---------------------------------------------------------------- items

def committed_ids(paths):
    ids = set()
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    ids.add(json.loads(line)["ghsa_id"].upper())
    return ids


def load_items(cohort_path, sealed_ids):
    items = []
    with open(cohort_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            if (r.get("ghsa_id") or "").upper() not in sealed_ids:
                continue
            items.append({
                "ghsa_id": r["ghsa_id"].upper(),
                "cve_id": (r.get("cve_id") or "").upper() or None,
                "published": r.get("published_at"),
                "packages": r.get("packages") or [],
                "repo": repo_key(r.get("source_code_location")),
                "cwes": set(r.get("cwes") or []),
            })
    return items


def _pkgset(pkgs):
    return {((p.get("ecosystem") or "").lower(), (p.get("name") or "").lower())
            for p in pkgs if p.get("name")}


def match(items, records, window_days=WINDOW_DAYS):
    """Return candidate rows (dicts), deduplicated per (item, record, rule)."""
    out, seen = [], set()
    for it in items:
        item_ids = {it["ghsa_id"]} | ({it["cve_id"]} if it["cve_id"] else set())
        t0 = parse_time(it["published"])
        t_end = t0 + dt.timedelta(days=window_days)
        it_pkgs, it_repo = _pkgset(it["packages"]), it["repo"]
        for rec in records:
            cid = canonical_id(rec)
            row_base = {"item": it["ghsa_id"], "candidate": cid, "source": rec["source"],
                        "candidate_published": rec["published"], "url": rec["url"],
                        "summary": rec["summary"][:240]}

            def emit(rule, **extra):
                key = (it["ghsa_id"], cid, rule)
                if key in seen:
                    return
                seen.add(key)
                row = dict(row_base, rule=rule)
                row.update(extra)
                out.append(row)

            if rec["own_ids"] & item_ids:
                # the item's own advisory (GitHub copy carries version ranges)
                tm = parse_time(rec["modified"])
                if rec["withdrawn"]:
                    emit("item_withdrawn")
                if (rec["source"] == "github" and rec["packages"] and tm and tm <= t_end
                        and _range_set(rec["packages"]) != _range_set(it["packages"])):
                    emit("range_changed", before=_range_set(it["packages"]),
                         after=_range_set(rec["packages"]), candidate_modified=rec["modified"])
                continue
            tp = parse_time(rec["published"])
            if rec["withdrawn"] or tp is None or not (t0 < tp <= t_end):
                continue
            same_target = bool(_pkgset(rec["packages"]) & it_pkgs) or (
                it_repo is not None and rec["repo"] == it_repo)
            refs_item = bool(rec["mentioned_ids"] & item_ids)
            if refs_item:
                emit("id_reference", same_target=same_target, phrases=rec["phrases"],
                     cwe_overlap=sorted(rec["cwes"] & it["cwes"]))
            elif same_target and rec["phrases"]:
                emit("followup_same_target", phrases=rec["phrases"],
                     cwe_overlap=sorted(rec["cwes"] & it["cwes"]))
            elif same_target and rec["cwes"] & it["cwes"]:
                emit("same_target_same_cwe", cwe_overlap=sorted(rec["cwes"] & it["cwes"]))
    out.sort(key=lambda r: (r["item"], r["rule"], r["candidate"]))
    return out


# ---------------------------------------------------------------- network

def http(url, data=None, accept="application/json", tries=4):
    """GET (or POST JSON when data is given). Returns (status, headers, body)."""
    last = None
    for attempt in range(tries):
        headers = {"User-Agent": UA, "Accept": accept}
        body = None
        if data is not None:
            body = json.dumps(data).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (403, 429):
                reset = e.headers.get("X-RateLimit-Reset")
                retry = e.headers.get("Retry-After")
                wait = 60
                if retry and retry.isdigit():
                    wait = int(retry)
                elif reset and reset.isdigit():
                    wait = max(5, int(reset) - int(time.time()) + 2)
                if wait > 3700:
                    return e.code, dict(e.headers), b""
                print(f"rate limited on {url}; sleeping {wait}s", flush=True)
                time.sleep(wait)
                continue
            if e.code in (400, 404, 410, 422):
                return e.code, dict(e.headers), b""
            time.sleep(5 * (attempt + 1))
        except Exception as e:  # network hiccup
            last = e
            time.sleep(5 * (attempt + 1))
    print(f"giving up on {url}: {last}", flush=True)
    return 0, {}, b""


def next_link(link):
    for part in (link or "").split(","):
        m = re.match(r'\s*<([^>]+)>\s*;\s*rel="([^"]+)"', part)
        if m and m.group(2) == "next":
            return m.group(1)
    return None


def fetch_github(since, until, page_cap=60):
    """Reviewed advisories published or updated in [since, until]."""
    advs, errors = [], []
    for eco in ECOSYSTEMS:
        # 'modified' = published or updated in the range; fall back if refused.
        for field in ("modified", "updated", "published"):
            url = (f"{GH_API}?type=reviewed&ecosystem={eco}&{field}={since}..{until}"
                   f"&per_page=100&direction=asc")
            pages, got, refused = 0, [], False
            while url and pages < page_cap:
                status, headers, body = http(url, accept="application/vnd.github+json")
                pages += 1
                if status in (400, 422) and pages == 1:
                    refused = True
                    break
                if status != 200:
                    errors.append(f"github {eco} ({field}): HTTP {status} on page {pages}")
                    break
                got.extend(json.loads(body.decode("utf-8")))
                url = next_link(headers.get("Link") or headers.get("link"))
                time.sleep(1.0)
            if refused:
                errors.append(f"github {eco}: filter '{field}' refused, trying the next one")
                continue
            if url:
                errors.append(f"github {eco} ({field}): page cap {page_cap} reached")
            advs.extend(got)
            break
    return advs, errors


def fetch_osv(items, since, max_vulns=3000):
    """OSV records for the items' packages, modified on or after since."""
    queries, keys = [], []
    for it in items:
        for p in it["packages"]:
            eco = OSV_ECOSYSTEM.get(p.get("ecosystem") or "")
            key = (eco, p.get("name"))
            if eco and p.get("name") and key not in keys:
                keys.append(key)
                queries.append({"package": {"ecosystem": eco, "name": p["name"]}})
    t_since = parse_time(since)
    want, errors = [], []
    for i in range(0, len(queries), 500):
        status, _, body = http(f"{OSV_API}/querybatch", data={"queries": queries[i:i + 500]})
        if status != 200:
            errors.append(f"osv querybatch: HTTP {status}")
            continue
        for res in json.loads(body.decode("utf-8")).get("results") or []:
            for v in res.get("vulns") or []:
                tm = parse_time(v.get("modified"))
                if tm and tm >= t_since and v.get("id") not in want:
                    want.append(v["id"])
    vulns = []
    for vid in want[:max_vulns]:
        status, _, body = http(f"{OSV_API}/vulns/{vid}")
        if status == 200:
            vulns.append(json.loads(body.decode("utf-8")))
        else:
            errors.append(f"osv {vid}: HTTP {status}")
        time.sleep(0.2)
    if len(want) > max_vulns:
        errors.append(f"osv: {len(want) - max_vulns} records over the cap were skipped")
    return vulns, errors


# ---------------------------------------------------------------- main

def summarise(items, rows, n_github, n_osv, since, until, errors):
    by_rule, by_source = {}, {}
    for r in rows:
        by_rule[r["rule"]] = by_rule.get(r["rule"], 0) + 1
        by_source[r["source"]] = by_source.get(r["source"], 0) + 1
    explicit = sorted({r["item"] for r in rows if r["rule"] == "id_reference" and r.get("phrases")})
    return {
        "window": [since, until],
        "retrieved_at_unix": int(time.time()),
        "items_resolved": len(items),
        "records_github": n_github,
        "records_osv": n_osv,
        "candidates": len(rows),
        "candidates_by_rule": by_rule,
        "candidates_by_source": by_source,
        "items_with_any_candidate": len({r["item"] for r in rows}),
        "items_with_explicit_followup": explicit,
        "errors": errors,
        "note": "Candidates are not outcomes. Each is graded by the PREREG.md rubric at the interim and final grades.",
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--cohort", required=True, help="cohortN/advisories.jsonl")
    ap.add_argument("--commitments", required=True, nargs="+",
                    help="public commitment files; only these items are resolved")
    ap.add_argument("--since", required=True, help="YYYY-MM-DD")
    ap.add_argument("--until", default=dt.date.today().isoformat())
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--no-github", action="store_true")
    ap.add_argument("--no-osv", action="store_true")
    a = ap.parse_args(argv)
    os.makedirs(a.out_dir, exist_ok=True)

    paths = []
    for pat in a.commitments:
        paths.extend(sorted(glob.glob(pat)) or [pat])
    sealed = committed_ids(paths)
    items = load_items(a.cohort, sealed)
    print(f"sealed ids: {len(sealed)}; cohort items resolved: {len(items)}", flush=True)

    records, errors, n_gh, n_osv = [], [], 0, 0
    if not a.no_github:
        advs, errs = fetch_github(a.since, a.until)
        errors += errs
        n_gh = len(advs)
        records += [from_github(x) for x in advs]
    if not a.no_osv:
        vulns, errs = fetch_osv(items, a.since)
        errors += errs
        n_osv = len(vulns)
        records += [from_osv(x) for x in vulns]

    rows = match(items, records)
    with open(os.path.join(a.out_dir, "candidates.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, sort_keys=True) + "\n")
    summary = summarise(items, rows, n_gh, n_osv, a.since, a.until, errors)
    with open(os.path.join(a.out_dir, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, sort_keys=True)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
