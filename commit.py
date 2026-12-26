# SPDX-License-Identifier: Apache-2.0
# fix-forecast commit step: MV2, Munim, Inc. -- made with AI agents.
"""Turn a private forecasts file into public salted SHA-256 commitments.

For every forecast line a fresh 128-bit salt is drawn, and
    sha256( salt_hex + "\\n" + canonical_json(record) )
is published. The salt and the record stay private until the reveal, when
anyone can recompute the hash. Canonical JSON = sort_keys, separators
(",", ":"), ensure_ascii=False, UTF-8.

Outputs (in --out-dir):
  commitments.jsonl  {"batch", "ghsa_id", "sha256"}            -> PUBLIC
  manifest.json      counts + sha256 of the raw forecasts file -> PUBLIC
  salts.jsonl        {"ghsa_id", "salt"}                       -> PRIVATE
"""
import argparse
import hashlib
import json
import os
import secrets
import sys


def canonical(rec):
    return json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def commitment(salt_hex, rec):
    return hashlib.sha256((salt_hex + "\n" + canonical(rec)).encode("utf-8")).hexdigest()


def verify(salt_hex, rec, digest):
    return commitment(salt_hex, rec) == digest


def load_forecasts(path):
    recs = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            for key in ("batch", "ghsa_id", "p_followup_12m", "hypothesis"):
                if key not in rec:
                    raise ValueError(f"line {n}: missing {key}")
            p = rec["p_followup_12m"]
            if not (isinstance(p, (int, float)) and 0.0 <= p <= 1.0):
                raise ValueError(f"line {n}: probability out of range")
            recs.append(rec)
    ids = [r["ghsa_id"] for r in recs]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate ghsa_id in forecasts")
    return recs


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--forecasts", required=True)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args(argv)
    os.makedirs(a.out_dir, exist_ok=True)
    recs = load_forecasts(a.forecasts)
    with open(a.forecasts, "rb") as f:
        file_sha = hashlib.sha256(f.read()).hexdigest()

    commits, salts = [], []
    for rec in recs:
        salt = secrets.token_hex(16)
        digest = commitment(salt, rec)
        assert verify(salt, rec, digest)
        commits.append({"batch": rec["batch"], "ghsa_id": rec["ghsa_id"], "sha256": digest})
        salts.append({"ghsa_id": rec["ghsa_id"], "salt": salt})

    with open(os.path.join(a.out_dir, "commitments.jsonl"), "w", encoding="utf-8") as f:
        for c in commits:
            f.write(json.dumps(c, sort_keys=True) + "\n")
    with open(os.path.join(a.out_dir, "salts.jsonl"), "w", encoding="utf-8") as f:
        for s in salts:
            f.write(json.dumps(s, sort_keys=True) + "\n")
    manifest = {
        "batches": sorted({r["batch"] for r in recs}),
        "forecasts": len(recs),
        "scored": sum(1 for r in recs if r.get("scored", True)),
        "forecasts_file_sha256": file_sha,
        "scheme": "sha256(salt_hex + '\\n' + json.dumps(rec, sort_keys=True, separators=(',', ':'), ensure_ascii=False))",
    }
    with open(os.path.join(a.out_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
