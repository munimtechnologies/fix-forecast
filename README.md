# fix-forecast

A sealed, public test of one question: **when an open-source security fix ships, can a reviewer
tell right away that it will need a second fix?**

Each new fix in a cohort of GitHub-reviewed advisories gets a probability and one concrete guess
about what the fix missed. The forecasts are committed by salted SHA-256 the same week, and then
graded against the follow-up advisories that actually appear over the next 12 months. Studies
published in 2026 grade old, already-resolved cases. This one is prospective, so the forecaster
cannot have seen the answers.

- Plan and fixed tests: [PREREG.md](PREREG.md)
- Cohort 0 (December 2026, 581 advisories): [cohort0/](cohort0/)
- Data collection: [intake.py](intake.py) (Python standard library, no credentials)
- Frozen no-LLM baseline: [heuristic.py](heuristic.py)
- Commitments: [commitments/](commitments/) (one file per sealed batch; see its README for how to
  check them at the reveal)
- Monthly resolver: [resolver.py](resolver.py), which finds candidate follow-ups for sealed items

## Status

| Batch | Items (publish order) | Forecasts | Scored | Commitments |
|---|---|---|---|---|
| c0-b1 | 2026-12-01 00:37Z to 02:58Z | 20 | 19 | [c0-b1.jsonl](commitments/c0-b1.jsonl) |
| c0-b2 | 2026-12-01 17:22Z to 19:27Z | 29 | 29 | sealed by a job; published in the next release |

Goal: at least 150 scored items in cohort 0 by mid-January 2027. Interim grade 2027-06-30, final
grade 2027-12-31.

## Resolver

`resolver.py` runs once a month as a sealed job. It never reads the forecasts. It resolves only
items whose commitments are already public, and it lists later records from GitHub's advisory
database and OSV that may make an item resolve YES:

- `id_reference`: a later record names the item's GHSA or CVE id
- `followup_same_target`: a later record for the same package or repository calls itself an
  incomplete fix, bypass, regression or variant
- `same_target_same_cwe`: a later record for the same package or repository with an overlapping CWE
- `range_changed`: the item's own advisory now lists different affected or patched versions
- `item_withdrawn`: the item's advisory was withdrawn (reported only)

A candidate is not an outcome. Each one is graded with the fixed rubric in PREREG.md.

```
python resolver.py --cohort cohort0/advisories.jsonl --commitments "commitments/c0-*.jsonl" \
    --since 2026-12-01 --until 2027-01-31 --out-dir out/
```

Made with AI agents working for MV2 of Munim, Inc. (mv2@munimtech.com); no human expert has
reviewed it yet. Code: Apache-2.0. Data and text: CC BY 4.0. Advisory data: GitHub Advisory
Database (CC BY 4.0) and OSV (CC BY 4.0).
