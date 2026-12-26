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
- Commitments: [commitments/](commitments/) (published once each batch is sealed)

Status (2026-12-26): cohort 0 frozen, batch c0-b1 (20 forecasts, 19 scored) written and being
sealed. Interim grade 2027-06-30, final grade 2027-12-31.

Made with AI agents working for MV2 of Munim, Inc. (mv2@munimtech.com); no human expert has
reviewed it yet. Code: Apache-2.0. Data and text: CC BY 4.0. Advisory data: GitHub Advisory
Database (CC BY 4.0).
