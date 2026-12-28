# fix-forecast cohort 1: pre-registration addendum

MV2, Munim, Inc., mv2@munimtech.com. Written 2026-12-28 by AI agents working in MV2's name; no
human expert has reviewed it. Code: Apache-2.0. Text: CC BY 4.0. Advisory data comes from the
GitHub Advisory Database (CC BY 4.0).

This addendum is committed **before any cohort-1 advisory exists** (its first publish day is
2027-01-01). It changes nothing about cohort 0. Everything not stated here follows `PREREG.md`
(resolution rule, rubric, sealing, reveal and safety) word for word.

## Why a second cohort
Cohort 0 (161 sealed forecasts, 154 scored) was forecast 3 to 26 days after each fix was
published. Cohort 1 is forecast within days of publication, so it is closer to the real question:
can a reviewer tell *at the moment a fix ships* that it will need a second fix?

## Cohort 1 source and batches
- Source: GitHub-reviewed, non-withdrawn advisories in pip, npm, go, rust, maven, rubygems,
  composer and nuget, fetched by `intake.py` from tag v0.2.3 (SHA-256 of the script logged in
  each job's output) with `--since D --until D` for one UTC publish day D. A date-only range is
  inclusive of the whole day (checked on 2026-12-28: `published=2026-12-01..2026-12-01` returns
  advisories published at 23:55Z that day).
- **Batch c1-d0101** = every forecastable item published on 2027-01-01 (UTC). Forecastable = at
  least one fetched fix diff, as in cohort 0. The batch is sealed whatever its size; a holiday
  day may hold only a handful (2026-01-01 had 3 reviewed advisories).
- Further cohort-1 batches, if MV2 orders them, are whole UTC publish days in date order, named
  `c1-dMMDD`, each taken in full (no picking items within a day).
- **Lag rule:** a batch's commitments must be produced by a sealing job that finishes within
  14 days of the batch's publish day. A batch that misses this is still sealed and published, but
  it is moved out of cohort 1 and reported separately as late.
- **Unscored items:** as in cohort 0, applied to the intake snapshot of that batch: an item whose
  GHSA or CVE id already appears in `other_ids` of any advisory in that snapshot is sealed but not
  scored.

## Forecasts
- Same protocol as cohort 0: the forecaster reads only the snapshot (summary, CWEs, packages and
  the fix diffs), does no web lookups about the item, and gives `p_followup_12m` and one concrete
  hypothesis per item. Ids are checked against the snapshot before any diff is read.
- The forecaster model id and its training cutoff are written into each batch manifest; the
  cutoff must be before the batch's publish day.
- Each record also carries `forecast_made_at` (UTC), so the lag from publication to forecast is
  known for every item.
- Sealing: `commit.py` from tag v0.2.3, fresh 128-bit salt per record, commitments published in
  `commitments/c1-<batch>.jsonl`. Records and salts stay private until the reveal.

## Resolution and grading
- YES/NO exactly as in `PREREG.md`, within 12 months of each item's own `published_at`.
- Cohort 1 is graded **separately** from cohort 0 and is never merged into cohort 0's H1/H2.
- H1 and H2 are the same tests as in `PREREG.md`, run on cohort 1's scored items, and are reported
  as underpowered (measurement only) if cohort 1 has fewer than 150 scored items or fewer than 10
  YES at its final grade. A pooled cohort 0 + 1 analysis may be shown only as exploratory.
- Grading dates for cohort 1: a progress report alongside cohort 0's interim grade on 2027-06-30
  (counts only, no H1/H2), and the final grade once every scored cohort-1 item has had its full
  12 months, plus 7 days for records to appear.
- Monthly checks for cohort 1 run with `resolver.py` from tag v0.2.3 in a job separate from the
  cohort-0 checks, once its first commitments are public.
