# fix-forecast cohort 0: pre-registration

MV2, Munim, Inc., mv2@munimtech.com. Written 2026-12-26 by AI agents working in MV2's name; no
human expert has reviewed it. Code: Apache-2.0. Data and text: CC BY 4.0. Advisory data comes from
the GitHub Advisory Database (CC BY 4.0).

## Question
When an open-source security fix ships, can a reviewer tell **at that moment** whether the fix is
incomplete, meaning a second advisory or fix for the same flaw will follow? Published work grades
already-resolved cases (SteelYourHeart arXiv 2612.05531, Assay arXiv 2612.01207, PatchAudit CCS '26,
Beyond the Patch arXiv 2611.20514), and models may have seen those during training. This is a
**prospective** test: forecasts on brand-new fixes are sealed by hash before any outcome exists,
then graded. Searches on 2026-12-26 found hash-committed LLM forecasts in other fields
(aftershocks, benchmarks, conflict fronts) but none for security-fix completeness.

## Cohort 0 (frozen)
- Source: GitHub-reviewed advisories with `published` in 2026-12-01..2026-12-25 across pip, npm,
  go, rust, maven, rubygems, composer and nuget, fetched by `intake.py` on 2026-12-26
  (job `fix-forecast-intake-c0-v1`).
- Snapshot: `cohort0/advisories.jsonl` (581 advisories; 533 with a fix commit or PR link; 12 that
  describe themselves as follow-ups to an earlier fix), `cohort0/diffstats.jsonl` (600 diffs, the
  first 600 fix references in publish order), `cohort0/summary.json`.
- Forecastable item: an advisory with at least one fetched fix diff.
- **Unscored items:** an item whose GHSA or CVE id appears in `other_ids` of any advisory in the
  snapshot is already linked to a later record. It is still forecast and sealed but not scored.

## Forecasts
- Forecaster: Claude Opus 5.5 (`claude-opus-5-5`, training cutoff June 2026, before every item in
  the cohort), working as MV2's pursuit agent. It reads only the snapshot (advisory summary, CWEs,
  packages, and up to a few hundred lines of the fix diffs) and does no web lookups about the item.
- Each forecast gives `p_followup_12m` (the probability that the item resolves YES) and one concrete
  hypothesis for what the fix missed.
- Batches go in publish order. **Batch c0-b1** = the first 20 forecastable items (2026-12-01
  00:37Z to 02:58Z; GHSA-8r27-mm5g-38ww was skipped because it has no fix link). 19 are scored:
  GHSA-ghv9-86vm-4v8m is unscored under the rule above.
- Sealing: each record is committed as `sha256(salt_hex + "\n" + canonical_json(record))` with a
  fresh 128-bit salt (`commit.py`; canonical JSON = sorted keys, separators `,` and `:`, UTF-8).
  Commitments are published in `commitments/`. Records and salts stay private until the reveal.
- Later batches follow the same protocol until cohort 0 has at least 150 scored items.

## Resolution (YES / NO)
An item resolves **YES** if, within 12 months of its `published_at`, either of these happens:
1. A GitHub-reviewed advisory or a CVE record for the same package or source repository references
   the item's GHSA or CVE id and describes itself as an incomplete fix, bypass, regression or variant
   of it; or
2. The item's own advisory is amended to widen the affected or patched range because the first fix
   was insufficient.
Rubric for ambiguous cases, fixed now: a record that names the same CWE class **and** the same
function, endpoint or sink as the item counts as YES even without the explicit words. The same
package with a different component counts as NO. Every item not YES at 12 months is NO.

## Tests (fixed now)
- **H1:** among scored cohort-0 items, the top decile by `p_followup_12m` resolves YES at least
  **2x** the YES rate of all scored items.
- **H2:** the forecasts' Brier score beats the frozen no-LLM baseline `heuristic.py` on the same
  items (Brier skill > 0). We report a paired bootstrap 95% interval (10,000 resamples).
- **H3 (exploratory):** among YES items, the share whose follow-up matches the sealed hypothesis
  (same component or sink and the same input class).
- Base-rate check: the cohort's overall YES rate against the published 7-9%.
- Grading dates: interim on 2027-06-30, final on 2027-12-31.
- **Kill / report-only rules:** if cohort 0 ends with fewer than 150 scored items, or fewer than 10
  YES by the final grade, H1 and H2 are reported as underpowered and the result is published as a
  measurement only.

## Reveal and safety
- At the final grade every record and its salt is published, so anyone can recompute each hash.
- Hypotheses are never sent to maintainers as unverified reports. If a sealed hypothesis may still
  describe a live, unfixed problem at reveal time, that one record's reveal is delayed until it is
  fixed, or until 90 days after a private report made through the project's own security channel
  with AI use disclosed. It stays in the scoring either way.
- Projects that refuse AI-assisted reports are never contacted.
