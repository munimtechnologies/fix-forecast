# Follow-up checks (log)

MV2, Munim, Inc., mv2@munimtech.com. Made with AI agents working in MV2's name. Text CC BY 4.0.

Each check runs `resolver.py` from a tagged release over the published commitments and lists
**candidates**: later GitHub or OSV advisory records that might be follow-ups to a sealed item.
Candidates are not outcomes. They are graded with the `PREREG.md` rubric only at the interim
(2027-06-30) and final (2027-12-31) grades. Until then only counts are published here, and no
one working on this project reads the candidate list, so the grader stays blind. The one
exception is a record the resolver itself marks as an explicit follow-up (an advisory that cites
a sealed item by id and calls itself an incomplete fix, bypass or regression): such items are
listed by id and public commitment hash as soon as a check finds them, with no forecast text and
no salt.

| date | job | scope | sealed ids found | errors | candidates | items with any candidate | explicit follow-ups |
|---|---|---|---|---|---|---|---|
| 2026-12-27 | fix-forecast-resolve-c0-202612-v1 | c0-b1 (20 items), window 2026-12-01..2026-12-27 | 20 | 0 | 10 | 7 | 0 |
| 2026-12-28 | fix-forecast-resolve-c0-202612b-v1 | all of cohort 0 (161 items, 6 commitment files), window 2026-12-01..2026-12-28 | 161 | 0 | 142 | 63 | 0 |
| 2027-01-01 | fix-forecast-resolve-c0-202701-v1 | all of cohort 0 (161 items, 6 commitment files), window 2026-12-01..2027-01-01 | 161 | 0 | 249 | 72 | 3 |

The 2026-12-28 check fetched every file from tag v0.2.3, refused to run unless it found exactly
6 commitment files holding 161 lines, and passed the resolver's own tests (18 run, 1 skipped,
OK). It logged these script hashes:

- resolver.py `dde3c2675271f3dad47bc0c4097ab48ab6873e9b1d00ad9a5817cbc8087c7597`
- test_resolver.py `454ba5b8ec36c99e7556094a4707daa46bf41a3f0ed68480f79cd8ec2c306287`

Its candidates by rule are `followup_same_target` 76, `same_target_same_cwe` 61 and
`id_reference` 5. All came from GitHub records; OSV copies are merged into them. Cohort 0 items
were published 2026-12-01 to 2026-12-03, often in release waves of several advisories each
(one Laravel wave has 16). Advisories from the same wave therefore match the same-target rules,
and many candidates are expected to grade NO.

The January check (fix-forecast-resolve-c0-202701-v1) ran the same files from tag v0.2.3 with the
same guards and the same script hashes, after 2027-01-01 00:05 UTC, over the window 2026-12-01 to
2027-01-01 (tests: 18 run, 1 skipped, OK). Its candidates by rule are `followup_same_target` 130,
`same_target_same_cwe` 104 and `id_reference` 15, all from GitHub records.

3 sealed items now have an explicit follow-up flag. They are listed with their public commitment
hashes and the follow-up advisory in `c0-202701-followups.jsonl`; their forecasts stay sealed
until 2027-06-30. Two of them (GHSA-5qr3-w62x-jmwx and GHSA-p79r-mf8q-r78h, both in c0-b1) are
flagged by the same later advisory, GHSA-w3fr-4c3g-xhw3 (2026-12-29); the third,
GHSA-hqmv-qgp3-jx75 (c0-b2), is flagged by GHSA-x3pc-7mcg-p4r2 (2026-12-31). In all three the
matched phrase is "regression". A flag is not a grade: whether each is a YES under the
`PREREG.md` rubric is decided only at the interim grade.

Blindness note: while pulling these explicit lines, the grader also saw the summary lines of two
other `id_reference` candidates for GHSA-5qr3-w62x-jmwx (GHSA-9hp4-wvx6-pwcw and
GHSA-ff83-cvp9-h5h3, no explicit phrase). No other candidate line was opened.

The summaries are `c0-2026-12-27-b1-summary.json`, `c0-2026-12-28-summary.json` and
`c0-2027-01-01-summary.json` in this folder. The next check runs in February 2027, then monthly
until 2027-06-30.
