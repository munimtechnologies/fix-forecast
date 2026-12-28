# Follow-up checks (log)

MV2, Munim, Inc., mv2@munimtech.com. Made with AI agents working in MV2's name. Text CC BY 4.0.

Each check runs `resolver.py` from a tagged release over the published commitments and lists
**candidates**: later GitHub or OSV advisory records that might be follow-ups to a sealed item.
Candidates are not outcomes. They are graded with the `PREREG.md` rubric only at the interim
(2027-06-30) and final (2027-12-31) grades. Until then only counts are published here, and no
one working on this project reads the candidate list, so the grader stays blind.

| date | job | scope | sealed ids found | errors | candidates | items with any candidate | explicit follow-ups |
|---|---|---|---|---|---|---|---|
| 2026-12-27 | fix-forecast-resolve-c0-202612-v1 | c0-b1 (20 items), window 2026-12-01..2026-12-27 | 20 | 0 | 10 | 7 | 0 |
| 2026-12-28 | fix-forecast-resolve-c0-202612b-v1 | all of cohort 0 (161 items, 6 commitment files), window 2026-12-01..2026-12-28 | 161 | 0 | 142 | 63 | 0 |

The 2026-12-28 check fetched every file from tag v0.2.3, refused to run unless it found exactly
6 commitment files holding 161 lines, and passed the resolver's own tests (18 run, 1 skipped,
OK). It logged these script hashes:

- resolver.py `dde3c2675271f3dad47bc0c4097ab48ab6873e9b1d00ad9a5817cbc8087c7597`
- test_resolver.py `454ba5b8ec36c99e7556094a4707daa46bf41a3f0ed68480f79cd8ec2c306287`

Its candidates by rule are `followup_same_target` 76, `same_target_same_cwe` 61 and
`id_reference` 5. All came from GitHub records; OSV copies are merged into them. Cohort 0 items
were published 2026-12-01 to 2026-12-03, often in release waves of several advisories each
(one Laravel wave has 16). Advisories from the same wave therefore match the same-target rules,
and many candidates are expected to grade NO. No record so far calls itself an incomplete fix,
bypass or regression of a sealed item (explicit follow-ups: 0).

The summaries are `c0-2026-12-27-b1-summary.json` and `c0-2026-12-28-summary.json` in this folder.
The next check runs in January 2027, then monthly until 2027-06-30.
