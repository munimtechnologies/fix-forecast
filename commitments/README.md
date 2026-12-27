# Commitments

One file per sealed batch. Each line is

```
{"batch": "c0-b1", "ghsa_id": "GHSA-....", "sha256": "<hex>"}
```

where

```
sha256 = SHA-256( salt_hex + "\n" + canonical_json(record) )
canonical_json = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
```

`record` is the private forecast line: batch, ghsa_id, p_followup_12m (the probability that the
item resolves YES under PREREG.md), hypothesis (what the fix may have missed), forecaster,
forecast_utc and, for unscored items, scored=false with the reason. `salt_hex` is a fresh 128-bit
random value per record, so nobody can guess a record from its hash.

The `*-manifest.json` file next to each batch gives the number of forecasts, the number scored and
the SHA-256 of the whole private forecasts file.

At the final grade (2027-12-31) every record and its salt are published, and anyone can check
each hash with `commit.verify(salt, record, sha256)` from [../commit.py](../commit.py). A record
whose hypothesis may still describe a live, unfixed problem is revealed later, as PREREG.md says.

| Batch | Forecasts | Scored | Sealed |
|---|---|---|---|
| c0-b1 | 20 | 19 | 2026-12-26 (job fix-forecast-commit-c0b1-v1) |
| c0-b2 | 29 | 29 | 2026-12-27 (job fix-forecast-commit-c0b2-v1; forecasts file sha256 daba58b3...2e41) |
| c0-b3 | 28 | 23 | 2026-12-27 (job fix-forecast-commit-c0b3-v1; forecasts file sha256 abfb2491...9607) |
