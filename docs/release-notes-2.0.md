# PhishTrace 2.0 demo release notes

Date: 20 November 2026

## Verification

- Full test suite: 110 passed, 2 skipped in 38.19 seconds. The skips are optional Poppler-based PDF text-layout checks.
- Controlled browser/UI E2E: passed using only a loopback synthetic site; no external browser requests or page errors.
- `pip check`: no broken requirements. A previous `pip-audit` reported no known vulnerabilities; a repeat attempt stalled reaching the advisory database.
- Five repeated local fixture performance runs with the ML advisory enabled and current UI screenshots are recorded under `phase6_artifacts/`.
- The case summary evidence count now matches the stored evidence register; the risk score matches the fired-rule sum. Optional reputation lookup now runs even when a submitted target does not resolve, provided sharing is explicitly enabled.

## Changes and verification additions

- Prepared the two supplied datasets with corrected UCI label direction, duplicate/conflict handling and provenance manifests; evaluated a URL-only Random Forest on registered-domain-disjoint train/validation/final-test partitions. The candidate is integrated only as a separate advisory; its points do not change rule scoring. Details and limits are in `docs/ml-model-evaluation.md`.

- Added narrow contextual handling for HTTPS form actions to well-known identity-provider registered domains on login pages with credential fields. The form remains evidence; the exception does not claim it is legitimate.
- Added a retired-URL reputation regression proving an optional intelligence match is retained when destination DNS fails. Its current zero weight remains unchanged pending validation.
- Added browser navigation-timeout regression coverage and repaired a stale rule-registry test to check the extended documented condition.
- Fixed SQLite connection context managers to close handles, and refreshed final evidence counts after collection/report evidence is appended.
- Added Windows setup and run launchers and current test/E2E/performance documentation.

## Qualification

This is a local academic demonstration build, not a production or multi-user release. Scores are explainable heuristics, not probabilities. No real-world labeled dataset or accuracy figures are claimed. OS-enforced browser egress/CPU/RSS isolation is absent; Poppler layout checks are skipped. See `docs/phase6-verification.md` for detailed measurements and limitations.
