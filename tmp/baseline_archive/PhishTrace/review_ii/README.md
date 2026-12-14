# PhishTrace — Review-II materials

This folder contains the final Semester Integrated Project Progress Review-II outputs:

- [`implementation-status.md`](implementation-status.md) — completed/partial/unimplemented feature status and the auditable 90% weighted calculation.
- [`verification-checklist.md`](verification-checklist.md) — six module checklists with source files, named tests, actual results and limitations.
- [`controlled-e2e-results.json`](controlled-e2e-results.json) — machine-readable results from the controlled local-only run.
- [`artifacts/controlled-local-investigation.pdf`](artifacts/controlled-local-investigation.pdf) — the actual downloaded 8-page investigation report.
- [`screenshots/README.md`](screenshots/README.md) — genuine application screenshots and rendered pages of that PDF.
- [`run_controlled_e2e.py`](run_controlled_e2e.py) — reproducible local-only browser/HTTP fixture test and screenshot runner.

## Verification summary

The latest automated run completed **61 passing tests**. Python compilation, frontend JavaScript syntax, and dependency checks passed. Chromium verified dashboard/intake/case/archive routes, evidence search by case ID, graph controls, the 390-pixel mobile case view and real PDF download. The local fixture yielded 26 evidence records, 8 graph nodes/7 edges, 7 chronological timeline events and an INCONCLUSIVE score of 37/100 because core inspection was incomplete.

## Safety and provenance

The fixture server binds to `127.0.0.1`. The runner changes destination validation **only in its own test process** to allow `controlled.test` at its temporary fixture port, pinned to `127.0.0.1`; every other destination is denied. The DNS/TLS analyzer is replaced with an explicit unavailable stub. Browser requests are restricted to the local Flask app. `.test` form/script/link/resource references are inert fixture text; they are not fetched, scripts are not executed and forms are not submitted. No malicious URL or real public target was visited.

Screenshots are direct captures of the actual local app. PDF screenshots are Poppler renders of the downloaded report, not recreated mockups.

## Rerun

From the project root in an environment with the project dependencies, the audit-installed Playwright/Chromium and Poppler available:

```bash
.venv/bin/python review_ii/run_controlled_e2e.py
```

The runner uses temporary SQLite/report storage and overwrites the JSON/PDF/screenshots in this folder. Ordinary project tests do not require Playwright. The E2E does not require outbound target-site requests.
