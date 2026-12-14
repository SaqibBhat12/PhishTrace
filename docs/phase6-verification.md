# Phase 6 verification and release status

Verification date: 20 November 2026. Scope: source in this folder, automated tests, and controlled local fixtures only. No active phishing website was visited. The supplied paper is used as a functional reference, not proof of implemented behavior.

## Verification results

| Check | Result | Notes |
|---|---|---|
| Full automated test suite | **110 passed, 2 skipped, 38.19 s** | Includes Playwright tests with controlled local fixtures. Two optional PDF text-layout checks require Poppler `pdftotext`. |
| Controlled browser and UI E2E | **Passed** | Local-only fixture, graph/timeline interactions, history and evidence filters, exports, mobile viewport, PDF generation/hash, and no external browser requests or page errors. See `phase6_artifacts/controlled-e2e-results.json`. |
| Flask health/startup | **Passed in E2E app** | Routes and health checked through the controlled local application. |
| Dependency consistency | **Passed** | `pip check`: no broken requirements. A prior successful `pip-audit -r requirements.txt` run reported no known vulnerabilities; a repeat attempt during this verification stalled while reaching the advisory database. This is not a complete security certification. |
| Five-run performance benchmark | **Completed** | Hardware/scenario and individual measurements are recorded in `phase6_artifacts/benchmark-results.json`. No original-version comparison exists. |
| Screenshots | **Captured** | Current source dashboard and main pages in `phase6_artifacts/screenshots/`. |
| PDF visual text-layout checks | **Partially verified** | PDF generation, download and SHA-256 were verified; Poppler-dependent text/page checks were skipped. |

## Controlled E2E scenario

The E2E uses one synthetic HTTP website bound to `127.0.0.1`, with the destination validator overridden only in that test process and pinned to loopback. DNS/TLS are explicitly stubbed as unavailable; no external resolver query is made. Browser requests outside the fixture are blocked. The resulting investigation is correctly `partial` and `INCONCLUSIVE`, with 61 evidence records, 9 graph nodes, 8 edges and 12 chronological timeline events. The score is 8 from the observed unusual-port and password-field rules; evidence and score breakdown agree. The generated PDF hash is recorded in the E2E result. Poppler text extraction is absent.

The E2E also confirmed that the URL-only Random Forest can produce an advisory and a linked model-assessment evidence record while the incomplete synthetic case remains INCONCLUSIVE and its rule score is unchanged. The E2E also exercised graph zoom, reset, pan, keyboard node movement and selection; graph filters; timeline filters/reset/expand; history sorting; evidence filters; JSON/CSV export; report/history/evidence/about routes; and a 390px mobile layout without horizontal document overflow. The browser reported no external requests or page errors.

## Performance sample

Five repeated runs with the model advisory enabled on Windows 10, Python 3.11.9, 12 logical CPUs and 15.36 GiB RAM, against the controlled fixture (one redirect; DNS/TLS stubbed):

| Measurement | Average | Minimum | Maximum |
|---|---:|---:|---:|
| End-to-end fixture run | 16.88 s | 15.19 s | 19.20 s |
| POST through investigation page | 3.21 s | 2.41 s | 6.09 s |
| Playwright + Chromium cold start | 0.47 s | 0.45 s | 0.49 s |
| PDF generation | 0.75 s | 0.70 s | 0.84 s |
| Ten DB reads, per-read average | 0.0106 s | 0.0100 s | 0.0117 s |
| Peak process-tree RSS | 1,029.2 MiB | 1,014.7 MiB | 1,041.2 MiB |

These figures are local fixture measurements, not general performance guarantees. RSS includes the Random Forest model, browser, Flask process and test harness. The application has bounded requests/time/concurrency but no hard OS CPU or memory quota. No comparable original implementation benchmark was supplied.

## Security assessment and remaining limits

- Safe-network code validates and pins DNS results, rejects private/reserved destinations, and revalidates redirects. Browser requests route through the safe fetcher, with fresh contexts, GET-only policy, download and WebSocket restrictions, and bounded request/time/byte limits. This is application-level control, not an OS-enforced egress sandbox.
- Flask CSRF protection, secure session defaults, input limits, SQL parameterization, template escaping and safe graph text rendering are covered by code review/tests. The app has no authentication, authorization or per-client rate limiter; keep it on loopback for a single trusted operator.
- Optional reputation/information services are disabled by default. Sharing a URL with a third party can expose investigation data.
- Hashes detect changes relative to stored local manifests; they do not establish legal chain of custody.
- Rule scores and Random Forest outputs are not calibrated probabilities. Dataset holdout metrics are documented in `docs/ml-model-evaluation.md`; they do not establish accuracy on future/live campaigns.
- DNS/TLS failures and some external integrations are tested using controlled mocks; these results do not establish live-internet reliability.
- Poppler is optional and unavailable in this environment, so two PDF text-layout assertions remain skipped.
- The product is suitable for a controlled academic demonstration, not production deployment or multi-user operation.

## Release decision

**PhishTrace 2.0 demo build is verified for local academic demonstration** in `E:\PT\PhishTrace`. The complete test suite and controlled UI/browser E2E pass, with the two documented optional PDF checks skipped. This is not a production-security release. Launch this exact folder using `RUN_PHISHTRACE.bat`; if the browser shows the older UI, stop any older PhishTrace server and reopen the loopback address after launching this copy.
