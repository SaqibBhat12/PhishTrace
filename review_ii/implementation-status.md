# PhishTrace — Implementation Status
## Semester Integrated Project Progress Review-II

**As of 9 October 2026** · **Automated tests: 61 passed** · **Controlled browser E2E: passed**

## Summary

PhishTrace is a local Flask workbench for URL parsing, bounded redirect/page collection, DNS/TLS observations, evidence-backed heuristic scoring, a graph/timeline, SQLite persistence and PDF reports. The weighted progress below is **90%**, calculated only from the 20 explicit requirements in the ledger—not from a guessed impression of overall completeness.

In this ledger, a completed requirement earns all assigned points, a partially completed requirement earns 50%, and an unimplemented requirement earns zero. Partial credit is used where code and controlled/error paths exist but a significant real successful path was not exercised.

## Weighted requirement ledger

| Area | Explicit requirement | Weight | Status | Earned | Verification basis |
|---|---|---:|---|---:|---|
| URL analysis | HTTP(S) parsing, normalization, host/path/port/query/IDNA extraction | 8 | Completed | 8 | URL parser tests and controlled local case |
| URL analysis | Explainable URL-structure indicators, not an automatic verdict | 4 | Completed | 4 | Indicator tests and controlled local case |
| URL analysis | Malformed input, length, control-character and query bounds | 3 | Completed | 3 | URL validation/environment-bound tests |
| Domain/DNS | Public-address validation and A/AAAA/MX/NS/TXT outcome handling | 8 | Partially completed | 4 | Mocked and safety tests pass; no live authoritative DNS result tested in this review |
| Domain/DNS | HTTPS certificate details verified using system trust | 4 | Partially completed | 2 | Unavailable/error path tested; no successful trusted controlled HTTPS handshake tested |
| Domain/DNS | Persist DNS/certificate outcomes and migrate legacy records | 3 | Completed | 3 | Persistence, migration and reopen tests |
| Redirect | SSRF-safe pinned fetch and per-hop destination revalidation | 6 | Completed | 6 | Safety/mocked tests and a real loopback HTTP fixture fetch |
| Redirect | Bounded following, loops, limits, blocked/unavailable outcomes, response retention | 6 | Completed | 6 | Redirect regressions and real local 302 hop |
| Redirect | Record and persist hop outcome/timestamp | 3 | Completed | 3 | Controlled E2E timestamp and relational persistence tests |
| Webpage analysis | Static title/text/form/field/link/script/resource extraction | 7 | Completed | 7 | Parser tests and controlled local page |
| Webpage analysis | Malformed-reference and configured-cap gaps are surfaced | 4 | Completed | 4 | Malformed-reference/cap tests and partial E2E result |
| Webpage analysis | Sandboxed browser rendering, dynamic DOM analysis and remote-page screenshots | 4 | Unimplemented | 0 | No remote browser/rendering feature exists; page JavaScript is not executed |
| Evidence/risk | Structured evidence with provenance, time, severity and collection status | 6 | Completed | 6 | Evidence regressions and 26-record local E2E result |
| Evidence/risk | Explainable distinct-rule score, boundaries and 100-point cap | 6 | Completed | 6 | Boundary/dedup/corroboration tests; local points reconciled to 3 positive rules |
| Evidence/risk | Unsafe/unverifiable core inspection cannot appear low-risk | 5 | Completed | 5 | Block/DNS-timeout/fetch-failure/legacy-status tests; E2E was inconclusive |
| Correlation/reporting | Evidence graph, text alternative, interactive controls and bad-data fallback | 6 | Completed | 6 | Graph tests and browser zoom/wheel/reset/drag/keyboard/fallback checks |
| Correlation/reporting | UTC analysis timeline with source/order | 4 | Completed | 4 | 7 local events verified in chronological order |
| Correlation/reporting | SQLite history, detailed observations, migration and atomic writes | 5 | Completed | 5 | Reopen, migration, rollback and case-history/evidence-search tests |
| Correlation/reporting | Paginated PDF, Unicode, graph/evidence/timeline, hash and mismatch repair | 5 | Completed | 5 | PDF regressions plus actual 8-page download/text/hash/browser verification |
| Correlation/reporting | Dashboard, intake, detail, history/evidence/report archives, API and report download | 3 | Completed | 3 | Flask route tests and controlled-browser checks of every workspace page |
| **Total** | **20 explicitly weighted requirements** | **100** |  | **90** | **84 completed + 12 partial × 0.5 + 4 unimplemented × 0** |

### Arithmetic

```text
Weighted progress = (completed weight + 0.5 × partial weight + 0 × unimplemented weight)
                    ÷ total weight × 100
                  = (84 + 0.5 × 12 + 0 × 4) ÷ 100 × 100
                  = 90%
```

The 90% figure applies only to the explicit weighted requirements above. It does not mean that all possible product features are 90% complete.

## Feature state

### Completed within the defined scope

- URL parsing/normalization, explainable indicators and bounded input validation.
- Safe public-destination checks, pinned HTTP requests, bounded redirects, per-hop revalidation and last-response retention.
- Static webpage extraction, malformed-reference reporting and extraction-cap disclosures.
- Structured evidence, explicit detected/not-detected/unavailable states and distinct-rule heuristic scoring.
- Inconclusive outcomes when core inspection is incomplete; legacy low labels are not presented as confirmed safe.
- Evidence graph and text alternative, accessible graph controls, chronological UTC analysis timeline.
- SQLite persistence/history, atomic writes and additive schema migration.
- Local workspace pages (dashboard, intake, case detail, history, evidence register, report archive and About), JSON API and PDF route.
- Paginated PDF reporting, bundled Unicode font, SHA-256 metadata/verification and corrupted-report regeneration.
- Case-ID search in the evidence register, verified during this review after fixing the database query.

### Partially completed / needs further validation

- DNS resolver code, per-record outcomes and persistence are implemented and mocked/error paths are tested; this review did not query a controlled authoritative DNS server or make a live public DNS lookup.
- TLS verification and unavailable reporting are implemented; a successful trusted handshake against a controlled certificate was not tested in this review.
- Production-network behavior remains tested through controlled mocks and unit tests. The live HTTP path in the E2E was a loopback fixture under a process-local test allowlist; it is not an external-network penetration or deployment test.

### Unimplemented

- Sandboxed browser to render a remote page or inspect JavaScript-generated content.
- Remote target screenshots or visual comparison.
- WHOIS/domain-registration age, reputation or threat-intelligence feeds; script execution; form submission; executable download.
- Attribution of ownership/intent or legal chain-of-custody attestation.

## Verified result snapshot

- **Automated suite:** 61 passed; Python compilation, JavaScript syntax and dependency consistency checks passed.
- **Controlled local case:** 2 HTTP requests (`/start` and `/fixture`), 1 followed 302, title `Controlled Local Fixture`, one form/password field/external form/external script/malformed reference, 26 evidence rows, 8 graph nodes, 7 graph edges and 7 chronological timeline events.
- **Assessment:** 37 observed heuristic points from a password field (+8), external form action (+25) and external script (+4). It is labelled **INCONCLUSIVE** because core page inspection was incomplete; it is not a claim that a real website is malicious.
- **Browser/report:** graph interactions, route/archive searches, mobile case view at 390 pixels, PDF download and SHA-256 verification passed. The report contains 8 pages. No malicious target was visited, no DNS query was made and no external browser request occurred.

Full details, exact module tests, screenshots and limitations are in [`verification-checklist.md`](verification-checklist.md). The machine-readable controlled-run result is [`controlled-e2e-results.json`](controlled-e2e-results.json); the actual generated PDF is [`artifacts/controlled-local-investigation.pdf`](artifacts/controlled-local-investigation.pdf).
