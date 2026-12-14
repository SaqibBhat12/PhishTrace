# PhishTrace Phase 0 Audit and Repair Plan

## Scope and source preservation

The supplied RAR archive has been copied byte-for-byte to `PhishTrace_original_backup.rar` before any source changes. Its `PhishTrace/` project is unpacked in this workspace. The archived `.venv`, bytecode caches, and compiled Python files were excluded from extraction; the existing SQLite database, PDFs, screenshots, source, tests, and documentation were retained. The original RAR remains at its supplied location.

## Architecture found

- A Flask application in `app.py` coordinates intake, bounded analysis, persistence, detail/archive routes, report downloads, and failure handling.
- Analysis modules parse URLs, validate and pin public DNS destinations, collect DNS/TLS observations, manually follow bounded redirects, parse fetched HTML without executing scripts, derive a rule score, build evidence, and correlate graph/timeline views.
- SQLite is the persistence layer. `database/schema.sql` defines normalized observation tables, while the database helper stores the full JSON result and migrates older local data.
- ReportLab generates PDFs and SHA-256 sidecars; downloads verify stored report hashes.
- Jinja templates, local CSS, and JavaScript provide the responsive dashboard and interactive evidence graph.
- Seven pytest files cover analysis, routes, risk, network safety, persistence, reports, and regression cases. `review_ii/` contains a prior implementation status, verification checklist, local end-to-end runner, screenshots, and one controlled report artifact.

## Paper alignment and material differences

The paper describes the same evidence-first Flask/SQLite pipeline, URL and DNS/TLS observations, bounded redirects, traceable heuristic scoring, graph, timeline, and PDF. It explicitly says the weights are hand-set and uncalibrated, evaluation covers one benign Gmail case, and phishing/benign labeled-dataset evaluation remains future work. Therefore the project must not claim calibrated accuracy or a validated detector.

The paper says Playwright/Chromium renders target pages, captures rendered DOM and screenshots, and discusses WHOIS/registration details and a chain-of-custody log as future or intended functionality in different sections. The checked-in implementation instead uses static HTML parsing, has no target-page screenshot/browser capability, no WHOIS/reputation collection, and only hashes report artifacts. Its README and review checklist disclose these limits. A remote browser feature must stay out unless isolation can be shown to meet the brief's SSRF and non-submission requirements.

Other requested detail needing verification during repair includes IDNA/mixed-script/homoglyph coverage, public-suffix-aware domain comparison, completeness of DNS/TLS and redirect evidence references, evidence-integrity logging beyond report hashing, and whether PDF sections are strictly derived from the stored evidence rather than duplicated result fields.

## Baseline

Command: `py -m pytest -q` on Windows Python 3.11 from the extracted project.

Result: **59 passed, 2 failed**. Both failures are PDF text/layout assertions in `tests/test_audit_regressions.py` and stop before checking generated PDF content because the tests invoke `pdftotext`, which is not installed/on PATH on this host (`FileNotFoundError`). This is an environment-dependent test harness failure; it does not establish a PDF generation defect. The README's claim of 61 passing tests is not true for this environment until a portable PDF text extraction path is provided or the documented test environment is made explicit.

## Repair plan

1. **Phase 1 — backend correctness and safe analysis:** inspect each collector and orchestration branch against its existing tests; correct demonstrated URL canonicalization, parsing, public-suffix/domain comparison, redirect, DNS/TLS status, and failure-state gaps while preserving the current Flask/SQLite architecture and bounded network controls.
2. **Phase 2 — intelligence and honest capability boundaries:** improve static page observations and URL indicators that can be implemented safely. Record explicit unavailable status for unsupported WHOIS/reputation or browser-rendered observations. Do not add an unsafe browser or claim screenshots/JS inspection.
3. **Phase 3 — risk rules:** replace implicit/arbitrary presentation where needed with a documented, configurable rule registry; ensure each distinct hit is scored once and cites real evidence IDs, failed core collection produces INCONCLUSIVE, and thresholds/weights are openly heuristic. Do not claim dataset calibration without labeled data and measured results.
4. **Phase 4 — evidence, correlation, and reporting:** keep a single evidence source for risk, graph, timeline, and report; add verifiable evidence integrity records within reasonable project scope, migrations, and report consistency checks. Clearly state that hashes are not legal chain-of-custody certification.
5. **Phase 5 — UI:** audit existing interactions against the requested dashboard/workspace; improve only concrete gaps while retaining responsive and accessible controls.
6. **Phase 6 — verification and deliverables:** make the test suite portable on Windows, add controlled fixtures for each identified regression without visiting live malicious URLs, rerun tests and the local-only E2E workflow where dependencies permit, then update README, architecture diagram, and paper-to-implementation mapping with tested status and limitations.

At each phase, record changed files, observed fixes, and test outcomes here or in the project status documentation. Do not mark a feature implemented until verified.

## Phase results — 19 November 2026

- **Phase 1 — backend correctness:** added PSL-based registered-domain comparison and subdomain counts, IDNA/Punycode/mixed-script/common-confusable URL indicators, multi-pass percent-decoded sensitive-term checks, and CNAME lookup. Redirects preserve initial/final and per-hop registered-domain comparisons. Network safety controls remain in `safe_network.py`.
- **Phase 2 — collection scope:** cross-subdomain form/script/link checks now use the registered domain when known. WHOIS/RDAP and reputation are explicitly recorded as unavailable; TLS not attempted is recorded as not applicable. Static parsing remains the safe page-inspection boundary; remote browser rendering/screenshots remain outstanding.
- **Phase 3 — risk rules:** added a rule registry with descriptions, signal families, conditions, defaults, explanations, and test categories; JSON point overrides are validated and bounded. Positive rules point to factual evidence IDs. Redirect-domain changes are scored once as a single rule. Existing weights remain uncalibrated heuristic points; no labeled dataset was supplied.
- **Phase 4 — evidence and reports:** graph nodes/edges carry evidence references, with exact-value matching to avoid substring-only false correlations. Added SHA-256 evidence entries and a separately persisted linked-log manifest, SQLite schema version 3, an additive migration, case-page verification, and report disclosure. This does not make SQLite immutable or certify legal custody.
- **Phase 5 — interface:** preserved the existing Flask dashboard and responsive graph; the investigation view now exposes integrity verification, PSL values, unsupported intelligence status, and registered-domain comparisons. This pass did not replace the existing visual system.
- **Phase 6 — verification:** `py -m pytest -q` baseline was 59 passed/2 failed on Windows because `pdftotext` was missing. The suite now skips those two Poppler-only text assertions when that executable is absent. The last verified run after repairs: **67 passed, 2 skipped** (controlled fixtures, Python 3.11, Windows). `compileall` completed successfully. Playwright/Chromium E2E was not run in this environment.

## Remaining work that cannot be claimed complete

Target-page Playwright screenshots/rendered DOM, WHOIS/RDAP/registrar age, reputation/threat-intelligence integrations, brand identity matching, labeled-data metrics, and externally signed/immutable custody records remain unimplemented. Implementing target-page browser inspection still requires a runtime that can prove isolation, per-request destination validation, and DNS-rebinding protection. These limitations are also listed in `docs/research-paper-mapping.md` and the README.
