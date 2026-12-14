# PhishTrace

**PhishTrace: A Lightweight Forensic Analyzer for Suspicious URLs** is a local Flask investigation workbench based on the supplied project documentation. It turns an individual URL analysis into structured observations, an explainable heuristic score, a relationship graph, an analysis timeline, and a downloadable PDF.

> A risk score is a heuristic—not a probability or proof of phishing. A password/login form alone is not evidence of maliciousness. The tool does not submit forms, run page JavaScript, download executable files, or claim legal chain of custody.

## Implemented modules

1. **URL analysis:** URL normalization and component parsing; IP-host, user-info, Unicode/IDNA, encoded, long, many-subdomain and sensitive-term indicators. Keyword and length findings are low-weight and are not treated as proof.
2. **Domain/DNS analysis:** system address resolution and dnspython A/AAAA/MX/NS/TXT lookups, with per-record timestamps and distinct observed/no-data/error/unavailable outcomes; verified TLS certificate subject, issuer, validity, and protocol where available.
3. **Redirect analysis:** manually bounded HTTP redirect traversal, per-hop timestamps, status/destination recording, normalized loop detection, unsafe-destination blocks, strict hop limits, and bounded response reads.
4. **Webpage analysis:** static BeautifulSoup extraction of title/text/forms/password fields/form destinations/links/scripts/embedded resources. Malformed URLs are skipped and recorded; extraction caps are exposed as limitations.
5. **Evidence and risk:** unique evidence IDs, investigation ID, source, observation time, severity, details and collection status; transparent distinct-rule additive score capped at 100.
6. **Correlation and reporting:** Evidence graph with distinct forms/no self-links, an accessible text relationship list, collection/analysis timeline, persistent SQLite records, searchable case/evidence/report archives, paginated PDF report, bundled DejaVu font, and SHA-256 sidecar/metadata verified before download.

## Install

Python 3.10+ is supported; this workspace was verified on Python 3.12.3. From the project folder:

```bash
cd PhishTrace
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The environment template is `.env.example`. No API keys, paid service, external database, or cloud deployment are required. The bundled DejaVu font files and license are in `assets/fonts/`; PDF text glyphs not present in the font are replaced with visible Unicode code-point tokens and reported as a limitation rather than silently dropped.

## Launch

```bash
cd PhishTrace
source .venv/bin/activate
python app.py
```

Open **http://127.0.0.1:5000** in a browser on the same machine. The server binds to loopback by default. For a LAN-exposed deployment, add appropriate authentication and network controls first; this prototype is intended for local use.

## Safe end-to-end test

Run the deterministic automated workflow (network requests are mocked; tests do not visit a malicious site):

```bash
cd PhishTrace
source .venv/bin/activate
pytest -q
```

To manually inspect a harmless public test page, submit `https://example.com/` from the local dashboard. This makes real DNS/HTTPS requests and can produce partial findings if the network, DNS, or site is unavailable. **Do not submit a URL unless you are authorized to investigate it.** Private, loopback, link-local, reserved, local and internal destinations are intentionally blocked.

## Data locations

- SQLite database: `database/phishtrace.sqlite3`
- PDF reports: `reports/<investigation-id>.pdf`
- SHA-256 sidecar: `reports/<investigation-id>.pdf.sha256`
- Review artifacts and genuine app/PDF screenshots: `review_ii/screenshots/`. The app does not capture remote target-page screenshots.

Set `PHISHTRACE_DB` to change the database file. See `.env.example` for bounded network settings (timeouts, redirect count, response bytes and concurrency). These can be exported as environment variables before launching.
The schema is versioned and performs additive migrations for the earlier local prototype database; legacy records that lack detailed observations are marked as incomplete rather than filled with invented findings.

## Risk scoring

Each distinct configured rule contributes once; the total is capped at 100. Default categories: **LOW RISK 0–19**, **SUSPICIOUS 20–59**, and **HIGH RISK 60–100 only when at least two independent signal families corroborate**. At/above the high-risk numeric threshold without two families, the outcome remains SUSPICIOUS. Thresholds are configurable within bounds in `config.py`; rule weights and explanations are in `modules/risk_engine.py`. The numeric score is observed heuristic points, not a classifier probability. If core URL validation, redirect/fetch or static-page inspection is incomplete, observed points may be retained but the final category is **INCONCLUSIVE**. DNS/TLS errors themselves add or subtract no points. A LOW RISK result is not a safety guarantee.

## Security and known limitations

- Only `http` and `https` are accepted. URL user-information is never fetched.
- The target is resolved before connection; every resolved address must be globally routable. Requests connect to the validated IP directly (DNS-pinned socket), preserve the hostname for HTTP Host/TLS verification, and revalidate each redirect before following it. Local/private/loopback/link-local/reserved/internal ranges are rejected. DNS validation failure is reported as unavailable, not as proof that a destination is malicious or safe.
- Redirect, connection/read time, response-size and concurrent investigation bounds are applied. TLS verification uses the system trust store and is not disabled.
- **Remote-page browser inspection is intentionally not implemented.** A regular browser is not a malware sandbox and the runtime does not guarantee the required network isolation. Static parsing is safer, but does not render script-generated content and no screenshot is produced. The local PhishTrace interface itself supports interactive graph pan/zoom and keyboard node movement; that is separate from inspecting remote pages.
- This prototype does not collect WHOIS/registration dates, threat intelligence, reputation feeds, or claim ownership/intent. DNS/TLS/page observations can be unavailable. External links/scripts are recorded but not fetched.
- The timeline contains PhishTrace observation/analysis times in UTC, not timestamps from the remote site.
- The PDF SHA-256 is written to the adjacent `.pdf.sha256` file and database metadata; the download route rechecks bytes and regenerates mismatches. This verifies that artifact's bytes only and does not by itself establish chain of custody.
- The UI is designed for a trusted local operator. Do not expose this unauthenticated development server to the public internet.

## Tests

`tests/` covers URL parsing and bounds, risk outcomes, controlled DNS/TLS states, SSRF/redirect behavior, malformed HTML, graph generation, SQLite migration/atomicity, PDF integrity and app routes. The current suite has **61 passing tests**. `review_ii/run_controlled_e2e.py` additionally runs a local-only HTTP fixture with a test-process allowlist override; Chromium checks workspace routes, evidence case-ID search, graph controls, a 390-pixel mobile view and actual PDF download. That runner makes two loopback HTTP requests, stubs DNS/TLS, blocks external browser requests, and does not contact malicious or public target sites.

## Project structure

```text
PhishTrace/
  app.py, config.py, requirements.txt, README.md, .env.example
  modules/        URL, SSRF-safe transport, DNS/TLS, redirects, HTML, evidence, risk, graph, PDF
  database/       SQLite helper and schema
  templates/      responsive dashboard, intake, investigation, history, evidence, reports and About pages
  static/         local CSS and interactive SVG evidence graph
  tests/          61 unit, security, persistence and workflow tests
  review_ii/       weighted progress status, verification checklist, local E2E runner and genuine screenshots/PDF
  reports/        generated PDF and SHA-256 files
```
