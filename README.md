# PhishTrace 2.0 (local demonstration build)

PhishTrace is a local Flask workbench for examining one URL at a time. It stores structured observations in SQLite and derives an explainable heuristic assessment, evidence graph, timeline, and PDF report. It is intended for an authorized academic demonstration on a trusted local machine; it is not a hosted or multi-user service.

A heuristic point score is not a probability, proof of phishing, or assurance that a site is safe. The supplied labeled datasets and their benchmark are documented in [the model evaluation report](docs/ml-model-evaluation.md). The Random Forest also displays its raw 0–1 model score and validation threshold; that value is uncalibrated and is not a probability. The latest non-browser suite result and browser-test limitations are recorded in [Phase 6 verification](docs/phase6-verification.md).

## Implemented

- URL parsing and normalization, IDNA/Punycode, IP/user-info indicators, bounded query checks, limited mixed-script/confusable checks, brand-reference leads, and Public Suffix List registered-domain comparison.
- Bounded DNS and TLS observations and DNS-pinned HTTP(S) requests with public-address checks, redirect revalidation, response limits, loop detection, and retained redirect-hop evidence.
- Static HTML parsing and a Playwright rendered-page collector. The browser collector runs in a fresh context and routes requests through the safe fetcher. It was exercised by controlled local Chromium fixtures; no external page requests were made.
- Evidence records, additive SQLite migrations (schema version 4), rule hits with evidence references, a graph and timeline, PDF reports with SHA-256 metadata, and JSON/CSV exports.
- Optional local Random Forest URL advisory trained from the supplied PhishTank and PhiUSIIL datasets. It runs without target-network access and displays a raw uncalibrated 0–1 model score, prediction and decision threshold separately from evidence-based heuristic scoring. It never converts an incomplete case into a final risk verdict.
- Optional RDAP, WHOIS, VirusTotal, and URLhaus adapters. External sharing is disabled by default and requires explicit configuration.
- Optional reputation lookups can run even when the submitted target no longer resolves; the target itself is still not fetched unless public-destination validation succeeds. A positive match is retained as evidence, not a calibrated score contribution.

## Requirements and installation

Python 3.10+ is required. Use a virtual environment. On Windows, the one-click scripts in this folder are the easiest option: run `SETUP_PHISHTRACE.bat` once, then `RUN_PHISHTRACE.bat`. Setup installs both app and optional evaluation/ML requirements. The scripts work relative to their own folder, `E:\PT\PhishTrace`.

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m playwright install chromium
```

**macOS/Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m playwright install chromium
```

Playwright and Chromium are required for rendered-page inspection. If unavailable, rendered inspection is reported as incomplete; it must not be read as a clean result. Poppler's `pdftotext` is optional and only needed for two PDF text-layout tests.

## Configuration

Copy `.env.example` to a private environment file if useful, then set variables in your shell or deployment environment. PhishTrace does not automatically load `.env` files. Never commit keys or investigation secrets. If `PHISHTRACE_SECRET_KEY` is omitted, the app uses a random process-local key; sessions are invalidated when the process restarts. Set a private random key for stable local sessions.

```powershell
$env:PHISHTRACE_SECRET_KEY = (python -c "import secrets; print(secrets.token_urlsafe(48))")
$env:PHISHTRACE_DB = "C:\path\to\phishtrace.sqlite3"
```

Network, browser, risk thresholds, rule weights, registry, brand references and optional intelligence controls are listed in `.env.example`. `PHISHTRACE_SESSION_COOKIE_SECURE=1` should be set only when the app is served over HTTPS. VirusTotal/URLhaus send target information to third parties and require explicit sharing/terms acknowledgements; keep them disabled for private investigations unless permitted.

The local Random Forest advisory is enabled by default when its saved artifact and scikit-learn are available. It sends no URL to a network service. Set `PHISHTRACE_ML_ENABLED=0` to disable it. Its held-out benchmark results and limitations are in [the model evaluation report](docs/ml-model-evaluation.md).

## Initialize and run

The app initializes or migrates the configured SQLite database additively on startup. Default storage is `database/phishtrace.sqlite3`; reports are written to `reports/`, and screenshots (if captured) to `screenshots/`.

```powershell
python app.py
```

On Windows, alternatively double-click `RUN_PHISHTRACE.bat`. Open <http://127.0.0.1:5000>. Use the copy inside `E:\PT\PhishTrace`; stop any older PhishTrace server before starting this one. Press Ctrl+F5 to bypass a cached older UI. The built-in server binds to loopback with debug mode disabled. Use only URLs you are authorized to inspect. Submitting a URL triggers bounded DNS and public-network requests. Private, reserved, loopback, and link-local destinations are blocked.

## Tests

```powershell
python -m pytest -q
```

The tests use controlled fixtures and mocks; no active phishing websites are visited. Current result: **110 passed, 2 skipped**. The two skips require optional Poppler `pdftotext`. Run `python review_ii/run_controlled_e2e.py` for the controlled UI flow or `python evaluation/phase6_benchmark.py` for the five-run benchmark. Screenshots and reports are in `phase6_artifacts/`.

## Security and operating limits

- Local trusted operator only: no authentication, authorization model, or per-client rate limiter. Do not expose this development server to a network or the public internet.
- CSRF tokens protect state-changing form requests; session cookies are HttpOnly and SameSite=Lax. The Secure cookie flag is configurable for HTTPS deployments.
- Destination validation and connection pinning reduce SSRF/DNS-rebinding risk. Browser isolation has application-level request controls, but no hard OS-enforced CPU/RSS quota; do not treat it as a production sandbox.
- URL submission is limited to 1 MiB at Flask level and analysis stages have bounded inputs/timeouts. No file-upload endpoint exists.
- HTML output uses Jinja escaping and graph rendering uses DOM text APIs. SQL values are parameterized; dynamic sort identifiers are allowlisted.
- PDF output is generated from stored analysis data. Treat reports and screenshots as sensitive investigation artifacts.
- API credentials are read from environment variables; none belong in source or `.env.example`.
- The current environment meets the declared Flask/Werkzeug floors and `pip check` reports no broken requirements. A prior `pip-audit` run reported no known vulnerabilities; a repeat scan may be unavailable when the advisory service cannot be reached. This does not establish production security.
- Hashes detect changes relative to the retained local manifest; they are not signatures, external immutable storage, or legal chain-of-custody certification.

## Documentation

- [Architecture and safety boundary](docs/architecture.md)
- [Research paper compliance matrix](docs/research-paper-mapping.md)
- [Random Forest dataset and evaluation report](docs/ml-model-evaluation.md)
- [Phase 6 verification and release decision](docs/phase6-verification.md)
- [Phase 6 release notes](docs/release-notes-2.0.md)
- [Earlier audit and repair plan](AUDIT_AND_REPAIR_PLAN.md)

