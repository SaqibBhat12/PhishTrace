# Phase 2 operation notes

## Browser runtime

Install project dependencies from `requirements.txt`, then provision the Playwright-managed Chromium build once for the user account that runs Flask:

```powershell
python -m pip install -r requirements.txt
python -m playwright install chromium
```

Rendered inspection is enabled by default. Set `PHISHTRACE_PLAYWRIGHT_ENABLED=0` to disable it; cases without a completed rendered inspection remain INCONCLUSIVE. Screenshots are saved under `screenshots/` by default and can be disabled with `PHISHTRACE_BROWSER_SCREENSHOTS=0`.

The bounded settings are `PHISHTRACE_BROWSER_NAV_TIMEOUT_MS`, `PHISHTRACE_BROWSER_TOTAL_TIMEOUT_MS`, `PHISHTRACE_BROWSER_MAX_REQUESTS`, `PHISHTRACE_BROWSER_MAX_RESPONSE_BYTES`, `PHISHTRACE_BROWSER_MAX_TOTAL_BYTES`, and `PHISHTRACE_BROWSER_MAX_CONCURRENT`. Their values are clamped by `config.py`.

## Brand references

The bundled `modules/brand_reference.json` is a starter list. To use an analyst-maintained JSON list, set `PHISHTRACE_BRAND_REFERENCE_FILE` to a file shaped as:

```json
{"schema_version":1,"brands":[{"name":"Example Brand","domains":["example.com"]}]}
```

Matches are evidence-only. A name or visual resemblance alone is never labeled as confirmed impersonation and adds no risk points.

## Optional domain intelligence

RDAP, WHOIS fallback, VirusTotal and URLhaus are off unless explicitly enabled. API credentials must be environment variables:

- RDAP: `PHISHTRACE_RDAP_ENABLED=1`
- Optional python-whois fallback: `PHISHTRACE_WHOIS_FALLBACK_ENABLED=1` (requires the optional `whois` package to be available)
- VirusTotal: `PHISHTRACE_VIRUSTOTAL_ENABLED=1`, `PHISHTRACE_VIRUSTOTAL_API_KEY`, `PHISHTRACE_VIRUSTOTAL_NONCOMMERCIAL_ACK=1`
- URLhaus: `PHISHTRACE_URLHAUS_ENABLED=1`, `PHISHTRACE_URLHAUS_AUTH_KEY`, `PHISHTRACE_URLHAUS_FAIR_USE_ACK=1`
- Explicitly permit sharing identifiers with those services: `PHISHTRACE_INTEL_SHARE_TARGETS=1`

The VirusTotal public API is restricted to noncommercial use and has a four-requests-per-minute limit; commercial users need an appropriate premium agreement. URLhaus community API use is under fair-use terms and commercial usage may require its enhanced API. Review the current provider terms before enabling. URLhaus is for malware-distribution intelligence, not phishing classification. Target identifiers are sent only when their provider and target-sharing options are enabled.

Disabled/unavailable integrations are recorded as such. Their absence never yields a clean result.
