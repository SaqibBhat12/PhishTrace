# PhishTrace architecture

Both static collection and Chromium requests are brokered through the existing public-IP validator and pinned socket client. The submitted URL remains in memory while collection runs; credentials and credential-like query values are redacted before evidence creation, reporting and persistence. Risk is an additive, distinct-rule heuristic; evidence links each fired rule to supporting observations. A local URL-only Random Forest provides a separate advisory and never changes the heuristic score or category.

```mermaid
flowchart TD
    Analyst[Local analyst] --> UI[Flask and Jinja interface]
    UI --> Orchestrator[Analysis orchestrator]
    Orchestrator --> URL[URL parser and indicators]
    Orchestrator --> Safety[Public destination validator and DNS pinning]
    Safety --> Domain[DNS and TLS collector]
    Safety --> HTTP[Bounded HTTP and redirect collector]
    HTTP --> HTML[Static HTML extractor]
    Orchestrator --> Browser[Fresh Playwright context]
    Browser --> Router[Request interception broker]
    Router --> Safety
    Browser --> Rendered[Rendered DOM and screenshot]
    Orchestrator --> Intelligence[Optional RDAP and reputation adapters]
    Domain --> Intelligence
    URL --> Risk[Rule registry and heuristic points]
    URL --> ML[Local Random Forest URL advisory]
    Domain --> Risk
    HTTP --> Risk
    HTML --> Risk
    Rendered --> Risk
    URL --> Evidence[Structured evidence records and fired-rule links]
    Domain --> Evidence
    HTTP --> Evidence
    HTML --> Evidence
    Rendered --> Evidence
    Intelligence --> Evidence
    Risk --> Evidence
    ML --> Evidence
    Evidence --> Graph[Evidence graph]
    Evidence --> Timeline[Collection timeline]
    Evidence --> Integrity[SHA-256 linked evidence log]
    Evidence --> SQLite[(SQLite store)]
    Graph --> SQLite
    Timeline --> SQLite
    Integrity --> SQLite
    SQLite --> PDF[ReportLab PDF and SHA-256 digest]
    SQLite --> UI
```

## Browser security boundary

- Chromium uses a fresh context per investigation, no saved state, no permissions, blocked service workers, disabled downloads, and no browser interaction beyond loading the submitted page and reading its DOM.
- All HTTP(S) routes are intercepted. The callback calls `safe_network.safe_fetch`, which validates public addresses and pins the TCP connection. Redirect destinations are followed through explicit navigation steps, each passing through the same check. Chromium host resolution is disabled so page directives cannot independently resolve hosts.
- Only GET requests are allowed. Form methods, downloads, WebSockets, WebRTC, EventSource, beacons, popup creation, unsupported protocols, and script-triggered top-level navigations are blocked. Forms are never submitted and no credentials are entered.
- Request count, individual and aggregate response bytes, concurrency, navigation time and total wall time are bounded. Chromium is limited to two renderer processes and a 128 MB V8 heap. Images, media and fonts are represented by their DOM URL/domain relationships but not fetched. These controls bound normal workload; the current Windows runner has no hard OS-enforced CPU/RSS quota. Deploy it in a constrained worker/container if a hard quota is required.
- Screenshots are enabled by default and can be disabled with `PHISHTRACE_BROWSER_SCREENSHOTS=0`. Treat captures as investigation evidence because page content can include personal information.

## Collection and decision stages

1. Parse and normalize the URL with UTS-46 IDNA handling, PSL registered-domain context, and advisory Unicode/brand/port observations.
2. Validate a public destination and collect DNS/TLS observations. Missing required DNS/TLS data prevents a final risk band.
3. Follow bounded static HTTP redirects with each hop retained.
4. Parse bounded static HTML and inspect the rendered DOM in a fresh routed Chromium context.
5. Compare hostname and rendered-page brand claims against `modules/brand_reference.json` (or `PHISHTRACE_BRAND_REFERENCE_FILE`). A mismatch is a review lead, not proof of impersonation and has no risk points.
6. Run configured domain-intelligence adapters; unavailable optional sources are never treated as clean.
7. Derive `min(100, sum(distinct fired-rule weights))`; unusual-port and the small Phase 1 brand-host signals have zero points. Final bands require completed destination validation, DNS/TLS, redirects, static HTML and rendered inspection. Otherwise the outcome is INCONCLUSIVE.
8. Redact URL credentials and secret-like query values, attach evidence IDs, build graph/timeline, persist the redacted case in SQLite and generate its PDF.

## Optional local URL model

- The saved Random Forest artifact is loaded locally and verified against its SHA-256 model card. No URL is sent to a service for this prediction.
- It uses 19 URL-structure features and emits a binary `PHISHING_LIKE_URL` or `NO_PHISHING_LIKE_URL_PATTERN` advisory. The app records model output as linked evidence, but it is not a forensic observation about the destination and it does not contribute risk points or resolve incomplete collection.
- It is enabled by default when the artifact and scikit-learn are available. Set `PHISHTRACE_ML_ENABLED=0` to disable it. Evaluation details and limitations are in [the model report](ml-model-evaluation.md).

The explicit `investigation_state` values are `completed`, `partially_completed`, `failed`, `skipped_for_safety`, and `inconclusive`. The older `status` field remains for compatibility.

## Optional domain intelligence

- RDAP and WHOIS fallback are disabled unless configured. Local DNS and certificate collectors are exposed as structured adapters; each source reports `observed`, `no_data`, `unavailable`, `skipped`, or `not_applicable` explicitly.
- VirusTotal is opt-in and requires `PHISHTRACE_VIRUSTOTAL_API_KEY`, `PHISHTRACE_VIRUSTOTAL_NONCOMMERCIAL_ACK=1`, and `PHISHTRACE_INTEL_SHARE_TARGETS=1`. The VirusTotal public API forbids commercial product/service use and documents limits of four requests/minute and 500/day ([official API limits](https://docs.virustotal.com/reference/public-vs-premium-api), [official terms](https://docs.virustotal.com/reference/getting-started)).
- URLhaus is opt-in and requires `PHISHTRACE_URLHAUS_AUTH_KEY`, `PHISHTRACE_URLHAUS_FAIR_USE_ACK=1`, and target-sharing permission. Its community API has fair-use terms; commercial use may need the commercial API. It tracks malware distribution, not phishing clearance ([official URLhaus API documentation](https://urlhaus.abuse.ch/api/)).
- External intelligence sends the selected domain or, for URLhaus, the submitted URL to that service. Keys stay in environment variables. Caching, bounded timeouts and local rate limits are enabled. A skipped, unavailable or no-data answer is never interpreted as safe.

## Remaining boundaries

- Brand references are small and analyst-maintained; the comparison is an explainable lead generator, not an impersonation classifier.
- Images, media and fonts are not downloaded; their URL relationships are collected from DOM attributes only.
- Certificate issuer/validity fields are available when the TLS collector can decode the peer certificate. Verification failures are categorized where OpenSSL exposes an error code, but may not include certificate metadata.
- The evidence hash chain resides in the same local SQLite store and is not externally signed or immutable.
# Forensic evidence and reporting

SQLite schema version 4 retains the canonical JSON case snapshot and adds queryable evidence provenance, timeline references, artifact metadata, and a SHA-256 linked investigation record chain. Screenshots are hashed as exact PNG bytes; PDFs are hashed as exact final file bytes and verified on download. The graph and timeline are derived from the same case snapshot used by the PDF and JSON/CSV exports. See [Phase 4 evidence and reporting notes](phase4.md) for digest scope, migration and operating limits.
