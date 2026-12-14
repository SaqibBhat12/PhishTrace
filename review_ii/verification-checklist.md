> Historical verification snapshot dated 9 October 2026. It describes the source state and test run on that date, not the current November 2026 code. For current results and known gaps, see [Phase 6 verification](../docs/phase6-verification.md).

# PhishTrace — Semester Integrated Project Progress Review-II
## Verification checklist

**Audit date:** 9 October 2026  
**Project:** PhishTrace URL investigation workbench  
**Scope:** Current source and automated tests in `/home/ubuntu/PhishTrace`, plus one controlled local-only end-to-end investigation. No malicious URLs were visited.

## Test baseline

- **Automated tests:** `61 passed` (`.venv/bin/pytest -q`).
- **Python:** `compileall` passed for the app, config, modules, database, tests and E2E runner.
- **Frontend JavaScript:** `node --check static/js/graph.js` passed.
- **Python dependencies:** `.venv/bin/python -m pip check` reported no broken requirements.
- **Controlled browser E2E:** Chromium tested the dashboard, intake, investigation, graph controls, archives, About page, mobile view and actual PDF download. **No browser errors or external browser requests** were recorded.
- **Network boundary in E2E:** only a local 127.0.0.1 fixture was fetched. DNS/TLS analysis was replaced by an explicit unavailable stub; no resolver query was made.

## Module checklist

### 1. URL Analysis — **Implemented and verified**

- **Implemented:** Parses HTTP/HTTPS URL input, adds HTTPS when a scheme is omitted, normalizes the hostname (IDNA), extracts scheme/hostname/port/path/query, handles fragments, and records URL components and explainable structural indicators.
- **Implemented:** Bounded input (8,192 characters), rejects control characters and malformed/unsupported inputs, and limits query processing (up to 50 retained pairs; rejects excessive input above 500 fields). Structural clues include user-info, IP-literal host, subdomain count, URL length, percent encoding, Unicode hostname, at-sign and selected terms.
- **Relevant source:** `modules/url_analyzer.py`, `config.py`, `modules/risk_engine.py`.
- **Tests performed:** `test_url_normalizes_and_extracts_components`; `test_trailing_dot_host_normalizes_without_false_unicode_claim`; `test_environment_bounds_reject_invalid_or_unsafe_limits`; `test_malformed_and_unsupported_urls`; `test_suspicious_url_indicators_are_explainable_not_verdicts`.
- **Actual result:** All passed. The E2E submitted `http://controlled.test:<fixture-port>/start`; the application parsed and retained it in the case, PDF and graph. Ordinary URL length was correctly **not** marked as a positive `long_url` rule.
- **Limitations:** These are heuristic structural clues, not proof of maliciousness. Query pairs are deliberately bounded; URL parsing alone cannot determine site intent or ownership.

### 2. Domain and DNS Analysis — **Implemented; live-success path partially verified**

- **Implemented:** Checks resolved destination addresses and rejects the address set if any result is private, reserved or otherwise non-global; includes protections for mapped/transition address cases. Collects A, AAAA, MX, NS and TXT observations with separate observed/no-data/error/unavailable outcomes and timestamps.
- **Implemented:** HTTPS certificate inspection uses the system trust store and can record verification, subject, issuer, validity and connection details. DNS/TLS observations are persisted.
- **Relevant source:** `modules/domain_analyzer.py`, `modules/safe_network.py`, `database/db.py`, `database/schema.sql`.
- **Tests performed:** `test_failed_dns_lookup_and_unavailable_tls_are_recorded`; `test_dns_no_answer_is_distinct_from_lookup_error`; `test_hostname_resolution_rejects_mixed_public_private_answers`; `test_empty_dns_answer_is_unavailable_not_internal_error`; `test_dns_resolution_is_time_bounded`; `test_sqlite_persistence_survives_reopen`.
- **Actual result:** Controlled mocked success/no-data/error/unavailable cases and persistence checks passed. In the E2E, the DNS/TLS analyzer was deliberately replaced by an unavailable stub; the report says so and the case remains partial/inconclusive.
- **Limitations:** This review did **not** test live DNS answers or a successful trusted HTTPS certificate handshake. DNS/TLS E2E data are not real observations. WHOIS/domain registration age and threat-intelligence/reputation services are not implemented.

### 3. Redirect Analysis — **Implemented and verified**

- **Implemented:** Bounded manual HTTP redirect traversal; each destination is revalidated and its resolved IP is pinned for the connection. Records hop status, source/destination, outcome and observation time; handles loops, limits, blocked destinations and unavailability; retains the last observed response when a redirect cannot be followed.
- **Relevant source:** `modules/redirect_analyzer.py`, `modules/safe_network.py`, `database/db.py`, `database/schema.sql`.
- **Tests performed:** `test_rejects_private_loopback_and_reserved_literals`; `test_safe_url_pins_only_public_resolved_addresses`; `test_redirect_to_private_ip_is_blocked`; `test_redirect_loop_is_detected_and_bounded`; `test_redirect_limit_preserves_last_response_and_does_not_follow_extra_hop`; `test_redirect_limit_does_not_resolve_unfollowed_destination`.
- **Actual result:** All passed. The real application transport fetched exactly two requests from the controlled local fixture: `/start` returned one 302 to `/fixture`. It recorded one `followed` hop with a timestamp and parsed the final response.
- **Limitations:** The E2E runner used a **test-process-only** validation override allowing only `controlled.test` at the temporary fixture port and pinning it to 127.0.0.1. This does not weaken production validation and is not evidence of public-network behavior. No public destination or HTTPS transport was contacted in the local E2E.

### 4. Webpage Analysis — **Static extraction implemented; browser inspection unimplemented**

- **Implemented:** Static HTML parsing for page title/text, forms and fields, password fields, links, script sources and selected embedded resources. Does not execute page JavaScript, submit forms or fetch page-referenced assets.
- **Implemented:** Malformed reference URLs and configured extraction caps are disclosed as collection gaps rather than silently treated as fully inspected.
- **Relevant source:** `modules/webpage_analyzer.py`, `app.py`, `templates/investigation.html`.
- **Tests performed:** `test_html_extracts_form_password_external_action_scripts_and_links`; `test_html_no_form_is_empty_and_static`; `test_malformed_html_targets_are_skipped_and_explained`; `test_idna_and_root_dot_same_host_forms_are_not_misclassified`; `test_html_caps_are_reported_instead_of_silently_appearing_complete`; `test_malformed_html_reference_makes_flask_investigation_partial`.
- **Actual result:** The controlled page yielded title `Controlled Local Fixture`, 1 form, 1 password field, 1 external form action, 1 external script and 1 malformed reference. The malformed reference was disclosed; the reference itself was not fetched and the fixture’s form was not submitted.
- **Limitations / not implemented:** No sandboxed browser rendering, JavaScript-generated DOM inspection or remote-target screenshot feature. Review screenshots depict the PhishTrace interface and generated PDF, not a remote web page.

### 5. Evidence Extraction and Risk Analysis — **Implemented and verified**

- **Implemented:** Evidence records carry stable IDs, finding/type, source module, timestamp, severity, details and collection status. Collection/extraction errors are represented explicitly. Indicators can be detected, not detected, or unknown when their source was unavailable.
- **Implemented:** Distinct positive rules contribute transparent heuristic points once each; score is capped at 100. Defaults are **LOW RISK 0–19**, **SUSPICIOUS 20–59**, and **HIGH RISK 60–100 only when at least two signal families corroborate**. A score at/above the high threshold but without two families remains suspicious. Thresholds can be configured within bounds.
- **Implemented:** Incomplete core URL validation, redirect/fetch or static-page inspection yields **INCONCLUSIVE**, not a reassuring low-risk result. DNS/TLS technical failures themselves do not add or remove score points. Scores are not probabilities or proof.
- **Relevant source:** `modules/evidence_manager.py`, `modules/risk_engine.py`, `config.py`, `app.py`, `templates/investigation.html`.
- **Tests performed:** `test_risk_score_boundaries_and_deduplicated_rules`; `test_multiple_independent_signal_families_are_required_for_high_risk`; `test_benign_looking_controlled_page_is_low_risk_only_after_core_completion`; `test_technical_dns_error_does_not_change_numeric_risk_points`; `test_private_block_and_dns_unavailable_are_not_scored_as_low`; `test_http_timeout_without_page_is_inconclusive_and_retains_url_points`; `test_legacy_low_assessment_is_displayed_inconclusive_until_reanalysed`.
- **Actual result:** In the controlled run, 26 evidence records were assembled. The three positive page rules contributed 8 points for a password field, 25 for an external form destination and 4 for an external script: **37 observed points**. Since core inspection was incomplete (including the malformed HTML reference; DNS/TLS were intentionally unavailable), the recorded outcome was **INCONCLUSIVE**, not a final verdict.
- **Limitations:** Rule weights are hand-authored heuristics, not a trained classifier. A login/password field or third-party content may be legitimate. A low-risk outcome is not a safety guarantee.

### 6. Evidence Correlation and Reporting — **Implemented and verified**

- **Implemented:** Builds a graph from observed URLs, domains/IPs, redirects, pages, forms, scripts and resources; merges repeated relation labels and omits self-edges. The page provides an interactive SVG graph and a text relationship alternative. Graph zoom-in/out/reset, wheel zoom, pointer drag and keyboard movement were browser-tested; malformed graph input falls back safely.
- **Implemented:** UTC collection/analysis timeline; times are PhishTrace observation times, not timestamps from the target site.
- **Implemented:** SQLite case/evidence/redirect/DNS/TLS/page/timeline/report persistence, additive legacy migration and atomic parent/child writes. Legacy low labels are displayed as INCONCLUSIVE until reanalysed.
- **Implemented:** Searchable case history, evidence register (including case-ID search), report archive and detail/API routes. Evidence search by case ID was specifically added and verified during this review.
- **Implemented:** PDF includes summary, module completion, URL/domain/DNS/TLS, redirects, webpage findings, risk indicator table, structured evidence, graph plus relation list, timeline and limitations. PDF download checks/regenerates a mismatched artifact and verifies the SHA-256 metadata. Bundled DejaVu fonts support searchable Unicode text.
- **Relevant source:** `modules/graph_builder.py`, `modules/report_generator.py`, `database/db.py`, `database/schema.sql`, `app.py`, `templates/`, `static/js/graph.js`.
- **Tests performed:** `test_graph_is_built_from_real_observations`; `test_graph_has_no_self_edges_and_retains_same_action_forms_and_relation_types`; `test_sqlite_persistence_survives_reopen`; `test_failed_child_write_rolls_back_parent_and_preserves_existing_children`; `test_database_additive_migration_preserves_legacy_rows`; `test_pdf_is_generated_and_hash_sidecar_matches_bytes`; `test_tampered_pdf_is_regenerated_before_download`; `test_pdf_unicode_graph_and_long_relationship_table_are_readable`; `test_pdf_wraps_evidence_ids_and_keeps_timeline_heading_with_events`; `test_pdf_ignores_malformed_graph_endpoints`; `test_mocked_end_to_end_stores_evidence_graph_timeline_and_pdf`.
- **Actual result:** The controlled case produced **8 graph nodes, 7 edges and 7 chronological events**. The downloaded PDF was **8 pages**; extracted text includes the controlled case; its SHA-256 was `20490123f9c1efafb09057d8f227fb42442b6547a1d432cb21fa27c898b427c6`. Browser checks passed for `/`, `/new`, `/history`, `/evidence`, `/reports`, `/about`, investigation detail, JSON API and PDF download. At 390-pixel viewport width, the mobile investigation and graph loaded and document width remained 390 pixels.
- **Limitations:** The digest detects byte changes; it is not legal chain-of-custody proof. PDF graph drawing previews at most 16 nodes, while the relation table lists valid recorded edges. This project does not attribute site ownership or intent.

## Controlled E2E evidence

Runner: `review_ii/run_controlled_e2e.py`. It starts a controlled local HTML server and local Flask app, allows only the named fixture host at a temporary port in the test process and pins it to loopback. It blocks external browser requests, replaces DNS/TLS with an explicit unavailable stub, and uses static fixture content; `.test` references are inert strings and are never fetched.

**Observed result:** 2 local GETs (`/start`, `/fixture`); 1 followed redirect; title `Controlled Local Fixture`; 1 form, 1 password field, 1 external form action, 1 external script and 1 malformed reference; **partial** collection; **37/100 observed points; INCONCLUSIVE**; 26 evidence rows; graph 8/7; 7 chronological events; **8-page PDF**; zero external browser requests; zero browser page errors. DNS/TLS lookups were not made.

Machine-readable output: [`controlled-e2e-results.json`](controlled-e2e-results.json). Actual downloaded report: [`artifacts/controlled-local-investigation.pdf`](artifacts/controlled-local-investigation.pdf).

## Genuine screenshots

Unaltered Chromium captures of the running local application and Poppler renders of its downloaded PDF:

1. [Dashboard](screenshots/01-dashboard.png)
2. [Investigation overview](screenshots/02-investigation-overview.png)
3. [Evidence register](screenshots/03-evidence-table.png)
4. [Interactive graph](screenshots/04-evidence-graph.png)
5. [Analysis timeline](screenshots/05-analysis-timeline.png)
6. [Mobile investigation at 390 × 844](screenshots/07-mobile-investigation.png)
7. [PDF pages 1–8](screenshots/README.md)

No screenshot is a mockup or image of a malicious site.


