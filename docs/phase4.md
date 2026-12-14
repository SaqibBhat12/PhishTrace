# Phase 4: Evidence correlation and forensic reporting

## SQLite schema and migration

Schema version 4 is additive. `database/migrations/004_forensic_provenance.sql` creates artifact metadata and a generalized investigation-integrity chain. Existing evidence rows gain `collector`, `source_info_json` and `related_evidence_ids_json`; timeline rows gain evidence references, category and severity. Existing investigation snapshots, evidence rows and reports are preserved. Legacy snapshots are displayed with their known collector inferred from `source_module`; missing historical relationships stay unknown.

The JSON `result_json` remains the canonical, complete stored analysis snapshot, while evidence, timeline, artifact, report and integrity tables provide queryable relational records. Report download recovery updates both report metadata and artifact metadata from the regenerated PDF bytes.

## Hash strategy and scope

- Evidence records: UTF-8 canonical JSON (`sort_keys`, compact separators, Unicode preserved), SHA-256 per record, then an ordered link chain over record type, ID, content digest and previous digest.
- Investigation chain: evidence, timeline events and non-report artifact metadata (including screenshot SHA-256/size/path) are chronologically ordered and linked. The exact retained chain manifest is stored separately in SQLite.
- Screenshot digest: SHA-256 of the exact captured PNG bytes. The report embeds the screenshot only if its current bytes still match the recorded digest.
- PDF digest: SHA-256 of the exact final PDF bytes, stored in the report metadata table and `.pdf.sha256` sidecar and checked before download. A PDF is excluded from its own investigation chain to avoid self-referential hashing.

Hash mismatches can reveal changes relative to a separately retained manifest. Local hashes do not establish identity, trusted time, external immutability, or legal chain of custody. An operator able to rewrite both the case database and its local manifest could rewrite the whole record; independent signed or immutable storage is not implemented.

## Correlation graph and timeline

The NetworkX graph now emits nodes and edges only when concrete evidence IDs support them. It includes submitted/normalized/final URLs, domains, IPs, redirect-hop records, TLS certificate observations, page observations, forms, submission destinations, scripts and external resources. Edge `relation_type` values include `normalizes-to`, `resolves-to`, `redirects-to`, `lands-on`, `submits-to`, `loads` and `uses-certificate`; each edge carries the evidence IDs for that relationship. URL nodes are deduplicated by normalized identity and merge roles such as initial/final.

The existing SVG visualization remains in place. It highlights initial/final nodes and important paths, sizes its layout by graph density, and supports node dragging, keyboard movement and zoom. Selecting a node displays supporting findings with evidence-register links. The timeline is sorted by collection timestamps, links every displayed event to actual evidence IDs, and supports evidence-category and severity filtering. These timestamps describe PhishTrace collection/analysis, not original website events.

## PDF and exports

The PDF has a cover/summary page, page headers/footers, status coverage, technical observations, score/rule evidence links, structured evidence provenance, graph path preview plus full relationship table, timeline, screenshot hashes/images, integrity summaries, limitations and assessment. Tables repeat headers and split across pages; long timeline evidence references are abbreviated in the PDF only, while full references remain in the stored snapshot and JSON export. Missing or hash-mismatched screenshot files are disclosed and omitted from the image body.

The case page provides JSON case, CSV evidence and JSON metadata downloads. CSV protects spreadsheet formula prefixes and retains evidence IDs, collector, timestamps/status, source metadata, related evidence IDs and details. The existing JSON API remains available.

## Verification and remaining limits

Regression coverage uses local controlled results only. It covers version 3 to 4 migration, relational provenance, investigation-log tampering, chronological/evidence-linked events, graph support, screenshot hash checking, large PDFs, missing screenshots and exports. No live target was visited.

The SVG graph shows every collected evidence-backed node and relationship; a PDF’s compact drawing intentionally previews the highest-priority path and its paginated relation table retains the full edge list. No external timestamp authority, digital signing, immutable evidence vault, object-store retention policy, or image redaction has been added. A screenshot can contain sensitive page content; investigators should control access to the local screenshot and report directories.
