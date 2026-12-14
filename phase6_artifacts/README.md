# Phase 6 verification artifacts

Generated on 20 November 2026 from the current source in `E:\PT\PhishTrace`, using only controlled loopback fixtures.

- `controlled-e2e-results.json`: latest interactive browser/UI E2E run; includes scenario, evidence/risk counts, timing, PDF hash, and checks performed.
- `benchmark-results.json`: five repeated runs, machine details, average/minimum/maximum timings and process-tree RSS.
- `screenshots/`: current dashboard, intake, investigation, evidence, graph, timeline, history, reports, about and mobile states.
- The local Random Forest advisory is separately evaluated on the held-out user-provided dataset; see `docs/ml-model-evaluation.md` and `evaluation/results/user_contributed_2026-11-final/`. It does not alter the rule-based risk verdict.
- `artifacts/controlled-local-investigation.pdf`: locally generated report used in the E2E; its SHA-256 is in `controlled-e2e-results.json`.

The fixture is synthetic and bound to `127.0.0.1`. DNS/TLS were stubbed unavailable, and the E2E confirms zero external browser requests. The artifacts are for project demonstration and should not be interpreted as validation on a live malicious target.
