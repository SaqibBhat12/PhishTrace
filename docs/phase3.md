# Phase 3: Risk intelligence and evaluation

## Rule registry and scoring

`modules/risk_rules.json` is the editable, versioned registry. Every rule definition has a unique ID, name, signal family, group, description, detection condition, severity, point weight, explanation and positive/negative/incomplete collection test cases. The runtime investigation indicator receives its actual `evidence_ids` and `supporting_evidence_ids` when evidence is assembled. Duplicate occurrences of a rule still contribute at most once.

The nine groups are URL structure, domain intelligence, DNS/TLS, redirects, webpage content, credential forms, external submission destinations, brand impersonation, and reputation/threat intelligence. Groups are taxonomy; they do not imply independent evidence.

Rule weights are configurable by editing the registry or using `PHISHTRACE_RULE_WEIGHTS` as a JSON object of rule IDs to integer points. Risk bands are configurable through `PHISHTRACE_SUSPICIOUS_THRESHOLD`, `PHISHTRACE_HIGH_RISK_THRESHOLD`, or `PHISHTRACE_RISK_THRESHOLDS={"suspicious":20,"high_risk":60}`. New TLS, reputation, brand-pattern and registration-age rules currently contribute zero points. Disabled or unavailable sources yield unknown/inconclusive indicators rather than negative or positive matches. No rule weights were changed in this phase because no representative labeled corpus was supplied.

The additive score remains `min(100, sum(distinct fired rule weights))`. It is a transparent heuristic point total, never a probability. HIGH RISK additionally requires contributions across two evidence families. The final verdict remains INCONCLUSIVE if required inspection is incomplete.

## Dataset preparation

`evaluation/prepare_dataset.py` reads local files only and never fetches or visits a URL. It supports canonical CSV (`url,label,category`), PhishTank CSV, OpenPhish line feeds, and URLhaus CSV. It normalizes URLs, deduplicates normalized URLs, stores source row/date/hash/provenance and labels URLhaus observations as unlabeled for a phishing-vs-benign experiment. It records duplicate and invalid-row reasons in the manifest. URL variants cannot cross the evaluation split because the split groups by registered domain.

PhishTank offers downloadable verified phishing data and asks API/feed users to follow its developer requirements ([developer information](https://phishtank.org/developer_info.php)). OpenPhish Community Feed has provider terms and is restricted to non-commercial use ([feed repository and terms notice](https://github.com/openphish/public_feed/blob/main/README.md)). URLhaus explicitly excludes phishing sites from its malware reporting scope ([API and submission policy](https://urlhaus.abuse.ch/api/)); its records must not be relabeled as phishing. Tranco offers archived, citable lists useful as candidate benign domains, but a popularity list alone is not ground-truth proof that a specific URL is benign ([Tranco](https://tranco-list.eu/)). Confirm licenses and labels before using or redistributing any source.

An included, explicitly synthetic sample at `evaluation/data/controlled_synthetic.csv` supplies 40 reserved `.test` URL patterns spanning homoglyph-like lures, credential lures, redirect/shortener patterns, benign sites and benign login pages. These labels are fixture labels only; they are not empirical ground truth and their metrics must not be generalized.

Example preparation using analyst-downloaded files:

```powershell
python -m evaluation.prepare_dataset `
  --source phishtank phishtank-verified 2026-11-19 https://phishtank.org/developer_info.php .\data\phishtank.csv `
  --source benign-csv tranco-reviewed 2026-11-19 https://tranco-list.eu/ .\data\reviewed-benign.csv `
  --output evaluation/data/prepared.csv --manifest evaluation/data/manifest.json
```

The benign CSV must be curated and labeled by the analyst; do not turn a popularity list into benign labels without confirmation. Keep raw licensed data outside the repository unless redistribution is allowed.

## Reproducible experiment

Install optional research dependencies only when running the evaluation:

```powershell
python -m pip install -r evaluation/requirements.txt
python -m evaluation.run_experiment --data evaluation/data/prepared.csv --out evaluation/results/run-001 --seed 2026 --max-fpr 0.05
```

The pipeline extracts only syntactic URL features. It makes a deterministic, stratified grouped train/validation/test split by registered domain (about 60/20/20), records the split identities in `splits.csv`, compares Logistic Regression, Random Forest and Gradient Boosting on validation data, then selects by recall under the configured maximum FPR, with F1 and model simplicity as tie-breakers. A final test report is produced for the selected model and the existing URL-structure rule score. The rule threshold is selected on validation data; weights remain unchanged. The test partition is not used for selection or calibration.

Outputs are `metrics.json` (including accuracy, precision, recall, F1, FPR, FNR, confusion matrix, ROC-AUC/PR-AUC where defined, validation metrics and per-category results), `report.md`, and `splits.csv`. No model artifact is written by default. Models are exploratory URL-only baselines separate from the evidence-backed risk score and never create forensic evidence. `evaluation/experiment.json` captures the experiment defaults.

## Current result and limitation

This initial Phase 3 note predates the user-contributed dataset evaluation. The two CSVs were later prepared and evaluated with a domain-grouped split; results, provenance, and limits are documented in [the Random Forest evaluation](ml-model-evaluation.md). The experiment evaluates URL structure only and does not establish full-system or future-campaign accuracy. A future evaluation should add a time-separated holdout and evaluate confirmed compromised legitimate domains and shorteners where suitable labeled samples are available.
