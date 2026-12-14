# PhishTrace URL Random Forest: research evaluation

## Data and label handling

Two user-provided CSVs were prepared locally, without fetching any listed URL:

| Source | Input records | Use and label mapping |
|---|---:|---|
| PhishTank verified-online export | 69,037 | Retain rows marked verified and online; label as phishing (internal label `1`). Embedded submission times span 2011-02-18 through 2026-10-09. Redistribution terms were not independently verified; this is a local research copy. |
| UCI PhiUSIIL dataset 967 | 235,795 | UCI documents source label `1` as legitimate and `0` as phishing; PhishTrace reverses it to internal `0`=legitimate, `1`=phishing. The UCI dataset is CC BY 4.0; retain attribution to Prasad & Chandra (2024). [UCI dataset record](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset). |

The UCI file's HTML/page-derived columns were not used. Features are extracted from the submitted URL with the same shared feature extractor used by the local advisory. After URL normalization, exact duplicate and conflicting-label removal, and invalid URL rejection, **301,272 rows** remained: 166,426 phishing and 134,846 legitimate. Rejections: 3,507 normalized duplicates, 8 conflicting exact-URL labels, and 45 malformed/invalid URLs. Dataset hashes and provenance are in `evaluation/data/user_contributed_2026-11/manifest.json`.

## Split and model

- Fixed seed: 2026.
- Stratified grouped split by Public Suffix List registered domain; there is no registered-domain overlap between partitions.
- 180,763 training rows / 133,603 domains; 60,255 validation rows / 44,534 domains; 60,254 final-test rows / 44,540 domains.
- The threshold was selected on validation with a maximum 5% false-positive rate. The final test was not used for threshold selection. The saved candidate was refit on train+validation only after the final evaluation.
- Random Forest: 100 trees, maximum depth 16, minimum leaf size 2, balanced class weights, four workers. The 19 features are listed in the model card.
- The classifier uses URL structure only. It does not use rendered page, DNS, TLS, redirect, reputation, or other forensic observations.

## Results

The threshold selected on validation was **0.2180** (a Random Forest decision threshold, not a calibrated probability). At that threshold:

| Partition | Accuracy | Precision | Recall | F1 | False-positive rate | False-negative rate | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Validation (60,255) | 96.91% | 96.05% | 98.46% | 97.24% | 5.00% | 1.54% | 0.9936 | 0.9963 |
| Final test (60,254) | 97.07% | 96.74% | 98.01% | 97.37% | 4.08% | 1.99% | 0.9928 | 0.9957 |

The final-test confusion matrix (positive = phishing) was **TN 25,868 / FP 1,101 / FN 664 / TP 32,621**. Provenance-specific final-test results are in `evaluation/results/user_contributed_2026-11-final/source-metrics.json`: the UCI subset includes both classes and measured 96.76% accuracy, 97.99% recall and 4.08% false-positive rate. The PhishTank subset contains phishing examples only, so it supports a recall check (98.02%) but cannot measure false-positive rate, accuracy against benign URLs, ROC-AUC, or PR-AUC.

The existing rule-score baseline had substantially lower recall under the same validation FPR constraint on this dataset. No rule weights were changed. This comparison is limited to these prepared corpora and the shared URL-derived features; it is not a general live-web accuracy claim.

## App behavior and artifacts

The candidate artifact is `evaluation/results/user_contributed_2026-11-final/candidate_model.joblib`; its integrity, feature list, threshold, data hash, and limitations are recorded in `model_card.json`. `metrics.json`, `splits.csv`, and `source-metrics.json` make the experiment reproducible.

PhishTrace displays the model result as a separate **URL advisory**. It does not add heuristic points, change the risk category, create forensic evidence beyond a traceable model-output record, or convert incomplete inspection into a final verdict. A negative model result is not a safety finding. `INCONCLUSIVE` remains valid when core collection fails.

## Limitations

- A domain-grouped random split tests unseen domains within the supplied corpora, but it is not a future-time holdout. The PhiUSIIL file has no per-row timestamps, and PhishTank alone has phishing positives, so no clean cross-source/time-based two-class test could be constructed.
- Dataset collection and labeling practices differ. A model can learn dataset-specific signals; curated benchmark metrics can overstate performance on current campaigns.
- The PhishTank source terms were not independently verified. The dataset and prepared URL corpus remain local; do not redistribute them without checking terms.
- The score used internally to threshold Random Forest votes is not calibrated as a probability. The UI shows only the binary URL advisory.
- Do not describe this model as guaranteed accurate, as a replacement for analyst review, or as evidence that a URL is safe.
