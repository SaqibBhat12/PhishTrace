# Phase 3 experiment report

Dataset rows: 40
Grouped split: 24 train / 8 validation / 8 final test

Selected model on validation: logistic_regression

**Interpretation warning:** controlled synthetic fixtures are not empirical URL ground truth. Their metrics only verify pipeline execution and must not be generalized.

## Final test metrics

### selected_model

```json
{
  "count": 8,
  "accuracy": 1.0,
  "precision": 1.0,
  "recall": 1.0,
  "f1": 1.0,
  "false_positive_rate": 0.0,
  "false_negative_rate": 0.0,
  "confusion_matrix": {
    "tn": 4,
    "fp": 0,
    "fn": 0,
    "tp": 4
  },
  "roc_auc": 1.0,
  "pr_auc": 1.0
}
```

### existing_rule_score

```json
{
  "count": 8,
  "accuracy": 0.5,
  "precision": 0.0,
  "recall": 0.0,
  "f1": 0.0,
  "false_positive_rate": 0.0,
  "false_negative_rate": 1.0,
  "confusion_matrix": {
    "tn": 4,
    "fp": 0,
    "fn": 4,
    "tp": 0
  },
  "roc_auc": 0.75,
  "pr_auc": 0.6875
}
```

## Interpretation

The final test partition was not used to select a model or calibrate thresholds. Rule weights were unchanged. See metrics.json for validation metrics, per-category metrics, split details, feature names and limitations.
