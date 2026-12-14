# Phase 3 experiment report

Dataset rows: 301272
Grouped split: 180763 train / 60255 validation / 60254 final test

Selected model on validation: random_forest

**Interpretation warning:** controlled synthetic fixtures are not empirical URL ground truth. Their metrics only verify pipeline execution and must not be generalized.

## Final test metrics

### selected_model

```json
{
  "count": 60254,
  "accuracy": 0.9707073389318551,
  "precision": 0.9673506909435976,
  "recall": 0.9800510740573832,
  "f1": 0.9736594684137478,
  "false_positive_rate": 0.04082465052467648,
  "false_negative_rate": 0.019948925942616793,
  "confusion_matrix": {
    "tn": 25868,
    "fp": 1101,
    "fn": 664,
    "tp": 32621
  },
  "roc_auc": 0.9927772724193269,
  "pr_auc": 0.9956652352482509
}
```

### existing_rule_score

```json
{
  "count": 60254,
  "accuracy": 0.5880937365154181,
  "precision": 0.9895905621096461,
  "recall": 0.25705272645335736,
  "f1": 0.4080990198182729,
  "false_positive_rate": 0.0033371648930253252,
  "false_negative_rate": 0.7429472735466426,
  "confusion_matrix": {
    "tn": 26879,
    "fp": 90,
    "fn": 24729,
    "tp": 8556
  },
  "roc_auc": 0.6268170015642782,
  "pr_auc": 0.6649661014065147
}
```

## Interpretation

The deployed candidate artifact was refit on train+validation after threshold selection; the final test partition was not used for fitting or threshold calibration. Its held-out artifact metrics are reported above. Rule weights were unchanged. See metrics.json and source-metrics.json for experiment and per-source details, split information, features and limitations. The app presents the model as a separate local URL advisory; it does not change the evidence-based score or risk category.
