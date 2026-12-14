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
  "accuracy": 0.9681514920171275,
  "precision": 0.9626526638739749,
  "recall": 0.9803815532522158,
  "f1": 0.9714362264263281,
  "false_positive_rate": 0.04694278616188958,
  "false_negative_rate": 0.019618446747784287,
  "confusion_matrix": {
    "tn": 25703,
    "fp": 1266,
    "fn": 653,
    "tp": 32632
  },
  "roc_auc": 0.9927135074100986,
  "pr_auc": 0.9956176341659038
}
```

### existing_rule_score

```json
{
  "count": 60254,
  "accuracy": 0.5860689746738805,
  "precision": 0.9894415767245425,
  "recall": 0.2533874117470332,
  "f1": 0.4034538018130068,
  "false_positive_rate": 0.0033371648930253252,
  "false_negative_rate": 0.7466125882529668,
  "confusion_matrix": {
    "tn": 26879,
    "fp": 90,
    "fn": 24851,
    "tp": 8434
  },
  "roc_auc": 0.6249861956851042,
  "pr_auc": 0.6633406868721315
}
```

## Interpretation

The final test partition was not used to select a model or calibrate thresholds. Rule weights were unchanged. See metrics.json for validation metrics, per-category metrics, split details, feature names and limitations.
