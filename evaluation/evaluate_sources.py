"""Evaluate a saved research candidate by provenance on an existing holdout split."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import defaultdict
from pathlib import Path

from evaluation.run_experiment import FEATURE_NAMES, _metric_report


def evaluate_sources(prepared: Path, splits: Path, model_path: Path, card_path: Path, output: Path):
    import joblib
    card=json.loads(card_path.read_text(encoding="utf-8"))
    split_rows=list(csv.DictReader(splits.open("r",encoding="utf-8",newline="")))
    test_hashes={row["url_sha256"] for row in split_rows if row["split"]=="final_test"}
    domains={row["group_domain"] for row in split_rows if row["split"]=="final_test"}
    selected=[]; remaining=set(test_hashes)
    feature_columns=[f"feature_{name}" for name in FEATURE_NAMES]
    with prepared.open("r",encoding="utf-8-sig",newline="") as handle:
        for row in csv.DictReader(handle):
            if row.get("url_sha256") in remaining:
                selected.append(row); remaining.remove(row["url_sha256"])
    if remaining or len(selected)!=len(test_hashes):
        raise ValueError("Prepared corpus does not exactly match the final-test split hashes.")
    model=joblib.load(model_path)
    X=[[float(row[name]) for name in feature_columns] for row in selected]
    y=[int(row["label"]) for row in selected]
    probabilities=model.predict_proba(X)[:,1].tolist()
    threshold=float(card["validation_threshold"])
    predictions=[int(value>=threshold) for value in probabilities]
    overall=_metric_report(y,predictions,probabilities)
    by_source=defaultdict(list)
    for row,truth,prediction,probability in zip(selected,y,predictions,probabilities):
        by_source[row["source"]].append((truth,prediction,probability))
    source_metrics={}
    for source,items in sorted(by_source.items()):
        truth,pred,prob=zip(*items)
        source_metrics[source]=_metric_report(list(truth),list(pred),list(prob))
    result={"schema_version":1,"metric_scope":"final_test partition only; URL/domain grouping inherited from splits.csv",
            "prepared_sha256":hashlib.sha256(prepared.read_bytes()).hexdigest(),
            "candidate_sha256":hashlib.sha256(model_path.read_bytes()).hexdigest(),
            "threshold_from_validation":threshold,"positive_label":"1=phishing",
            "final_test_rows":len(selected),"final_test_domains":len(domains),"metrics":overall,
            "by_source":source_metrics,
            "limitations":["Source-specific results are not time-separated; one source has phishing-only examples.",
                           "Dataset benchmark performance is not guaranteed on live campaigns or future sources."]}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,indent=2),encoding="utf-8")
    card["artifact_holdout_metrics"]={"overall":overall,"by_source":source_metrics,
        "final_test_used_for_fitting":False,"threshold_from_validation":threshold}
    card_path.write_text(json.dumps(card,indent=2),encoding="utf-8")
    metrics_path=card_path.with_name("metrics.json")
    if metrics_path.exists():
        metrics=json.loads(metrics_path.read_text(encoding="utf-8"))
        metrics["saved_candidate_artifact_holdout"]={"overall":overall,"by_source":source_metrics,
            "final_test_used_for_fitting":False,"threshold_from_validation":threshold}
        metrics_path.write_text(json.dumps(metrics,indent=2,allow_nan=False),encoding="utf-8")
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared",type=Path,required=True); parser.add_argument("--splits",type=Path,required=True)
    parser.add_argument("--model",type=Path,required=True); parser.add_argument("--card",type=Path,required=True)
    parser.add_argument("--out",type=Path,required=True); args=parser.parse_args()
    print(json.dumps(evaluate_sources(args.prepared,args.splits,args.model,args.card,args.out),indent=2))


if __name__=="__main__": main()
