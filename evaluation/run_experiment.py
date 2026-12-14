"""Grouped train/validation/final-test evaluation for URL structure signals."""
from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import math
import re
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from modules.url_analyzer import analyze_url, _script, _CONFUSABLES, BRAND_TERMS, SUSPICIOUS_TERMS
from modules.registered_domain import registered_domain
from modules.risk_engine import RULE_REGISTRY
from modules.url_features import FEATURE_NAMES, features_from_analysis


def features(url: str):
    """Extract the same URL-only model inputs used by the application."""
    return features_from_analysis(url, analyze_url(url))


def _features_from_prepared_row(row: dict):
    """Fast feature extraction for normalized rows from prepare_dataset.

    Preparation already parsed and PSL-grouped every URL. Reusing those fields avoids
    a second full normalization pass over large corpora.
    """
    url=str(row["url"]); parts=urlsplit(url); host=str(row.get("hostname") or parts.hostname or "").lower()
    try: decoded_host=host.encode("ascii").decode("idna")
    except (UnicodeError,UnicodeDecodeError): decoded_host=host
    labels=host.split(".") if host else []
    domain=str(row.get("group_domain") or registered_domain(host) or host)
    subdomain_count=max(0,len(labels)-len(domain.split("."))) if domain else 0
    try: ipaddress.ip_address(host); is_ip=True
    except ValueError: is_ip=False
    query_count=len(parse_qsl(parts.query,keep_blank_values=True,max_num_fields=500))
    host_scripts=[]
    for label in decoded_host.split("."):
        scripts=sorted({script for ch in label for script in [_script(ch)] if script})
        host_scripts.append(scripts)
    mixed=any("LATIN" in group and len(group)>1 for group in host_scripts)
    homoglyph=any(ord(ch) in _CONFUSABLES for ch in decoded_host)
    punycode=any(label.startswith("xn--") for label in labels)
    decoded_url=url
    for _ in range(3):
        next_url=unquote(decoded_url)
        if next_url==decoded_url: break
        decoded_url=next_url
    terms=[term for term in SUSPICIOUS_TERMS if term in decoded_url.lower()]
    registered_label=domain.split(".")[0].lower() if domain else ""
    brand_match=any(any(brand in label for label in labels[:-1] if label!=registered_label)
                    or brand in registered_label and registered_label!=brand for brand in BRAND_TERMS)
    at_symbol="@" in url and parts.username is None
    fired=set()
    if values_userinfo:=bool(parts.username or parts.password): fired.add("url_userinfo")
    if is_ip: fired.add("ip_hostname")
    default_port=443 if parts.scheme.lower()=="https" else 80
    if parts.port is not None and parts.port!=default_port: fired.add("unusual_port")
    if subdomain_count>=3: fired.add("many_subdomains")
    if len(url)>120: fired.add("long_url")
    if re.search(r"%[0-9a-fA-F]{2}",url): fired.add("percent_encoding")
    if mixed: fired.add("mixed_script_hostname")
    if homoglyph: fired.add("homoglyph_hostname")
    if punycode: fired.add("punycode_hostname")
    if at_symbol: fired.add("at_symbol")
    if terms: fired.add("suspicious_terms")
    if brand_match: fired.add("brand_in_subdomain")
    values={"url_length":len(url),"host_length":len(host),"path_length":len(parts.path or "/"),"query_count":query_count,
            "subdomain_count":subdomain_count,"digit_count":sum(ch.isdigit() for ch in host),"dot_count":host.count("."),
            "hyphen_count":host.count("-"),"https":int(parts.scheme.lower()=="https"),"ip_hostname":int(is_ip),
            "userinfo":int(bool(parts.username or parts.password)),"percent_encoding":int(bool(re.search(r"%[0-9a-fA-F]{2}",url))),
            "unicode_hostname":int(any(ord(ch)>127 for ch in host)),"mixed_script_hostname":int(mixed),
            "homoglyph_hostname":int(homoglyph),"punycode_hostname":int(punycode),"suspicious_term_count":len(terms),
            "nondefault_port":int(parts.port is not None and parts.port!=default_port),"fragment_present":int(bool(parts.fragment))}
    vector=[float(values[name]) for name in FEATURE_NAMES]
    score=min(100,sum(RULE_REGISTRY[rule]["weight"] for rule in fired if rule in RULE_REGISTRY))
    return vector,score


def _metric_report(y_true, y_pred, scores):
    from sklearn.metrics import (accuracy_score, average_precision_score, confusion_matrix, f1_score,
                                 precision_score, recall_score, roc_auc_score)
    tn,fp,fn,tp=confusion_matrix(y_true,y_pred,labels=[0,1]).ravel()
    return {"count":len(y_true),"accuracy":float(accuracy_score(y_true,y_pred)),"precision":float(precision_score(y_true,y_pred,zero_division=0)),
            "recall":float(recall_score(y_true,y_pred,zero_division=0)),"f1":float(f1_score(y_true,y_pred,zero_division=0)),
            "false_positive_rate":float(fp/(fp+tn)) if fp+tn else None,"false_negative_rate":float(fn/(fn+tp)) if fn+tp else None,
            "confusion_matrix":{"tn":int(tn),"fp":int(fp),"fn":int(fn),"tp":int(tp)},
            "roc_auc":float(roc_auc_score(y_true,scores)) if len(set(y_true))==2 else None,
            "pr_auc":float(average_precision_score(y_true,scores)) if len(set(y_true))==2 else None}


def _grouped_split(rows, seed):
    from sklearn.model_selection import StratifiedGroupKFold
    labels=[int(row["label"]) for row in rows]; groups=[row["group_domain"] for row in rows]
    if len(set(labels))<2: raise ValueError("Evaluation data must contain both binary labels.")
    outer=StratifiedGroupKFold(n_splits=5,shuffle=True,random_state=seed)
    first=next(outer.split(rows,labels,groups))
    trainval_idx, test_idx=first
    trainval=[rows[i] for i in trainval_idx]
    inner=StratifiedGroupKFold(n_splits=4,shuffle=True,random_state=seed+1)
    inner_labels=[int(row["label"]) for row in trainval]; inner_groups=[row["group_domain"] for row in trainval]
    train_idx,val_idx=next(inner.split(trainval,inner_labels,inner_groups))
    train=[trainval[i] for i in train_idx]; val=[trainval[i] for i in val_idx]; test=[rows[i] for i in test_idx]
    for part in (train,val,test):
        if {int(row["label"]) for row in part}!={0,1}: raise ValueError("Grouped split left a partition without both labels; provide more domains for each class.")
    domains=[{r["group_domain"] for r in part} for part in (train,val,test)]
    if domains[0]&domains[1] or domains[0]&domains[2] or domains[1]&domains[2]: raise AssertionError("Domain leakage across partitions.")
    return train,val,test


def _threshold_for_fpr(y, probabilities, max_fpr):
    # Sweep score ties once instead of recomputing ROC-AUC/PR-AUC and a full
    # confusion matrix for every unique probability (which is quadratic-ish on
    # large validation corpora).
    import numpy as np
    y=np.asarray(y,dtype=np.int8); scores=np.asarray(probabilities,dtype=float)
    positives=int(y.sum()); negatives=int(len(y)-positives)
    order=np.argsort(-scores,kind="mergesort")
    sorted_scores=scores[order]; sorted_y=y[order]
    cum_tp=np.cumsum(sorted_y); cum_fp=np.cumsum(1-sorted_y)
    ends=np.r_[np.flatnonzero(sorted_scores[:-1]!=sorted_scores[1:]),len(scores)-1]
    tp=cum_tp[ends]; fp=cum_fp[ends]
    fpr=fp/negatives if negatives else np.ones_like(fp,dtype=float)
    recall=tp/positives if positives else np.zeros_like(tp,dtype=float)
    allowed=np.flatnonzero(fpr<=max_fpr)
    best_recall=float(recall[allowed].max()) if len(allowed) else 0.0
    best_candidates=allowed[recall[allowed]==best_recall] if len(allowed) else np.array([],dtype=int)
    threshold=float(sorted_scores[ends[best_candidates[0]]]) if len(best_candidates) else math.inf
    # Include the all-negative operating point; it is useful for reporting but
    # is not eligible as a deployable classifier unless recall is positive.
    if not positives or not negatives:
        threshold=math.inf
    pred=(scores>=threshold).astype(np.int8)
    return threshold,_metric_report(y.tolist(),pred.tolist(),scores.tolist())


def evaluate(data_path: Path, out_dir: Path, seed=2026, max_fpr=0.05, model_names=None):
    try:
        from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
        from sklearn.linear_model import LogisticRegression
        from sklearn.preprocessing import StandardScaler
        from sklearn.pipeline import make_pipeline
    except ImportError as exc:
        raise RuntimeError("Optional scikit-learn is required; see evaluation/requirements.txt") from exc
    with data_path.open("r",encoding="utf-8-sig",newline="") as handle:
        rows=[row for row in csv.DictReader(handle) if row.get("label") in {"0","1"}]
    for row in rows:
        feature_columns=[f"feature_{name}" for name in FEATURE_NAMES]
        if all(name in row and row[name] not in {None,""} for name in feature_columns) and row.get("group_domain"):
            row.setdefault("url_sha256",hashlib.sha256(row["url"].encode()).hexdigest())
            row["_model_features"]=[float(row[name]) for name in feature_columns]
            row["_rule_score"]=float(row.get("rule_url_score") or 0)
        elif not row.get("hostname") or not row.get("group_domain"):
            parsed=analyze_url(row["url"])
            row.setdefault("hostname",parsed["hostname"])
            row.setdefault("group_domain",parsed.get("registered_domain") or registered_domain(parsed["hostname"]) or parsed["hostname"])
            row.setdefault("url_sha256",hashlib.sha256(parsed["normalized_url"].encode()).hexdigest())
            row["_model_features"],row["_rule_score"]=features_from_analysis(row["url"],parsed)
        else:
            row.setdefault("url_sha256",hashlib.sha256(row["url"].encode()).hexdigest())
            row["_model_features"],row["_rule_score"]=_features_from_prepared_row(row)
    if len(rows)<30: raise ValueError("At least 30 binary-labeled URLs are required for a grouped 60/20/20 evaluation.")
    train,val,test=_grouped_split(rows,seed)
    def xy(part):
        return [row["_model_features"] for row in part],[int(row["label"]) for row in part],[row["_rule_score"] for row in part]
    Xtr,ytr,_=xy(train); Xv,yv,rulev=xy(val); Xt,yt,rulet=xy(test)
    available={"logistic_regression":make_pipeline(StandardScaler(),LogisticRegression(max_iter=2000,class_weight="balanced",random_state=seed)),
               "random_forest":RandomForestClassifier(n_estimators=100,max_depth=16,min_samples_leaf=2,class_weight="balanced",random_state=seed,n_jobs=4),
               "gradient_boosting":GradientBoostingClassifier(random_state=seed,n_estimators=100,max_depth=2,learning_rate=0.05)}
    requested=list(model_names or available)
    if not requested or any(name not in available for name in requested):
        raise ValueError("Choose one or more of: logistic_regression, random_forest, gradient_boosting.")
    models={name:available[name] for name in requested}
    validation={}; fitted={}
    for name,model in models.items():
        model.fit(Xtr,ytr); probabilities=model.predict_proba(Xv)[:,1].tolist()
        threshold,report=_threshold_for_fpr(yv,probabilities,max_fpr)
        validation[name]={"threshold":threshold if math.isfinite(threshold) else None,"metrics":report}; fitted[name]=model
    eligible=[name for name,item in validation.items() if item["threshold"] is not None and item["metrics"]["false_positive_rate"] is not None and item["metrics"]["false_positive_rate"]<=max_fpr and item["metrics"]["recall"]>0]
    # Prefer recall, then validation F1, then simpler model order; test data does not select a model.
    preference={"logistic_regression":0,"random_forest":1,"gradient_boosting":2}
    selected=max(eligible,key=lambda n:(validation[n]["metrics"]["recall"],validation[n]["metrics"]["f1"],-preference[n])) if eligible else None
    # Calibrate the existing rule threshold on validation only; weights remain unchanged.
    rule_threshold,rule_val_report=_threshold_for_fpr(yv,[score/100 for score in rulev],max_fpr)
    final={}
    if selected:
        probs=fitted[selected].predict_proba(Xt)[:,1].tolist(); threshold=validation[selected]["threshold"]
        final["selected_model"]={"name":selected,"validation_threshold":threshold,"metrics":_metric_report(yt,[int(p>=threshold) for p in probs],probs)}
    final["existing_rule_score"]={"weights_changed":False,"validation_threshold":rule_threshold if math.isfinite(rule_threshold) else None,
                                  "validation_metrics":rule_val_report,
                                  "metrics":_metric_report(yt,[int(s/100>=rule_threshold) for s in rulet], [s/100 for s in rulet])}
    categories={}
    for category in sorted({row.get("category") or "unspecified" for row in test}):
        group=[i for i,row in enumerate(test) if (row.get("category") or "unspecified")==category]
        if selected:
            p=fitted[selected].predict_proba([Xt[i] for i in group])[:,1].tolist(); threshold=validation[selected]["threshold"]
            categories[category]={"count":len(group),"selected_model":_metric_report([yt[i] for i in group],[int(x>=threshold) for x in p],p)}
        else: categories[category]={"count":len(group),"note":"No model met the validation false-positive constraint; category metrics omitted."}
    result={"schema_version":1,"experiment":"grouped URL-structure research baseline; not production verdict evaluation",
            "data_path":str(data_path.resolve()),"dataset_sha256":hashlib.sha256(data_path.read_bytes()).hexdigest(),"rows":len(rows),"split":{"method":"StratifiedGroupKFold grouped by registered domain; train/validation/final test approximately 60/20/20",
            "seed":seed,"train_count":len(train),"validation_count":len(val),"test_count":len(test),"train_domains":len({r['group_domain'] for r in train}),
            "validation_domains":len({r['group_domain'] for r in val}),"test_domains":len({r['group_domain'] for r in test}),"overlap":False},
            "feature_names":list(FEATURE_NAMES),"model_parameters":{"random_forest":{"n_estimators":100,"max_depth":16,"min_samples_leaf":2,"class_weight":"balanced","n_jobs":4}},"rule_method":"existing registry weights, URL-structure rules only; threshold selected on validation; no weights altered",
            "max_validation_false_positive_rate":max_fpr,"rule_threshold_status":"no finite threshold met validation FPR bound" if not math.isfinite(rule_threshold) else "calibrated on validation",
            "model_version":"phase3-url-baselines-1","validation_models":validation,
            "selected_model":selected,"final_test":final,"per_category_test":categories,
            "limitations":["URL-only features; no live network, browser, DNS, redirect, reputation, or evidence collection.",
                           "A test URL corpus is not representative of all campaigns; source and time coverage matter.",
                           "Synthetic fixture metrics must not be presented as generalizable performance."]}
    out_dir.mkdir(parents=True,exist_ok=True)
    if selected:
        # The held-out final test above is never used for fitting. Refit the
        # candidate on train+validation only for the saved research artifact.
        from sklearn.base import clone
        import joblib
        candidate=clone(models[selected])
        candidate.fit(Xtr+Xv,ytr+yv)
        model_path=out_dir/"candidate_model.joblib"
        joblib.dump(candidate,model_path)
        card={"model_name":selected,"model_version":"phase3-url-baselines-1","artifact":model_path.name,
              "artifact_sha256":hashlib.sha256(model_path.read_bytes()).hexdigest(),"feature_names":list(FEATURE_NAMES),
              "internal_positive_label":"1=phishing","validation_threshold":validation[selected]["threshold"],
              "validation_metrics":validation[selected]["metrics"],"final_test_metrics_before_refit":final["selected_model"]["metrics"],
              "fit_partitions":["train","validation"],"final_test_used_for_fitting":False,
              "artifact_holdout_metrics":"Computed separately by evaluation.evaluate_sources after artifact refit.",
              "dataset_sha256":hashlib.sha256(data_path.read_bytes()).hexdigest(),
              "deployment_status":"research candidate only; not connected to live PhishTrace verdicts",
              "limitations":["URL-only feature model; no live page, DNS, redirect, reputation or evidence features.",
                             "Dataset-specific labels and temporal/source shift limit generalization.",
                             "Predicted class is not a calibrated probability; validate on future campaigns before deployment."]}
        (out_dir/"model_card.json").write_text(json.dumps(card,indent=2),encoding="utf-8")
        result["saved_candidate_artifact"]=model_path.name
        result["model_card"]=card
    (out_dir/"metrics.json").write_text(json.dumps(result,indent=2,allow_nan=False),encoding="utf-8")
    split_rows=[]
    for split_name, part in (("train",train),("validation",val),("final_test",test)):
        split_rows.extend({"split":split_name,"url_sha256":row.get("url_sha256", ""),"label":row["label"],"category":row.get("category", ""),"group_domain":row["group_domain"]} for row in part)
    with (out_dir/"splits.csv").open("w",encoding="utf-8",newline="") as handle:
        writer=csv.DictWriter(handle,fieldnames=["split","url_sha256","label","category","group_domain"]); writer.writeheader(); writer.writerows(split_rows)
    lines=["# Phase 3 experiment report", "", f"Dataset rows: {len(rows)}", f"Grouped split: {len(train)} train / {len(val)} validation / {len(test)} final test", "",
           f"Selected model on validation: {selected or 'none met the false-positive constraint'}", "",
           "**Interpretation warning:** controlled synthetic fixtures are not empirical URL ground truth. Their metrics only verify pipeline execution and must not be generalized.", "", "## Final test metrics", ""]
    for name, item in final.items():
        if "metrics" in item:
            lines.extend([f"### {name}", "", "```json", json.dumps(item["metrics"],indent=2), "```", ""])
    lines.extend(["## Interpretation", "", "The final test partition was not used to select a model or calibrate thresholds. Rule weights were unchanged. See metrics.json for validation metrics, per-category metrics, split details, feature names and limitations.", ""])
    (out_dir/"report.md").write_text("\n".join(lines),encoding="utf-8")
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument("--data",type=Path,required=True)
    parser.add_argument("--out",type=Path,default=Path("evaluation/results/latest")); parser.add_argument("--seed",type=int,default=2026)
    parser.add_argument("--max-fpr",type=float,default=.05); parser.add_argument("--models",nargs="+",choices=["logistic_regression","random_forest","gradient_boosting"],default=None); args=parser.parse_args()
    if not 0 < args.max_fpr < 1: parser.error("--max-fpr must be between 0 and 1")
    print(json.dumps(evaluate(args.data,args.out,args.seed,args.max_fpr,args.models),indent=2))


if __name__ == "__main__": main()
