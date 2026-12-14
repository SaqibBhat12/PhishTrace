import csv
import json
from pathlib import Path

from evaluation.prepare_dataset import prepare
from evaluation.run_experiment import evaluate, _threshold_for_fpr
from modules.risk_engine import RULE_REGISTRY, score_investigation


def test_dataset_preparation_deduplicates_normalized_urls_and_preserves_provenance(tmp_path):
    source=tmp_path/"input.csv"
    source.write_text("url,label,category\nhttps://alpha.example.com/a#frag,1,phishing\nhttps://alpha.example.com/a,1,phishing\nhttps://beta.example.net/,0,benign\n",encoding="utf-8")
    output=tmp_path/"prepared.csv"; manifest=tmp_path/"manifest.json"
    result=prepare([{"path":str(source),"format":"csv","name":"controlled","collected_at":"2026-11-19","terms_reference":"local fixture"}],output,manifest)
    rows=list(csv.DictReader(output.open(encoding="utf-8")))
    saved=json.loads(manifest.read_text(encoding="utf-8"))
    assert len(rows)==2 and result["rejected_count"]==1
    assert rows[0]["group_domain"]=="example.com"
    assert rows[0]["feature_subdomain_count"]=="1.0"
    assert "rule_url_score" in rows[0] and saved["model_features"]
    assert saved["sources"][0]["sha256"] and saved["rejections"][0]["reason"]=="duplicate_normalized_url"


def test_phiusiil_source_labels_are_inverted_and_conflicting_url_labels_are_excluded(tmp_path):
    phiusiil=tmp_path/"phiusiil.csv"
    phiusiil.write_text("URL,label\nhttps://phish.example/login,0\nhttps://safe.example/,1\nhttps://shared.example/,1\n",encoding="utf-8")
    phishtank=tmp_path/"phishtank.csv"
    phishtank.write_text("url,verified,online,submission_time\nhttps://shared.example/,yes,yes,2026-10-09T10:00:00Z\nhttps://offline.example/,yes,no,2026-10-09T10:00:00Z\n",encoding="utf-8")
    output=tmp_path/"prepared.csv"; manifest=tmp_path/"manifest.json"
    prepare([
        {"path":str(phiusiil),"format":"phiusiil","name":"UCI PhiUSIIL","collected_at":"unknown; source release 2024","terms_reference":"https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset"},
        {"path":str(phishtank),"format":"phishtank","name":"PhishTank verified online export","collected_at":"embedded timestamps","terms_reference":"source terms to verify"},
    ],output,manifest)
    rows=list(csv.DictReader(output.open(encoding="utf-8")))
    labels={row["url"]:row["label"] for row in rows}
    saved=json.loads(manifest.read_text(encoding="utf-8"))
    assert labels["https://phish.example/login"]=="1"
    assert labels["https://safe.example/"]=="0"
    assert "https://shared.example/" not in labels
    assert "https://offline.example/" not in labels
    reasons=[item["reason"] for item in saved["rejections"]]
    assert reasons.count("conflicting_duplicate_url")==2


def test_grouped_experiment_writes_metrics_and_domain_disjoint_splits(tmp_path):
    root=Path(__file__).resolve().parents[1]
    result=evaluate(root/"evaluation"/"data"/"controlled_synthetic.csv",tmp_path,seed=2026,max_fpr=.25)
    splits=list(csv.DictReader((tmp_path/"splits.csv").open(encoding="utf-8")))
    groups={name:{item["group_domain"] for item in splits if item["split"]==name} for name in ("train","validation","final_test")}
    assert not(groups["train"]&groups["validation"] or groups["train"]&groups["final_test"] or groups["validation"]&groups["final_test"])
    assert result["final_test"]["existing_rule_score"]["weights_changed"] is False
    assert result["final_test"]["existing_rule_score"]["metrics"]["confusion_matrix"]
    assert (tmp_path/"report.md").exists()


def test_fpr_threshold_sweep_selects_best_operating_point_with_ties():
    threshold,metrics=_threshold_for_fpr([0,1,0,1],[0.9,0.8,0.7,0.6],max_fpr=0.5)
    assert threshold==0.8
    assert metrics["false_positive_rate"]==0.5
    assert metrics["recall"]==0.5
    threshold,metrics=_threshold_for_fpr([0,0,1,1],[0.4,0.3,0.2,0.1],max_fpr=0.0)
    assert metrics["recall"]==0.0
    assert metrics["false_positive_rate"]==0.0


def test_registry_has_all_requested_groups_and_advisory_sources_stay_unknown_when_unavailable():
    required={"url_structure","domain_intelligence","dns_tls","redirect_behavior","webpage_content",
              "credential_forms","external_submission_destinations","brand_impersonation","reputation_threat_intelligence"}
    assert required.issubset({rule["rule_group"] for rule in RULE_REGISTRY.values()})
    assert all(rule.get("rule_id") and rule.get("rule_name") and rule.get("detection_condition") and rule.get("test_cases") is not None for rule in RULE_REGISTRY.values())
    complete={name:"completed" for name in ("url_analysis","destination_validation","domain_analysis","redirect_analysis","webpage_analysis","browser_analysis")}
    risk=score_investigation({}, {"redirects":[]}, {"inspection_mode":"static","password_field_count":0},
        module_status={**complete,"brand_analysis":"unavailable"}, decision_allowed=False,
        domain_analysis={"tls":{"verification_status":"unavailable"}},
        domain_intelligence={"reputation":{"virustotal":{"status":"skipped"},"urlhaus":{"status":"unavailable"}}},
        brand_analysis={"status":"unavailable","matches":[]})
    by_id={item["rule"]:item for item in risk["indicators"]}
    assert by_id["expired_tls_certificate"]["detected"] is None
    assert by_id["domain_reputation_match"]["detected"] is None
    assert by_id["brand_impersonation_pattern"]["detected"] is None
    assert by_id["domain_reputation_match"]["score_contribution"]==0


def test_reputation_and_registration_rules_require_observed_positive_source():
    complete={name:"completed" for name in ("url_analysis","destination_validation","domain_analysis","redirect_analysis","webpage_analysis","browser_analysis","brand_analysis")}
    common=( {}, {"redirects":[]}, {"inspection_mode":"static","password_field_count":0})
    positive=score_investigation(*common,module_status=complete,decision_allowed=True,
        domain_intelligence={"reputation":{"virustotal":{"source":"virustotal","status":"observed","malicious":2},
            "urlhaus":{"source":"urlhaus","status":"observed","query_status":"ok"}},"registration":{"created_days":5}})
    by_id={item["rule"]:item for item in positive["indicators"]}
    assert by_id["domain_reputation_match"]["detected"] is True
    assert by_id["newly_registered_domain"]["detected"] is True
    assert by_id["domain_reputation_match"]["score_contribution"]==0

