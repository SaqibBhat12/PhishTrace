from __future__ import annotations

from urllib.parse import urlsplit

import pytest

import app as app_module
from database import db
from modules.risk_engine import score_investigation
from modules.safe_network import DNSResolutionError, UnsafeDestination


_SUCCESS_HTML = b"<html><head><title>Controlled page</title></head><body><p>ordinary fixture content</p></body></html>"


def _controlled_app(monkeypatch, tmp_path, *, body=_SUCCESS_HTML, redirect_result=None, domain_errors=None, database_name="verdicts.sqlite3"):
    app = app_module.create_app({
        "TESTING": True,
        "DATABASE_PATH": str(tmp_path / database_name),
        "REPORT_DIR": str(tmp_path / ("reports-" + database_name)),
        "SECRET_KEY": "controlled-test-only",
    })

    def validate(url):
        host = urlsplit(url).hostname or "example.com"
        return host, 443 if urlsplit(url).scheme == "https" else 80, urlsplit(url).scheme, ["93.184.216.34"]

    def analyze_domain(host, port):
        return {
            "hostname": host,
            "observed_at": "2026-10-09T00:00:00+00:00",
            "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": []},
            "record_status": {
                "A": {"status": "observed", "observed_at": "2026-10-09T00:00:00+00:00"},
                **{name: {"status": "no_data", "observed_at": "2026-10-09T00:00:00+00:00"} for name in ("AAAA", "MX", "NS", "TXT")},
            },
            "resolved_ips": ["93.184.216.34"],
            "tls": {"attempted": True, "verified": True, "subject": host, "issuer": "controlled fixture"},
            "errors": list(domain_errors or []),
        }

    if redirect_result is None:
        redirect_result = {
            "original_url": "https://example.com/",
            "final_url": "https://example.com/",
            "redirects": [],
            "redirect_count": 0,
            "loop_detected": False,
            "error": None,
            "status_code": 200,
            "headers": {"content-type": "text/html; charset=utf-8"},
            "body": body,
            "truncated": False,
        }
    monkeypatch.setattr(app_module, "validate_public_url", validate)
    monkeypatch.setattr(app_module, "analyze_domain", analyze_domain)
    monkeypatch.setattr(app_module, "inspect_tls", lambda host, port: {"attempted": True, "verified": True, "observed_at": "2026-10-09T00:00:00+00:00", "subject": host, "issuer": "controlled fixture"})
    monkeypatch.setattr(app_module, "analyze_redirects", lambda url, limit: dict(redirect_result))
    return app


def _submit(app, url="https://example.com/"):
    client = app.test_client()
    response = client.post("/investigate", data={"url": url}, follow_redirects=False)
    assert response.status_code == 302
    location = response.headers["Location"]
    assert "/investigation/" in location
    investigation_id = location.rstrip("/").split("/")[-1]
    return client, db.get_investigation(investigation_id, app.config["DATABASE_PATH"])


def test_benign_looking_controlled_page_is_low_risk_only_after_core_completion(monkeypatch, tmp_path):
    app = _controlled_app(monkeypatch, tmp_path)
    _, result = _submit(app)
    assert result["status"] == "completed"
    assert result["risk"]["category"] == "LOW RISK"
    assert result["risk"]["decision_allowed"] is True
    assert all(result["module_status"][key]["status"] == "completed" for key in ("url_analysis", "destination_validation", "redirect_analysis", "webpage_analysis"))


def test_sensitive_words_are_recorded_as_weak_url_evidence(monkeypatch, tmp_path):
    app = _controlled_app(monkeypatch, tmp_path)
    _, result = _submit(app, "https://login.verify.example.com/")
    item = next(item for item in result["risk"]["indicators"] if item["rule"] == "suspicious_terms")
    assert item["detected"] is True
    assert item["observed_value"] == ["login", "verify"]
    assert item["source_module"] == "url_analysis" and item["score_contribution"] == 3
    assert result["risk"]["category"] == "LOW RISK"  # one weak clue is not a phishing verdict


def test_deceptive_looking_deep_subdomain_is_recorded_not_overstated(monkeypatch, tmp_path):
    app = _controlled_app(monkeypatch, tmp_path)
    _, result = _submit(app, "https://secure.login.verify.account.example.com/")
    item = next(item for item in result["risk"]["indicators"] if item["rule"] == "many_subdomains")
    assert item["detected"] is True and item["observed_value"] == 4
    assert item["score_contribution"] == 6
    assert result["risk"]["category"] == "LOW RISK"


def test_ip_literal_hostname_indicator_has_an_observed_value(monkeypatch, tmp_path):
    app = _controlled_app(monkeypatch, tmp_path)
    _, result = _submit(app, "https://203.0.113.19/")
    item = next(item for item in result["risk"]["indicators"] if item["rule"] == "ip_hostname")
    assert item["detected"] is True and item["observed_value"] is True
    assert item["score_contribution"] == 12 and item["analysis_status"] == "completed"


def test_multiple_followed_redirects_score_from_recorded_hops_only(monkeypatch, tmp_path):
    hops = [
        {"source_url": "https://example.com/", "destination_url": "https://redirect-one.example/", "status_code": 302, "outcome": "followed", "observed_at": "2026-10-09T00:00:01+00:00"},
        {"source_url": "https://redirect-one.example/", "destination_url": "https://example.net/final", "status_code": 301, "outcome": "followed", "observed_at": "2026-10-09T00:00:02+00:00"},
    ]
    response = {"redirects": hops, "redirect_count": 2, "loop_detected": False, "error": None, "status_code": 200, "headers": {"content-type": "text/html"}, "body": _SUCCESS_HTML, "truncated": False, "final_url": "https://example.net/final"}
    app = _controlled_app(monkeypatch, tmp_path, redirect_result=response)
    _, result = _submit(app)
    item = next(item for item in result["risk"]["indicators"] if item["rule"] == "multiple_redirects")
    assert item["detected"] is True and item["observed_value"] == 2 and item["score_contribution"] == 8
    assert result["risk"]["category"] == "LOW RISK"


def test_password_field_is_observed_without_being_called_phishing(monkeypatch, tmp_path):
    body = b'<html><body><form action="/login"><input type="password"></form></body></html>'
    app = _controlled_app(monkeypatch, tmp_path, body=body)
    _, result = _submit(app)
    item = next(item for item in result["risk"]["indicators"] if item["rule"] == "password_field")
    assert item["detected"] is True and item["observed_value"] == 1 and item["score_contribution"] == 8
    assert result["risk"]["category"] == "LOW RISK"


def test_cross_hostname_form_action_is_suspicious_not_automatically_high(monkeypatch, tmp_path):
    body = b'<html><body><form action="https://collector.example/receive"><input type="password"></form></body></html>'
    app = _controlled_app(monkeypatch, tmp_path, body=body)
    _, result = _submit(app)
    item = next(item for item in result["risk"]["indicators"] if item["rule"] == "external_form_action")
    assert item["detected"] is True and item["observed_value"] == 1
    assert item["severity"] == "medium" and item["score_contribution"] == 25
    assert result["risk"]["category"] == "SUSPICIOUS"
    assert result["status"] == "completed"


def test_multiple_independent_signal_families_are_required_for_high_risk(monkeypatch, tmp_path):
    body = b'<html><body><form action="https://collector.example/receive"><input type="password"></form></body></html>'
    hops = [
        {"source_url": "https://source.example/", "destination_url": "https://step.example/", "status_code": 302, "outcome": "followed"},
        {"source_url": "https://step.example/", "destination_url": "https://end.example/", "status_code": 302, "outcome": "followed"},
    ]
    response = {"redirects": hops, "redirect_count": 2, "loop_detected": False, "error": None, "status_code": 200, "headers": {"content-type": "text/html"}, "body": body, "truncated": False, "final_url": "https://end.example/"}
    app = _controlled_app(monkeypatch, tmp_path, redirect_result=response)
    _, result = _submit(app, "https://user:pass@203.0.113.19/login.verify/account")
    assert result["status"] == "completed"
    assert result["risk"]["category"] == "HIGH RISK"
    assert result["risk"]["score"] >= result["risk"]["thresholds"]["high_risk"]
    assert len(result["risk"]["corroborating_families"]) >= 2
    assert {"url_structure", "page_content", "redirect_behavior"}.issubset(set(result["risk"]["corroborating_families"]))


def test_dns_validation_timeout_is_inconclusive_not_low_risk(monkeypatch, tmp_path):
    app = _controlled_app(monkeypatch, tmp_path)
    monkeypatch.setattr(app_module, "validate_public_url", lambda url: (_ for _ in ()).throw(DNSResolutionError("controlled DNS timeout")))
    _, result = _submit(app)
    assert result["status"] == "partial"
    assert result["module_status"]["destination_validation"]["status"] == "unavailable"
    assert result["risk"]["category"] == "INCONCLUSIVE" and result["risk"]["decision_allowed"] is False
    assert result["risk"]["score"] == sum(rule["score_contribution"] for rule in result["risk"]["indicators"])
    assert any(ev["evidence_type"] == "dns_observation" and ev["collection_status"] == "not_attempted" for ev in result["evidence"])


def test_http_timeout_without_page_is_inconclusive_and_retains_url_points(monkeypatch, tmp_path):
    response = {"redirects": [], "redirect_count": 0, "loop_detected": False, "error": "controlled socket timeout", "status_code": None, "headers": {}, "body": b"", "truncated": False, "final_url": "https://example.com/"}
    app = _controlled_app(monkeypatch, tmp_path, redirect_result=response)
    _, result = _submit(app, "https://login.example.com/path")
    assert result["status"] == "partial"
    assert result["module_status"]["redirect_analysis"]["status"] == "partial"
    assert result["module_status"]["webpage_analysis"]["status"] == "unavailable"
    assert result["risk"]["category"] == "INCONCLUSIVE"
    assert any(ind["detected"] is True for ind in result["risk"]["indicators"])
    assert result["risk"]["score"] > 0


def test_malformed_url_returns_to_intake_without_creating_case(monkeypatch, tmp_path):
    app = _controlled_app(monkeypatch, tmp_path)
    client = app.test_client()
    response = client.post("/investigate", data={"url": "http://[broken"}, follow_redirects=False)
    assert response.status_code == 302 and response.headers["Location"].endswith("/new")
    assert client.get(response.headers["Location"]).status_code == 200
    assert db.dashboard_summary(app.config["DATABASE_PATH"])["total"] == 0


def test_ssrf_policy_block_is_inconclusive_and_failure_reason_is_persisted(monkeypatch, tmp_path):
    app = _controlled_app(monkeypatch, tmp_path)
    monkeypatch.setattr(app_module, "validate_public_url", lambda url: (_ for _ in ()).throw(UnsafeDestination("controlled private target")))
    _, result = _submit(app)
    assert result["status"] == "partial" and result["failure_kind"] == "ssrf_block"
    assert result["risk"]["category"] == "INCONCLUSIVE"
    with db.connect(app.config["DATABASE_PATH"]) as con:
        error = con.execute("SELECT error FROM investigations WHERE id=?", (result["id"],)).fetchone()[0]
    assert error == "controlled private target"


def test_technical_dns_error_does_not_change_numeric_risk_points(monkeypatch, tmp_path):
    app_ok = _controlled_app(monkeypatch, tmp_path, database_name="dns-ok.sqlite3")
    _, result_ok = _submit(app_ok)
    errors = [{"type": "dns_MX", "error": "controlled resolver timeout", "observed_at": "2026-10-09T00:00:00+00:00"}]
    app_err = _controlled_app(monkeypatch, tmp_path, domain_errors=errors, database_name="dns-error.sqlite3")
    _, result_error = _submit(app_err)
    assert result_error["module_status"]["domain_analysis"]["status"] == "partial"
    assert result_error["risk"]["score"] == result_ok["risk"]["score"]
    assert result_error["risk"]["category"] == result_ok["risk"]["category"]


def test_reported_redirect_aggregate_without_matching_hops_adds_no_points():
    url = {"original_url": "https://example.com/", "normalized_url": "https://example.com/", "hostname": "example.com", "scheme": "https", "path": "/", "url_length": 20, "subdomain_count": 0, "indicators": []}
    redirect = {"redirects": [], "redirect_count": 99, "loop_detected": True, "error": None, "status_code": 200}
    page = {"inspection_mode": "static HTML", "forms": [], "password_field_count": 0, "external_form_count": 0, "external_script_count": 0, "external_link_count": 0}
    modules = {name: "completed" for name in ("url_analysis", "destination_validation", "redirect_analysis", "webpage_analysis")}
    risk = score_investigation(url, redirect, page, module_status=modules, decision_allowed=True)
    assert risk["category"] == "LOW RISK"
    assert next(item for item in risk["indicators"] if item["rule"] == "multiple_redirects")["detected"] is False
    assert next(item for item in risk["indicators"] if item["rule"] == "redirect_loop")["detected"] is False
    ordinary_length = next(item for item in risk["indicators"] if item["rule"] == "long_url")
    assert ordinary_length["detected"] is False and ordinary_length["score_contribution"] == 0


def test_legacy_low_assessment_is_displayed_inconclusive_until_reanalysed(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    app = app_module.create_app({"TESTING": True, "DATABASE_PATH": str(path), "REPORT_DIR": str(tmp_path / "reports"), "SECRET_KEY": "controlled-test-only"})
    legacy = {"id": "PT-LEGACY", "original_url": "https://legacy.example/", "final_url": "https://legacy.example/", "status": "completed", "created_at": "2026-01-01T00:00:00+00:00", "completed_at": "2026-01-01T00:00:01+00:00", "summary": "Legacy stored assessment.", "url_analysis": {"normalized_url": "https://legacy.example/"}, "risk": {"score": 4, "category": "Low", "rules": [], "explanation": "Prior band."}, "evidence": [], "redirect_analysis": {"redirects": []}, "domain_analysis": {}, "webpage_analysis": {}, "timeline": [], "reports": []}
    db.save_investigation(legacy, path)
    loaded = db.get_investigation("PT-LEGACY", path)
    assert loaded["risk"]["category"] == "INCONCLUSIVE"
    assert loaded["risk"]["legacy_category"] == "Low" and loaded["risk"]["decision_allowed"] is False
    assert db.dashboard_summary(path)["by_category"] == {"INCONCLUSIVE": 1}
    history = app.test_client().get("/history?risk=INCONCLUSIVE")
    assert history.status_code == 200 and b"Recorded label: Low" in history.data
