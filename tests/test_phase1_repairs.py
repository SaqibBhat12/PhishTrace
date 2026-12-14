from urllib.parse import parse_qs, urlsplit

from modules.url_analyzer import analyze_url, redact_url
from modules.risk_engine import RULE_REGISTRY, score_investigation
from modules.registered_domain import registered_domain


def test_url_detects_port_and_brand_subdomain_without_claiming_phishing():
    result = analyze_url("https://paypal-login.example.com:8443/signin?return=%2Fhome")
    rules = {item["rule"] for item in result["indicators"]}
    assert {"unusual_port", "brand_in_subdomain", "suspicious_terms"} <= rules
    assert "not proof" in next(item["finding"] for item in result["indicators"] if item["rule"] == "brand_in_subdomain") or "does not prove" in next(item["finding"] for item in result["indicators"] if item["rule"] == "brand_in_subdomain")
    assert len(RULE_REGISTRY) == len(set(RULE_REGISTRY))


def test_sensitive_url_values_and_userinfo_are_redacted():
    value = "https://analyst:private@example.com/reset?token=secret-value&campaign=spring"
    redacted = redact_url(value)
    assert "analyst" not in redacted and "private" not in redacted and "secret-value" not in redacted
    assert parse_qs(urlsplit(redacted).query)["token"] == ["[REDACTED]"]
    assert parse_qs(urlsplit(redacted).query)["campaign"] == ["spring"]


def test_investigation_stores_redacted_url_values(monkeypatch, tmp_path):
    from tests.test_risk_verdicts import _controlled_app, _submit
    app = _controlled_app(monkeypatch, tmp_path, database_name="redacted-case.sqlite3")
    _, result = _submit(app, "https://analyst:private@example.com/reset?token=case-secret&campaign=trial")
    stored = str(result)
    assert "analyst:private@" not in stored and "case-secret" not in stored
    assert "[REDACTED]" in stored


def test_url_analyzer_reports_unicode_idna_and_corrected_confusables():
    url = analyze_url("https://раypal.example/")
    rules = {item["rule"] for item in url["indicators"]}
    assert "unicode_hostname" in rules
    assert "mixed_script_hostname" in rules
    assert "homoglyph_hostname" in rules
    assert url["hostname"].startswith("xn--")


def test_registered_domain_comparison_uses_suffix_boundaries_and_idn():
    assert registered_domain("login.shop.example.co.uk") == "example.co.uk"
    assert registered_domain("example.co.uk.evil.com") == "evil.com"
    assert registered_domain("раypal.com") == registered_domain("xn--ypal-43d9g.com") or registered_domain("раypal.com").startswith("xn--")


def test_fired_rule_has_distinct_weight_and_score_equals_breakdown():
    url = analyze_url("https://example.com:8443/")
    redirects = {"redirects": [], "redirect_count": 0, "error": None}
    page = {"inspection_mode": "static", "password_field_count": 0, "external_form_count": 0, "external_script_count": 0, "external_link_count": 0}
    modules = {name: "completed" for name in ("url_analysis", "destination_validation", "domain_analysis", "redirect_analysis", "webpage_analysis")}
    risk = score_investigation(url, redirects, page, module_status=modules, decision_allowed=True)
    fired = [item for item in risk["indicators"] if item["detected"] is True]
    assert len({item["rule"] for item in fired}) == len(fired)
    assert risk["score"] == min(100, sum(item["score_contribution"] for item in fired))
    assert all(item["explanation"] and item["rule"] in RULE_REGISTRY for item in fired)


def test_domain_partial_cannot_be_overridden_to_final_verdict():
    url = {"original_url": "https://example.com/", "normalized_url": "https://example.com/", "hostname": "example.com", "scheme": "https", "port": 443, "subdomain_count": 0, "indicators": []}
    redirects = {"redirects": []}
    page = {"inspection_mode": "static", "password_field_count": 0, "external_form_count": 0, "external_script_count": 0, "external_link_count": 0}
    modules = {name: "completed" for name in ("url_analysis", "destination_validation", "redirect_analysis", "webpage_analysis")}
    modules["domain_analysis"] = "partial"
    risk = score_investigation(url, redirects, page, module_status=modules, decision_allowed=True)
    assert risk["category"] == "INCONCLUSIVE"
    assert risk["decision_allowed"] is False


def test_intermediate_registered_domain_change_is_scored_even_if_chain_returns():
    url = {"original_url": "https://start.example/", "normalized_url": "https://start.example/", "hostname": "start.example", "scheme": "https", "port": 443, "subdomain_count": 0, "indicators": []}
    redirects = {
        "registered_domain_change": False,
        "registered_domain_status": "completed",
        "redirects": [
            {"outcome": "followed", "registered_domain_change": True, "registered_domain_status": "completed", "source_registered_domain": "example.com", "destination_registered_domain": "outside.net"},
            {"outcome": "followed", "registered_domain_change": True, "registered_domain_status": "completed", "source_registered_domain": "outside.net", "destination_registered_domain": "example.com"},
        ],
    }
    page = {"inspection_mode": "static", "password_field_count": 0, "external_form_count": 0, "external_script_count": 0, "external_link_count": 0}
    modules = {name: "completed" for name in ("url_analysis", "destination_validation", "domain_analysis", "redirect_analysis", "webpage_analysis")}
    risk = score_investigation(url, redirects, page, module_status=modules)
    indicator = next(item for item in risk["indicators"] if item["rule"] == "registered_domain_change")
    assert indicator["detected"] is True
    assert indicator["score_contribution"] == RULE_REGISTRY["registered_domain_change"]["weight"]
