import json
from pathlib import Path
from types import SimpleNamespace

import config
from modules.brand_analyzer import analyze_brand_claims
from modules.domain_intelligence import collect_domain_intelligence
from modules.url_analyzer import analyze_url

def test_brand_reference_flags_mismatch_with_login_context_without_claiming_proof():
    url=analyze_url("https://paypal-login.example.com/")
    page={"title":"PayPal sign in","text":"Enter your password","password_field_count":1,"email_field_count":1}
    result=analyze_brand_claims(url,page)
    match=next(item for item in result["matches"] if item["brand"]=="PayPal")
    assert match["possible_impersonation_pattern"] is True
    assert match["destination_domain_matches_reference"] is False
    assert "not proof" in match["reason"]

def test_brand_reference_accepts_canonical_destination_and_configurable_list(tmp_path):
    path=tmp_path/"brands.json"
    path.write_text(json.dumps({"brands":[{"name":"Contoso","domains":["contoso.com"]}]}),encoding="utf-8")
    url=analyze_url("https://signin.contoso.com/")
    result=analyze_brand_claims(url,{"title":"Contoso sign in","password_field_count":1},str(path))
    match=result["matches"][0]
    assert match["brand"]=="Contoso" and match["destination_domain_matches_reference"] is True
    assert match["possible_impersonation_pattern"] is False

def test_brand_reference_maps_unicode_confusable_claims():
    url=analyze_url("https://раypal.example.com/")
    result=analyze_brand_claims(url,{"title":"PayPal login","password_field_count":1})
    match=next(item for item in result["matches"] if item["brand"]=="PayPal")
    assert match["claimed_by_confusable_domain"] is True
    assert match["possible_impersonation_pattern"] is True

def test_rdap_adapter_returns_registration_fields_and_caches(monkeypatch):
    monkeypatch.setattr(config,"RDAP_ENABLED",True)
    payload={"ldhName":"example.com","events":[{"eventAction":"registration","eventDate":"2000-01-01T00:00:00Z"}],"nameservers":[{"ldhName":"ns1.example.com"}],"status":["active"]}
    calls=[]
    class Response:
        status_code=200
        body=json.dumps(payload).encode()
    monkeypatch.setattr("modules.domain_intelligence.safe_fetch",lambda *a,**k:(calls.append(a[0]) or SimpleNamespace(response=Response(),error=None)))
    result=collect_domain_intelligence("www.example.com","https://www.example.com/")
    assert result["registration"]["status"]=="observed", result["registration"]
    assert result["registration"]["registration_date"]=="2000-01-01T00:00:00Z"
    assert result["dns"]["status"]=="unavailable" and result["certificate"]["status"]=="not_applicable"
    assert len(calls)==1

def test_reputation_providers_are_opt_in_and_never_infer_safety(monkeypatch):
    monkeypatch.setattr(config,"VIRUSTOTAL_ENABLED",True)
    monkeypatch.setattr(config,"URLHAUS_ENABLED",True)
    monkeypatch.setenv("PHISHTRACE_VIRUSTOTAL_API_KEY","fixture-key")
    monkeypatch.setenv("PHISHTRACE_URLHAUS_AUTH_KEY","fixture-key")
    monkeypatch.setenv("PHISHTRACE_VIRUSTOTAL_NONCOMMERCIAL_ACK","1")
    monkeypatch.setenv("PHISHTRACE_URLHAUS_FAIR_USE_ACK","1")
    monkeypatch.delenv("PHISHTRACE_INTEL_SHARE_TARGETS",raising=False)
    result=collect_domain_intelligence("example.net","https://example.net/path")
    assert result["reputation"]["virustotal"]["status"]=="skipped"
    assert result["reputation"]["urlhaus"]["status"]=="skipped"
    assert "no domain was sent" in result["reputation"]["virustotal"]["error"]
