import pytest
import os,subprocess,sys
from pathlib import Path
from modules.url_analyzer import analyze_url, URLAnalysisError
from modules.risk_engine import score_investigation
from modules.webpage_analyzer import analyze_html

def test_url_normalizes_and_extracts_components():
    result=analyze_url("ExAmPlE.com/path?a=1&b=two")
    assert result["normalized_url"]=="https://example.com/path?a=1&b=two"
    assert result["hostname"]=="example.com" and result["scheme"]=="https"
    assert result["path"]=="/path" and len(result["query_parameters"])==2

def test_url_normalization_handles_ipv6_and_default_ports():
    assert analyze_url("HTTPS://Example.com:443/path#fragment")["normalized_url"] == "https://example.com/path"
    assert analyze_url("http://[2001:4860:4860::8888]:8080/")["hostname"] == "2001:4860:4860::8888"
    assert analyze_url("http://[2001:4860:4860::8888]:8080/")["is_ip_address"] is True

def test_trailing_dot_host_normalizes_without_false_unicode_claim():
    result=analyze_url("https://example.com./")
    assert result["hostname"]=="example.com"
    assert result["unicode_hostname"] is None

def test_environment_bounds_reject_invalid_or_unsafe_limits():
    env=os.environ.copy(); env.update({"PHISHTRACE_MAX_REDIRECTS":"999","PHISHTRACE_CONNECT_TIMEOUT":"nan","PHISHTRACE_MAX_RESPONSE_BYTES":"999999999999","PHISHTRACE_MAX_CONCURRENT_ANALYSES":"0","PHISHTRACE_SUSPICIOUS_THRESHOLD":"0","PHISHTRACE_HIGH_RISK_THRESHOLD":"999"})
    root=Path(__file__).resolve().parents[1]
    output=subprocess.check_output([sys.executable,"-c","import config,json; print(json.dumps([config.MAX_REDIRECTS,config.CONNECT_TIMEOUT,config.MAX_RESPONSE_BYTES,config.MAX_CONCURRENT_ANALYSES,config.SUSPICIOUS_THRESHOLD,config.HIGH_RISK_THRESHOLD]))"],cwd=root,env=env,text=True)
    redirects,timeout,response_bytes,concurrency,suspicious,high=__import__("json").loads(output)
    assert redirects==20 and timeout==4.0 and response_bytes==10_000_000 and concurrency==1
    assert suspicious==1 and high==100 and high>suspicious

def test_malformed_and_unsupported_urls():
    for value in ("", "http:///missing", "ftp://example.com", "http://bad host/path", "https://example.com:bad/"):
        with pytest.raises(URLAnalysisError): analyze_url(value)

def test_suspicious_url_indicators_are_explainable_not_verdicts():
    item=analyze_url("http://user:pass@192.0.2.1/login/%2F"+"x"*130)
    rules={x["rule"] for x in item["indicators"]}
    assert {"url_userinfo","ip_hostname","long_url","percent_encoding","suspicious_terms"}.issubset(rules)
    assert all(x["finding"] and x["weight"]>0 for x in item["indicators"])
    assert "not proof" in next(x["finding"] for x in item["indicators"] if x["rule"]=="long_url")

def test_risk_score_boundaries_and_deduplicated_rules():
    complete={"url_analysis":"completed","destination_validation":"completed","redirect_analysis":"completed","webpage_analysis":"completed"}
    redirects={"redirects":[],"redirect_count":0,"error":None,"status_code":200}
    page={"inspection_mode":"static HTML extraction; page JavaScript not executed","password_field_count":0,"external_form_count":0,"external_script_count":0,"external_link_count":0}
    cats=[]
    for weight in (0,19,20,59,60,100):
        url={"has_userinfo":bool(weight),"indicators":[{"rule":"url_userinfo","finding":"observed","weight":weight,"severity":"medium"}] if weight else []}
        r=score_investigation(url,redirects,page,module_status=complete,decision_allowed=True,rule_weights={"url_userinfo":weight})
        cats.append((r["score"],r["category"]))
    assert cats==[(0,"LOW RISK"),(19,"LOW RISK"),(20,"SUSPICIOUS"),(59,"SUSPICIOUS"),(60,"SUSPICIOUS"),(100,"SUSPICIOUS")]
    same=score_investigation({"has_userinfo":True,"indicators":[{"rule":"url_userinfo","finding":"a","weight":10},{"rule":"url_userinfo","finding":"b","weight":10}]},redirects,page,module_status=complete,decision_allowed=True,rule_weights={"url_userinfo":10})
    assert same["score"]==10 and len(same["rules"])==1
    assert "not a probability" in same["explanation"]
    capped=score_investigation({"has_userinfo":True,"is_ip_address":True,"indicators":[{"rule":"url_userinfo","finding":"observed"},{"rule":"ip_hostname","finding":"observed"}]},redirects,page,module_status=complete,decision_allowed=True,rule_weights={"url_userinfo":80,"ip_hostname":80})
    assert capped["score"]==100 and capped["uncapped_score"]==160
    with pytest.raises(ValueError):
        score_investigation({},redirects,page,rule_weights={"not_a_rule":10})

def test_idna_punycode_mixed_script_and_common_homoglyphs_are_explicit():
    url=analyze_url("https://раypal.com/")
    rules={item["rule"] for item in url["indicators"]}
    assert {"unicode_hostname","punycode_hostname","mixed_script_hostname","homoglyph_hostname"}.issubset(rules)
    assert url["hostname"].startswith("xn--")
    # An ordinary IDN label next to an ASCII public suffix is not itself mixed-script.
    ordinary=analyze_url("https://例え.com/")
    assert "mixed_script_hostname" not in {item["rule"] for item in ordinary["indicators"]}
    encoded=analyze_url("https://example.com/l%6fgin")
    assert "suspicious_terms" in {item["rule"] for item in encoded["indicators"]}

def test_rule_registry_is_explainable_and_weights_are_configurable():
    from modules.risk_engine import RULE_REGISTRY
    assert RULE_REGISTRY["external_form_action"]["signal_family"] == "page_content"
    assert RULE_REGISTRY["external_form_action"]["detection_condition"].startswith("external_form_count")
    assert RULE_REGISTRY["external_form_action"]["test_cases"]

def test_registered_domain_comparison_respects_public_suffix_and_private_suffixes():
    from modules.registered_domain import registered_domain
    assert registered_domain("login.mail.example.co.uk") == "example.co.uk"
    assert registered_domain("example.blogspot.com") == "example.blogspot.com"
    assert registered_domain("192.0.2.8") == "192.0.2.8"

def test_missing_suffix_data_is_not_presented_as_a_clean_subdomain_check(monkeypatch):
    import modules.url_analyzer as url_module
    monkeypatch.setattr(url_module,"registered_domain",lambda host:None)
    url=url_module.analyze_url("https://a.b.c.example.invalid/")
    assert url["subdomain_count"] is None and url["registered_domain_status"]=="unavailable"
    complete={name:"completed" for name in ("url_analysis","destination_validation","redirect_analysis","webpage_analysis")}
    page={"inspection_mode":"static","password_field_count":0,"external_form_count":0,"external_script_count":0,"external_link_count":0}
    risk=score_investigation(url,{"redirects":[]},page,module_status=complete,decision_allowed=True)
    check=next(item for item in risk["indicators"] if item["rule"]=="many_subdomains")
    assert check["detected"] is None and check["score_contribution"]==0

def test_evidence_integrity_hash_chain_detects_changes():
    from modules.evidence_integrity import build_integrity_log, verify_integrity_log
    evidence=[{"id":"EV-1","finding":"observed","details":{"value":"x"}},{"id":"EV-2","finding":"second"}]
    log=build_integrity_log(evidence)
    assert verify_integrity_log(evidence,log)["verified"] is True
    changed=[dict(item) for item in evidence]
    changed[0]["finding"]="altered"
    assert verify_integrity_log(changed,log)["verified"] is False

def test_html_extracts_form_password_external_action_scripts_and_links():
    html='''<html><head><title>Example Sign In</title><script src="https://cdn.example.net/app.js"></script></head><body><form action="https://collect.example.org/auth" method="post"><input type="password" name="pw"></form><a href="https://outside.example.net/x">help</a><p>Welcome</p></body></html>'''
    data=analyze_html(html,"https://example.com/")
    assert data["title"]=="Example Sign In"
    assert data["password_field_count"]==1 and data["external_form_count"]==1
    assert data["external_script_count"]==1 and data["external_link_count"]==1
    assert "Welcome" in data["text"]

def test_html_no_form_is_empty_and_static():
    data=analyze_html("<html><body>Safe</body></html>","https://example.com")
    assert data["forms"]==[] and "not executed" in data["inspection_mode"]

def test_same_registered_domain_subdomains_are_not_external_form_or_script_destinations():
    html='<form action="https://auth.example.co.uk/session"><input type="password"></form><script src="https://cdn.example.co.uk/app.js"></script><a href="https://www.example.co.uk/help">Help</a>'
    data=analyze_html(html,"https://www.example.co.uk/")
    assert data["external_form_count"]==0
    assert data["external_script_count"]==0
    assert data["external_link_count"]==0

