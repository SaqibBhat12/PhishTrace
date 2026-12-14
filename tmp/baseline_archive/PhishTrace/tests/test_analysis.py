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
    for weight in (0,19,20,59,60,100,500):
        url={"has_userinfo":bool(weight),"indicators":[{"rule":"url_userinfo","finding":"observed","weight":weight,"severity":"medium"}] if weight else []}
        r=score_investigation(url,redirects,page,module_status=complete,decision_allowed=True)
        cats.append((r["score"],r["category"]))
    assert cats==[(0,"LOW RISK"),(19,"LOW RISK"),(20,"SUSPICIOUS"),(59,"SUSPICIOUS"),(60,"SUSPICIOUS"),(100,"SUSPICIOUS"),(100,"SUSPICIOUS")]
    same=score_investigation({"has_userinfo":True,"indicators":[{"rule":"url_userinfo","finding":"a","weight":10},{"rule":"url_userinfo","finding":"b","weight":10}]},redirects,page,module_status=complete,decision_allowed=True)
    assert same["score"]==10 and len(same["rules"])==1
    assert "not a probability" in same["explanation"]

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
