from conftest import post_investigate
import json
from hashlib import sha256
from modules import safe_network
from modules.safe_network import DNSResolutionError
import app as app_module
from database import db
from browser_fixture_helpers import rendered_fixture

def test_dashboard_and_health(tmp_path):
    app=app_module.create_app({"TESTING":True,"DATABASE_PATH":str(tmp_path/"db.sqlite3"),"REPORT_DIR":str(tmp_path/"reports"),"SECRET_KEY":"test"})
    client=app.test_client()
    assert client.get("/").status_code==200
    assert client.get("/health").json["status"]=="ok"
    assert client.get("/investigation/does-not-exist").status_code==404
    assert client.get("/api/investigation/does-not-exist").status_code==404
    assert client.get("/report/does-not-exist").status_code==404
    invalid=post_investigate(client,data={"url":"ftp://example.com/"},follow_redirects=True)
    assert invalid.status_code==200 and invalid.request.path=="/new" and b"Only HTTP and HTTPS URLs are supported" in invalid.data
    for route,marker in (("/new",b"Target URL"),("/history",b"Investigation history"),("/evidence",b"Evidence register"),("/reports",b"Report archive"),("/about",b"How PhishTrace works")):
        response=client.get(route)
        assert response.status_code==200 and marker in response.data
    assert b"New investigation" in client.get("/").data

def test_mocked_end_to_end_stores_evidence_graph_timeline_and_pdf(tmp_path,monkeypatch):
    app=app_module.create_app({"TESTING":True,"DATABASE_PATH":str(tmp_path/"db.sqlite3"),"REPORT_DIR":str(tmp_path/"reports"),"SECRET_KEY":"test"})
    monkeypatch.setattr(app_module,"assess_redirect_chain",lambda u,r:{"status":"completed","model":"random_forest_url_v1","prediction":"PHISHING_LIKE_URL","model_score":0.91,"model_score_scale":"0_to_1_uncalibrated","threshold":0.218,"explanation":"Controlled fixture prediction.","advisory_only":True,"model_version":"fixture","urls_assessed":1,"chain_assessments":[],"strongest_match":{"role":"submitted URL","hop_index":None}})
    monkeypatch.setattr(app_module,"validate_public_url",lambda u:("example.com",443,"https",["93.184.216.34"]))
    monkeypatch.setattr(app_module,"analyze_domain",lambda h,p:{"hostname":h,"observed_at":"2026-01-01T00:00:00+00:00","records":{"A":["93.184.216.34"],"AAAA":[],"CNAME":[],"MX":[],"NS":[],"TXT":[]},"resolved_ips":["93.184.216.34"],"tls":{"attempted":True,"verified":True,"subject":"sample","issuer":"test","not_before":"today","not_after":"future"},"errors":[]})
    monkeypatch.setattr(app_module,"inspect_tls",lambda h,p:{"attempted":True,"verified":True,"subject":"sample","issuer":"test"})
    body=b'<html><head><title>Safe Sample</title></head><body><p>Visible content</p><form action="https://collector.example.net/" method="post"><input type="password"></form></body></html>'
    monkeypatch.setattr(app_module,"analyze_redirects",lambda u,m:{"original_url":u,"final_url":u,"redirects":[],"redirect_count":0,"loop_detected":False,"error":None,"status_code":200,"headers":{"content-type":"text/html"},"body":body,"truncated":False})
    monkeypatch.setattr(app_module,"inspect_rendered",lambda url,investigation_id:rendered_fixture(body,url))
    client=app.test_client()
    response=post_investigate(client,data={"url":"https://example.com/"},follow_redirects=False)
    assert response.status_code==302
    location=response.headers["Location"]
    detail=client.get(location)
    assert detail.status_code==200 and b"Safe Sample" in detail.data
    inv_id=location.rsplit("/",1)[-1]
    result=db.get_investigation(inv_id,tmp_path/"db.sqlite3")
    assert result["ml_assessment"]["model_score"]==0.91
    assert b"Strongest observed URL score:" in detail.data and b"0.910" in detail.data
    assert b"MODEL FLAG \xc2\xb7 PHISHING-LIKE" in detail.data
    assert any(e["evidence_type"]=="model_assessment" and e["details"].get("model_score")==0.91 for e in result["evidence"])
    assert result["status"]=="completed"
    assert f"Collected {len(result['evidence'])} evidence record(s)." in result["summary"]
    assert str(len(result["evidence"])) in result["module_status"]["evidence_analysis"]["summary"]
    assert result["graph"]["node_count"]>0 and result["timeline"]
    evidence_ids={item["id"] for item in result["evidence"]}
    assert result["investigation_integrity_verification"]["verified"] is True
    assert all(item["evidence_ids"] and set(item["evidence_ids"]).issubset(evidence_ids) for item in result["timeline"])
    assert all(node["evidence_ids"] and set(node["evidence_ids"]).issubset(evidence_ids) for node in result["graph"]["nodes"])
    assert all(edge["evidence_ids"] and set(edge["evidence_ids"]).issubset(evidence_ids) for edge in result["graph"]["edges"])
    assert any(e["evidence_type"]=="form" for e in result["evidence"])
    assert result["risk"]["category"]=="SUSPICIOUS"
    assert b"SUSPICIOUS" in client.get("/history?q=example.com&risk=SUSPICIOUS").data
    assert inv_id.encode() in client.get("/evidence?q=example.com").data
    assert b"Verify &amp; download" in client.get("/reports").data
    report=client.get(f"/report/{inv_id}")
    assert report.status_code==200 and report.mimetype=="application/pdf"
    assert report.data.startswith(b"%PDF")
    meta=result["reports"][0]
    assert meta["sha256"]==sha256((tmp_path/"reports"/(inv_id+".pdf")).read_bytes()).hexdigest()
    assert client.get("/history").status_code==200
    # A fresh app instance reads the same stored investigation.
    app2=app_module.create_app({"TESTING":True,"DATABASE_PATH":str(tmp_path/"db.sqlite3"),"REPORT_DIR":str(tmp_path/"reports"),"SECRET_KEY":"test"})
    assert app2.test_client().get(location).status_code==200


def test_model_score_remains_visible_when_network_validation_is_inconclusive(tmp_path,monkeypatch):
    app=app_module.create_app({"TESTING":True,"DATABASE_PATH":str(tmp_path/"db.sqlite3"),"REPORT_DIR":str(tmp_path/"reports"),"SECRET_KEY":"test"})
    monkeypatch.setattr(app_module,"assess_redirect_chain",lambda u,r:{"status":"completed","model":"random_forest_url_v1","prediction":"PHISHING_LIKE_URL","model_score":0.94,"model_score_scale":"0_to_1_uncalibrated","threshold":0.218,"explanation":"Controlled fixture prediction.","advisory_only":True,"model_version":"fixture","urls_assessed":1,"chain_assessments":[],"strongest_match":{"role":"submitted URL","hop_index":None}})
    def unavailable_dns(_url):
        raise DNSResolutionError("controlled fixture: DNS unavailable")
    monkeypatch.setattr(app_module,"validate_public_url",unavailable_dns)
    client=app.test_client()
    response=post_investigate(client,data={"url":"https://retired-phish.example/login"},follow_redirects=False)
    assert response.status_code==302
    location=response.headers["Location"]
    detail=client.get(location)
    result=db.get_investigation(location.rsplit("/",1)[-1],tmp_path/"db.sqlite3")
    assert result["risk"]["category"]=="INCONCLUSIVE"
    assert result["ml_assessment"]["model_score"]==0.94
    assert b"INCONCLUSIVE" in detail.data and b"Strongest observed URL score:" in detail.data and b"0.940" in detail.data
    assert any(e["evidence_type"]=="model_assessment" and e["details"].get("model_score")==0.94 for e in result["evidence"])
