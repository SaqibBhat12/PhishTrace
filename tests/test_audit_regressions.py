from __future__ import annotations

from conftest import post_investigate
import json
import shutil
import sqlite3
import subprocess
from hashlib import sha256
from pathlib import Path

import pytest

from database import db
from modules.evidence_manager import build_evidence
from modules.graph_builder import build_graph
from modules.report_generator import generate_pdf
from modules.safe_network import SafeResponse
from modules.webpage_analyzer import analyze_html
import app as app_module
import modules.safe_network as safe_network
from browser_fixture_helpers import rendered_fixture


def _controlled_app(monkeypatch,tmp_path,redirect_result=None):
    app=app_module.create_app({"TESTING":True,"DATABASE_PATH":str(tmp_path/"audit.sqlite3"),"REPORT_DIR":str(tmp_path/"reports"),"SECRET_KEY":"audit-test"})
    monkeypatch.setattr(app_module,"validate_public_url",lambda url:("example.com",443,"https",["93.184.216.34"]))
    monkeypatch.setattr(app_module,"analyze_domain",lambda host,port:{"hostname":host,"observed_at":"2026-10-09T00:00:00+00:00","records":{"A":["93.184.216.34"],"AAAA":[],"CNAME":[],"MX":[],"NS":[],"TXT":[]},"record_status":{"A":{"status":"observed","observed_at":"2026-10-09T00:00:00+00:00"},"AAAA":{"status":"no_data","observed_at":"2026-10-09T00:00:00+00:00"},"CNAME":{"status":"no_data","observed_at":"2026-10-09T00:00:00+00:00"},"MX":{"status":"no_data","observed_at":"2026-10-09T00:00:00+00:00"},"NS":{"status":"no_data","observed_at":"2026-10-09T00:00:00+00:00"},"TXT":{"status":"no_data","observed_at":"2026-10-09T00:00:00+00:00"}},"resolved_ips":["93.184.216.34"],"tls":{"attempted":True,"verified":True,"subject":"fixture","issuer":"controlled fixture"},"errors":[]})
    monkeypatch.setattr(app_module,"inspect_tls",lambda host,port:{"attempted":True,"verified":True,"observed_at":"2026-10-09T00:00:00+00:00","subject":"fixture","issuer":"controlled fixture"})
    if redirect_result is None:
        body=b'<html><head><title>Controlled page</title></head><body><p>fixture only</p><form action="https://example.com./submit"><input type="password"></form></body></html>'
        redirect_result={"original_url":"https://example.com/","final_url":"https://example.com/","redirects":[],"redirect_count":0,"loop_detected":False,"error":None,"status_code":200,"headers":{"content-type":"text/html"},"body":body,"truncated":False}
    monkeypatch.setattr(app_module,"analyze_redirects",lambda url,limit:dict(redirect_result))
    monkeypatch.setattr(app_module,"inspect_rendered",lambda url,investigation_id:rendered_fixture(redirect_result.get("body",b""),url))
    return app


def test_redirect_error_evidence_does_not_crash_when_no_hops():
    evidence=build_evidence({"normalized_url":"https://example.com/","indicators":[]},{"records":{},"errors":[],"tls":{}},{"redirects":[],"error":"controlled fetch failure"},{},{"rules":[]},"PT-AUDIT")
    assert any(item["evidence_type"]=="collection_error" and "controlled fetch failure" in item["finding"] for item in evidence)


def test_malformed_html_targets_are_skipped_and_explained():
    html='<form action="http://[bad"><input type="password"></form><a href="http://[bad">bad</a><script src="http://[bad"></script><img src="http://[bad">'
    page=analyze_html(html,"https://example.com/")
    assert page["forms"][0]["action_available"] is False
    assert page["forms"][0]["external_action"] is None
    assert len(page["parse_errors"])>=4
    assert page["password_field_count"]==1


def test_idna_and_root_dot_same_host_forms_are_not_misclassified():
    dot=analyze_html('<form action="https://example.com./submit"></form>',"https://example.com/")
    idna=analyze_html('<form action="https://xn--bcher-kva.example/submit"></form>',"https://bücher.example/")
    assert dot["external_form_count"]==0
    assert idna["external_form_count"]==0

def test_html_caps_are_reported_instead_of_silently_appearing_complete():
    first_form="<form>"+"<input>"*101+"</form>"
    html=first_form+"<form></form>"*100+"<a href='/x'>x</a>"*501+"<script src='/x.js'></script>"*201+"<img src='/x.png'>"*501+"<p>"+"x"*50000+"</p>"
    page=analyze_html(html,"https://example.com/")
    assert page["forms_truncated"] and page["forms"][0]["inputs_truncated"]
    assert page["links_truncated"] and page["scripts_truncated"] and page["resources_truncated"] and page["text_truncated"]

def test_malformed_html_reference_makes_flask_investigation_partial(monkeypatch,tmp_path):
    fetch={"original_url":"https://example.com/","final_url":"https://example.com/","redirects":[],"redirect_count":0,"loop_detected":False,"error":None,"status_code":200,"headers":{"content-type":"text/html"},"body":b'<a href="http://[broken">bad reference</a>',"truncated":False}
    app=_controlled_app(monkeypatch,tmp_path,fetch); client=app.test_client()
    response=post_investigate(client,data={"url":"https://example.com/"},follow_redirects=False)
    result=db.get_investigation(response.headers["Location"].rsplit("/",1)[-1],tmp_path/"audit.sqlite3")
    assert result["status"]=="partial"
    assert any("malformed HTML reference" in item for item in result["limitations"])
    assert any(item["evidence_type"]=="extraction_error" for item in result["evidence"])


def test_graph_has_no_self_edges_and_retains_same_action_forms_and_relation_types():
    evidence=[{"id":"EV-URL","evidence_type":"url_observation","finding":"URL","details":{"normalized_url":"https://example.com/","hostname":"example.com"}},
        {"id":"EV-PAGE","evidence_type":"page_observation","finding":"page","details":{"page_url":"https://example.com/"}},
        {"id":"EV-F1","evidence_type":"form","finding":"post form","details":{"action":"https://collector.example/","method":"post","external_action":True}},
        {"id":"EV-F2","evidence_type":"form","finding":"get form","details":{"action":"https://collector.example/","method":"get","external_action":True}},
        {"id":"EV-SCRIPT","evidence_type":"script","finding":"script","details":{"url":"https://cdn.example/a.js","external":True}},
        {"id":"EV-IMG","evidence_type":"resource","finding":"image","details":{"url":"https://cdn.example/a.js","type":"img","external":True}}]
    graph=build_graph({"normalized_url":"https://example.com/","hostname":"example.com"},{"resolved_ips":[]},{"redirects":[]},{"page_url":"https://example.com/","title":"Fixture","forms":[{"action":"https://collector.example/","method":"post","external_action":True},{"action":"https://collector.example/","method":"get","external_action":True}],"scripts":[{"url":"https://cdn.example/a.js"}],"resources":[{"url":"https://cdn.example/a.js","type":"img","external":True}]},evidence)
    assert all(edge["source"]!=edge["target"] for edge in graph["edges"])
    assert len([node for node in graph["nodes"] if node["kind"]=="form"])==2
    cdn_edges=[edge for edge in graph["edges"] if edge["relation_type"]=="loads"]
    assert len(cdn_edges)==1 and {"EV-SCRIPT","EV-IMG"}.issubset(set(cdn_edges[0]["evidence_ids"]))

def test_graph_does_not_link_domains_by_substring_only():
    graph=build_graph({"normalized_url":"https://example.com/","hostname":"example.com"},{"resolved_ips":[]},{"redirects":[]},{},[
        {"id":"EV-EVIL","evidence_type":"url_observation","finding":"Parsed https://evil-example.com/","details":{"normalized_url":"https://evil-example.com/","hostname":"evil-example.com"}}
    ])
    assert not any(node.get("kind")=="domain" and node.get("value")=="example.com" for node in graph["nodes"])


def test_redirect_bound_preserves_last_response_and_does_not_follow_extra_hop(monkeypatch):
    monkeypatch.setattr(safe_network,"validate_public_url",lambda url:("public.example",443,"https",["8.8.8.8"]))
    def response(url,max_bytes):
        destination={"https://public.example/":"/one","https://public.example/one":"/two","https://public.example/two":"/three"}[url]
        body=b'<html><title>last observed redirect page</title></html>'
        return SafeResponse(url,302,{"location":destination,"content-type":"text/html"},body)
    monkeypatch.setattr(safe_network,"_single_request",response)
    result=safe_network.safe_fetch("https://public.example/",max_redirects=2)
    assert sum(hop["outcome"]=="followed" for hop in result.redirects)==2
    assert result.redirects[-1]["outcome"]=="limit_reached"
    assert result.response is not None and result.response.url=="https://public.example/two"
    assert result.response.body.startswith(b"<html>")
    assert "limit" in result.error.lower()


def test_redirect_loop_uses_normalized_url_equivalence(monkeypatch):
    monkeypatch.setattr(safe_network,"_single_request",lambda url,max_bytes:SafeResponse(url,302,{"location":"https://PUBLIC.example:443/path"},b"loop"))
    result=safe_network.safe_fetch("https://public.example/path",max_redirects=3)
    assert result.loop_detected and result.redirects[-1]["outcome"]=="loop"
    assert result.response is not None


def test_database_additive_migration_preserves_legacy_rows(tmp_path):
    path=tmp_path/"legacy.sqlite3"
    with sqlite3.connect(path) as con:
        con.execute("CREATE TABLE investigations(id TEXT PRIMARY KEY,url TEXT,status TEXT,created_at TEXT,risk_score INTEGER,risk_category TEXT,summary TEXT)")
        con.execute("INSERT INTO investigations VALUES(?,?,?,?,?,?,?)",("PT-OLD","https://old.example/","completed","2025-01-01",4,"Low","old summary"))
    db.init_db(path)
    with db.connect(path) as con:
        assert con.execute("PRAGMA user_version").fetchone()[0] == 4
        assert con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='evidence_integrity_manifests'").fetchone()
    result=db.get_investigation("PT-OLD",path)
    assert result["original_url"]=="https://old.example/"
    assert "older database" in result["limitations"][0]
    result.update({"status":"partial","url_analysis":{"normalized_url":"https://old.example/"},"risk":{"score":None,"category":"Unavailable"},"domain_analysis":{"hostname":"old.example","records":{},"tls":{}},"redirect_analysis":{"redirects":[]},"webpage_analysis":{},"timeline":[],"evidence":[],"reports":[]})
    db.save_investigation(result,path)
    assert db.get_investigation("PT-OLD",path)["status"]=="partial"


def test_report_metadata_api_and_relational_table_stay_in_sync(tmp_path):
    path=tmp_path/"metadata.sqlite3"; db.init_db(path)
    result={"id":"PT-META","original_url":"https://example.com/","status":"completed","created_at":"now","url_analysis":{"normalized_url":"https://example.com/"},"risk":{"score":0,"category":"Low"},"domain_analysis":{"hostname":"example.com","records":{},"tls":{}},"redirect_analysis":{"redirects":[]},"webpage_analysis":{},"timeline":[],"evidence":[],"reports":[]}
    db.save_investigation(result,path)
    item={"path":str(tmp_path/"PT-META.pdf"),"sha256":"abc123","generated_at":"now"}
    db.add_report_metadata("PT-META",item,path)
    assert db.get_investigation("PT-META",path)["reports"]==[item]
    with db.connect(path) as con: assert con.execute("SELECT sha256 FROM report_metadata WHERE investigation_id='PT-META'").fetchone()[0]=="abc123"


def test_route_persists_fetch_error_and_marks_score_as_partial(monkeypatch,tmp_path):
    fetch={"original_url":"https://example.com/","final_url":"https://example.com/","redirects":[],"redirect_count":0,"loop_detected":False,"error":"controlled socket timeout","status_code":None,"headers":{},"body":b"","truncated":False}
    app=_controlled_app(monkeypatch,tmp_path,fetch); client=app.test_client()
    response=post_investigate(client,data={"url":"https://example.com/"},follow_redirects=False)
    assert response.status_code==302
    investigation_id=response.headers["Location"].rsplit("/",1)[-1]
    result=db.get_investigation(investigation_id,tmp_path/"audit.sqlite3")
    assert result["status"]=="partial"
    assert result["risk"]["coverage"]=="partial"
    assert any(e["evidence_type"]=="collection_error" and "controlled socket timeout" in e["finding"] for e in result["evidence"])
    assert client.get(response.headers["Location"]).status_code==200


def test_unexpected_module_error_is_saved_with_unavailable_score_and_gate_released(monkeypatch,tmp_path):
    app=_controlled_app(monkeypatch,tmp_path); client=app.test_client()
    monkeypatch.setattr(app_module,"analyze_domain",lambda *args:(_ for _ in ()).throw(RuntimeError("controlled module failure")))
    first=post_investigate(client,data={"url":"https://example.com/"},follow_redirects=False)
    assert first.status_code==302
    first_result=db.get_investigation(first.headers["Location"].rsplit("/",1)[-1],tmp_path/"audit.sqlite3")
    assert first_result["status"]=="failed" and first_result["risk"]["score"] is None
    assert first_result["failure_kind"]=="internal_error"
    monkeypatch.setattr(app_module,"analyze_domain",lambda host,port:{"hostname":host,"observed_at":"now","records":{},"record_status":{},"resolved_ips":[],"tls":{"attempted":False,"verified":False},"errors":[]})
    second=post_investigate(client,data={"url":"https://example.com/"},follow_redirects=False)
    assert second.status_code==302
    second_result=db.get_investigation(second.headers["Location"].rsplit("/",1)[-1],tmp_path/"audit.sqlite3")
    assert second_result["status"]=="completed"


def test_private_block_and_dns_unavailable_are_not_scored_as_low(monkeypatch,tmp_path):
    app=_controlled_app(monkeypatch,tmp_path)
    monkeypatch.setattr(app_module,"validate_public_url",lambda url:(_ for _ in ()).throw(safe_network.UnsafeDestination("test fixture explicitly private")))
    client=app.test_client(); blocked=post_investigate(client,data={"url":"https://example.com/"},follow_redirects=False)
    data=client.get("/api/investigation/"+blocked.headers["Location"].rsplit("/",1)[-1]).json
    assert data["status"]=="partial" and data["risk"]["score"]==sum(item["score_contribution"] for item in data["risk"]["indicators"]) and data["risk"]["category"]=="INCONCLUSIVE"
    assert data["module_status"]["destination_validation"]["status"]=="skipped_for_safety"
    assert data["investigation_state"]=="skipped_for_safety"
    with db.connect(tmp_path/"audit.sqlite3") as con:
        assert "test fixture explicitly private" in con.execute("SELECT error FROM investigations WHERE id=?",(blocked.headers["Location"].rsplit("/",1)[-1],)).fetchone()[0]
    assert b"blocked by safety policy" in client.get(blocked.headers["Location"]).data
    monkeypatch.setattr(app_module,"validate_public_url",lambda url:(_ for _ in ()).throw(safe_network.DNSResolutionError("controlled DNS timeout")))
    unavailable=post_investigate(client,data={"url":"https://example.com/"},follow_redirects=False)
    result=client.get("/api/investigation/"+unavailable.headers["Location"].rsplit("/",1)[-1]).json
    assert result["status"]=="partial" and result["risk"]["score"]==sum(item["score_contribution"] for item in result["risk"]["indicators"]) and result["risk"]["category"]=="INCONCLUSIVE" and result["failure_kind"]=="dns_unavailable"
    assert result["investigation_state"]=="inconclusive"
    assert result["module_status"]["destination_validation"]["status"]=="unavailable"
    assert b"validation unavailable" in client.get(unavailable.headers["Location"]).data


def test_tampered_pdf_is_regenerated_before_download(monkeypatch,tmp_path):
    app=_controlled_app(monkeypatch,tmp_path); client=app.test_client()
    response=post_investigate(client,data={"url":"https://example.com/"},follow_redirects=False)
    inv_id=response.headers["Location"].rsplit("/",1)[-1]
    path=tmp_path/"reports"/(inv_id+".pdf"); path.write_bytes(path.read_bytes()+b"tampered")
    download=client.get("/report/"+inv_id)
    assert download.status_code==200 and download.data.startswith(b"%PDF")
    result=db.get_investigation(inv_id,tmp_path/"audit.sqlite3")
    assert result["reports"][-1]["sha256"]==sha256(path.read_bytes()).hexdigest()


def test_pdf_unicode_graph_and_long_relationship_table_are_readable(tmp_path):
    if not shutil.which("pdftotext"):
        pytest.skip("PDF text extraction assertions require Poppler's pdftotext executable.")
    nodes=[{"id":f"node-{i}","kind":"domain","label":("München café" if i==0 else f"Node {i}")} for i in range(35)]
    edges=[{"source":f"node-{i}","target":f"node-{i+1}","relation":f"relationship {i}"} for i in range(34)]
    result={"id":"PT-UNICODE","created_at":"now","completed_at":"now","original_url":"https://example.com/","final_url":"https://example.com/","status":"partial","summary":"München café — evidence from a controlled fixture.","url_analysis":{"normalized_url":"https://example.com/","hostname":"example.com","scheme":"https","path":"/","query_parameters":[]},"domain_analysis":{"hostname":"example.com","records":{"MX":[]},"record_status":{"MX":{"status":"no_data"}},"tls":{"attempted":False,"verified":False}},"redirect_analysis":{"redirects":[]},"webpage_analysis":{"title":"München café","forms":[],"links":[],"scripts":[],"resources":[],"text":"München café"},"risk":{"score":None,"category":"Unavailable","rules":[],"explanation":"Risk not assessed because evidence is unavailable."},"evidence":[],"graph":{"nodes":nodes,"edges":edges},"timeline":[],"limitations":[],"reports":[]}
    meta=generate_pdf(result,tmp_path)
    output=subprocess.run(["pdftotext",meta["path"],"-"],capture_output=True,text=True,check=True).stdout
    assert "München" in output and "café" in output
    assert "relationship 33" in output and "node-34" in output
    assert meta["sha256"]==sha256(Path(meta["path"]).read_bytes()).hexdigest()


def test_pdf_wraps_evidence_ids_and_keeps_timeline_heading_with_events(tmp_path):
    if not shutil.which("pdftotext"):
        pytest.skip("PDF text extraction assertions require Poppler's pdftotext executable.")
    event_text="timeline-event-stays-with-heading"
    ids=[f"EV-{index:012d}" for index in range(8)]
    result={"id":"PT-PDF-LAYOUT","created_at":"now","completed_at":"now","original_url":"https://example.com/","final_url":"https://example.com/","status":"completed","summary":"Controlled PDF layout fixture.","url_analysis":{"normalized_url":"https://example.com/","hostname":"example.com","scheme":"https","path":"/","query_parameters":[]},"domain_analysis":{"hostname":"example.com","records":{},"tls":{"attempted":False,"verified":False}},"redirect_analysis":{"redirects":[]},"webpage_analysis":{"title":"Fixture","forms":[],"links":[],"scripts":[],"resources":[]},"risk":{"score":0,"category":"Low","rules":[],"explanation":"Controlled layout test."},"evidence":[{"id":item,"evidence_type":"controlled_test","source_module":"fixture_module","finding":f"Evidence finding {index}","severity":"info","collection_status":"observed"} for index,item in enumerate(ids)],"graph":{"nodes":[{"id":"source","kind":"url","label":"source"},{"id":"target","kind":"page","label":"target"}],"edges":[{"source":"source","target":"target","relation":"fixture relationship"}]},"timeline":[{"time":"2026-10-09T00:00:00+00:00","type":"fixture","description":event_text,"source_module":"fixture_module"}],"limitations":[],"reports":[]}
    meta=generate_pdf(result,tmp_path)
    pages=subprocess.run(["pdftotext",meta["path"],"-"],capture_output=True,text=True,check=True).stdout.split("\f")
    text="\n".join(pages)
    compact_text="".join(text.split())
    assert all(item in compact_text for item in ids)
    assert any("Evidence correlation graph" in page and "fixture relationship" in page for page in pages)
    assert any("Investigation timeline" in page and event_text in page for page in pages)


def test_pdf_ignores_malformed_graph_endpoints(tmp_path):
    result={"id":"PT-BAD-GRAPH","created_at":"now","completed_at":"now","original_url":"https://example.com/","status":"partial","summary":"controlled graph fixture","url_analysis":{},"domain_analysis":{"records":{},"tls":{}},"redirect_analysis":{"redirects":[]},"webpage_analysis":{},"risk":{"score":None,"category":"Unavailable"},"graph":{"nodes":[{"id":"valid","kind":{},"label":"valid"}],"edges":[{"source":[],"target":{},"relation":"invalid"}]},"evidence":[],"timeline":[],"limitations":[]}
    meta=generate_pdf(result,tmp_path)
    assert Path(meta["path"]).is_file() and meta["sha256"]


def test_pdf_download_failure_is_friendly_when_creation_failed(monkeypatch,tmp_path):
    app=_controlled_app(monkeypatch,tmp_path); client=app.test_client()
    monkeypatch.setattr(app_module,"generate_pdf",lambda *args:(_ for _ in ()).throw(OSError("controlled PDF failure")))
    response=post_investigate(client,data={"url":"https://example.com/"},follow_redirects=False)
    assert response.status_code==302
    inv_id=response.headers["Location"].rsplit("/",1)[-1]
    download=client.get("/report/"+inv_id,follow_redirects=False)
    assert download.status_code==302 and download.headers["Location"].endswith("/investigation/"+inv_id)
    detail=client.get(download.headers["Location"])
    assert detail.status_code==200 and b"PDF report is currently unavailable" in detail.data
