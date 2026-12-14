from hashlib import sha256
import json
import sqlite3
import dns.resolver
from modules import domain_analyzer as da
from modules.graph_builder import build_graph
from modules.report_generator import generate_pdf
from database import db

def test_failed_dns_lookup_and_unavailable_tls_are_recorded(monkeypatch):
    monkeypatch.setattr(da,"resolve_public",lambda *a,**k:(_ for _ in ()).throw(OSError("blocked test resolver")))
    class OfflineResolver:
        timeout=1.0; lifetime=1.0
        def resolve(self,*args,**kwargs): raise OSError("controlled offline DNS fixture")
    monkeypatch.setattr(dns.resolver,"Resolver",OfflineResolver)
    result=da.analyze_domain("fail.example")
    assert result["resolved_ips"]==[] and result["errors"]
    assert result["record_status"]["A"]["status"]=="error"
    tls=da.inspect_tls("fail.example")
    assert not tls["verified"] and tls["error"]

def test_dns_no_answer_is_distinct_from_lookup_error(monkeypatch):
    class Answer:
        def __init__(self,values): self.values=values; self.rrset=values or None
        def __iter__(self): return iter(self.values)
    class ControlledResolver:
        timeout=1.0; lifetime=1.0
        def resolve(self,hostname,record_type,**kwargs):
            if record_type=="A": return Answer([type("Record",(),{"to_text":lambda self:"8.8.8.8"})()])
            if record_type=="AAAA": return Answer([])
            raise OSError("controlled lookup timeout")
    monkeypatch.setattr(da,"resolve_public",lambda *a,**k:["8.8.8.8"])
    monkeypatch.setattr(dns.resolver,"Resolver",ControlledResolver)
    result=da.analyze_domain("fixture.example")
    assert result["record_status"]["A"]["status"]=="observed"
    assert result["record_status"]["AAAA"]["status"]=="no_data"
    assert result["record_status"]["MX"]["status"]=="error"

def test_graph_is_built_from_real_observations():
    evidence=[
        {"id":"EV-URL","evidence_type":"url_observation","finding":"Parsed target","details":{"normalized_url":"https://example.com/","hostname":"example.com"}},
        {"id":"EV-IP","evidence_type":"resolved_addresses","finding":"Resolved address","details":{"hostname":"example.com","addresses":["8.8.8.8"]},"collection_status":"observed"},
        {"id":"EV-REDIR","evidence_type":"redirect","finding":"Observed redirect","details":{"source_url":"https://example.com/","destination_url":"https://example.org/","outcome":"followed","status_code":302}},
        {"id":"EV-PAGE","evidence_type":"page_observation","finding":"Inspected page","details":{"page_url":"https://example.org/"}},
        {"id":"EV-FORM","evidence_type":"form","finding":"External form","details":{"action":"https://collector.example.net/","method":"post","external_action":True}},
    ]
    g=build_graph({"normalized_url":"https://example.com/","hostname":"example.com"},{"resolved_ips":["8.8.8.8"]},{"final_url":"https://example.org/","redirects":[{"source_url":"https://example.com/","destination_url":"https://example.org/","outcome":"followed","status_code":302}]},{"page_url":"https://example.org/","forms":[{"action":"https://collector.example.net/","method":"post","external_action":True}],"scripts":[],"resources":[]},evidence)
    assert g["node_count"]>=5
    assert any(e["relation_type"]=="resolves-to" and e["evidence_ids"]==["EV-IP"] for e in g["edges"])
    assert any(e["relation_type"]=="submits-to" and e["evidence_ids"]==["EV-FORM"] for e in g["edges"])
    assert all(n["evidence_ids"] for n in g["nodes"])

def test_sqlite_persistence_survives_reopen(tmp_path):
    path=tmp_path/"state.sqlite3"; db.init_db(path)
    result={"id":"PT-TEST","original_url":"https://example.com/","final_url":"https://example.com/","status":"completed","created_at":"2026-01-01T00:00:00+00:00","completed_at":"2026-01-01T00:00:01+00:00","summary":"test","url_analysis":{"normalized_url":"https://example.com/"},"risk":{"score":1,"category":"Low"},"evidence":[{"id":"EV-1","evidence_type":"test","finding":"persisted","source_module":"test","observed_at":"2026-01-01T00:00:00+00:00","severity":"info","details":{},"collection_status":"observed"}],"redirect_analysis":{"redirects":[]},"domain_analysis":{"hostname":"example.com","observed_at":"t","records":{"A":["93.184.216.34"]},"tls":{"attempted":True,"verified":True,"subject":"sample","observed_at":"t"}},"webpage_analysis":{},"timeline":[],"reports":[]}
    db.save_investigation(result,path)
    assert db.get_investigation("PT-TEST",path)["evidence"][0]["finding"]=="persisted"
    assert db.list_investigations(path)[0]["id"]=="PT-TEST"
    with db.connect(path) as con:
        assert con.execute("SELECT records_json FROM dns_observations WHERE investigation_id='PT-TEST'").fetchone()[0]=='["93.184.216.34"]'
        assert con.execute("SELECT verified FROM certificate_observations WHERE investigation_id='PT-TEST'").fetchone()[0]==1

def test_database_context_closes_sqlite_connection(tmp_path):
    import pytest
    connection=None
    with db.connect(tmp_path/"close.sqlite3") as connection:
        connection.execute("CREATE TABLE sample(value TEXT)")
        connection.execute("INSERT INTO sample VALUES('retained')")
    with pytest.raises(sqlite3.ProgrammingError,match="closed database"):
        connection.execute("SELECT value FROM sample")

def test_failed_child_write_rolls_back_parent_and_preserves_existing_children(tmp_path):
    path=tmp_path/"atomic.sqlite3"; db.init_db(path)
    result={"id":"PT-ATOMIC","original_url":"https://example.com/","status":"completed","created_at":"now","summary":"before","url_analysis":{"normalized_url":"https://example.com/"},"risk":{"score":1,"category":"Low"},"evidence":[{"id":"EV-1","evidence_type":"test","finding":"old evidence","source_module":"test","observed_at":"now","severity":"info","details":{}}],"redirect_analysis":{"redirects":[]},"domain_analysis":{"hostname":"example.com","records":{},"tls":{}},"webpage_analysis":{},"timeline":[],"reports":[]}
    db.save_investigation(result,path)
    changed=dict(result); changed["summary"]="must roll back"; changed["evidence"]=[{}]
    import pytest
    with pytest.raises(KeyError): db.save_investigation(changed,path)
    saved=db.get_investigation("PT-ATOMIC",path)
    assert saved["summary"]=="before" and saved["evidence"][0]["finding"]=="old evidence"

def test_pdf_is_generated_and_hash_sidecar_matches_bytes(tmp_path):
    result={"id":"PT-PDF","created_at":"start","completed_at":"end","original_url":"https://example.com/","final_url":"https://example.com/","status":"completed","summary":"Static sample.","url_analysis":{"normalized_url":"https://example.com/","hostname":"example.com","scheme":"https","path":"/","url_length":20,"subdomain_count":0,"query_parameters":[]},"domain_analysis":{"hostname":"example.com","records":{},"tls":{"attempted":True,"verified":False,"error":"unavailable"},"errors":[]},"redirect_analysis":{"redirects":[],"redirect_count":0,"loop_detected":False,"status_code":200},"webpage_analysis":{"title":"Sample","forms":[],"links":[],"scripts":[],"resources":[],"password_field_count":0,"external_form_count":0,"external_script_count":0,"external_link_count":0,"text":"A sample page."},"risk":{"score":0,"category":"Low","rules":[],"explanation":"Heuristic only.","maximum_score":100},"evidence":[],"graph":{"nodes":[],"edges":[]},"timeline":[],"limitations":[],"reports":[]}
    meta=generate_pdf(result,tmp_path)
    path=tmp_path/"PT-PDF.pdf"
    assert path.exists() and path.stat().st_size>500
    assert meta["sha256"]==sha256(path.read_bytes()).hexdigest()
    assert meta["sha256"] in (tmp_path/"PT-PDF.pdf.sha256").read_text()
