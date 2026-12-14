import base64
import csv
import hashlib
import io
import json
import sqlite3
from pathlib import Path

from database import db
from modules.evidence_integrity import build_investigation_integrity_log, verify_investigation_integrity_log
from modules.forensic_records import correlate_timeline, screenshot_artifact
from modules.graph_builder import build_graph
from modules.report_generator import generate_pdf


def _minimal_case(investigation_id="PT-PHASE4"):
    return {"id":investigation_id,"original_url":"https://fixture.example/","final_url":"https://fixture.example/","status":"partial",
        "created_at":"2026-11-19T00:00:00+00:00","completed_at":"2026-11-19T00:00:01+00:00","summary":"Controlled local fixture.",
        "url_analysis":{"normalized_url":"https://fixture.example/","original_url":"https://fixture.example/","hostname":"fixture.example","scheme":"https","path":"/","query_parameters":[]},
        "domain_analysis":{"hostname":"fixture.example","records":{"A":[]},"record_status":{"A":{"status":"unavailable"}},"tls":{"attempted":False,"verified":False}},
        "redirect_analysis":{"final_url":"https://fixture.example/","redirects":[]},"webpage_analysis":{"page_url":"https://fixture.example/","title":"Fixture","forms":[],"links":[],"scripts":[],"resources":[]},
        "risk":{"score":None,"category":"INCONCLUSIVE","decision_allowed":False,"explanation":"Incomplete controlled inspection.","indicators":[],"rules":[]},
        "module_status":{"domain_analysis":{"status":"unavailable","summary":"Controlled failure."}},
        "evidence":[],"timeline":[],"graph":{"nodes":[],"edges":[]},"artifacts":[],"reports":[],"limitations":["Controlled collector unavailable."]}


def test_v3_database_migrates_additively_and_preserves_records(tmp_path):
    path=tmp_path/"legacy-v3.sqlite3"
    with sqlite3.connect(path) as con:
        con.execute("CREATE TABLE investigations(id TEXT PRIMARY KEY,url TEXT,status TEXT,created_at TEXT,risk_score INTEGER,risk_category TEXT,summary TEXT)")
        con.execute("INSERT INTO investigations VALUES('PT-V3','https://legacy.example/','partial','2026-01-01',NULL,NULL,'saved')")
        con.execute("CREATE TABLE evidence(id TEXT PRIMARY KEY,investigation_id TEXT,evidence_type TEXT,finding TEXT,source_module TEXT,observed_at TEXT,severity TEXT,details_json TEXT,collection_status TEXT)")
        con.execute("CREATE TABLE timeline_events(id INTEGER PRIMARY KEY,investigation_id TEXT,event_time TEXT,event_type TEXT,description TEXT,source_module TEXT)")
        con.execute("PRAGMA user_version=3")
    db.init_db(path)
    with db.connect(path) as con:
        assert con.execute("PRAGMA user_version").fetchone()[0]==4
        assert {"collector","source_info_json","related_evidence_ids_json"}.issubset({r["name"] for r in con.execute("PRAGMA table_info(evidence)")})
        assert {"evidence_ids_json","category","severity"}.issubset({r["name"] for r in con.execute("PRAGMA table_info(timeline_events)")})
        assert con.execute("SELECT summary FROM investigations WHERE id='PT-V3'").fetchone()[0]=="saved"
        assert con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='artifact_metadata'").fetchone()


def test_evidence_source_related_ids_and_case_integrity_round_trip(tmp_path):
    path=tmp_path/"case.sqlite3"; db.init_db(path); case=_minimal_case()
    evidence={"id":"EV-1","investigation_id":case["id"],"evidence_type":"control","collector":"fixture_collector","source_module":"fixture",
        "finding":"Controlled observation","observed_at":"2026-11-19T00:00:00+00:00","severity":"low","collection_status":"observed",
        "source_info":{"module":"fixture","fixture":"local"},"related_evidence_ids":["EV-2"],"details":{"x":1}}
    event={"id":"TE-1","time":"2026-11-19T00:00:00+00:00","type":"controlled","description":"Fixture event","source_module":"fixture","evidence_ids":["EV-1"],"category":"evidence","severity":"low"}
    case["evidence"]=[evidence];case["timeline"]=[event]
    artifact={"artifact_id":"ART-1","artifact_type":"screenshot","path":"fixture.png","sha256":"a"*64,"size_bytes":12,"created_at":event["time"],"metadata":{"media_type":"image/png"}}
    case["artifacts"]=[artifact]
    case["evidence_integrity"]={"algorithm":"SHA-256","entry_count":0,"head_sha256":""*64,"entries":[]}
    case["investigation_integrity"]=build_investigation_integrity_log(case["evidence"],case["timeline"],case["artifacts"])
    db.save_investigation(case,path); saved=db.get_investigation(case["id"],path)
    assert saved["evidence"][0]["collector"]=="fixture_collector"
    assert saved["evidence"][0]["related_evidence_ids"]==["EV-2"]
    assert saved["timeline"][0]["evidence_ids"]==["EV-1"]
    assert saved["investigation_integrity_verification"]["verified"] is True
    with db.connect(path) as con:
        row=con.execute("SELECT collector,source_info_json,related_evidence_ids_json FROM evidence WHERE id='EV-1'").fetchone()
        assert row["collector"]=="fixture_collector" and json.loads(row["related_evidence_ids_json"])==["EV-2"]


def test_investigation_hash_chain_detects_event_and_artifact_tampering(tmp_path):
    evidence=[{"id":"EV-1","finding":"observed"}]
    timeline=[{"id":"TE-1","time":"t","evidence_ids":["EV-1"]}]
    artifacts=[{"artifact_id":"ART-1","artifact_type":"screenshot","sha256":"abc"}]
    log=build_investigation_integrity_log(evidence,timeline,artifacts)
    assert verify_investigation_integrity_log(evidence,timeline,artifacts,log)["verified"]
    changed=[dict(timeline[0],description="edited")]
    assert not verify_investigation_integrity_log(evidence,changed,artifacts,log)["verified"]
    changed_artifact=[dict(artifacts[0],sha256="different")]
    assert not verify_investigation_integrity_log(evidence,timeline,changed_artifact,log)["verified"]


def test_timeline_is_chronological_and_every_event_links_to_existing_evidence():
    evidence=[{"id":"EV-URL","evidence_type":"submitted_url","source_module":"url_analysis","observed_at":"2026-11-19T00:00:01+00:00","severity":"info"},
        {"id":"EV-DNS","evidence_type":"dns_observation","source_module":"domain_analysis","observed_at":"2026-11-19T00:00:02+00:00","severity":"unknown"},
        {"id":"EV-TLS","evidence_type":"tls_certificate","source_module":"domain_analysis","observed_at":"2026-11-19T00:00:03+00:00","severity":"unknown","details":{"verification_status":"unavailable"}},
        {"id":"EV-PAGE","evidence_type":"rendered_page","source_module":"browser_inspector","observed_at":"2026-11-19T00:00:04+00:00","severity":"info","details":{"page_url":"https://fixture.example/"}},
        {"id":"EV-RISK","evidence_type":"risk_indicator","source_module":"risk_analysis","observed_at":"2026-11-19T00:00:05+00:00","severity":"info"}]
    events=correlate_timeline([{"time":"2026-11-19T00:00:00+00:00","type":"accepted","description":"Started","source_module":"orchestrator"}],evidence,{"category":"INCONCLUSIVE","score":0})
    ids={item["id"] for item in evidence}
    assert [item["time"] for item in events]==sorted(item["time"] for item in events)
    assert events and all(item["evidence_ids"] and set(item["evidence_ids"]).issubset(ids) for item in events)
    assert {item["type"] for item in events}.issuperset({"accepted","dns_collected","tls_collected","webpage_rendered","risk_assessed","evidence_extracted"})


def test_graph_entities_and_relationships_are_backed_by_specific_evidence():
    url="https://start.fixture.example/"; final="https://landing.fixture.example/"
    evidence=[{"id":"EV-URL","evidence_type":"url_observation","finding":"URL parsed","details":{"normalized_url":url,"hostname":"start.fixture.example"}},
        {"id":"EV-IP","evidence_type":"resolved_addresses","finding":"address","details":{"hostname":"start.fixture.example","addresses":["203.0.113.8"]},"collection_status":"observed"},
        {"id":"EV-REDIR","evidence_type":"redirect","finding":"redirect","details":{"source_url":url,"destination_url":final,"status_code":302,"outcome":"followed"}},
        {"id":"EV-TLS","evidence_type":"tls_certificate","finding":"certificate","details":{"hostname":"start.fixture.example","subject":"CN=start.fixture.example","issuer":"Fixture CA","verification_status":"valid"}},
        {"id":"EV-PAGE","evidence_type":"rendered_page","finding":"page","details":{"page_url":final,"title":"Fixture"}},
        {"id":"EV-FORM","evidence_type":"rendered_form","finding":"form","details":{"action":"https://collect.fixture.test/","method":"post","external_action":True}},
        {"id":"EV-SCRIPT","evidence_type":"rendered_resource","finding":"script","details":{"url":"https://cdn.fixture.test/app.js","resource_type":"script","external":True}}]
    graph=build_graph({"original_url":url,"normalized_url":url,"hostname":"start.fixture.example"},{"resolved_ips":["203.0.113.8"]},
        {"final_url":final,"redirects":[evidence[2]["details"]]},{"page_url":final,"title":"Fixture"},evidence)
    kinds={node["kind"] for node in graph["nodes"]}
    relations={edge["relation_type"] for edge in graph["edges"]}
    all_evidence={item["id"] for item in evidence}
    assert {"url","domain","ip","redirect_hop","certificate","page","form"}.issubset(kinds)
    assert {"resolves-to","redirects-to","lands-on","uses-certificate","submits-to","loads"}.issubset(relations)
    assert all(node["evidence_ids"] and set(node["evidence_ids"]).issubset(all_evidence) for node in graph["nodes"])
    assert all(edge["evidence_ids"] and set(edge["evidence_ids"]).issubset(all_evidence) for edge in graph["edges"])


def test_screenshot_artifact_requires_matching_hash(tmp_path):
    path=tmp_path/"fixture.png"
    path.write_bytes(base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/pWQAAAAASUVORK5CYII="))
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    artifact=screenshot_artifact({"screenshot_path":str(path),"screenshot_sha256":digest,"observed_at":"now"},"PT-SCREEN")
    assert artifact and artifact["sha256"]==digest and artifact["size_bytes"]==path.stat().st_size
    assert screenshot_artifact({"screenshot_path":str(path),"screenshot_sha256":"0"*64},"PT-SCREEN") is None


def test_large_pdf_and_missing_screenshot_are_handled(tmp_path):
    case=_minimal_case("PT-LARGE")
    case["evidence"]=[{"id":f"EV-{index:04d}","investigation_id":case["id"],"evidence_type":"fixture","collector":"fixture","source_module":"fixture",
        "finding":f"Controlled long observation {index}: "+"detail "*25,"severity":"info","collection_status":"observed","observed_at":"2026-11-19T00:00:00+00:00","related_evidence_ids":[],"details":{}} for index in range(240)]
    case["timeline"]=[{"id":f"TE-{index:04d}","time":"2026-11-19T00:00:00+00:00","type":"fixture","description":f"Timeline event {index}","source_module":"fixture","category":"evidence","severity":"info","evidence_ids":[f"EV-{index:04d}"]} for index in range(240)]
    screenshot=tmp_path/"tiny.png"
    screenshot.write_bytes(base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/pWQAAAAASUVORK5CYII="))
    case["artifacts"]=[{"artifact_id":"ART-VALID","artifact_type":"screenshot","path":str(screenshot),"sha256":hashlib.sha256(screenshot.read_bytes()).hexdigest(),"size_bytes":screenshot.stat().st_size,"created_at":"2026-11-19T00:00:00+00:00"},
                       {"artifact_id":"ART-MISSING","artifact_type":"screenshot","path":str(tmp_path/"missing.png"),"sha256":"0"*64,"size_bytes":1,"created_at":"2026-11-19T00:00:00+00:00"}]
    meta=generate_pdf(case,tmp_path)
    assert Path(meta["path"]).is_file() and meta["sha256"]==hashlib.sha256(Path(meta["path"]).read_bytes()).hexdigest()


def test_exports_preserve_provenance_and_protect_csv_formulas(tmp_path):
    from app import create_app
    app=create_app({"TESTING":True,"DATABASE_PATH":str(tmp_path/"export.sqlite3"),"REPORT_DIR":str(tmp_path/"reports"),"SECRET_KEY":"test"})
    case=_minimal_case("PT-EXPORT")
    case["evidence"]=[{"id":"EV-EXPORT","investigation_id":case["id"],"evidence_type":"fixture","collector":"test_collector","source_module":"fixture",
        "finding":"=FORMULA()","observed_at":"2026-11-19T00:00:00+00:00","severity":"low","collection_status":"observed","source_info":{"file":"fixture"},"related_evidence_ids":["EV-OTHER"],"details":{}}]
    db.save_investigation(case,tmp_path/"export.sqlite3")
    client=app.test_client()
    exported=client.get("/export/investigation/PT-EXPORT.json")
    csv_response=client.get("/export/investigation/PT-EXPORT/evidence.csv")
    metadata=client.get("/export/investigation/PT-EXPORT/metadata.json")
    assert exported.status_code==200 and exported.json["evidence"][0]["collector"]=="test_collector"
    row=next(csv.DictReader(io.StringIO(csv_response.get_data(as_text=True))))
    assert row["evidence_id"]=="EV-EXPORT" and row["collector"]=="test_collector" and row["observation"]=="'=FORMULA()"
    assert json.loads(row["related_evidence_ids_json"])==["EV-OTHER"]
    assert metadata.status_code==200 and metadata.json["id"]=="PT-EXPORT" and "module_status" in metadata.json
    assert client.get("/export/investigation/UNKNOWN.json").status_code==404
