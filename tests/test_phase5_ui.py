from __future__ import annotations

from database import db
from modules.evidence_integrity import build_investigation_integrity_log


def _case(case_id, created, status, category, score):
    evidence=[{"id":f"EV-{case_id}","investigation_id":case_id,"evidence_type":"fixture_observation","collector":"controlled_fixture","finding":"Controlled observation","source_module":"fixture","observed_at":created,"severity":"info","collection_status":"observed","source_info":{"fixture":True},"related_evidence_ids":[],"details":{}}]
    result={"id":case_id,"original_url":f"https://{case_id.lower()}.example/","final_url":f"https://{case_id.lower()}.example/","status":status,"created_at":created,"completed_at":created,"summary":"Controlled UI fixture.",
        "url_analysis":{"original_url":f"https://{case_id.lower()}.example/","normalized_url":f"https://{case_id.lower()}.example/","hostname":f"{case_id.lower()}.example","scheme":"https","path":"/","query_parameters":[]},
        "domain_analysis":{"hostname":f"{case_id.lower()}.example","records":{"A":[]},"record_status":{"A":{"status":"no_data"}},"resolved_ips":[],"tls":{"attempted":False,"verified":False}},
        "redirect_analysis":{"original_url":f"https://{case_id.lower()}.example/","final_url":f"https://{case_id.lower()}.example/","redirects":[],"redirect_count":0},
        "webpage_analysis":{"page_url":f"https://{case_id.lower()}.example/","title":"Fixture","forms":[],"links":[],"scripts":[],"resources":[]},
        "risk":{"score":score,"category":category,"decision_allowed":status=="completed","explanation":"Controlled fixture only.","indicators":[],"rules":[]},
        "module_status":{"url_analysis":{"status":"completed"}},"evidence":evidence,"timeline":[],"graph":{"nodes":[],"edges":[]},"artifacts":[],"reports":[],"limitations":[]}
    result["investigation_integrity"]=build_investigation_integrity_log(evidence,[],[])
    return result


def test_dashboard_history_sort_and_case_visuals_use_stored_values(tmp_path):
    import app as app_module
    database=tmp_path/"phase5.sqlite3"
    report_dir=tmp_path/"reports"
    flask_app=app_module.create_app({"TESTING":True,"DATABASE_PATH":str(database),"REPORT_DIR":str(report_dir),"SECRET_KEY":"test"})
    for item in (
        _case("PT-LOW","2026-11-17T10:00:00+00:00","completed","LOW RISK",5),
        _case("PT-HIGH","2026-11-18T10:00:00+00:00","completed","HIGH RISK",81),
        _case("PT-PARTIAL","2026-11-19T10:00:00+00:00","partial","INCONCLUSIVE",22),
    ):
        db.save_investigation(item,database)
    client=flask_app.test_client()
    dashboard=client.get("/")
    assert dashboard.status_code==200
    for count in (b"Total investigations",b"High risk",b"Suspicious",b"Low risk",b"Investigations started"):
        assert count in dashboard.data
    history=client.get("/history?sort=risk_score&direction=desc")
    assert history.status_code==200 and history.data.index(b"PT-HIGH") < history.data.index(b"PT-PARTIAL")
    assert b"history-sort" in history.data
    report_archive=client.get("/reports")
    assert report_archive.status_code==200 and b"Generate / retry PDF" in report_archive.data
    assert b"Unavailable" in report_archive.data and b"No PDF artifact was retained." in report_archive.data
    detail=client.get("/investigation/PT-HIGH")
    assert detail.status_code==200
    for marker in (b"HEURISTIC OUTCOME",b"Core collection coverage",b"not a probability",b"Points by signal family",b"graph-type-filter"):
        assert marker in detail.data


def test_evidence_register_provenance_filter_and_integrity_link(tmp_path):
    import app as app_module
    database=tmp_path/"evidence-ui.sqlite3"
    flask_app=app_module.create_app({"TESTING":True,"DATABASE_PATH":str(database),"REPORT_DIR":str(tmp_path/"reports"),"SECRET_KEY":"test"})
    item=_case("PT-EVIDENCE","2026-11-19T10:00:00+00:00","completed","LOW RISK",0)
    db.save_investigation(item,database)
    client=flask_app.test_client()
    response=client.get("/evidence?type=fixture_observation")
    assert response.status_code==200
    for marker in (b"EV-PT-EVIDENCE",b"controlled_fixture",b"Integrity",b"Manifest recorded",b"fixture_observation"):
        assert marker in response.data
    assert b"EV-PT-EVIDENCE" not in client.get("/evidence?type=not_a_record").data

