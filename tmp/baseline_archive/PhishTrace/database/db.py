from __future__ import annotations
import json,sqlite3
from pathlib import Path
from config import DATABASE_PATH

SCHEMA_VERSION=2
_CURRENT_OUTCOMES={"LOW RISK","SUSPICIOUS","HIGH RISK","INCONCLUSIVE"}

def _legacy_safe_display(result:dict)->dict:
    risk=result.get("risk") if isinstance(result.get("risk"),dict) else {}
    category=risk.get("category")
    if category not in _CURRENT_OUTCOMES or "decision_allowed" not in risk:
        risk["legacy_category"]=category
        risk["category"]="INCONCLUSIVE"
        risk["outcome"]="INCONCLUSIVE"
        risk["coverage"]="partial"
        risk["decision_allowed"]=False
        risk["analysis_status"]="inconclusive"
        risk["explanation"]=(str(risk.get("explanation") or "")+" Historical category predates explicit core-collection gating and is retained as a record, but is displayed as INCONCLUSIVE; no new verdict has been inferred.").strip()
        result["risk"]=risk
        result.setdefault("module_status",{})["legacy_result"]={"status":"partial","summary":"Stored assessment predates explicit module-completion status fields."}
    return result


def connect(path:str|Path|None=None):
    db_path=Path(path or DATABASE_PATH); db_path.parent.mkdir(parents=True,exist_ok=True)
    con=sqlite3.connect(str(db_path),timeout=10)
    con.row_factory=sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con


def _ensure_columns(con:sqlite3.Connection,table:str,columns:dict[str,str]):
    existing={row["name"] for row in con.execute(f'PRAGMA table_info("{table}")')}
    if not existing: return
    for name,declaration in columns.items():
        if name not in existing:
            con.execute(f'ALTER TABLE "{table}" ADD COLUMN "{name}" {declaration}')


def _minimal_result(row:dict)->dict:
    original=row.get("original_url") or row.get("url") or ""
    legacy_error=row.get("error")
    return {"id":row.get("id"),"original_url":original,"final_url":row.get("final_url"),"status":row.get("status") or "partial","analysis_status":row.get("status") or "partial","failure_reason":legacy_error,"created_at":row.get("created_at") or "","completed_at":row.get("completed_at"),"summary":row.get("summary") or "Legacy investigation: only fields retained by the prior database schema are available.","url_analysis":{"original_url":original,"normalized_url":row.get("normalized_url") or original,"hostname":"","scheme":"","path":"","port":None,"subdomain_count":0,"url_length":len(original),"indicators":[]},"domain_analysis":{"hostname":"","records":{},"record_status":{},"resolved_ips":[],"tls":{"attempted":False,"verified":False,"error":"No legacy certificate observations were retained."},"errors":[{"type":"legacy_schema","error":"Detailed historical observations were not present in the previous database schema."}]},"redirect_analysis":{"original_url":original,"final_url":row.get("final_url"),"redirects":[],"redirect_count":0,"loop_detected":False,"error":"Prior redirect observations unavailable."},"webpage_analysis":{"page_url":row.get("final_url") or original,"title":"","text":"","forms":[],"links":[],"scripts":[],"resources":[],"password_field_count":0,"external_form_count":0,"external_script_count":0,"external_link_count":0,"inspection_mode":"Historical details unavailable."},"risk":{"score":row.get("risk_score"),"category":row.get("risk_category") or "INCONCLUSIVE","outcome":row.get("risk_category") or "INCONCLUSIVE","rules":[],"indicators":[],"maximum_score":100,"coverage":"partial","decision_allowed":False,"explanation":"Legacy assessment details were not retained; unavailable evidence is not a safe verdict."},"evidence":[],"graph":{"nodes":[],"edges":[],"node_count":0,"edge_count":0},"timeline":[],"module_status":{"legacy_record":{"status":"partial","summary":"Detailed module outcomes were not present in the previous database schema."}},"limitations":["This record was migrated from an older database and detailed observations may not have been retained."],"reports":[]}


def _migrate(con:sqlite3.Connection):
    # Additive compatibility for the earlier prototype/partially populated local DBs.
    _ensure_columns(con,"investigations",{
        "original_url":"TEXT NOT NULL DEFAULT ''","normalized_url":"TEXT","final_url":"TEXT",
        "status":"TEXT NOT NULL DEFAULT 'failed'","created_at":"TEXT NOT NULL DEFAULT ''","completed_at":"TEXT",
        "risk_score":"INTEGER","risk_category":"TEXT","summary":"TEXT","result_json":"TEXT NOT NULL DEFAULT '{}'","error":"TEXT"
    })
    cols={row["name"] for row in con.execute('PRAGMA table_info("investigations")')}
    if "url" in cols:
        con.execute("UPDATE investigations SET original_url=url WHERE original_url='' OR original_url IS NULL")
    # Ensure the existing child tables have all columns used by the current writer.
    _ensure_columns(con,"evidence",{"id":"TEXT","investigation_id":"TEXT","evidence_type":"TEXT NOT NULL DEFAULT 'legacy'","finding":"TEXT NOT NULL DEFAULT ''","source_module":"TEXT NOT NULL DEFAULT 'legacy'","observed_at":"TEXT NOT NULL DEFAULT ''","severity":"TEXT NOT NULL DEFAULT 'unknown'","details_json":"TEXT NOT NULL DEFAULT '{}'","collection_status":"TEXT NOT NULL DEFAULT 'unavailable'"})
    _ensure_columns(con,"redirect_events",{"investigation_id":"TEXT","sequence":"INTEGER NOT NULL DEFAULT 0","source_url":"TEXT NOT NULL DEFAULT ''","status_code":"INTEGER","destination_url":"TEXT","observed_at":"TEXT NOT NULL DEFAULT ''","outcome":"TEXT NOT NULL DEFAULT 'unavailable'"})
    _ensure_columns(con,"observations",{"investigation_id":"TEXT","observation_type":"TEXT NOT NULL DEFAULT 'legacy'","subject":"TEXT NOT NULL DEFAULT ''","observed_at":"TEXT NOT NULL DEFAULT ''","outcome":"TEXT NOT NULL DEFAULT 'unavailable'","details_json":"TEXT NOT NULL DEFAULT '{}'"})
    _ensure_columns(con,"dns_observations",{"investigation_id":"TEXT","hostname":"TEXT NOT NULL DEFAULT ''","record_type":"TEXT NOT NULL DEFAULT ''","records_json":"TEXT NOT NULL DEFAULT '[]'","observed_at":"TEXT NOT NULL DEFAULT ''","outcome":"TEXT NOT NULL DEFAULT 'unavailable'","error":"TEXT"})
    _ensure_columns(con,"certificate_observations",{"investigation_id":"TEXT","hostname":"TEXT NOT NULL DEFAULT ''","observed_at":"TEXT NOT NULL DEFAULT ''","verified":"INTEGER NOT NULL DEFAULT 0","outcome":"TEXT NOT NULL DEFAULT 'unavailable'","details_json":"TEXT NOT NULL DEFAULT '{}'"})
    _ensure_columns(con,"webpage_findings",{"investigation_id":"TEXT","finding_type":"TEXT NOT NULL DEFAULT 'legacy'","value":"TEXT NOT NULL DEFAULT ''","details_json":"TEXT NOT NULL DEFAULT '{}'"})
    _ensure_columns(con,"timeline_events",{"investigation_id":"TEXT","event_time":"TEXT NOT NULL DEFAULT ''","event_type":"TEXT NOT NULL DEFAULT 'legacy'","description":"TEXT NOT NULL DEFAULT ''","source_module":"TEXT NOT NULL DEFAULT 'legacy'"})
    _ensure_columns(con,"report_metadata",{"investigation_id":"TEXT","artifact_path":"TEXT NOT NULL DEFAULT ''","sha256":"TEXT NOT NULL DEFAULT ''","generated_at":"TEXT NOT NULL DEFAULT ''"})
    # If a prior schema had summary columns but no JSON snapshot, preserve what is known and label gaps.
    for row in con.execute("SELECT * FROM investigations"):
        try: parsed=json.loads(row["result_json"] or "{}")
        except (ValueError,TypeError): parsed={}
        if not parsed:
            record=_minimal_result(dict(row))
            con.execute("UPDATE investigations SET result_json=? WHERE id=?",(json.dumps(record,ensure_ascii=False),row["id"]))
    con.execute("CREATE INDEX IF NOT EXISTS idx_evidence_investigation ON evidence(investigation_id)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_timeline_investigation ON timeline_events(investigation_id)")
    con.execute(f"PRAGMA user_version={SCHEMA_VERSION}")


def init_db(path:str|Path|None=None):
    schema=Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    with connect(path) as con:
        con.execute("PRAGMA journal_mode=WAL")
        version=con.execute("PRAGMA user_version").fetchone()[0]
        con.executescript(schema)
        if version<SCHEMA_VERSION: _migrate(con)
        else:
            con.execute("CREATE INDEX IF NOT EXISTS idx_evidence_investigation ON evidence(investigation_id)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_timeline_investigation ON timeline_events(investigation_id)")


def save_investigation(result:dict,path:str|Path|None=None):
    with connect(path) as con:
        con.execute("""INSERT INTO investigations(id,original_url,normalized_url,final_url,status,created_at,completed_at,risk_score,risk_category,summary,result_json,error)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET original_url=excluded.original_url,normalized_url=excluded.normalized_url,final_url=excluded.final_url,status=excluded.status,created_at=excluded.created_at,completed_at=excluded.completed_at,risk_score=excluded.risk_score,risk_category=excluded.risk_category,summary=excluded.summary,result_json=excluded.result_json,error=excluded.error""",
          (result["id"],result["original_url"],result.get("url_analysis",{}).get("normalized_url"),result.get("final_url"),result["status"],result["created_at"],result.get("completed_at"),result.get("risk",{}).get("score"),result.get("risk",{}).get("category"),result.get("summary"),json.dumps(result,ensure_ascii=False),result.get("error") or result.get("failure_reason")))
        for table in ("evidence","redirect_events","observations","dns_observations","certificate_observations","webpage_findings","timeline_events","report_metadata"):
            con.execute(f"DELETE FROM {table} WHERE investigation_id=?",(result["id"],))
        for item in result.get("evidence",[]):
            con.execute("INSERT INTO evidence(id,investigation_id,evidence_type,finding,source_module,observed_at,severity,details_json,collection_status) VALUES(?,?,?,?,?,?,?,?,?)",(item["id"],result["id"],item["evidence_type"],item["finding"],item["source_module"],item["observed_at"],item["severity"],json.dumps(item.get("details",{}),ensure_ascii=False),item.get("collection_status","observed")))
        for i,item in enumerate(result.get("redirect_analysis",{}).get("redirects",[]),1):
            con.execute("INSERT INTO redirect_events(investigation_id,sequence,source_url,status_code,destination_url,observed_at,outcome) VALUES(?,?,?,?,?,?,?)",(result["id"],i,item.get("source_url",""),item.get("status_code"),item.get("destination_url"),item.get("observed_at",result["created_at"]),item.get("outcome","observed")))
        domain=result.get("domain_analysis",{})
        con.execute("INSERT INTO observations(investigation_id,observation_type,subject,observed_at,outcome,details_json) VALUES(?,?,?,?,?,?)",(result["id"],"domain_analysis",domain.get("hostname",""),domain.get("observed_at",result["created_at"]),"partial" if domain.get("errors") else "completed",json.dumps(domain,ensure_ascii=False)))
        for record_type,records in domain.get("records",{}).items():
            state=domain.get("record_status",{}).get(record_type,{})
            related_error=state.get("error") or next((err.get("error") for err in domain.get("errors",[]) if err.get("type")==f"dns_{record_type}"),None)
            outcome=state.get("status") or ("observed" if records else "error" if related_error else "no_data")
            con.execute("INSERT INTO dns_observations(investigation_id,hostname,record_type,records_json,observed_at,outcome,error) VALUES(?,?,?,?,?,?,?)",(result["id"],domain.get("hostname",""),record_type,json.dumps(records,ensure_ascii=False),state.get("observed_at",domain.get("observed_at",result["created_at"])),outcome,related_error))
        cert=domain.get("tls",{})
        if cert.get("attempted"):
            con.execute("INSERT INTO certificate_observations(investigation_id,hostname,observed_at,verified,outcome,details_json) VALUES(?,?,?,?,?,?)",(result["id"],domain.get("hostname",""),cert.get("observed_at",domain.get("observed_at",result["created_at"])),int(bool(cert.get("verified"))),"verified" if cert.get("verified") else "unavailable",json.dumps(cert,ensure_ascii=False)))
        for typ,key in (("form","forms"),("link","links"),("script","scripts"),("resource","resources")):
            for value in result.get("webpage_analysis",{}).get(key,[]):
                con.execute("INSERT INTO webpage_findings(investigation_id,finding_type,value,details_json) VALUES(?,?,?,?)",(result["id"],typ,str(value.get("url",value.get("action",""))),json.dumps(value,ensure_ascii=False)))
        for item in result.get("timeline",[]):
            con.execute("INSERT INTO timeline_events(investigation_id,event_time,event_type,description,source_module) VALUES(?,?,?,?,?)",(result["id"],item["time"],item["type"],item["description"],item["source_module"]))
        for item in result.get("reports",[]):
            con.execute("INSERT OR REPLACE INTO report_metadata(investigation_id,artifact_path,sha256,generated_at) VALUES(?,?,?,?)",(result["id"],item["path"],item["sha256"],item["generated_at"]))


def get_investigation(investigation_id:str,path=None):
    with connect(path) as con:
        row=con.execute("SELECT result_json FROM investigations WHERE id=?",(investigation_id,)).fetchone()
        if not row: return None
        result=json.loads(row[0] or "{}")
        reports=con.execute("SELECT artifact_path,sha256,generated_at FROM report_metadata WHERE investigation_id=? ORDER BY id",(investigation_id,)).fetchall()
    if reports:
        result["reports"]=[{"path":r["artifact_path"],"sha256":r["sha256"],"generated_at":r["generated_at"]} for r in reports]
    return _legacy_safe_display(result)


def list_investigations(path=None,limit=100,query="",status="",category=""):
    clauses=[]; params=[]
    if status in {"completed","partial","failed"}:
        clauses.append("status=?"); params.append(status)
    if category=="INCONCLUSIVE":
        clauses.append("(risk_category='INCONCLUSIVE' OR risk_category IS NULL OR risk_category NOT IN ('LOW RISK','SUSPICIOUS','HIGH RISK'))")
    elif category:
        clauses.append("risk_category=?"); params.append(category)
    if query:
        pattern=f"%{query[:120]}%"; clauses.append("(id LIKE ? OR original_url LIKE ? OR COALESCE(final_url,'') LIKE ?)"); params.extend([pattern,pattern,pattern])
    where=(" WHERE "+" AND ".join(clauses)) if clauses else ""
    params.append(max(1,min(int(limit),1000)))
    with connect(path) as con:
        rows=con.execute("SELECT id,original_url,final_url,status,created_at,risk_score,risk_category,summary FROM investigations"+where+" ORDER BY created_at DESC LIMIT ?",params).fetchall()
    results=[dict(row) for row in rows]
    for item in results:
        if item.get("risk_category") not in _CURRENT_OUTCOMES:
            item["recorded_risk_category"]=item.get("risk_category")
            item["risk_category"]="INCONCLUSIVE"
    return results


def dashboard_summary(path=None):
    """Return real aggregate counts and recent investigations; never synthesize demo values."""
    with connect(path) as con:
        total=con.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
        evidence_total=con.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
        reports_total=con.execute("SELECT COUNT(*) FROM report_metadata").fetchone()[0]
        status_rows=con.execute("SELECT status,COUNT(*) AS n FROM investigations GROUP BY status").fetchall()
        category_rows=con.execute("SELECT COALESCE(risk_category,'UNASSESSED') AS category,COUNT(*) AS n FROM investigations GROUP BY COALESCE(risk_category,'UNASSESSED')").fetchall()
        recent=con.execute("SELECT id,original_url,final_url,status,created_at,completed_at,risk_score,risk_category,summary FROM investigations ORDER BY created_at DESC LIMIT 8").fetchall()
    by_category={}
    for row in category_rows:
        category=row["category"] if row["category"] in _CURRENT_OUTCOMES else "INCONCLUSIVE"
        by_category[category]=by_category.get(category,0)+row["n"]
    return {"total":total,"evidence_total":evidence_total,"reports_total":reports_total,"by_status":{row["status"]:row["n"] for row in status_rows},
            "by_category":by_category,
            "recent":[dict(row) for row in recent]}


def list_evidence(path=None,limit=500,severity="",source_module="",query=""):
    clauses=[]; params=[]
    if severity:
        clauses.append("e.severity=?"); params.append(severity)
    if source_module:
        clauses.append("e.source_module=?"); params.append(source_module)
    if query:
        clauses.append("(e.finding LIKE ? OR e.evidence_type LIKE ? OR e.id LIKE ? OR e.investigation_id LIKE ? OR i.original_url LIKE ?)")
        pattern=f"%{query[:120]}%"; params.extend([pattern,pattern,pattern,pattern,pattern])
    where=(" WHERE "+" AND ".join(clauses)) if clauses else ""
    params.append(max(1,min(int(limit),1000)))
    with connect(path) as con:
        rows=con.execute("""SELECT e.id,e.investigation_id,e.evidence_type,e.finding,e.source_module,e.observed_at,e.severity,e.details_json,e.collection_status,i.original_url
            FROM evidence e JOIN investigations i ON i.id=e.investigation_id"""+where+" ORDER BY e.observed_at DESC,e.id LIMIT ?",params).fetchall()
    results=[]
    for row in rows:
        item=dict(row)
        try: item["details"]=json.loads(item.pop("details_json") or "{}")
        except (TypeError,ValueError): item["details"]={}; item.pop("details_json",None)
        results.append(item)
    return results


def list_reports(path=None,limit=500):
    with connect(path) as con:
        rows=con.execute("""SELECT r.investigation_id,r.artifact_path,r.sha256,r.generated_at,i.original_url,i.status,i.risk_category,i.risk_score
            FROM report_metadata r JOIN investigations i ON i.id=r.investigation_id
            ORDER BY r.generated_at DESC,r.id DESC LIMIT ?""",(max(1,min(int(limit),1000)),)).fetchall()
    results=[dict(row) for row in rows]
    for item in results:
        if item.get("risk_category") not in _CURRENT_OUTCOMES:
            item["recorded_risk_category"]=item.get("risk_category")
            item["risk_category"]="INCONCLUSIVE"
    return results


def add_report_metadata(investigation_id:str,item:dict,path=None):
    with connect(path) as con:
        row=con.execute("SELECT result_json FROM investigations WHERE id=?",(investigation_id,)).fetchone()
        if not row: raise KeyError(f"Unknown investigation: {investigation_id}")
        con.execute("DELETE FROM report_metadata WHERE investigation_id=? AND artifact_path=?",(investigation_id,item["path"]))
        con.execute("INSERT OR REPLACE INTO report_metadata(investigation_id,artifact_path,sha256,generated_at) VALUES(?,?,?,?)",(investigation_id,item["path"],item["sha256"],item["generated_at"]))
        result=json.loads(row[0] or "{}")
        reports=[r for r in result.get("reports",[]) if r.get("path")!=item["path"]]
        reports.append(item); result["reports"]=reports
        con.execute("UPDATE investigations SET result_json=? WHERE id=?",(json.dumps(result,ensure_ascii=False),investigation_id))
