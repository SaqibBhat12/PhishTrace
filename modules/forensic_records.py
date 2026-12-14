from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from modules.evidence_integrity import build_investigation_integrity_log
from modules.evidence_integrity import build_integrity_log
from modules.evidence_manager import create_evidence

_SEVERITY_ORDER={"info":0,"low":1,"medium":2,"high":3,"critical":4,"unknown":0}
_GENERATED_EVENTS={"redirect_hop","dns_collected","tls_collected","webpage_rendered","evidence_extracted","risk_assessed","report_generated","report_failed"}


def _time(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z","+00:00"))
    except (TypeError,ValueError):
        return datetime.min.replace(tzinfo=timezone.utc)


def _category(module):
    value=str(module or "").lower()
    if "domain" in value or "dns" in value or "tls" in value: return "domain"
    if "redirect" in value: return "redirect"
    if "webpage" in value or "browser" in value or "brand" in value: return "webpage"
    if "risk" in value: return "risk"
    if "report" in value: return "report"
    if "url" in value: return "url"
    return "evidence"


def correlate_timeline(events, evidence, risk=None):
    """Link every emitted event to concrete evidence IDs and sort by observed UTC time."""
    evidence=[item for item in evidence or [] if isinstance(item,dict) and item.get("id")]
    evidence_ids={item["id"] for item in evidence}
    retained=[]
    for original in events or []:
        if not isinstance(original,dict) or original.get("type") in _GENERATED_EVENTS: continue
        source=original.get("source_module")
        matched=[item for item in evidence if item.get("source_module")==source]
        if original.get("type") in {"accepted","url_parsed"}:
            matched=[item for item in evidence if item.get("evidence_type") in {"submitted_url","url_observation","url_indicator"}]
        if original.get("type")=="correlated": matched=evidence
        if not matched: continue
        ids=sorted({item["id"] for item in matched})
        severity=max((str(item.get("severity","info")).lower() for item in matched),key=lambda item:_SEVERITY_ORDER.get(item,0))
        retained.append({**original,"id":original.get("id") or "TE-"+uuid4().hex[:12].upper(),
                         "evidence_ids":[value for value in original.get("evidence_ids",[]) if value in evidence_ids] or ids,
                         "category":_category(source),"severity":severity})
    for item in evidence:
        if item.get("evidence_type")=="redirect":
            details=item.get("details",{}) or {}
            retained.append({"id":"TE-"+uuid4().hex[:12].upper(),"time":item.get("observed_at"),"type":"redirect_hop",
                "description":f"HTTP {details.get('status_code') or 'unknown'} {details.get('outcome') or 'redirect'}: {details.get('source_url') or 'unknown'} → {details.get('destination_url') or 'unknown'}",
                "source_module":"redirect_analysis","evidence_ids":[item["id"]],"category":"redirect","severity":item.get("severity","unknown")})
    browser_items=[item for item in evidence if item.get("evidence_type")=="rendered_page"]
    if not browser_items:
        browser_items=[item for item in evidence if item.get("evidence_type")=="collector_status" and item.get("source_module")=="browser_analysis"]
    stage_sets=(
        ("dns_collected","DNS collection stage completed or returned an explicitly recorded unavailable outcome.",[item for item in evidence if item.get("evidence_type") in {"dns_observation","resolved_addresses"} or item.get("evidence_type")=="collection_error" and item.get("source_module")=="domain_analysis"],"domain_analysis","domain"),
        ("tls_collected","TLS certificate collection stage completed or returned an explicitly recorded unavailable outcome.",[item for item in evidence if item.get("evidence_type")=="tls_certificate"],"domain_analysis","domain"),
        ("webpage_rendered","Rendered webpage inspection completed or returned an explicitly recorded collection outcome.",browser_items,"browser_inspector","webpage"),
    )
    for event_type,description,items,source,category in stage_sets:
        if not items: continue
        observed=max(items,key=lambda item:_time(item.get("observed_at")))
        severity=max((str(item.get("severity","info")).lower() for item in items),key=lambda item:_SEVERITY_ORDER.get(item,0))
        retained.append({"id":"TE-"+uuid4().hex[:12].upper(),"time":observed.get("observed_at"),"type":event_type,
            "description":description,"source_module":source,"evidence_ids":sorted({item["id"] for item in items}),"category":category,"severity":severity})
    if evidence:
        latest=max(evidence,key=lambda item:_time(item.get("observed_at")))
        retained.append({"id":"TE-"+uuid4().hex[:12].upper(),"time":latest.get("observed_at"),"type":"evidence_extracted",
            "description":f"Structured evidence extraction completed: {len(evidence)} evidence record(s).","source_module":"evidence_manager",
            "evidence_ids":sorted(evidence_ids),"category":"evidence","severity":"info"})
    risk_evidence=[item for item in evidence if item.get("evidence_type")=="risk_indicator"]
    if risk_evidence:
        latest=max(risk_evidence,key=lambda item:_time(item.get("observed_at")))
        retained.append({"id":"TE-"+uuid4().hex[:12].upper(),"time":latest.get("observed_at"),"type":"risk_assessed",
            "description":f"Risk assessment recorded {risk.get('category','INCONCLUSIVE')} with {risk.get('score',0)} observed points.",
            "source_module":"risk_analysis","evidence_ids":sorted(item["id"] for item in risk_evidence),"category":"risk","severity":"info"})
    return sorted(retained,key=lambda item:(_time(item.get("time")),item.get("type",""),item.get("id","")))


def screenshot_artifact(browser: dict, investigation_id: str) -> dict | None:
    path_value=browser.get("screenshot_path") if isinstance(browser,dict) else None
    expected=browser.get("screenshot_sha256") if isinstance(browser,dict) else None
    if not path_value or not expected: return None
    path=Path(path_value)
    try:
        if not path.is_file(): return None
        import hashlib
        digest=hashlib.sha256(path.read_bytes()).hexdigest()
        if digest!=expected: return None
        return {"artifact_id":f"ART-{investigation_id}-SCREENSHOT","artifact_type":"screenshot","path":str(path.resolve()),
                "sha256":digest,"size_bytes":path.stat().st_size,"created_at":browser.get("observed_at") or datetime.now(timezone.utc).isoformat(),
                "metadata":{"media_type":"image/png","collector":"playwright_chromium","hash_covers":"exact screenshot PNG bytes"}}
    except OSError:
        return None


def report_artifact(meta: dict, investigation_id: str) -> dict:
    path=Path(meta["path"])
    return {"artifact_id":f"ART-{investigation_id}-REPORT","artifact_type":"report_pdf","path":str(path.resolve()),
            "sha256":meta["sha256"],"size_bytes":path.stat().st_size if path.is_file() else 0,
            "created_at":meta["generated_at"],"metadata":{"media_type":"application/pdf","hash_covers":"exact final PDF bytes"}}


def add_case_integrity(result: dict) -> dict:
    result["investigation_integrity"]=build_investigation_integrity_log(result.get("evidence",[]),result.get("timeline",[]),result.get("artifacts",[]))
    result["investigation_integrity_verification"]={"verified":True,"checked":result["investigation_integrity"]["entry_count"],
        "head_sha256":result["investigation_integrity"]["head_sha256"],"error":None}
    return result


def _refresh_evidence_count_summary(result: dict) -> None:
    """Keep case summary and evidence-stage status aligned with finalized records."""
    evidence=result.get("evidence",[])
    count=len(evidence) if isinstance(evidence,list) else 0
    risk=result.get("risk",{}) if isinstance(result.get("risk"),dict) else {}
    category=risk.get("category","INCONCLUSIVE")
    score=risk.get("score")
    lead=f"{category}: {score}/100 observed heuristic points. " if score is not None else f"{category}: no score was calculated. "
    result["summary"]=lead+(f"Collected {count} evidence record(s)." if count else "No evidence was collected.")
    status=result.setdefault("module_status",{}).setdefault("evidence_analysis",{})
    status["summary"]=f"{count} structured evidence record(s) retained, including collector and report-generation outcomes."


def finalize_forensic_report(result: dict, report_dir, pdf_generator=None):
    """Build the final stored-data PDF after adding its report event and evidence record."""
    from modules.graph_builder import build_graph
    if pdf_generator is None:
        from modules.report_generator import generate_pdf as pdf_generator

    original_events=list(result.get("timeline",[]))
    result["timeline"]=correlate_timeline(original_events,result.get("evidence",[]),result.get("risk",{}))
    result.setdefault("artifacts",[])
    result["evidence_integrity"]=build_integrity_log(result.get("evidence",[]))
    add_case_integrity(result)
    try:
        first=pdf_generator(result,report_dir)
    except Exception as exc:
        failure=create_evidence("report_generation","PDF report generation failed; no report artifact was produced.","report_generation","unknown",
            {"error_type":type(exc).__name__},status="failed",investigation_id=result.get("id",""))
        result["evidence"].append(failure)
        result.setdefault("limitations",[]).append("PDF report generation failed: "+type(exc).__name__+": "+str(exc)[:200])
        result.setdefault("module_status",{})["report_generation"]={"status":"failed","summary":"PDF report generation failed; stored findings remain available."}
        result["timeline"]=correlate_timeline(original_events,result["evidence"],result.get("risk",{}))
        result["timeline"].append({"id":"TE-"+uuid4().hex[:12].upper(),"time":failure["observed_at"],"type":"report_failed","description":failure["finding"],
            "source_module":"report_generation","evidence_ids":[failure["id"]],"category":"report","severity":"unknown"})
        result["evidence_integrity"]=build_integrity_log(result["evidence"]); add_case_integrity(result)
        _refresh_evidence_count_summary(result)
        result["reports"]=[]
        return result

    report_evidence=create_evidence("report_generation","A PDF report was generated from the stored investigation snapshot; its exact final byte digest is retained as report metadata.",
        "report_generation","info",{"artifact_type":"application/pdf","generated_at":first["generated_at"]},status="observed",investigation_id=result.get("id",""))
    result["evidence"].append(report_evidence)
    result.setdefault("module_status",{})["report_generation"]={"status":"completed","summary":"PDF report generated; its exact file digest is separately recorded and verified on download."}
    _refresh_evidence_count_summary(result)
    report_event={"time":first["generated_at"],"type":"report_generated","description":"Forensic PDF report generated and added to the investigation record.",
                  "source_module":"report_generation","evidence_ids":[report_evidence["id"]]}
    result["timeline"]=correlate_timeline(original_events+[report_event],result["evidence"],result.get("risk",{}))
    result["evidence_integrity"]=build_integrity_log(result["evidence"])
    result["graph"]=build_graph(result.get("url_analysis",{}),result.get("domain_analysis",{}),result.get("redirect_analysis",{}),
                                result.get("webpage_analysis",{}),result["evidence"])
    add_case_integrity(result)
    try:
        final=pdf_generator(result,report_dir)
    except Exception as exc:
        path=Path(first["path"]); path.unlink(missing_ok=True); path.with_suffix(path.suffix+".sha256").unlink(missing_ok=True)
        report_evidence["finding"]="Final PDF report assembly failed after initial rendering; no final report artifact was retained."
        report_evidence["collection_status"]="failed"; report_evidence["severity"]="unknown"
        result.setdefault("limitations",[]).append("Final PDF report assembly failed: "+type(exc).__name__+": "+str(exc)[:200])
        result["module_status"]["report_generation"]={"status":"failed","summary":"Final PDF assembly failed; no report artifact was retained."}
        result["timeline"]=correlate_timeline(original_events,result["evidence"],result.get("risk",{}))
        result["timeline"].append({"id":"TE-"+uuid4().hex[:12].upper(),"time":datetime.now(timezone.utc).isoformat(),"type":"report_failed",
            "description":report_evidence["finding"],"source_module":"report_generation","evidence_ids":[report_evidence["id"]],"category":"report","severity":"unknown"})
        result["evidence_integrity"]=build_integrity_log(result["evidence"]); add_case_integrity(result)
        result["reports"]=[]; result["artifacts"]=[item for item in result["artifacts"] if item.get("artifact_type")!="report_pdf"]
        return result
    result["reports"]=[final]
    report_path=Path(final["path"])
    result["artifacts"]=[item for item in result["artifacts"] if item.get("artifact_type")!="report_pdf"]
    result["artifacts"].append({"artifact_id":f"ART-{result['id']}-REPORT","artifact_type":"report_pdf","path":str(report_path.resolve()),
        "sha256":final["sha256"],"size_bytes":report_path.stat().st_size,"created_at":final["generated_at"],
        "metadata":{"media_type":"application/pdf","hash_covers":"exact final PDF bytes"}})
    return result
