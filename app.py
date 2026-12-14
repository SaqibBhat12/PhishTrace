from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
from threading import BoundedSemaphore
from uuid import uuid4
import secrets
import csv
import io
import json
from hashlib import sha256
from flask import Flask, Response, abort, flash, jsonify, redirect, render_template, request, send_file, url_for, session
from werkzeug.exceptions import HTTPException

import config
from database import db
from modules.url_analyzer import analyze_url, URLAnalysisError, redact_url, redact_urls_in_text, is_sensitive_query_key
from modules.safe_network import validate_public_url, UnsafeDestination, DNSResolutionError
from modules.domain_analyzer import analyze_domain, inspect_tls
from modules.redirect_analyzer import analyze_redirects
from modules.webpage_analyzer import analyze_html
from modules.risk_engine import score_investigation
from modules.evidence_manager import build_evidence, create_evidence
from modules.evidence_integrity import build_integrity_log
from modules.graph_builder import build_graph
from modules.report_generator import generate_pdf
from modules.browser_inspector import inspect_rendered
from modules.brand_analyzer import analyze_brand_claims
from modules.domain_intelligence import collect_domain_intelligence
from modules.forensic_records import finalize_forensic_report, screenshot_artifact, report_artifact
from modules.ml_assessor import assess_redirect_chain


def utc_now(): return datetime.now(timezone.utc).isoformat()

def _sha256_file(path:Path)->str:
    digest=sha256()
    with path.open("rb") as stream:
        for block in iter(lambda:stream.read(1024*1024),b""): digest.update(block)
    return digest.hexdigest()

def _empty_webpage(page_url=""):
    return {"page_url":page_url,"title":"","text":"","forms":[],"password_field_count":0,"external_form_count":0,"links":[],"external_link_count":0,"scripts":[],"external_script_count":0,"resources":[],"parse_errors":[],"truncated":False,"text_truncated":False,"forms_truncated":False,"links_truncated":False,"scripts_truncated":False,"resources_truncated":False,"inspection_mode":"static HTML extraction; page JavaScript not executed"}

def _page_has_complete_core_observation(page):
    return bool(page.get("inspection_mode")) and not any((page.get("truncated"),page.get("text_truncated"),page.get("forms_truncated"),page.get("links_truncated"),page.get("scripts_truncated"),page.get("resources_truncated"),page.get("parse_errors"))) and not any(form.get("inputs_truncated") for form in page.get("forms",[]))

def _timeline_event(events, kind, description, module):
    events.append({"time":utc_now(),"type":kind,"description":description,"source_module":module})

def _redact_collected_urls(url, redirects, webpage, browser=None):
    """Redact URL credentials/secrets after collection, before persistence, export and evidence."""
    for key in ("original_url", "normalized_url"):
        if url.get(key): url[key] = redact_url(url[key])
    for item in url.get("query_parameters", []):
        if is_sensitive_query_key(item.get("key", "")):
            item["value"] = "[REDACTED]"
    for key in ("original_url", "final_url"):
        if redirects.get(key): redirects[key] = redact_url(redirects[key])
    if redirects.get("error"): redirects["error"] = redact_urls_in_text(redirects["error"])
    for hop in redirects.get("redirects", []):
        for key in ("source_url", "destination_url"):
            if isinstance(hop.get(key), str) and hop[key].startswith(("http://", "https://")):
                hop[key] = redact_url(hop[key])
        if hop.get("error"): hop["error"] = redact_urls_in_text(hop["error"])
    for key in ("page_url",):
        if webpage.get(key): webpage[key] = redact_url(webpage[key])
    for key, field in (("forms", "action"), ("links", "url"), ("scripts", "url"), ("resources", "url")):
        for item in webpage.get(key, []):
            if isinstance(item.get(field), str) and item[field].startswith(("http://", "https://")):
                item[field] = redact_url(item[field])
    def scrub(value):
        if isinstance(value,str):
            return redact_url(value) if value.startswith(("http://","https://")) else redact_urls_in_text(value)
        if isinstance(value,list): return [scrub(item) for item in value]
        if isinstance(value,dict): return {key:scrub(item) for key,item in value.items()}
        return value
    if isinstance(browser,dict):
        sanitized=scrub(browser); browser.clear(); browser.update(sanitized)

def _unexpected_failure_result(context, error):
    url=context["url"]; investigation_id=context["id"]; started=context["started"]
    url = dict(url)
    url["original_url"] = redact_url(url.get("original_url", ""))
    url["normalized_url"] = redact_url(url.get("normalized_url", ""))
    message="An analysis module failed unexpectedly. Remaining findings are unavailable; see the local server log for diagnostic details."
    domain={"hostname":url["hostname"],"observed_at":utc_now(),"records":{},"record_status":{},"resolved_ips":[],"tls":{"attempted":False,"verified":False,"error":"Not attempted because analysis stopped unexpectedly."},"errors":[{"type":"orchestrator_failure","observed_at":utc_now(),"error":message}]}
    for record_type in ("A","AAAA","CNAME","MX","NS","TXT"):
        domain["records"][record_type]=[]
        domain["record_status"][record_type]={"status":"unavailable","observed_at":utc_now(),"error":"Analysis stopped before this lookup."}
    redirects={"original_url":url["normalized_url"],"final_url":url["normalized_url"],"redirects":[],"redirect_count":0,"loop_detected":False,"error":"Analysis stopped before redirect collection.","status_code":None,"headers":{}}
    webpage=_empty_webpage(url["normalized_url"])
    _redact_collected_urls(url,redirects,webpage)
    unavailable={"score":None,"observed_score":None,"category":"INCONCLUSIVE","outcome":"INCONCLUSIVE","rules":[],"indicators":[],"maximum_score":100,"coverage":"partial","decision_allowed":False,"analysis_status":"inconclusive","explanation":"No risk score was calculated because an analysis module failed. Unavailable evidence is not evidence of safety."}
    evidence=[{"id":"EV-"+uuid4().hex[:12].upper(),"investigation_id":investigation_id,"evidence_type":"collection_error","finding":message,"source_module":"orchestrator","observed_at":utc_now(),"severity":"unknown","details":{"exception_type":type(error).__name__},"collection_status":"unavailable"}]
    module_status={"url_analysis":{"status":"completed","summary":"URL syntax and structure were parsed."},"destination_validation":{"status":"unavailable","summary":"Network destination validation was not completed."},"domain_analysis":{"status":"unavailable","summary":"DNS/TLS analysis was not completed."},"redirect_analysis":{"status":"unavailable","summary":"HTTP inspection was not completed."},"webpage_analysis":{"status":"unavailable","summary":"Static page inspection was not completed."},"browser_analysis":{"status":"unavailable","summary":"Rendered inspection stopped after a pipeline failure."},"brand_analysis":{"status":"unavailable","summary":"Brand matching stopped after a pipeline failure."},"domain_intelligence":{"status":"unavailable","summary":"Domain enrichment stopped after a pipeline failure."},"evidence_analysis":{"status":"partial","summary":"Only the pipeline failure was retained as evidence."},"risk_analysis":{"status":"inconclusive","summary":"No final verdict was produced."},"report_generation":{"status":"pending","summary":"Failure report generation pending."}}
    for module,state in module_status.items():
        if module in {"evidence_analysis","report_generation"}: continue
        evidence.append(create_evidence("collector_status",f"{module} collection status: {state['status']}. {state['summary']}",module,"unknown",
            {"module":module,"status":state["status"],"summary":state["summary"]},status=state["status"],investigation_id=investigation_id))
    result={"id":investigation_id,"original_url":url["original_url"],"final_url":url["normalized_url"],"status":"failed","investigation_state":"failed","analysis_status":"failed","failure_kind":"internal_error","failure_reason":message,"created_at":started,"completed_at":utc_now(),"summary":"Investigation stopped unexpectedly; the risk assessment is inconclusive.","url_analysis":url,"domain_analysis":domain,"redirect_analysis":redirects,"webpage_analysis":webpage,"browser_analysis":{"collector":"playwright_chromium","status":"unavailable","evidence":[],"limitations":[message]},"brand_analysis":{"collector":"brand_analyzer","status":"unavailable","matches":[]},"domain_intelligence":{"collector":"domain_intelligence","status":"unavailable"},"module_status":module_status,"risk":unavailable,"evidence":evidence,"graph":{"nodes":[],"edges":[],"node_count":0,"edge_count":0},"timeline":[{"time":started,"type":"accepted","description":"Investigation accepted.","source_module":"orchestrator"},{"time":utc_now(),"type":"pipeline_failed","description":message,"source_module":"orchestrator"}],"limitations":[message],"reports":[]}
    result["artifacts"]=[]
    return result

def create_app(test_config=None):
    app=Flask(__name__)
    app.config.from_mapping(SECRET_KEY=config.SECRET_KEY, DATABASE_PATH=str(config.DATABASE_PATH), REPORT_DIR=str(config.REPORT_DIR), MAX_CONTENT_LENGTH=1024*1024,
                            SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=config.SESSION_COOKIE_SECURE)
    if test_config: app.config.update(test_config)
    db.init_db(app.config["DATABASE_PATH"])
    gate=BoundedSemaphore(config.MAX_CONCURRENT_ANALYSES)

    @app.context_processor
    def inject_csrf_token():
        token=session.get("_csrf_token")
        if not token:
            token=secrets.token_urlsafe(32)
            session["_csrf_token"]=token
        return {"csrf_token":token}

    @app.before_request
    def protect_state_changing_requests():
        if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
            return None
        expected=session.get("_csrf_token")
        supplied=request.form.get("_csrf_token", "") or request.headers.get("X-CSRF-Token", "")
        if not expected or not supplied or not secrets.compare_digest(expected, supplied):
            abort(400, description="Missing or invalid CSRF token.")

    @app.teardown_request
    def release_analysis_slot(error=None):
        if request.environ.pop("phishtrace_gate_acquired", False):
            gate.release()

    @app.errorhandler(Exception)
    def recover_unexpected_request_error(error):
        context=request.environ.pop("phishtrace_context",None)
        if context is None:
            if isinstance(error,HTTPException): return error
            app.logger.error("Unhandled request error",exc_info=(type(error),error,error.__traceback__))
            return "Internal server error.",500
        app.logger.error("Unhandled analysis error for %s",context["id"],exc_info=(type(error),error,error.__traceback__))
        result=_unexpected_failure_result(context,error)
        result=finalize_forensic_report(result,app.config["REPORT_DIR"],pdf_generator=generate_pdf)
        try:
            db.save_investigation(result,app.config["DATABASE_PATH"])
        except Exception as db_error:
            app.logger.error("Unable to persist failed investigation",exc_info=(type(db_error),db_error,db_error.__traceback__))
            return "Analysis failed and could not be persisted.",500
        return redirect(url_for("investigation",investigation_id=result["id"]))

    @app.get("/")
    def dashboard():
        return render_template("dashboard.html", dashboard=db.dashboard_summary(app.config["DATABASE_PATH"]))

    @app.get("/new")
    def new_investigation():
        return render_template("new_investigation.html")

    @app.get("/evidence")
    def evidence_index():
        severity=request.args.get("severity","")[:20]
        source_module=request.args.get("source","")[:50]
        evidence_type=request.args.get("type","")[:60]
        query=request.args.get("q","")[:120]
        items=db.list_evidence(app.config["DATABASE_PATH"],limit=500,severity=severity,source_module=source_module,query=query,evidence_type=evidence_type)
        with db.connect(app.config["DATABASE_PATH"]) as con:
            sources=[row[0] for row in con.execute("SELECT DISTINCT source_module FROM evidence ORDER BY source_module")]
            evidence_types=[row[0] for row in con.execute("SELECT DISTINCT evidence_type FROM evidence ORDER BY evidence_type")]
        return render_template("evidence.html",items=items,severity=severity,source_module=source_module,evidence_type=evidence_type,query=query,sources=sources,evidence_types=evidence_types)

    @app.get("/reports")
    def reports_index():
        return render_template("reports.html",reports=db.list_report_status(app.config["DATABASE_PATH"],limit=500))

    @app.get("/about")
    def about():
        return render_template("about.html",suspicious_threshold=config.SUSPICIOUS_THRESHOLD,high_threshold=config.HIGH_RISK_THRESHOLD,max_redirects=config.MAX_REDIRECTS,connect_timeout=config.CONNECT_TIMEOUT,read_timeout=config.READ_TIMEOUT,max_response=config.MAX_RESPONSE_BYTES)

    @app.get("/health")
    def health(): return jsonify({"status":"ok","application":"PhishTrace","analysis":"local and bounded"})

    @app.post("/investigate")
    def investigate():
        supplied=request.form.get("url", "")
        try:
            url=analyze_url(supplied)
        except URLAnalysisError as exc:
            flash(str(exc),"error"); return redirect(url_for("new_investigation"))
        ml_assessment={"status":"pending","model":"random_forest_url_v1","prediction":None,
                       "explanation":"URL model assessment is pending."}
        if not gate.acquire(timeout=0.5):
            flash("The analyzer is at its local concurrency limit. Wait for an active investigation to finish.","error")
            return redirect(url_for("dashboard"))
        request.environ["phishtrace_gate_acquired"]=True
        inv_id="PT-"+uuid4().hex[:12].upper(); started=utc_now(); events=[]; limitations=[]
        request.environ["phishtrace_context"]={"id":inv_id,"started":started,"url":url}
        module_status={"url_analysis":{"status":"completed","summary":"URL syntax, hostname and URL indicators were parsed."},"destination_validation":{"status":"pending","summary":"Public destination validation is pending."},"domain_analysis":{"status":"not_run","summary":"DNS/TLS analysis was not run."},"redirect_analysis":{"status":"not_run","summary":"HTTP redirect analysis was not run."},"webpage_analysis":{"status":"not_run","summary":"Static page inspection was not run."},"browser_analysis":{"status":"not_run","summary":"Rendered Chromium inspection was not run."},"brand_analysis":{"status":"not_run","summary":"Brand-reference comparison was not run."},"domain_intelligence":{"status":"not_run","summary":"Optional registration and reputation lookups were not run."},"ml_assessment":{"status":ml_assessment.get("status","unavailable"),"summary":ml_assessment.get("explanation","Optional URL model did not return a result.")},"evidence_analysis":{"status":"pending","summary":"Evidence extraction is pending."},"risk_analysis":{"status":"pending","summary":"Risk assessment is pending."},"report_generation":{"status":"pending","summary":"Report generation is pending."}}
        domain={"hostname":url["hostname"],"observed_at":utc_now(),"records":{},"record_status":{},"resolved_ips":[],"tls":{"attempted":False,"verified":False,"error":"Not attempted."},"errors":[]}
        for record_type in ("A","AAAA","CNAME","MX","NS","TXT"):
            domain["records"][record_type]=[]
            domain["record_status"][record_type]={"status":"not_attempted","observed_at":domain["observed_at"],"error":"Lookup not attempted."}
        redirects={"original_url":url["normalized_url"],"final_url":url["normalized_url"],"redirects":[],"redirect_count":0,"loop_detected":False,"error":None,"status_code":None,"headers":{},"body":b"","truncated":False}
        webpage=_empty_webpage(url["normalized_url"]); blocked_error=None; validation_error=None
        _timeline_event(events,"accepted","Investigation accepted; no original-site event times are inferred.","orchestrator")
        _timeline_event(events,"url_parsed","URL syntax parsed and normalized.","url_analysis")
        try:
            validate_public_url(url["normalized_url"])
        except DNSResolutionError as exc:
            validation_error=str(exc); limitations.append("Public-destination validation was unavailable because DNS could not be verified: "+validation_error)
            module_status["destination_validation"]={"status":"unavailable","summary":"DNS validation did not complete; network requests were not attempted."}
        except UnsafeDestination as exc:
            blocked_error=str(exc); limitations.append("Network inspection was blocked by the SSRF/public-destination policy: "+blocked_error)
            module_status["destination_validation"]={"status":"skipped_for_safety","summary":"Destination was refused by the public-address safety policy; no target HTTP request was made."}
        if not blocked_error and not validation_error:
            module_status["destination_validation"]={"status":"completed","summary":"Destination resolved to a permitted public address set before HTTP inspection."}
            domain=analyze_domain(url["hostname"],url["port"])
            if url["scheme"]=="https": domain["tls"]=inspect_tls(url["hostname"],url["port"])
            else: domain["tls"]={"attempted":False,"verified":False,"error":"TLS inspection is only applicable to HTTPS."}
            if url["scheme"]=="https" and domain.get("tls",{}).get("attempted") and not domain.get("tls",{}).get("verified"):
                limitations.append("TLS certificate inspection was attempted but could not be verified; certificate details are unavailable.")
            tls_unavailable=url["scheme"]=="https" and domain.get("tls",{}).get("attempted") and not domain.get("tls",{}).get("verified")
            module_status["domain_analysis"]={"status":"partial" if domain.get("errors") or tls_unavailable else "completed","summary":"DNS/TLS observations collected; lookup failures are recorded separately from risk signals." if not (domain.get("errors") or tls_unavailable) else "Some DNS/TLS observations were unavailable; technical errors do not add or subtract risk points."}
            _timeline_event(events,"domain_collected","Domain, address and available DNS observations collected.","domain_analysis")
            redirects=analyze_redirects(url["normalized_url"],config.MAX_REDIRECTS)
            for hop in redirects.get("redirects",[]): hop.setdefault("observed_at",utc_now())
            redirect_incomplete=bool(redirects.get("error") or redirects.get("errors")) or any(hop.get("outcome") in {"blocked","unavailable","limit_reached","missing_location"} for hop in redirects.get("redirects",[]))
            module_status["redirect_analysis"]={"status":"partial" if redirect_incomplete else "completed","summary":"Redirect/fetch collection completed." if not redirect_incomplete else "Redirect or HTTP collection stopped early; observed hops are retained."}
            _timeline_event(events,"redirects_collected",f"Redirect analysis finished; {redirects.get('redirect_count',0)} redirect(s) followed.","redirect_analysis")
            response_body=redirects.get("body",b""); content_type=redirects.get("headers",{}).get("content-type","").lower()
            is_html="html" in content_type or response_body.lstrip().lower().startswith((b"<!doctype html",b"<html",b"<head",b"<body"))
            if response_body and is_html:
                webpage=analyze_html(response_body,redirects.get("final_url") or url["normalized_url"],redirects.get("truncated",False))
                page_complete=_page_has_complete_core_observation(webpage)
                module_status["webpage_analysis"]={"status":"completed" if page_complete else "partial","summary":"Static HTML extraction completed within configured limits." if page_complete else "HTML was available, but one or more references or configured extraction limits were incomplete."}
                _timeline_event(events,"page_inspected","Static webpage HTML inspected; scripts were not executed.","webpage_analysis")
            else:
                page_complete=False
                reason=redirects.get("error") or (f"Final HTTP response was {redirects.get('status_code')} with non-HTML content." if redirects.get("status_code") else "No HTML response was available for page inspection.")
                limitations.append("Webpage inspection unavailable: "+reason)
                module_status["webpage_analysis"]={"status":"unavailable","summary":reason}
                _timeline_event(events,"page_unavailable","No HTML page was available for static extraction.","webpage_analysis")
            browser=inspect_rendered(url["normalized_url"],inv_id)
            browser_status=browser.get("status","unavailable")
            module_status["browser_analysis"]={"status":browser_status,"summary":f"Playwright rendered inspection {browser_status}; {browser.get('request_count',0)} requests were routed through safe_network."}
            if browser_status!="completed": limitations.append("Rendered-page inspection was not complete: "+"; ".join(browser.get("limitations",[])[:2]))
            brands=analyze_brand_claims(url,browser)
            module_status["brand_analysis"]={"status":brands.get("status","unavailable"),"summary":f"Compared URL and rendered-page brand patterns against the configured reference list; {len(brands.get('matches',[]))} candidate(s) require analyst review."}
            if redirects.get("error"): limitations.append("Redirect/fetch limitation: "+redirects["error"])
            if domain.get("errors"): limitations.append("One or more DNS/address observations were unavailable; completed no-data responses are distinguished in the record table.")
            if redirects.get("truncated"): limitations.append("Response body exceeded the configured size cap and was truncated.")
            if webpage.get("parse_errors"): limitations.append(f"{len(webpage['parse_errors'])} malformed HTML reference URL(s) were skipped; their destinations are unavailable.")
            if webpage.get("text_truncated"): limitations.append("Extracted page text exceeded the configured text limit and was truncated.")
            if webpage.get("forms_truncated"): limitations.append("Form extraction reached its configured 100-form limit.")
            if webpage.get("links_truncated"): limitations.append("Link extraction reached its configured 500-link limit.")
            if webpage.get("scripts_truncated"): limitations.append("Script-source extraction reached its configured 200-script limit.")
            if webpage.get("resources_truncated"): limitations.append("Embedded-resource scanning reached its configured 500-element limit.")
            if any(form.get("inputs_truncated") for form in webpage.get("forms",[])): limitations.append("One or more forms exceeded the 100-control extraction limit.")
        else:
            reason=blocked_error or validation_error
            error_type="destination_safety_block" if blocked_error else "destination_validation_unavailable"
            domain["errors"].append({"type":error_type,"observed_at":utc_now(),"error":reason})
            redirects["error"]="Fetch not attempted because destination validation did not permit a connection: "+reason
            module_status["domain_analysis"]={"status":"not_run","summary":"DNS/TLS checks were skipped because destination validation did not permit a connection."}
            module_status["redirect_analysis"]={"status":"not_run","summary":"HTTP requests were not attempted."}
            module_status["webpage_analysis"]={"status":"unavailable","summary":"No page was fetched; URL-level observations are retained."}
            browser={"collector":"playwright_chromium","status":"skipped_for_safety" if blocked_error else "unavailable","observed_at":utc_now(),"evidence":[],"limitations":["Browser inspection skipped because destination validation did not permit a connection."],"request_count":0}
            brands=analyze_brand_claims(url,browser)
            module_status["browser_analysis"]={"status":browser["status"],"summary":"Browser inspection skipped because the target was not eligible for safe network access."}
            module_status["brand_analysis"]={"status":brands.get("status","unavailable"),"summary":"URL-only brand-reference comparison completed; rendered-page claims were unavailable."}
            _timeline_event(events,"network_blocked" if blocked_error else "network_unavailable",("Network inspection refused by SSRF safety policy." if blocked_error else "Network inspection was not attempted because DNS validation was unavailable."),"safe_network")
        # Model scoring is local URL-feature extraction only. Score the submitted URL
        # and every redirect destination already observed; never fetch a new target.
        ml_assessment=assess_redirect_chain(url["normalized_url"],redirects)
        module_status["ml_assessment"]={"status":ml_assessment.get("status","unavailable"),
            "summary":f"Offline URL-pattern advisory assessed {ml_assessment.get('urls_assessed',0)} observed URL(s); it does not change the evidence score."}
        # Optional registration/reputation lookups are independent of target reachability.
        # This lets an explicitly enabled historical URL reputation source match a retired
        # phishing URL even when its original hostname no longer resolves. The adapters
        # remain disabled by default and require their own sharing/terms acknowledgements.
        domain["intelligence"]=collect_domain_intelligence(url["hostname"],url["normalized_url"],domain,domain.get("tls",{}))
        intelligence_status=domain["intelligence"].get("status","unavailable")
        module_status["domain_intelligence"]={
            "status":intelligence_status,
            "summary":"Optional registration and reputation sources were queried independently of target reachability; unavailable or no-match results are not proof of safety.",
        }
        decision_allowed=all(module_status[key]["status"]=="completed" for key in ("destination_validation","domain_analysis","redirect_analysis","webpage_analysis","browser_analysis"))
        risk=score_investigation(url,redirects,webpage,module_status=module_status,decision_allowed=decision_allowed,browser_analysis=browser,
            domain_analysis=domain,brand_analysis=brands,domain_intelligence=domain.get("intelligence",{}))
        module_status["risk_analysis"]={"status":"completed" if decision_allowed else "inconclusive","summary":"Risk outcome derived from completed core observations." if decision_allowed else "Observed URL/page points are retained, but incomplete core inspection prevents a final low/suspicious/high outcome."}
        _timeline_event(events,"correlated","Structured evidence, risk assessment, graph, and timeline assembled.","correlation")
        _redact_collected_urls(url,redirects,webpage,browser)
        evidence=build_evidence(url,domain,redirects,webpage,risk,inv_id,module_status["webpage_analysis"]["status"],browser=browser,brands=brands,intelligence=domain.get("intelligence",{}))
        if ml_assessment.get("status")=="completed":
            submitted=next((item for item in evidence if item.get("evidence_type")=="submitted_url"),None)
            evidence.append(create_evidence("model_assessment",ml_assessment.get("explanation","URL model produced an advisory."),"ml_assessor",
                "medium" if ml_assessment.get("prediction")=="PHISHING_LIKE_URL" else "info",
                {"prediction":ml_assessment.get("prediction"),"model_score":ml_assessment.get("model_score"),
                 "model_score_scale":ml_assessment.get("model_score_scale"),"model_version":ml_assessment.get("model_version"),
                 "threshold":ml_assessment.get("threshold"),"advisory_only":True,"does_not_change_risk_score":True,
                 "urls_assessed":ml_assessment.get("urls_assessed"),"chain_assessments":ml_assessment.get("chain_assessments",[]),
                 "strongest_match":ml_assessment.get("strongest_match"),
                 "dataset_sha256":ml_assessment.get("dataset_sha256"),"artifact_sha256":ml_assessment.get("artifact_sha256"),
                 "related_evidence_ids":[submitted["id"]] if submitted else []},"observed",inv_id))
        if blocked_error: evidence.append({"id":"EV-"+uuid4().hex[:12].upper(),"investigation_id":inv_id,"evidence_type":"safety_block","finding":"Network access denied: "+blocked_error,"source_module":"safe_network","observed_at":utc_now(),"severity":"high","details":{"reason":blocked_error},"collection_status":"blocked"})
        graph=build_graph(url,domain,redirects,webpage,evidence)
        integrity_log=build_integrity_log(evidence)
        module_status["evidence_integrity"]={"status":"completed","summary":f"SHA-256 linked log created for {integrity_log['entry_count']} evidence records; this detects local changes when checked against the retained log."}
        _timeline_event(events,"reporting_ready","Collected observations prepared for PDF reporting.","reporting")
        module_status["evidence_analysis"]={"status":"completed","summary":f"{len(evidence)} structured evidence record(s) assembled from observed findings and collection gaps."}
        completed=utc_now()
        status="partial" if limitations or validation_error or blocked_error else "completed"
        investigation_state=("skipped_for_safety" if blocked_error else "inconclusive" if validation_error else "partially_completed" if status=="partial" or not decision_allowed else "completed")
        score=risk["score"]
        summary=(f"{risk['category']}: {score}/100 observed heuristic points. " if score is not None else f"{risk['category']}: no score was calculated. ") + (f"Collected {len(evidence)} evidence record(s)." if evidence else "No evidence was collected.")
        failure_kind="ssrf_block" if blocked_error else "dns_unavailable" if validation_error else None
        result={"id":inv_id,"original_url":url["original_url"],"final_url":redirects.get("final_url"),"status":status,"investigation_state":investigation_state,"analysis_status":status,"failure_kind":failure_kind,"failure_reason":blocked_error or validation_error,"created_at":started,"completed_at":completed,"summary":summary,"url_analysis":url,"domain_analysis":domain,"redirect_analysis":{k:v for k,v in redirects.items() if k!="body"},"webpage_analysis":webpage,"browser_analysis":browser,"brand_analysis":brands,"domain_intelligence":domain.get("intelligence",{}),"ml_assessment":ml_assessment,"module_status":module_status,"risk":risk,"evidence":evidence,"evidence_integrity":integrity_log,"evidence_integrity_verification":{"verified":True,"checked":integrity_log["entry_count"],"head_sha256":integrity_log["head_sha256"],"error":None},"graph":graph,"timeline":events,"limitations":limitations,"reports":[]}
        for module,state in module_status.items():
            if module in {"evidence_analysis","evidence_integrity","report_generation"} or not isinstance(state,dict): continue
            state_name=str(state.get("status","unavailable"))
            evidence.append(create_evidence("collector_status",f"{module} collection status: {state_name}. {state.get('summary','')}",module,
                "info" if state_name=="completed" else "unknown",{"module":module,"status":state_name,"summary":state.get("summary","")},
                status=state_name,investigation_id=inv_id))
        artifacts=[]
        screenshot=screenshot_artifact(browser,inv_id)
        if screenshot: artifacts.append(screenshot)
        elif browser.get("screenshot_path"):
            limitations.append("A rendered screenshot was not catalogued because its file was missing or its stored SHA-256 did not match.")
        module_status["report_generation"]={"status":"pending","summary":"Forensic PDF assembly is pending."}
        result["artifacts"]=artifacts
        result["timeline"]=events
        result=finalize_forensic_report(result,app.config["REPORT_DIR"],pdf_generator=generate_pdf)
        if module_status["report_generation"]["status"]!="completed":
            result["status"]="partial"; result["analysis_status"]="partial"
            if result.get("investigation_state")!="skipped_for_safety": result["investigation_state"]="partially_completed"
        try: db.save_investigation(result,app.config["DATABASE_PATH"])
        except Exception as exc:
            app.logger.exception("Unable to persist investigation")
            flash("The analysis ran, but persistence failed: "+str(exc),"error")
            for item in result.get("reports",[]):
                report_path=Path(item.get("path",""))
                report_path.unlink(missing_ok=True); report_path.with_suffix(report_path.suffix+".sha256").unlink(missing_ok=True)
            request.environ.pop("phishtrace_context",None)
            return redirect(url_for("dashboard"))
        request.environ.pop("phishtrace_context",None)
        return redirect(url_for("investigation",investigation_id=inv_id))

    @app.get("/investigation/<investigation_id>")
    def investigation(investigation_id):
        item=db.get_investigation(investigation_id,app.config["DATABASE_PATH"])
        if not item: abort(404)
        family_points={}; severity_counts={}; fired_count=0
        for indicator in item.get("risk",{}).get("indicators",[]):
            family=str(indicator.get("signal_family") or "Unclassified")
            family_points[family]=family_points.get(family,0)+int(indicator.get("score_contribution") or 0)
            if indicator.get("detected") is True:
                severity=str(indicator.get("severity") or "unknown"); severity_counts[severity]=severity_counts.get(severity,0)+1; fired_count+=1
        core_modules=("url_analysis","destination_validation","domain_analysis","redirect_analysis","webpage_analysis","browser_analysis")
        core_complete=sum(1 for key in core_modules if item.get("module_status",{}).get(key,{}).get("status")=="completed")
        core_coverage=round(core_complete*100/len(core_modules)) if core_modules else 0
        return render_template("investigation.html",item=item,risk_families=family_points,risk_severity_counts=severity_counts,fired_count=fired_count,core_coverage=core_coverage,core_complete=core_complete,core_total=len(core_modules))

    @app.get("/history")
    def history():
        query=request.args.get("q","")[:120]
        status=request.args.get("status","")
        category=request.args.get("risk","")
        sort_by=request.args.get("sort","created_at")
        if sort_by not in {"created_at","risk_score","risk_category","status"}: sort_by="created_at"
        direction="asc" if request.args.get("direction","").lower()=="asc" else "desc"
        allowed_categories={"LOW RISK","SUSPICIOUS","HIGH RISK","INCONCLUSIVE"}
        if category not in allowed_categories: category=""
        investigations=db.list_investigations(app.config["DATABASE_PATH"],limit=500,query=query,status=status,category=category,sort_by=sort_by,direction=direction)
        return render_template("history.html",investigations=investigations,query=query,status=status,category=category,sort_by=sort_by,direction=direction)

    @app.get("/api/investigation/<investigation_id>")
    def investigation_json(investigation_id):
        item=db.get_investigation(investigation_id,app.config["DATABASE_PATH"])
        if not item: abort(404)
        return jsonify(item)

    @app.get("/export/investigation/<investigation_id>.json")
    def export_investigation_json(investigation_id):
        item=db.get_investigation(investigation_id,app.config["DATABASE_PATH"])
        if not item: abort(404)
        response=jsonify(item); response.headers["Content-Disposition"]=f'attachment; filename="PhishTrace-{investigation_id}.json"'
        response.headers["Cache-Control"]="no-store"; return response

    @app.get("/export/investigation/<investigation_id>/evidence.csv")
    def export_evidence_csv(investigation_id):
        item=db.get_investigation(investigation_id,app.config["DATABASE_PATH"])
        if not item: abort(404)
        def safe_cell(value):
            text=str(value if value is not None else "")
            return "'"+text if text.lstrip().startswith(("=","+","-","@")) else text
        stream=io.StringIO(newline=""); writer=csv.writer(stream)
        writer.writerow(["evidence_id","investigation_id","evidence_type","collector","observation","severity","collection_timestamp","collection_status","source_information_json","related_evidence_ids_json","details_json"])
        for evidence in item.get("evidence",[]):
            writer.writerow([safe_cell(evidence.get("id")),safe_cell(evidence.get("investigation_id",investigation_id)),safe_cell(evidence.get("evidence_type")),
                safe_cell(evidence.get("collector",evidence.get("source_module"))),safe_cell(evidence.get("finding")),safe_cell(evidence.get("severity")),
                safe_cell(evidence.get("observed_at")),safe_cell(evidence.get("collection_status")),json.dumps(evidence.get("source_info",{}),ensure_ascii=False),
                json.dumps(evidence.get("related_evidence_ids",[]),ensure_ascii=False),json.dumps(evidence.get("details",{}),ensure_ascii=False)])
        return Response(stream.getvalue(),mimetype="text/csv; charset=utf-8",headers={"Content-Disposition":f'attachment; filename="PhishTrace-{investigation_id}-evidence.csv"',"Cache-Control":"no-store"})

    @app.get("/export/investigation/<investigation_id>/metadata.json")
    def export_investigation_metadata(investigation_id):
        item=db.get_investigation(investigation_id,app.config["DATABASE_PATH"])
        if not item: abort(404)
        payload={key:item.get(key) for key in ("id","created_at","completed_at","status","investigation_state","original_url","final_url","summary","module_status","limitations","risk","artifacts","reports","evidence_integrity_verification","investigation_integrity_verification")}
        response=jsonify(payload); response.headers["Content-Disposition"]=f'attachment; filename="PhishTrace-{investigation_id}-metadata.json"'
        response.headers["Cache-Control"]="no-store"; return response

    @app.get("/report/<investigation_id>")
    def download_report(investigation_id):
        item=db.get_investigation(investigation_id,app.config["DATABASE_PATH"])
        if not item: abort(404)
        report_dir=Path(app.config["REPORT_DIR"]).resolve()
        reports=item.get("reports",[])
        report=reports[-1] if reports else None
        try:
            path=Path(report["path"]).resolve() if report and report.get("path") else None
            if not path or path.parent!=report_dir or path.name!=f"{investigation_id}.pdf" or not path.is_file():
                report=None
            elif _sha256_file(path)!=report.get("sha256"):
                # Do not deliver tampered bytes; regenerate from the stored investigation result.
                report=None
            if report is None:
                expected=report_dir/f"{investigation_id}.pdf"
                if expected.is_symlink(): expected.unlink()
                sidecar=expected.with_suffix(".pdf.sha256")
                if sidecar.is_symlink(): sidecar.unlink()
                report=generate_pdf(item,report_dir)
                item["reports"]=[report]
                item["artifacts"]=[artifact for artifact in item.get("artifacts",[]) if artifact.get("artifact_type")!="report_pdf"]
                item["artifacts"].append(report_artifact(report,investigation_id))
                db.save_investigation(item,app.config["DATABASE_PATH"])
                path=Path(report["path"]).resolve()
            if not path or path.parent!=report_dir or path.name!=f"{investigation_id}.pdf" or not path.is_file():
                raise OSError("Generated report path is outside the configured report directory.")
            if _sha256_file(path)!=report.get("sha256"):
                raise OSError("Generated report failed its SHA-256 verification.")
        except Exception:
            app.logger.exception("Unable to prepare verified PDF for %s",investigation_id)
            flash("The PDF report is currently unavailable or failed integrity verification. See the local server log for details.","error")
            return redirect(url_for("investigation",investigation_id=investigation_id))
        return send_file(path,as_attachment=True,download_name=f"PhishTrace-{investigation_id}.pdf",mimetype="application/pdf")

    return app

app=create_app()
if __name__=="__main__":
    app.run(host="127.0.0.1",port=5000,debug=False,threaded=True)
