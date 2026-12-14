#!/usr/bin/env python3
"""Review-only local E2E and screenshot capture. Never contacts public hosts.

The only transport override permits controlled.test at one loopback port, and the
DNS analyzer is replaced by an explicit unavailable stub. App/source files are
not changed by this runner; its DB and PDF are created in a temporary directory.
Playwright + Chromium are audit-tooling dependencies, not app runtime dependencies.
"""
from __future__ import annotations
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from datetime import datetime,timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from time import perf_counter
import platform

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"phase6_artifacts"
SCREEN=OUT/"screenshots"
ARTIFACTS=OUT/"artifacts"
CONTROLLED_HOST="controlled.test"

# Use an audit-installed browser automation package if the project venv does not contain it.
try:
    from playwright.sync_api import sync_playwright
except ModuleNotFoundError:
    version=f"python{sys.version_info.major}.{sys.version_info.minor}"
    for root in (Path(sys.base_prefix),Path("/usr/local")):
        for package_dir in (root/"lib"/version/"dist-packages",root/"lib"/version/"site-packages"):
            if package_dir.exists(): sys.path.append(str(package_dir))
    from playwright.sync_api import sync_playwright

sys.path.insert(0,str(ROOT))
import app as app_module
from app import create_app
import modules.safe_network as safe_network
from database import db
try:
    import psutil
except ImportError:
    psutil=None

PDF_GENERATION_SECONDS=[]
_BASE_PDF_GENERATOR=app_module.generate_pdf

def _timed_pdf_generator(*args, **kwargs):
    started=perf_counter()
    try:
        return _BASE_PDF_GENERATOR(*args, **kwargs)
    finally:
        PDF_GENERATION_SECONDS.append(perf_counter()-started)

def _time_summary(values):
    return {"runs":len(values),"average_seconds":sum(values)/len(values) if values else None,
            "minimum_seconds":min(values) if values else None,"maximum_seconds":max(values) if values else None}

FIXTURE_HTML=b'''<!doctype html>
<html><head><title>Controlled Local Fixture</title>
<script src="https://static.example.test/app.js"></script></head>
<body><main><h1>PhishTrace review fixture</h1><p>Static local-only sample for verification.</p>
<form action="https://collector.example.test/submit" method="post">
<label>Email <input type="email" name="email"></label>
<label>Password <input type="password" name="password" autocomplete="current-password"></label>
<button>Submit (never activated)</button></form>
<a href="https://docs.example.test/help">Example external link</a>
<img src="https://images.example.test/mark.png" alt="fixture image">
<a href="http://[malformed">Malformed-reference regression sample</a>
</main></body></html>'''
REQUEST_PATHS=[]

class FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        REQUEST_PATHS.append(self.path)
        if self.path=="/start":
            self.send_response(302); self.send_header("Location","/fixture"); self.send_header("Content-Length","0"); self.end_headers(); return
        if self.path!="/fixture":
            self.send_error(404); return
        self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(FIXTURE_HTML))); self.send_header("Connection","close"); self.end_headers(); self.wfile.write(FIXTURE_HTML)
    def log_message(self,fmt,*args):
        pass


def main():
    run_started=perf_counter()
    PDF_GENERATION_SECONDS.clear()
    app_module.generate_pdf=_timed_pdf_generator
    REQUEST_PATHS.clear()
    SCREEN.mkdir(parents=True,exist_ok=True); ARTIFACTS.mkdir(parents=True,exist_ok=True)
    memory_stop=threading.Event(); peak_memory=[None]; memory_thread=None
    if psutil:
        process=psutil.Process()
        peak_memory[0]=process.memory_info().rss
        def current_process_tree_rss():
            total=process.memory_info().rss
            for child in process.children(recursive=True):
                try: total+=child.memory_info().rss
                except psutil.Error: pass
            return total
        peak_memory[0]=current_process_tree_rss()
        def sample_memory():
            while not memory_stop.wait(.05):
                try:
                    value=current_process_tree_rss()
                    peak_memory[0]=max(peak_memory[0] or 0,value)
                except psutil.Error:
                    return
        memory_thread=threading.Thread(target=sample_memory,daemon=True); memory_thread.start()
    fixture=ThreadingHTTPServer(("127.0.0.1",0),FixtureHandler); fixture.daemon_threads=True
    fixture_port=fixture.server_port
    fixture_thread=threading.Thread(target=fixture.serve_forever,daemon=True); fixture_thread.start()
    external_browser_requests=[]; browser_errors=[]
    local_allow_messages=[]
    def local_only_validator(value):
        parts=urlsplit(value)
        if parts.scheme=="http" and parts.hostname==CONTROLLED_HOST and parts.port==fixture_port:
            local_allow_messages.append(value)
            return CONTROLLED_HOST,fixture_port,"http",["127.0.0.1"]
        raise safe_network.UnsafeDestination("Review harness allows only its controlled loopback fixture.")
    def offline_domain_stub(hostname,port):
        reason="DNS/TLS collection intentionally replaced by an offline stub for this local E2E; no resolver query was made."
        records={rtype:[] for rtype in ("A","AAAA","CNAME","MX","NS","TXT")}
        states={rtype:{"status":"unavailable","observed_at":datetime.now(timezone.utc).isoformat(),"error":reason} for rtype in records}
        return {"hostname":hostname,"observed_at":datetime.now(timezone.utc).isoformat(),"records":records,"record_status":states,"resolved_ips":[],"tls":{"attempted":False,"verified":False,"error":"Not attempted in this HTTP local-fixture test."},"errors":[{"type":"controlled_e2e_dns_stub","observed_at":datetime.now(timezone.utc).isoformat(),"error":reason}]}

    # These overrides exist only in this short-lived Python process.
    safe_network.validate_public_url=local_only_validator
    app_module.validate_public_url=local_only_validator
    app_module.analyze_domain=offline_domain_stub
    scratch=tempfile.TemporaryDirectory(prefix="phishtrace-review-e2e-")
    scratch_path=Path(scratch.name)
    app=create_app({"TESTING":True,"DATABASE_PATH":str(scratch_path/"review.sqlite3"),"REPORT_DIR":str(scratch_path/"reports"),"SECRET_KEY":"review-fixture-only"})
    web=__import__("werkzeug.serving",fromlist=["make_server"]).make_server("127.0.0.1",0,app,threaded=True)
    app_thread=threading.Thread(target=web.serve_forever,daemon=True); app_thread.start()
    base=f"http://127.0.0.1:{web.server_port}"
    submitted_url=f"http://{CONTROLLED_HOST}:{fixture_port}/start"
    outputs={}
    try:
        driver_started=perf_counter()
        with sync_playwright() as playwright:
            playwright_driver_start_seconds=perf_counter()-driver_started
            chromium=os.environ.get("CHROMIUM_PATH") or shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("chrome")
            launch_options={"headless":True,"args":["--no-sandbox","--disable-dev-shm-usage"]}
            if chromium:
                launch_options["executable_path"]=chromium
            browser_started=perf_counter()
            browser=playwright.chromium.launch(**launch_options)
            chromium_launch_seconds=perf_counter()-browser_started
            page=browser.new_page(viewport={"width":1440,"height":1050},device_scale_factor=1,accept_downloads=True)
            page.set_default_timeout(10000)
            page.on("pageerror",lambda error:browser_errors.append(str(error)))
            def restrict_browser(route):
                if route.request.url.startswith(base): route.continue_()
                else:
                    external_browser_requests.append(route.request.url); route.abort()
            page.route("**/*",restrict_browser)
            response=page.goto(base+"/",wait_until="networkidle")
            assert response and response.status==200
            page.screenshot(path=str(SCREEN/"01-dashboard.png"),full_page=True)
            assert "Investigation workspace" in page.locator("h1").inner_text()
            assert page.locator(".sidebar .nav-link").count()==6
            intake=page.goto(base+"/new",wait_until="networkidle")
            assert intake and intake.status==200 and page.locator("#url-input").is_visible()
            assert page.locator("#url-input").get_attribute("maxlength")=="8192"
            page.screenshot(path=str(SCREEN/"02-url-intake.png"),full_page=True)
            page.locator("#url-input").fill(submitted_url)
            analysis_started=perf_counter()
            page.locator("#investigate-form button[type=submit]").click()
            page.wait_for_url("**/investigation/**")
            page.wait_for_selector("#evidence-graph svg .node-group")
            investigation_url=page.url
            investigation_id=investigation_url.rsplit("/",1)[-1]
            api_response=page.request.get(base+"/api/investigation/"+investigation_id)
            assert api_response.status==200
            result=api_response.json()
            analysis_wall_seconds=perf_counter()-analysis_started
            page.screenshot(path=str(SCREEN/"03-investigation-overview.png"),full_page=False)
            evidence_table=page.locator("#evidence-register .case-table-wrap")
            evidence_table.screenshot(path=str(SCREEN/"04-evidence-table.png"))
            page.locator("#evidence-graph").screenshot(path=str(SCREEN/"05-evidence-graph.png"))
            page.locator(".timeline").screenshot(path=str(SCREEN/"06-analysis-timeline.png"))
            graph_node=page.locator("#evidence-graph .node-group").first
            graph_node.click()
            graph_selection=page.locator("#graph-status").inner_text()
            assert "Selected" in graph_selection and page.locator("#graph-evidence-detail li").count()>0
            graph_type=page.locator("#graph-type-filter")
            graph_type_value=graph_type.locator("option").nth(1).get_attribute("value")
            graph_type.select_option(graph_type_value)
            graph_type_filter=page.locator("#evidence-graph .node-group.filtered-out").count()>0
            graph_type.select_option("")
            page.locator("#graph-priority-filter").check()
            graph_priority_filter=page.locator("#evidence-graph .edge-group.filtered-out").count()>0
            page.locator("#graph-priority-filter").uncheck()
            category_filter=page.locator("#timeline-category-filter")
            category_filter.select_option(category_filter.locator("option").nth(1).get_attribute("value"))
            timeline_category_filter=page.locator(".timeline li[data-category]:visible").count()<page.locator(".timeline li[data-category]").count()
            severity_filter=page.locator("#timeline-severity-filter")
            severity_filter.select_option(severity_filter.locator("option").nth(1).get_attribute("value"))
            timeline_severity_filter=page.locator(".timeline li[data-category]:visible").count()<=page.locator(".timeline li[data-category]").count()
            page.locator("#timeline-filter-reset").click()
            timeline_reset=page.locator(".timeline li[data-category]:visible").count()==page.locator(".timeline li[data-category]").count()
            page.locator(".timeline li[data-category] details summary").first.click()
            timeline_expand=page.locator(".timeline li[data-category] details[open]").count()>0
            assert graph_type_filter and graph_priority_filter and timeline_category_filter and timeline_severity_filter and timeline_reset and timeline_expand
            world=page.locator("#evidence-graph svg > g").first
            before=world.get_attribute("transform")
            page.locator('[data-zoom="in"]').click()
            zoom_in_transform=world.get_attribute("transform")
            zoom_in_changed=before!=zoom_in_transform
            page.locator('[data-zoom="out"]').click()
            zoom_out_transform=world.get_attribute("transform")
            zoom_out_changed=zoom_out_transform!=zoom_in_transform
            page.locator('[data-zoom="reset"]').click()
            zoom_reset=world.get_attribute("transform")=="translate(0,0) scale(1)"
            svg=page.locator("#evidence-graph svg"); svg_box=svg.bounding_box()
            page.mouse.move(svg_box["x"]+svg_box["width"]/2,svg_box["y"]+svg_box["height"]/2)
            page.mouse.wheel(0,-240); page.wait_for_timeout(100)
            wheel_zoom=world.get_attribute("transform")!="translate(0,0) scale(1)"
            page.locator('[data-zoom="reset"]').click()
            dragged_node=page.locator("#evidence-graph .node-group").first
            dragged_node.scroll_into_view_if_needed(); drag_before=dragged_node.get_attribute("transform"); box=dragged_node.bounding_box()
            page.mouse.move(box["x"]+box["width"]/2,box["y"]+box["height"]/2); page.mouse.down()
            page.mouse.move(box["x"]+box["width"]/2+35,box["y"]+box["height"]/2+20,steps=4); page.mouse.up()
            drag_changed=dragged_node.get_attribute("transform")!=drag_before
            node=page.locator("#evidence-graph .node-group").first; node.focus(); page.keyboard.press("ArrowRight")
            keyboard_status=page.locator("#graph-status").inner_text()
            assert zoom_in_changed and zoom_out_changed and zoom_reset and wheel_zoom and drag_changed and "Moved" in keyboard_status, (zoom_in_changed,zoom_out_changed,zoom_reset,wheel_zoom,drag_changed,keyboard_status)
            with page.expect_download(timeout=15000) as download_info:
                page.locator(".case-header-actions a.button.primary").click()
            download=download_info.value
            temp_pdf=scratch_path/download.suggested_filename; download.save_as(str(temp_pdf))
            assert temp_pdf.read_bytes().startswith(b"%PDF")
            # Retain the PDF even when optional Poppler tools are not installed.
            pdf_path=ARTIFACTS/"controlled-local-investigation.pdf"
            shutil.copy2(temp_pdf,pdf_path)
            prefix=scratch_path/"pdf-page"
            rendered=[]
            pdftoppm=shutil.which("pdftoppm")
            if pdftoppm:
                subprocess.run([pdftoppm,"-png","-r","110",str(pdf_path),str(prefix)],check=True,capture_output=True)
                rendered=sorted(scratch_path.glob("pdf-page-*.png"),key=lambda path:int(path.stem.rsplit("-",1)[-1]))
            pdf_screens=[]
            for number,image in enumerate(rendered,1):
                target=SCREEN/f"06-pdf-report-page-{number}.png"; shutil.copy2(image,target); pdf_screens.append(target.name)
            pdftotext=shutil.which("pdftotext")
            if pdftotext:
                pdf_text=subprocess.run([pdftotext,str(pdf_path),"-"],check=True,capture_output=True,text=True).stdout
                assert "PhishTrace Investigation Report" in pdf_text and "Controlled Local Fixture" in pdf_text
                pdf_text_check="passed"
            else:
                pdf_text_check="skipped; Poppler pdftotext is not installed"
            # API/detail/history/evidence/reports/about routes are all served by this isolated Flask app.
            assert page.locator("#evidence-graph-section .graph-relations").count()==1
            archive=page.goto(base+"/history?q="+investigation_id,wait_until="networkidle")
            history_ok=bool(archive and archive.status==200 and investigation_id in page.locator("body").inner_text() and "Investigation history" in page.locator("h1").inner_text())
            page.screenshot(path=str(SCREEN/"07-history.png"),full_page=True)
            page.locator("#history-sort").select_option("risk_score")
            page.locator(".filter-form button[type=submit]").click()
            history_sort=page.locator("#history-sort").input_value()=="risk_score"
            evidence_page=page.goto(base+"/evidence?q="+investigation_id,wait_until="networkidle")
            evidence_archive_ok=bool(evidence_page and evidence_page.status==200 and investigation_id in page.locator("body").inner_text())
            page.screenshot(path=str(SCREEN/"08-evidence-register.png"),full_page=True)
            evidence_type=page.locator("#evidence-type")
            evidence_filter=False
            if evidence_type.count() and evidence_type.locator("option").count()>1:
                evidence_type.select_option(evidence_type.locator("option").nth(1).get_attribute("value"))
                page.locator(".evidence-filter button[type=submit]").click()
                evidence_filter=page.locator("#evidence-type").input_value()!=""
            reports_page=page.goto(base+"/reports",wait_until="networkidle")
            reports_archive_ok=bool(reports_page and reports_page.status==200 and investigation_id in page.locator("body").inner_text())
            page.screenshot(path=str(SCREEN/"09-reports-archive.png"),full_page=True)
            json_export=page.request.get(base+f"/api/investigation/{investigation_id}")
            csv_export=page.request.get(base+f"/export/investigation/{investigation_id}/evidence.csv")
            json_export_ok=json_export.status==200 and "application/json" in json_export.headers.get("content-type","")
            csv_export_ok=csv_export.status==200 and "text/csv" in csv_export.headers.get("content-type","")
            about_page=page.goto(base+"/about",wait_until="networkidle")
            about_ok=bool(about_page and about_page.status==200 and "Assessment outcomes" in page.locator("body").inner_text())
            page.screenshot(path=str(SCREEN/"10-about-methodology.png"),full_page=True)
            assert history_ok and history_sort and evidence_archive_ok and evidence_filter and reports_archive_ok and json_export_ok and csv_export_ok and about_ok, (history_ok,history_sort,evidence_archive_ok,evidence_filter,reports_archive_ok,json_export_ok,csv_export_ok,about_ok)
            # Check the real responsive/mobile navigation and case graph at a phone viewport.
            mobile=browser.new_page(viewport={"width":390,"height":844},device_scale_factor=1)
            mobile.set_default_timeout(10000); mobile.on("pageerror",lambda error:browser_errors.append(str(error)))
            mobile.route("**/*",restrict_browser)
            mobile.goto(base+"/",wait_until="networkidle")
            assert mobile.locator(".sidebar").is_hidden()
            menu=mobile.locator(".mobile-menu summary"); menu.click()
            assert mobile.locator(".mobile-menu[open]").count()==1
            assert mobile.locator('.mobile-menu nav a[href="/evidence"]').is_visible()
            mobile.locator('.mobile-menu nav a[href="/new"]').click()
            mobile_input_ok=mobile.locator("#url-input").is_visible()
            mobile.goto(investigation_url,wait_until="networkidle")
            mobile_graph_ok=mobile.locator("#evidence-graph svg .node-group").count()>0
            mobile.screenshot(path=str(SCREEN/"11-mobile-investigation.png"),full_page=False)
            mobile_widths=mobile.evaluate("({viewport:innerWidth,document:document.documentElement.scrollWidth})")
            mobile_no_page_overflow=mobile_widths["document"]<=mobile_widths["viewport"]+1
            assert mobile_input_ok and mobile_graph_ok and mobile_no_page_overflow
            page.set_content('<div id="evidence-graph"></div><p id="graph-status"></p><script id="graph-data" type="application/json">{}</script>')
            page.add_script_tag(url=base+"/static/js/graph.js")
            malformed_graph_fallback="invalid structure" in page.locator("#graph-status").inner_text()
            assert malformed_graph_fallback
            browser.close()
        database_read_seconds=[]
        for _ in range(10):
            read_started=perf_counter()
            stored=db.get_investigation(investigation_id,scratch_path/"review.sqlite3")
            database_read_seconds.append(perf_counter()-read_started)
        assert stored and stored["status"]=="partial" and stored["risk"]["coverage"]=="partial"
        assert f"Collected {len(stored['evidence'])} evidence record(s)." in stored["summary"]
        assert str(len(stored["evidence"])) in stored["module_status"]["evidence_analysis"]["summary"]
        assert str(len(stored["evidence"])) in stored["module_status"]["evidence_analysis"]["summary"]
        assert stored["final_url"].endswith("/fixture")
        assert stored["redirect_analysis"]["redirect_count"]==1
        assert set(REQUEST_PATHS)=={"/start","/fixture"} and REQUEST_PATHS.count("/start")==2 and REQUEST_PATHS.count("/fixture")==2, REQUEST_PATHS
        assert len(stored["webpage_analysis"]["forms"])==1 and stored["webpage_analysis"]["password_field_count"]==1
        assert stored["webpage_analysis"]["external_form_count"]==1 and stored["webpage_analysis"]["external_script_count"]==1
        assert stored["webpage_analysis"]["parse_errors"]
        assert any(item["evidence_type"]=="extraction_error" for item in stored["evidence"])
        assert any(item["evidence_type"]=="form" for item in stored["evidence"])
        assert stored["graph"]["node_count"]>=5 and stored["graph"]["edge_count"]>=4
        assert len(stored["timeline"])>=6 and all(item.get("time") for item in stored["timeline"])
        timeline_times=[datetime.fromisoformat(item["time"]) for item in stored["timeline"]]
        timeline_chronological=timeline_times==sorted(timeline_times)
        redirect_timestamps=all(hop.get("observed_at") for hop in stored["redirect_analysis"]["redirects"])
        assert timeline_chronological and redirect_timestamps
        assert history_ok and history_sort and evidence_archive_ok and evidence_filter and reports_archive_ok and json_export_ok and csv_export_ok and about_ok and mobile_input_ok and mobile_graph_ok and mobile_no_page_overflow and not browser_errors and not external_browser_requests
        ml_assessment=stored.get("ml_assessment",{})
        ml_evidence=[item for item in stored.get("evidence",[]) if item.get("evidence_type")=="model_assessment"]
        assert ml_assessment.get("status")=="completed" and ml_assessment.get("prediction") in {"PHISHING_LIKE_URL","NO_PHISHING_LIKE_URL_PATTERN"}
        assert ml_evidence and stored["risk"]["category"]=="INCONCLUSIVE" and stored["risk"]["score"]==sum(rule["score_contribution"] for rule in stored["risk"]["rules"])
        pdf_pages=len(rendered)
        memory_stop.set()
        if memory_thread: memory_thread.join(timeout=2)
        if psutil:
            try:
                process=psutil.Process(); current=process.memory_info().rss
                for child in process.children(recursive=True):
                    try: current+=child.memory_info().rss
                    except psutil.Error: pass
                peak_memory[0]=max(peak_memory[0] or 0,current)
            except psutil.Error: pass
        performance={"scenario":"single controlled local fixture investigation (static and rendered requests); DNS/TLS replaced by offline stub",
            "platform":platform.platform(),"python":sys.version.split()[0],"logical_cpu_count":os.cpu_count(),
            "physical_memory_gib":round(psutil.virtual_memory().total/1024**3,2) if psutil else None,
            "playwright_driver_start_seconds":playwright_driver_start_seconds,"chromium_launch_seconds":chromium_launch_seconds,
            "browser_cold_start_seconds":playwright_driver_start_seconds+chromium_launch_seconds,
            "investigation_post_to_case_seconds":analysis_wall_seconds,"pdf_generation_calls_seconds":PDF_GENERATION_SECONDS[:],
            "pdf_generation_total_seconds":sum(PDF_GENERATION_SECONDS),"browser_inspector_timings":stored.get("browser_analysis",{}).get("collection_timings",{}),"database_case_read_10_runs":_time_summary(database_read_seconds),
            "peak_process_tree_rss_mib":round((peak_memory[0] or 0)/1024**2,2) if psutil else None,
            "end_to_end_wall_seconds":perf_counter()-run_started,"baseline_comparison":"No comparable original-implementation benchmark was supplied."}
        outputs={"environment":"isolated local Flask app + controlled 127.0.0.1 HTTP fixture","submitted_url":submitted_url,"fixture_request_paths":REQUEST_PATHS,"fixture_request_count":len(REQUEST_PATHS),"destination_validator":"test-process override allows only controlled.test at fixture port, pinned to 127.0.0.1; all other hosts denied","dns_tls":"DNS/TLS analyzer replaced by explicit unavailable stub; no outbound resolver queries","external_browser_requests":external_browser_requests,"browser_page_errors":browser_errors,"investigation_id":investigation_id,"status":stored["status"],"risk_score":stored["risk"]["score"],"risk_category":stored["risk"]["category"],"risk_coverage":stored["risk"]["coverage"],"risk_rules":[rule["rule"] for rule in stored["risk"]["rules"]],"ml_assessment":{"status":ml_assessment.get("status"),"prediction":ml_assessment.get("prediction"),"advisory_only":ml_assessment.get("advisory_only")},"model_assessment_evidence_count":len(ml_evidence),"redirect_count":stored["redirect_analysis"]["redirect_count"],"redirect_hop_outcomes":[hop["outcome"] for hop in stored["redirect_analysis"]["redirects"]],"redirect_hop_timestamps_present":redirect_timestamps,"page_title":stored["webpage_analysis"]["title"],"form_count":len(stored["webpage_analysis"]["forms"]),"password_field_count":stored["webpage_analysis"]["password_field_count"],"external_form_count":stored["webpage_analysis"]["external_form_count"],"external_script_count":stored["webpage_analysis"]["external_script_count"],"parse_error_count":len(stored["webpage_analysis"]["parse_errors"]),"evidence_count":len(stored["evidence"]),"evidence_types":sorted({item["evidence_type"] for item in stored["evidence"]}),"graph_node_count":stored["graph"]["node_count"],"graph_edge_count":stored["graph"]["edge_count"],"timeline_event_count":len(stored["timeline"]),"timeline_chronological":timeline_chronological,"graph_zoom_in":zoom_in_changed,"graph_zoom_out":zoom_out_changed,"graph_reset":zoom_reset,"graph_wheel_zoom":wheel_zoom,"graph_pointer_drag":drag_changed,"graph_keyboard_move":"passed" if "Moved" in keyboard_status else "failed","graph_node_selection":"passed" if "Selected" in graph_selection else "failed","graph_type_filter":"passed" if graph_type_filter else "failed","graph_priority_filter":"passed" if graph_priority_filter else "failed","timeline_category_filter":"passed" if timeline_category_filter else "failed","timeline_severity_filter":"passed" if timeline_severity_filter else "failed","timeline_filter_reset":"passed" if timeline_reset else "failed","timeline_expand":"passed" if timeline_expand else "failed","malformed_graph_fallback":"passed" if malformed_graph_fallback else "failed","history_route":"passed" if history_ok else "failed","history_sort":"passed" if history_sort else "failed","evidence_archive_route":"passed" if evidence_archive_ok else "failed","evidence_filter":"passed" if evidence_filter else "failed","reports_archive_route":"passed" if reports_archive_ok else "failed","json_export":"passed" if json_export_ok else "failed","csv_export":"passed" if csv_export_ok else "failed","about_route":"passed" if about_ok else "failed","mobile_intake":"passed" if mobile_input_ok else "failed","mobile_case_graph":"passed" if mobile_graph_ok else "failed","mobile_document_no_horizontal_overflow":mobile_widths,"pdf_file":str(pdf_path),"pdf_sha256":stored["reports"][-1]["sha256"],"pdf_page_count":pdf_pages,"pdf_text_check":pdf_text_check,"performance":performance,"screenshots":["01-dashboard.png","02-url-intake.png","03-investigation-overview.png","04-evidence-table.png","05-evidence-graph.png","06-analysis-timeline.png","07-history.png","08-evidence-register.png","09-reports-archive.png","10-about-methodology.png","11-mobile-investigation.png",*pdf_screens]}
        (OUT/"controlled-e2e-results.json").write_text(json.dumps(outputs,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
        print(json.dumps(outputs,indent=2,ensure_ascii=False))
        return outputs
    finally:
        web.shutdown(); fixture.shutdown(); web.server_close(); fixture.server_close()
        app_thread.join(timeout=3); fixture_thread.join(timeout=3)
        memory_stop.set()
        if memory_thread: memory_thread.join(timeout=2)
        scratch.cleanup()

if __name__=="__main__": main()
