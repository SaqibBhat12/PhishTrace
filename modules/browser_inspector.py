"""Rendered-page collection with every HTTP request fulfilled by safe_network.

Chromium has no direct network path in this collector: Playwright routes all HTTP(S)
requests, and the handler fetches them through the existing public-IP validator and
IP-pinned HTTP client. Non-HTTP protocols, non-GET methods, downloads, form submits,
WebSockets and WebRTC are blocked.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from threading import BoundedSemaphore
from time import monotonic
from urllib.parse import urljoin, urlsplit
import re

import config
from modules.evidence_manager import create_evidence
from modules.registered_domain import registered_domain
from modules.safe_network import safe_fetch
from modules.url_analyzer import redact_url

_BROWSER_GATE = BoundedSemaphore(config.BROWSER_MAX_CONCURRENT)
_REDIRECT_CODES = {301, 302, 303, 307, 308}
_DROP_HEADERS = {"connection", "content-encoding", "content-length", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"}
_CREDENTIAL_RE = re.compile(r"(?:user|login|email|mail|pass|pwd|credential|account|auth|token)", re.I)

def _now():
    return datetime.now(timezone.utc).isoformat()

def _base(status: str, reason: str | None = None) -> dict:
    return {"collector": "playwright_chromium", "observed_at": _now(), "status": status,
            "inspection_mode": "rendered DOM; JavaScript executed in isolated routed context",
            "page_url": None, "title": "", "meta_description": "", "text": "", "forms": [],
            "password_field_count": 0, "email_field_count": 0, "credential_field_count": 0,
            "input_fields": [],
            "external_form_count": 0, "external_link_count": 0, "scripts": [], "stylesheets": [], "images": [], "iframes": [], "links": [],
            "external_domains": [], "relationships": [], "suspicious_terms": [], "requests": [],
            "page_behavior": {"user_interactions":0,"form_submissions_attempted":0,"script_navigations_blocked":0,"downloads_blocked":0,"websockets_blocked":0,"non_get_requests_blocked":0},
            "request_count": 0, "bytes_collected": 0, "blocked_requests": 0, "errors": [],
            "screenshot_path": None, "screenshot_sha256": None, "limitations": [reason] if reason else [], "evidence": []}

def _evidence(result: dict, kind: str, finding: str, severity: str, details: dict, status="observed"):
    item = create_evidence(kind, finding, "browser_inspector", severity, details, status=status)
    item["collector"] = result["collector"]
    result["evidence"].append(item)
    return item

def _external(url: str, page_domain: str | None) -> bool:
    try:
        host = urlsplit(url).hostname or ""
        domain = registered_domain(host)
        return bool(domain and page_domain and domain != page_domain)
    except ValueError:
        return False

def _sanitize_request(url: str) -> str:
    return redact_url(url)

def _extract_page(page) -> dict:
    # Bounded extraction is performed in the renderer, but only bounded values cross back.
    return page.evaluate("""() => {
      const cut = (s, n=500) => String(s || '').slice(0,n);
      const forms = Array.from(document.forms).slice(0,100).map(f => ({
        action: cut(f.action || location.href, 2048), method: cut((f.method || 'get').toUpperCase(), 12),
        inputs: Array.from(f.querySelectorAll('input,textarea,select,button')).slice(0,100).map(i => ({
          type: cut(i.type || i.tagName.toLowerCase(), 30), name: cut(i.name,100), autocomplete: cut(i.autocomplete,100),
          credential_related: /user|login|email|mail|pass|pwd|credential|account|auth|token/i.test((i.name||'')+' '+(i.autocomplete||'')+' '+(i.id||''))
        }))
      }));
      const urls = (selector, attr, limit=150) => Array.from(document.querySelectorAll(selector)).slice(0,limit)
        .map(e => ({url: cut(e[attr] || '',2048), type: cut(e.tagName.toLowerCase(),30)})).filter(x => x.url);
      return {
        page_url: location.href, title: cut(document.title,500),
        meta_description: cut(document.querySelector('meta[name="description" i]')?.content || '',1000),
        text: cut(document.body?.innerText || document.documentElement?.innerText || '',20000),
        forms, scripts: urls('script[src]','src'), stylesheets: urls('link[rel~="stylesheet"][href]','href'),
        images: urls('img[src]','src'), iframes: urls('iframe[src]','src'),
        links: Array.from(document.querySelectorAll('a[href]')).slice(0,500).map(a => ({url:cut(a.href,2048),text:cut(a.innerText,200)})),
        input_fields: Array.from(document.querySelectorAll('input,textarea,select')).slice(0,200).map(i => ({
          type:cut(i.type || i.tagName.toLowerCase(),30),name:cut(i.name,100),autocomplete:cut(i.autocomplete,100),
          credential_related:/user|login|email|mail|pass|pwd|credential|account|auth|token/i.test((i.name||'')+' '+(i.autocomplete||'')+' '+(i.id||''))
        })),
        input_count: document.querySelectorAll('input').length,
        document_ready_state: document.readyState,
        collection_truncated: document.forms.length > 100 || ['script[src]','link[rel~="stylesheet"][href]','img[src]','iframe[src]'].some(s => document.querySelectorAll(s).length > 150)
      };
    }""")

def inspect_rendered(url: str, investigation_id: str = "", screenshot_dir: str | Path | None = None,
                     fetcher=None) -> dict:
    """Render a target using a fresh context. `fetcher` exists for controlled local-fixture tests."""
    started=monotonic()
    result = _base("unavailable")
    result["collection_timings"]={}
    if not config.BROWSER_ENABLED:
        result["limitations"] = ["Rendered inspection is disabled by PHISHTRACE_PLAYWRIGHT_ENABLED."]
        result["collection_timings"]["total_seconds"]=round(monotonic()-started,4)
        return result
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        result["limitations"] = ["Playwright is not installed; rendered-page inspection was unavailable."]
        result["collection_timings"]["total_seconds"]=round(monotonic()-started,4)
        return result
    if not _BROWSER_GATE.acquire(timeout=0.1):
        result["status"] = "skipped"
        result["limitations"] = ["Browser inspection concurrency limit is busy."]
        result["collection_timings"]["total_seconds"]=round(monotonic()-started,4)
        return result

    fetcher = fetcher or safe_fetch
    deadline=monotonic()+config.BROWSER_TOTAL_TIMEOUT_MS/1000.0
    state = {"requests": 0, "bytes": 0, "blocked": 0, "partial": False, "stop": False, "errors": [], "seen": [], "allowed_main": {url}, "pending_main_url": None, "main_redirects": [], "visited_main": set(),
             "behavior":{"user_interactions":0,"form_submissions_attempted":0,"script_navigations_blocked":0,"downloads_blocked":0,"websockets_blocked":0,"non_get_requests_blocked":0}}
    browser = context = page = None
    try:
        driver_started=monotonic()
        with sync_playwright() as playwright:
            result["collection_timings"]["driver_start_seconds"]=round(monotonic()-driver_started,4)
            launch_started=monotonic()
            browser = playwright.chromium.launch(headless=True, args=[
                "--disable-background-networking", "--disable-extensions", "--disable-sync",
                "--disable-translate", "--metrics-recording-only", "--no-first-run",
                "--host-resolver-rules=MAP * ~NOTFOUND",
                "--renderer-process-limit=2", "--js-flags=--max-old-space-size=128",
                "--disable-features=MediaRouter,OptimizationHints,AutofillServerCommunication",
            ])
            result["collection_timings"]["chromium_launch_seconds"]=round(monotonic()-launch_started,4)
            context = browser.new_context(accept_downloads=False, service_workers="block", java_script_enabled=True,
                                         ignore_https_errors=False, viewport={"width":1280,"height":900},
                                         device_scale_factor=1)
            context.set_default_timeout(config.BROWSER_NAV_TIMEOUT_MS)
            context.set_default_navigation_timeout(config.BROWSER_NAV_TIMEOUT_MS)
            context.add_init_script("""(() => {
              const blocked = function(){ throw new DOMException('Disabled in forensic inspection','SecurityError'); };
              try { HTMLFormElement.prototype.submit = blocked; HTMLFormElement.prototype.requestSubmit = blocked; } catch(e) {}
              try { window.open = () => null; } catch(e) {}
              try { window.WebSocket = blocked; window.EventSource = blocked; window.RTCPeerConnection = blocked; window.webkitRTCPeerConnection = blocked; } catch(e) {}
              try { if (navigator.sendBeacon) navigator.sendBeacon = () => false; } catch(e) {}
            })();""")
            page = context.new_page()
            page.set_default_timeout(config.BROWSER_NAV_TIMEOUT_MS)

            def intercept(route):
                req = route.request
                target = req.url
                state["requests"] += 1
                record = {"url": _sanitize_request(target), "method": req.method, "resource_type": req.resource_type,
                          "status_code": None, "outcome": "pending", "observed_at": _now()}
                if len(state["seen"]) < 200: state["seen"].append(record)
                if state["requests"] > config.BROWSER_MAX_REQUESTS or state["stop"]:
                    state["partial"] = state["stop"] = True; state["blocked"] += 1
                    record["outcome"] = "resource_limit"
                    route.abort("blockedbyclient"); return
                if monotonic()>=deadline:
                    state["partial"] = state["stop"] = True; state["blocked"] += 1
                    record["outcome"]="total_time_limit"; route.abort("blockedbyclient"); return
                parts = urlsplit(target)
                if parts.scheme.lower() not in {"http", "https"}:
                    state["blocked"] += 1; record["outcome"] = "protocol_blocked"
                    route.abort("blockedbyclient"); return
                if req.method.upper() != "GET":
                    state["blocked"] += 1; state["behavior"]["non_get_requests_blocked"]+=1; record["outcome"] = "method_blocked"
                    route.abort("blockedbyclient"); return
                if req.resource_type in {"image","media","font"}:
                    record["outcome"] = "content_not_fetched_by_policy"
                    route.abort("blockedbyclient"); return
                try:
                    is_main_nav = req.is_navigation_request() and req.frame == page.main_frame
                except Exception:
                    is_main_nav = False
                record["is_main_navigation"] = bool(is_main_nav)
                if is_main_nav:
                    if target not in state["allowed_main"]:
                        record["allowed_navigation"] = False
                        state["behavior"]["script_navigations_blocked"]+=1
                        state["blocked"] += 1; state["partial"] = True; record["outcome"] = "script_navigation_blocked"
                        route.abort("blockedbyclient"); return
                    record["allowed_navigation"] = True
                    state["allowed_main"].discard(target)
                try:
                    fetched = fetcher(target, max_redirects=0 if is_main_nav else 5, max_bytes=config.BROWSER_MAX_RESPONSE_BYTES)
                    response = getattr(fetched, "response", None)
                    if response is None:
                        state["partial"] = True; record["outcome"] = "unavailable"
                        record["error"] = str(getattr(fetched, "error", "No safe response"))[:240]
                        route.abort("failed"); return
                    body = response.body or b""
                    if state["bytes"] + len(body) > config.BROWSER_MAX_TOTAL_BYTES:
                        state["partial"] = state["stop"] = True; state["blocked"] += 1
                        record["outcome"] = "total_byte_limit"; route.abort("blockedbyclient"); return
                    headers = {str(k).lower():str(v) for k,v in (response.headers or {}).items() if str(k).lower() not in _DROP_HEADERS}
                    if "attachment" in headers.get("content-disposition", "").lower():
                        state["blocked"] += 1; state["behavior"]["downloads_blocked"]+=1; record["outcome"] = "download_blocked"; route.abort("blockedbyclient"); return
                    status = int(response.status_code)
                    location = headers.get("location")
                    if status in _REDIRECT_CODES and not location:
                        state["partial"] = True
                        record["status_code"] = status; record["outcome"] = "missing_location"
                        route.fulfill(status=status, headers=headers, body=body); return
                    if status in _REDIRECT_CODES and location:
                        destination = urljoin(target, location)
                        if is_main_nav:
                            if urlsplit(destination).scheme.lower() not in {"http","https"}:
                                state["partial"] = True; state["errors"].append("Main-frame redirect used a blocked protocol.")
                                record["outcome"]="protocol_blocked"; route.abort("blockedbyclient"); return
                            state["pending_main_url"]=destination
                            state["main_redirects"].append({"source_url":_sanitize_request(target),"destination_url":_sanitize_request(destination),"status_code":status,"outcome":"followed","observed_at":_now()})
                            record["status_code"]=status; record["outcome"]="redirect_routed"; record["redirect_location"]=_sanitize_request(destination)
                            route.abort("blockedbyclient"); return
                        for hop in getattr(fetched,"redirects",[]) or []:
                            if len(state["seen"])<config.BROWSER_MAX_REQUESTS:
                                state["seen"].append({"url":_sanitize_request(hop.get("source_url",target)),"method":"GET","resource_type":req.resource_type,
                                    "status_code":hop.get("status_code"),"outcome":hop.get("outcome","observed"),"redirect_location":_sanitize_request(hop.get("destination_url") or ""),"observed_at":hop.get("observed_at",_now())})
                    state["bytes"] += len(body); record["status_code"] = status; record["outcome"] = "fulfilled"
                    if status in _REDIRECT_CODES:
                        record["redirect_location"] = _sanitize_request(urljoin(target, location)) if location else None
                    route.fulfill(status=status, headers=headers, body=body)
                except Exception as exc:
                    state["partial"] = True; record["outcome"] = "collector_error"
                    record["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
                    try: route.abort("failed")
                    except Exception: pass

            context.route("**/*", intercept)
            try:
                def block_websocket(socket_route):
                    state["behavior"]["websockets_blocked"]+=1
                    socket_route.close(1008,"WebSocket disabled for forensic inspection")
                page.route_web_socket("**/*", block_websocket)
            except AttributeError:
                # The pinned minimum Playwright version supports this API. Fail closed on older builds.
                state["partial"] = True
                state["errors"].append("Playwright build lacks WebSocket interception.")
            try:
                navigation_url=url
                for redirect_index in range(6):
                    remaining_ms=max(1,int((deadline-monotonic())*1000))
                    if remaining_ms<=1:
                        state["partial"]=True; state["errors"].append("Total browser inspection time limit reached."); break
                    state["pending_main_url"]=None
                    state["visited_main"].add(navigation_url)
                    try:
                        page.goto(navigation_url, wait_until="domcontentloaded", timeout=min(config.BROWSER_NAV_TIMEOUT_MS,remaining_ms))
                    except Exception as nav_exc:
                        if not state["pending_main_url"]:
                            state["partial"]=True; state["errors"].append(f"Navigation: {type(nav_exc).__name__}: {str(nav_exc)[:180]}")
                    next_url=state["pending_main_url"]
                    if not next_url: break
                    if next_url in state["visited_main"] or redirect_index>=5:
                        state["partial"]=True; state["errors"].append("Main-frame redirect loop or redirect limit was reached."); break
                    state["allowed_main"].add(next_url)
                    page.wait_for_timeout(min(100,max(1,int((deadline-monotonic())*1000))))
                    navigation_url=next_url
                if monotonic()<deadline: page.wait_for_timeout(min(300,max(1,int((deadline-monotonic())*1000))))
            except Exception as exc:
                state["partial"] = True
                state["errors"].append(f"Navigation: {type(exc).__name__}: {str(exc)[:180]}")
            result["requests"] = state["seen"]
            result["request_count"] = state["requests"]
            try:
                dom = _extract_page(page)
                result.update({key:dom.get(key,result.get(key)) for key in ("page_url","title","meta_description","text","forms","scripts","stylesheets","images","iframes","links","input_fields")})
                result["document_ready_state"] = dom.get("document_ready_state")
                if dom.get("collection_truncated"):
                    state["partial"] = True; result["limitations"].append("Rendered DOM extraction reached a configured element limit.")
                page_host = urlsplit(dom.get("page_url") or url).hostname or ""
                page_domain = registered_domain(page_host)
                all_resources = []
                for kind in ("scripts", "stylesheets", "images", "iframes"):
                    for item in result.get(kind, []):
                        item["external"] = _external(item.get("url", ""), page_domain)
                        item["resource_type"] = kind[:-1] if kind.endswith("s") else kind
                        all_resources.append(item)
                for item in result.get("links",[]):
                    item["external"]=_external(item.get("url",""),page_domain)
                    item["resource_type"]="link"
                    all_resources.append(item)
                forms = []
                for form in result.get("forms", []):
                    form["external_action"] = _external(form.get("action", ""), page_domain)
                    form["target_registered_domain"] = registered_domain(urlsplit(form.get("action", "")).hostname or "") if form.get("action") else None
                    forms.append(form)
                result["forms"] = forms
                result["password_field_count"] = sum(1 for field in result["input_fields"] if field.get("type","").lower()=="password")
                result["email_field_count"] = sum(1 for field in result["input_fields"] if field.get("type","").lower()=="email")
                result["credential_field_count"] = sum(1 for field in result["input_fields"] if field.get("credential_related"))
                result["external_form_count"] = sum(1 for form in forms if form.get("external_action"))
                result["external_link_count"] = sum(1 for item in result.get("links",[]) if item.get("external"))
                domains = set()
                for item in all_resources:
                    host = urlsplit(item.get("url", "")).hostname
                    if item.get("external") and host: domains.add(host.lower())
                result["external_domains"] = sorted(domains)
                result["relationships"] = [{"source_domain": page_domain, "target_domain": form.get("target_registered_domain"),
                    "relation": "form_submits_to", "external": form.get("external_action"), "form_method": form.get("method")}
                    for form in forms if form.get("action")]
                terms = ("login", "sign in", "verify your account", "password", "wallet", "payment", "banking", "security code")
                text_lower = (result.get("title","") + " " + result.get("meta_description","") + " " + result.get("text","")).lower()
                result["suspicious_terms"] = sorted(term for term in terms if term in text_lower)
                result["requests"] = state["seen"]
                result["redirects"] = state["main_redirects"]
                result["page_behavior"] = dict(state["behavior"])
                result["request_count"] = state["requests"]
                result["bytes_collected"] = state["bytes"]
                result["blocked_requests"] = state["blocked"]
                result["errors"].extend(state["errors"])
                if config.BROWSER_CAPTURE_SCREENSHOTS and result.get("title"):
                    target_dir = Path(screenshot_dir or config.SCREENSHOT_DIR)
                    target_dir.mkdir(parents=True, exist_ok=True)
                    safe_id = re.sub(r"[^A-Za-z0-9_-]", "_", investigation_id or "inspection")[:80]
                    screenshot_path = target_dir / f"{safe_id}-rendered.png"
                    remaining_ms=max(1,int((deadline-monotonic())*1000))
                    page.screenshot(path=str(screenshot_path), full_page=False, animations="disabled", timeout=min(3000,remaining_ms))
                    result["screenshot_path"] = str(screenshot_path)
                    result["screenshot_sha256"] = sha256(screenshot_path.read_bytes()).hexdigest()
                result["status"] = "partial" if state["partial"] or state["blocked"] else "completed"
                _evidence(result, "rendered_page", f"Chromium rendered {result.get('title') or 'a page'}; {result['request_count']} routed request(s), {result['bytes_collected']} response bytes.",
                          "info", {"page_url":result.get("page_url"),"title":result.get("title"),"meta_description":result.get("meta_description"),
                                   "inspection_mode":result["inspection_mode"],"request_count":result["request_count"],"bytes_collected":result["bytes_collected"],
                                   "screenshot_path":result.get("screenshot_path"),"screenshot_sha256":result.get("screenshot_sha256"),"limitations":result["limitations"]},
                          status=result["status"])
                for form in forms:
                    _evidence(result,"rendered_form",f"Rendered {form.get('method','GET')} form to {form.get('action') or 'unavailable'}; {len(form.get('inputs',[]))} control(s).",
                              "medium" if form.get("external_action") else "info", form)
                for item in all_resources[:150]:
                    if item.get("external"):
                        kind="rendered_link" if "text" in item else "rendered_resource"
                        _evidence(result,kind,f"Rendered {item.get('resource_type',item.get('type','resource'))} reference to {item.get('url')}.","low",item)
                for record in state["seen"]:
                    if record.get("status_code") in _REDIRECT_CODES or record.get("outcome") not in {"fulfilled"}:
                        _evidence(result,"browser_request",f"Browser request {record['outcome']} ({record.get('status_code') or 'no response'}): {record['url']}",
                                  "medium" if record.get("outcome") not in {"fulfilled"} else "info", record,
                                  status=record.get("outcome","observed"))
            except Exception as exc:
                result["status"] = "partial"
                result["errors"].append(f"DOM extraction: {type(exc).__name__}: {str(exc)[:200]}")
                result["limitations"].append("Rendered page could not be fully extracted.")
    except Exception as exc:
        result["status"] = "unavailable"
        result["errors"].append(f"Browser runtime: {type(exc).__name__}: {str(exc)[:200]}")
        result["limitations"].append("Chromium could not complete the isolated inspection.")
    finally:
        for item in (context, browser):
            if item:
                try: item.close()
                except Exception: pass
        _BROWSER_GATE.release()
    result["collection_timings"]["total_seconds"]=round(monotonic()-started,4)
    return result
