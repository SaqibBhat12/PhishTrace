from pathlib import Path
from urllib.parse import urlsplit

import pytest

playwright = pytest.importorskip("playwright")

from modules.browser_inspector import inspect_rendered
from modules.safe_network import SafeFetchResult, SafeResponse

FIXTURES=Path(__file__).parent/"fixtures"/"browser"

def _fixture_fetcher(url, max_redirects=0, max_bytes=1_000_000):
    path=urlsplit(url).path or "/"
    if path=="/start":
        return SafeFetchResult(url,url,SafeResponse(url,302,{"location":"/hop"},b""),[],None)
    if path=="/hop":
        return SafeFetchResult(url,url,SafeResponse(url,302,{"location":"/login.html"},b""),[],None)
    files={"/login.html":("text/html",(FIXTURES/"login.html").read_bytes()),
           "/benign.html":("text/html",(FIXTURES/"benign.html").read_bytes()),
           "/dynamic.js":("application/javascript",(FIXTURES/"dynamic.js").read_bytes()),
           "/site.css":("text/css",(FIXTURES/"site.css").read_bytes()),
           "/frame.html":("text/html",(FIXTURES/"frame.html").read_bytes()),
           "/logo.png":("image/png",b"not fetched by browser policy")}
    if path not in files:
        return SafeFetchResult(url,url,SafeResponse(url,404,{"content-type":"text/plain"},b"not found"),[],None)
    content_type,body=files[path]
    return SafeFetchResult(url,url,SafeResponse(url,200,{"content-type":content_type},body[:max_bytes]),[],None)

def test_rendered_dom_and_screenshot_from_local_fixture(tmp_path):
    result=inspect_rendered("https://fixture.example.com/login.html","PT-LOCAL-FIXTURE",tmp_path,fetcher=_fixture_fetcher)
    assert result["status"]=="completed", (result["errors"],result.get("page_url"),result.get("requests"))
    assert result["title"].startswith("PayPal account sign in")
    assert "JavaScript-generated fixture content" in result["text"]
    assert result["password_field_count"]==1 and result["email_field_count"]==1
    assert result["credential_field_count"]>=3
    assert result["external_form_count"]==1 and result["external_link_count"]==1
    assert result["forms"][0]["method"]=="POST"
    assert result["forms"][0]["external_action"] is True
    assert result["relationships"][0]["relation"]=="form_submits_to"
    assert any(item["outcome"]=="content_not_fetched_by_policy" for item in result["requests"])
    assert result["screenshot_path"] and Path(result["screenshot_path"]).exists()
    assert result["screenshot_sha256"]
    assert all(item["method"]=="GET" for item in result["requests"])

def test_rendered_browser_uses_only_supplied_safe_fetcher_and_limits_requests(tmp_path, monkeypatch):
    calls=[]
    def tracked(url,**kwargs):
        calls.append(url)
        return _fixture_fetcher(url,**kwargs)
    monkeypatch.setattr("config.BROWSER_MAX_REQUESTS",5)
    result=inspect_rendered("https://fixture.example.com/login.html","PT-LOCAL-LIMIT",tmp_path,fetcher=tracked)
    assert calls and all(urlsplit(url).scheme=="https" for url in calls)
    assert result["request_count"]<=6
    assert all("fixture.example.com" in url for url in calls)

def test_rendered_browser_follows_controlled_redirect_chain_safely(tmp_path):
    result=inspect_rendered("https://fixture.example.com/start","PT-LOCAL-REDIRECT",tmp_path,fetcher=_fixture_fetcher)
    assert result["status"]=="completed", (result["errors"],[(item.get("url"),item.get("status_code"),item.get("outcome"),item.get("allowed_navigation"),item.get("is_main_navigation"),item.get("redirect_location")) for item in result.get("requests",[])])
    assert result["page_url"].endswith("/login.html")
    assert {urlsplit(item["url"]).path for item in result["requests"] if item["status_code"] in {301,302}} >= {"/start","/hop"}

def test_benign_login_fixture_has_same_registered_domain_form(tmp_path):
    result=inspect_rendered("https://fixture.example.com/benign.html","PT-LOCAL-BENIGN",tmp_path,fetcher=_fixture_fetcher)
    assert result["status"]=="completed"
    assert result["password_field_count"]==1 and result["email_field_count"]==1
    assert result["external_form_count"]==0
    assert result["forms"][0]["external_action"] is False
    assert result["screenshot_path"] and Path(result["screenshot_path"]).exists()


def test_browser_navigation_timeout_is_reported_as_partial(tmp_path, monkeypatch):
    import time
    from modules.safe_network import SafeFetchResult, SafeResponse

    monkeypatch.setattr("config.BROWSER_NAV_TIMEOUT_MS",1000)
    monkeypatch.setattr("config.BROWSER_TOTAL_TIMEOUT_MS",6000)
    body=(b'<html><head><title>Bounded timeout fixture</title><script>'
          b'const until=Date.now()+1800; while(Date.now()<until){};'
          b'</script></head><body><p>Local timeout test</p></body></html>')
    def controlled_fetcher(url,**kwargs):
        return SafeFetchResult(url,url,SafeResponse(url,200,{"content-type":"text/html"},body),[],None)

    started=time.monotonic()
    result=inspect_rendered("https://fixture.example.com/slow","PT-LOCAL-TIMEOUT",tmp_path,fetcher=controlled_fetcher)
    elapsed=time.monotonic()-started
    assert result["status"] in {"partial","unavailable"}
    assert any("Timeout" in error or "timeout" in error for error in result["errors"])
    assert elapsed<6
    assert result["collection_timings"]["total_seconds"]<6
