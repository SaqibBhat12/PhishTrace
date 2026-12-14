from __future__ import annotations
from urllib.parse import urlsplit
from modules.safe_network import safe_fetch
from modules.registered_domain import registered_domain

def analyze_redirects(url: str, max_redirects: int = 5) -> dict:
    fetched = safe_fetch(url, max_redirects=max_redirects)
    original_host = urlsplit(url).hostname or ""
    final_host = urlsplit(fetched.final_url).hostname or ""
    original_domain = registered_domain(original_host)
    final_domain = registered_domain(final_host)
    for hop in fetched.redirects:
        source_host = urlsplit(hop.get("source_url", "")).hostname or ""
        destination_host = urlsplit(hop.get("destination_url", "")).hostname or ""
        source_domain = registered_domain(source_host)
        destination_domain = registered_domain(destination_host)
        hop["source_registered_domain"] = source_domain
        hop["destination_registered_domain"] = destination_domain
        hop["registered_domain_change"] = (source_domain != destination_domain) if source_domain and destination_domain else None
        hop["registered_domain_status"] = "completed" if source_domain and destination_domain else "unavailable"
    return {
        "original_url": url,
        "final_url": fetched.final_url,
        "redirects": fetched.redirects,
        "redirect_count": len([r for r in fetched.redirects if r.get("outcome") == "followed"]),
        "loop_detected": fetched.loop_detected,
        "original_registered_domain": original_domain,
        "final_registered_domain": final_domain,
        "registered_domain_status": "completed" if original_domain and final_domain else "unavailable",
        "registered_domain_change": (original_domain != final_domain) if original_domain and final_domain else None,
        "error": fetched.error,
        "status_code": fetched.response.status_code if fetched.response else None,
        "headers": fetched.response.headers if fetched.response else {},
        "body": fetched.response.body if fetched.response else b"",
        "truncated": fetched.response.truncated if fetched.response else False,
    }
