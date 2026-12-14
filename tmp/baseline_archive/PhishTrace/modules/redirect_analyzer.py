from __future__ import annotations
from modules.safe_network import safe_fetch

def analyze_redirects(url: str, max_redirects: int = 5) -> dict:
    fetched = safe_fetch(url, max_redirects=max_redirects)
    return {
        "original_url": url,
        "final_url": fetched.final_url,
        "redirects": fetched.redirects,
        "redirect_count": len([r for r in fetched.redirects if r.get("outcome") == "followed"]),
        "loop_detected": fetched.loop_detected,
        "error": fetched.error,
        "status_code": fetched.response.status_code if fetched.response else None,
        "headers": fetched.response.headers if fetched.response else {},
        "body": fetched.response.body if fetched.response else b"",
        "truncated": fetched.response.truncated if fetched.response else False,
    }
