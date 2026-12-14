from __future__ import annotations
import ipaddress
import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

SUSPICIOUS_TERMS = {"login", "verify", "verification", "secure", "account", "update", "password", "signin", "confirm", "wallet", "payment", "banking"}

class URLAnalysisError(ValueError):
    pass

def analyze_url(value: str) -> dict:
    if not isinstance(value, str) or not value.strip():
        raise URLAnalysisError("Enter a URL to investigate.")
    original = value.strip()
    candidate = original if "://" in original else "https://" + original
    if len(candidate) > 8192:
        raise URLAnalysisError("URL exceeds the 8192-character analysis limit.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        raise URLAnalysisError("Control characters are not allowed inside a URL.")
    try:
        parts = urlsplit(candidate)
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise URLAnalysisError(f"Malformed URL: {exc}") from exc
    if parts.scheme.lower() not in {"http", "https"}:
        raise URLAnalysisError("Only HTTP and HTTPS URLs are supported.")
    if not hostname:
        raise URLAnalysisError("The URL must include a hostname.")
    if port == 0:
        raise URLAnalysisError("Port 0 is not supported.")
    if any(ch.isspace() for ch in candidate):
        raise URLAnalysisError("Whitespace is not allowed inside a URL.")
    try:
        ascii_host = hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise URLAnalysisError("The hostname could not be normalized.") from exc
    if not ascii_host or len(ascii_host) > 253:
        raise URLAnalysisError("Hostname length is invalid.")
    host_for_netloc = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    netloc = host_for_netloc + (f":{port}" if port else "")
    path = parts.path or "/"
    normalized = urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))
    is_ip = False
    try:
        ipaddress.ip_address(ascii_host)
        is_ip = True
    except ValueError:
        pass
    labels = ascii_host.split(".") if not is_ip else []
    indicators = []
    low = candidate.lower()
    if parts.username is not None or parts.password is not None:
        indicators.append({"rule": "url_userinfo", "finding": "URL contains user-information fields before the hostname.", "weight": 8, "severity": "medium"})
    if is_ip:
        indicators.append({"rule": "ip_hostname", "finding": "An IP address is used as the URL hostname.", "weight": 12, "severity": "medium"})
    if len(labels) >= 5:
        indicators.append({"rule": "many_subdomains", "finding": f"Hostname contains {max(0, len(labels)-2)} subdomain label(s).", "weight": 6, "severity": "low"})
    if len(candidate) > 120:
        indicators.append({"rule": "long_url", "finding": f"URL length is {len(candidate)} characters (over 120). Length alone is not proof of maliciousness.", "weight": 4, "severity": "low"})
    if re.search(r"%[0-9a-fA-F]{2}", candidate):
        indicators.append({"rule": "percent_encoding", "finding": "Percent-encoded characters are present in the URL.", "weight": 3, "severity": "low"})
    if any(ord(c) > 127 for c in hostname):
        indicators.append({"rule": "unicode_hostname", "finding": "Unicode characters occur in the submitted hostname; IDNA normalization was applied.", "weight": 6, "severity": "medium"})
    if candidate.count("@") > 0 and parts.username is None:
        indicators.append({"rule": "at_symbol", "finding": "An @ character appears in the URL outside parsed user information.", "weight": 3, "severity": "low"})
    matched = sorted(term for term in SUSPICIOUS_TERMS if term in low)
    if matched:
        indicators.append({"rule": "suspicious_terms", "finding": "Potentially sensitive terms occur in the URL: " + ", ".join(matched) + ". These terms alone do not establish maliciousness.", "weight": 3, "severity": "low", "details": {"terms": matched}})
    try:
        query = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=500)
    except ValueError as exc:
        raise URLAnalysisError("URL contains too many query parameters (limit: 500).") from exc
    return {
        "original_url": original, "normalized_url": normalized, "scheme": parts.scheme.lower(),
        "hostname": ascii_host, "unicode_hostname": hostname if any(ord(char) > 127 for char in hostname) else None,
        "subdomain": ".".join(labels[:-2]) if len(labels) > 2 else "", "path": path,
        "query_parameters": [{"key": k, "value": v} for k, v in query[:50]], "port": port or (443 if parts.scheme.lower()=="https" else 80),
        "is_ip_address": is_ip, "url_length": len(original), "subdomain_count": max(0, len(labels)-2),
        "has_userinfo": parts.username is not None or parts.password is not None,
        "contains_percent_encoding": bool(re.search(r"%[0-9a-fA-F]{2}", candidate)),
        "indicators": indicators,
    }
