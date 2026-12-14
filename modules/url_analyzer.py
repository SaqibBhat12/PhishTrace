from __future__ import annotations
import ipaddress
import re
import unicodedata
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit
from modules.registered_domain import registered_domain

SENSITIVE_QUERY_KEYS = {"token", "access_token", "auth", "authorization", "password", "passwd", "secret", "key", "session", "sessionid", "code", "otp", "api_key", "apikey"}
BRAND_TERMS = {"paypal", "microsoft", "google", "apple", "amazon", "facebook", "instagram", "netflix", "bankofamerica", "chase"}

def is_sensitive_query_key(key: str) -> bool:
    normalized = str(key).strip().lower().replace("-", "_")
    return normalized in SENSITIVE_QUERY_KEYS or any(part in normalized for part in ("password", "passwd", "secret", "credential", "api_key", "apikey", "session", "authorization", "auth_token", "access_token", "refresh_token", "id_token", "client_token", "signature", "jwt")) or normalized.endswith("_token") or normalized in {"auth", "code", "otp"}

def _host_to_ascii(hostname: str) -> str:
    try:
        return str(ipaddress.ip_address(hostname))
    except ValueError:
        pass
    try:
        import idna
        return idna.encode(hostname, uts46=True, std3_rules=True).decode("ascii").lower().rstrip(".")
    except ImportError:
        return hostname.encode("idna").decode("ascii").lower().rstrip(".")

def redact_url(value: str) -> str:
    """Redact userinfo and credential-like query values for stored/displayed data."""
    try:
        parts = urlsplit(value)
        host = _host_to_ascii(parts.hostname or "")
        host = f"[{host}]" if ":" in host else host
        try:
            port = parts.port
        except ValueError:
            port = None
        query = parse_qsl(parts.query, keep_blank_values=True)
        from urllib.parse import urlencode
        query = [(k, "[REDACTED]" if is_sensitive_query_key(k) else v) for k, v in query]
        return urlunsplit((parts.scheme, host + (f":{port}" if port else ""), parts.path, urlencode(query, doseq=True), ""))
    except Exception:
        return "[REDACTED URL]"

def redact_urls_in_text(value: str) -> str:
    return re.sub(r"https?://[^\s\"'<>]+", lambda match: redact_url(match.group(0).rstrip(".,);")) + match.group(0)[len(match.group(0).rstrip(".,);")):], str(value), flags=re.IGNORECASE)

SUSPICIOUS_TERMS = {"login", "verify", "verification", "secure", "account", "update", "password", "signin", "confirm", "wallet", "payment", "banking"}

# A deliberately small, explainable visual-confusable map. This catches common
# Latin lookalikes; it is an indicator only and is not a complete Unicode UTS #39 table.
_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u0456": "i", "\u0458": "j", "\u043e": "o", "\u0440": "p", "\u0455": "s", "\u0445": "x", "\u0443": "y",
    "\u0391": "a", "\u0392": "b", "\u0395": "e", "\u0396": "z", "\u0397": "h", "\u0399": "i", "\u039a": "k", "\u039c": "m", "\u039d": "n", "\u039f": "o", "\u03a1": "p", "\u03a4": "t", "\u03a5": "y", "\u03a7": "x",
    "\u03b1": "a", "\u03b2": "b", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "y", "\u03c7": "x",
})


def _script(character: str) -> str | None:
    if not character.isalpha():
        return None
    name = unicodedata.name(character, "")
    for candidate in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC", "HIRAGANA", "KATAKANA", "CJK", "HANGUL", "DEVANAGARI"):
        if candidate in name:
            return candidate
    return "OTHER"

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
        ascii_host = _host_to_ascii(hostname)
    except UnicodeError as exc:
        raise URLAnalysisError("The hostname could not be normalized.") from exc
    if not ascii_host or len(ascii_host) > 253:
        raise URLAnalysisError("Hostname length is invalid.")
    host_for_netloc = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    netloc = host_for_netloc + (f":{port}" if port and port != (443 if parts.scheme.lower() == "https" else 80) else "")
    path = parts.path or "/"
    normalized = urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))
    is_ip = False
    try:
        ipaddress.ip_address(ascii_host)
        is_ip = True
    except ValueError:
        pass
    labels = ascii_host.split(".") if not is_ip else []
    registrable = registered_domain(ascii_host) if not is_ip else ascii_host
    subdomain_count = max(0, len(labels) - len(registrable.split("."))) if registrable else None
    indicators = []
    low = candidate.lower()
    if parts.username is not None or parts.password is not None:
        indicators.append({"rule": "url_userinfo", "finding": "URL contains user-information fields before the hostname.", "weight": 8, "severity": "medium"})
    if is_ip:
        indicators.append({"rule": "ip_hostname", "finding": "An IP address is used as the URL hostname.", "weight": 12, "severity": "medium"})
    default_port = 443 if parts.scheme.lower() == "https" else 80
    if port is not None and port != default_port:
        indicators.append({"rule": "unusual_port", "finding": f"A non-default destination port ({port}) is specified; this is an advisory observation with zero points until calibrated.", "weight": 0, "severity": "low"})
    if subdomain_count is not None and subdomain_count >= 3:
        indicators.append({"rule": "many_subdomains", "finding": f"Hostname contains {subdomain_count} subdomain label(s), counted above its Public Suffix List registered domain.", "weight": 6, "severity": "low"})
    if len(candidate) > 120:
        indicators.append({"rule": "long_url", "finding": f"URL length is {len(candidate)} characters (over 120). Length alone is not proof of maliciousness.", "weight": 4, "severity": "low"})
    if re.search(r"%[0-9a-fA-F]{2}", candidate):
        indicators.append({"rule": "percent_encoding", "finding": "Percent-encoded characters are present in the URL.", "weight": 3, "severity": "low"})
    if any(ord(c) > 127 for c in hostname):
        indicators.append({"rule": "unicode_hostname", "finding": "Unicode characters occur in the submitted hostname; IDNA normalization was applied.", "weight": 6, "severity": "medium"})
    label_scripts = [sorted({script for character in label for script in [_script(character)] if script}) for label in hostname.split(".")]
    scripts = sorted({script for group in label_scripts for script in group})
    mixed_script = any("LATIN" in group and len(group) > 1 for group in label_scripts)
    if mixed_script:
        indicators.append({"rule": "mixed_script_hostname", "finding": "The hostname combines Latin characters with another writing script; mixed scripts can be legitimate but may imitate familiar labels.", "weight": 10, "severity": "medium", "details": {"scripts": scripts}})
    if any(ord(character) in _CONFUSABLES for character in hostname):
        indicators.append({"rule": "homoglyph_hostname", "finding": "The hostname contains characters that visually resemble Latin letters in a basic confusable map; this is an indicator, not proof of impersonation.", "weight": 12, "severity": "medium"})
    if any(label.startswith("xn--") for label in ascii_host.split(".")):
        indicators.append({"rule": "punycode_hostname", "finding": "The normalized hostname contains an IDNA Punycode label.", "weight": 6, "severity": "low"})
    if candidate.count("@") > 0 and parts.username is None:
        indicators.append({"rule": "at_symbol", "finding": "An @ character appears in the URL outside parsed user information.", "weight": 3, "severity": "low"})
    decoded = candidate
    for _ in range(3):
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    matched = sorted(term for term in SUSPICIOUS_TERMS if term in decoded.lower())
    if matched:
        indicators.append({"rule": "suspicious_terms", "finding": "Potentially sensitive terms occur in the URL: " + ", ".join(matched) + ". These terms alone do not establish maliciousness.", "weight": 3, "severity": "low", "details": {"terms": matched}})
    host_labels = [label.lower() for label in ascii_host.split(".")]
    registered_label = registrable.split(".")[0].lower() if registrable else ""
    brand_matches = sorted({brand for brand in BRAND_TERMS if (any(brand in label for label in host_labels[:-1] if label != registered_label) or (brand in registered_label and registered_label != brand))})
    if brand_matches:
        indicators.append({"rule": "brand_in_subdomain", "finding": "A known brand term appears in a non-registrable hostname label; review this pattern, but it does not prove impersonation. It contributes zero points until calibrated.", "weight": 0, "severity": "low", "details": {"brand_terms": brand_matches}})
    try:
        query = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=500)
    except ValueError as exc:
        raise URLAnalysisError("URL contains too many query parameters (limit: 500).") from exc
    return {
        "original_url": original, "normalized_url": normalized, "scheme": parts.scheme.lower(),
        "hostname": ascii_host, "unicode_hostname": hostname if any(ord(char) > 127 for char in hostname) else None,
        "hostname_scripts": scripts,
        "mixed_script_hostname": mixed_script,
        "subdomain": ".".join(labels[:-2]) if len(labels) > 2 else "", "path": path,
        "query_parameters": [{"key": k, "value": v} for k, v in query[:50]], "query_parameters_total": len(query), "query_parameters_truncated": len(query) > 50, "port": port or (443 if parts.scheme.lower()=="https" else 80),
        "is_ip_address": is_ip, "registered_domain": registrable, "registered_domain_status": "completed" if registrable else "unavailable", "url_length": len(original), "subdomain_count": subdomain_count,
        "has_userinfo": parts.username is not None or parts.password is not None,
        "contains_percent_encoding": bool(re.search(r"%[0-9a-fA-F]{2}", candidate)),
        "indicators": indicators,
    }
