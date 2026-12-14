"""Shared URL-only feature extractor for research and optional runtime ML advisory."""
from __future__ import annotations

from modules.risk_engine import RULE_REGISTRY
from modules.url_analyzer import analyze_url

FEATURE_NAMES = ("url_length", "host_length", "path_length", "query_count", "subdomain_count", "digit_count",
                 "dot_count", "hyphen_count", "https", "ip_hostname", "userinfo", "percent_encoding",
                 "unicode_hostname", "mixed_script_hostname", "homoglyph_hostname", "punycode_hostname",
                 "suspicious_term_count", "nondefault_port", "fragment_present")


def features_from_analysis(url: str, data: dict):
    host=data["hostname"]
    fired={item["rule"] for item in data["indicators"]}
    values={"url_length":len(data["normalized_url"]), "host_length":len(host), "path_length":len(data["path"]),
            "query_count":data["query_parameters_total"], "subdomain_count":data["subdomain_count"] or 0,
            "digit_count":sum(ch.isdigit() for ch in host), "dot_count":host.count("."), "hyphen_count":host.count("-"),
            "https":int(data["scheme"]=="https"), "ip_hostname":int(data["is_ip_address"]), "userinfo":int(data["has_userinfo"]),
            "percent_encoding":int(data["contains_percent_encoding"]), "unicode_hostname":int(bool(data["unicode_hostname"])),
            "mixed_script_hostname":int(data["mixed_script_hostname"]), "homoglyph_hostname":int("homoglyph_hostname" in fired),
            "punycode_hostname":int("punycode_hostname" in fired), "suspicious_term_count":len(next((x.get("details",{}).get("terms",[]) for x in data["indicators"] if x["rule"]=="suspicious_terms"),[])),
            "nondefault_port":int(data["port"] not in (80,443)), "fragment_present":int("#" in url)}
    score=min(100,sum(RULE_REGISTRY[rule]["weight"] for rule in fired if rule in RULE_REGISTRY))
    return [float(values[name]) for name in FEATURE_NAMES], score


def extract_url_features(url: str):
    """Return model inputs and existing URL-rule score; performs no network I/O."""
    return features_from_analysis(url, analyze_url(url))
