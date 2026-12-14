from __future__ import annotations

import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from config import HIGH_RISK_THRESHOLD, RISK_CATEGORIES, SUSPICIOUS_THRESHOLD
from modules.registered_domain import registered_domain

# A rule contributes at most once, regardless of how many matching elements occur.
# Weights are transparent heuristic points, not probabilities.
_URL_RULES = (
    ("url_userinfo", "User information is present in the URL", "has_userinfo", 8, "medium", "url_structure", "URL user-information can obscure the actual host. The value is recorded as a boolean; credentials are not copied into this indicator."),
    ("ip_hostname", "The hostname is an IP address", "is_ip_address", 12, "medium", "url_structure", "IP-address hosts are less common for ordinary public sites but are not inherently malicious."),
    ("unusual_port", "A non-default destination port is specified", "unusual_port", 0, "low", "url_structure", "Non-default ports occur in legitimate services; this is an advisory observation with zero points until calibrated."),
    ("many_subdomains", "The hostname has many subdomain labels", "subdomain_count", 6, "low", "url_structure", "A long hostname can be used deceptively, but subdomain count alone is weak evidence."),
    ("long_url", "The URL is unusually long", "url_length", 4, "low", "url_structure", "Long URLs can be legitimate; length alone is not proof of phishing."),
    ("percent_encoding", "Percent-encoded characters are present", "contains_percent_encoding", 3, "low", "url_structure", "Encoding is common in normal URLs and is a weak signal by itself."),
    ("unicode_hostname", "The submitted hostname contains Unicode", "unicode_hostname", 6, "medium", "url_structure", "Internationalized names can be legitimate; the hostname was normalized with IDNA."),
    ("punycode_hostname", "The normalized hostname contains a Punycode label", "punycode_hostname", 6, "low", "url_structure", "Punycode is common for internationalized domains; the label is recorded for analyst review."),
    ("mixed_script_hostname", "The hostname mixes Latin with another writing script", "mixed_script_hostname", 10, "medium", "url_structure", "Mixed scripts may imitate familiar names but can also be legitimate."),
    ("homoglyph_hostname", "The hostname contains a mapped visual confusable", "homoglyph_hostname", 12, "medium", "url_structure", "A basic confusable map matched a character; this does not identify an impersonated brand."),
    ("at_symbol", "An at-sign appears outside parsed user information", "at_symbol", 3, "low", "url_structure", "An at-sign outside user-information syntax can make a URL confusing."),
    ("suspicious_terms", "Selected sensitive terms occur in the URL", "suspicious_terms", 3, "low", "url_structure", "Selected words such as login or verify are weak context clues and do not establish intent."),
    ("brand_in_subdomain", "A known brand term appears in a non-registrable host label", "brand_in_subdomain", 0, "low", "url_structure", "Brand terms in subdomains may be legitimate; this is an advisory observation with zero points until calibrated."),
)

_PAGE_RULES = (
    ("password_field", "Password input fields were present", "password_field_count", 8, "low", "page_content", "Password fields are common on legitimate sites. A login form alone does not establish phishing."),
    ("external_form_action", "A form submits to a different hostname", "external_form_count", 25, "medium", "page_content", "Cross-host form destinations warrant review; the destination is not automatically malicious."),
    ("external_script", "Script sources use a different hostname", "external_script_count", 4, "low", "page_content", "Third-party scripts are common. Their presence is recorded, not treated as proof of malicious behavior."),
    ("many_external_links", "Many hyperlinks point to different hostnames", "external_link_count", 3, "low", "page_content", "A high count of external links is weak context and may be normal page content."),
)

_KNOWN_IDENTITY_PROVIDER_DOMAINS=frozenset({
    "google.com", "microsoftonline.com", "live.com", "okta.com", "auth0.com",
    "onelogin.com", "duosecurity.com", "pingidentity.com",
})
_LOGIN_CONTEXT=re.compile(r"\b(sign[ -]?in|log[ -]?in|single sign[ -]?on|sso|authentication|identity provider)\b",re.I)


def _contextual_identity_provider_form(forms: list, page: dict) -> bool:
    """Identify common legitimate SSO form destinations without deleting evidence.

    This exception is deliberately narrow: all external form destinations must use HTTPS,
    resolve to an allowlisted registered domain, and occur in a login page with credential
    inputs. The form and its destination remain evidence; this only avoids the generic
    cross-host form contribution in that context.
    """
    external=[form for form in forms if isinstance(form,dict) and form.get("external_action") is True]
    if not external:
        return False
    text=" ".join(str(page.get(key,"")) for key in ("title","text"))
    has_credential=bool(page.get("password_field_count") or page.get("credential_field_count"))
    if not has_credential:
        for form in forms:
            if isinstance(form,dict):
                for field in form.get("inputs",[]):
                    if isinstance(field,dict) and (str(field.get("type","")).lower() in {"password","email"} or field.get("credential_related")):
                        has_credential=True
                        break
            if has_credential: break
    if not has_credential or not _LOGIN_CONTEXT.search(text):
        return False
    for form in external:
        try:
            action=urlsplit(str(form.get("action") or ""))
            domain=registered_domain(action.hostname or "")
            if action.scheme.lower()!="https" or domain not in _KNOWN_IDENTITY_PROVIDER_DOMAINS:
                return False
        except (ValueError,UnicodeError):
            return False
    return True


def _build_rule_registry() -> dict[str, dict]:
    registry = {}
    for source, rules in (("url_analysis", _URL_RULES), ("webpage_analysis", _PAGE_RULES)):
        for rule, name, condition, weight, severity, family, explanation in rules:
            registry[rule] = {"rule_id": rule, "description": name, "signal_family": family,
                              "severity": severity, "weight": weight,
                              "detection_condition": condition, "evidence_source": source,
                              "explanation": explanation, "test_cases": ["positive", "negative", "incomplete collection"]}
    for rule, name, weight, severity, family, explanation in (
        ("multiple_redirects", "Two or more followed HTTP redirects were observed", 8, "medium", "redirect_behavior", "Two or more followed HTTP redirects were observed."),
        ("redirect_loop", "A repeated destination or redirect loop was observed", 20, "high", "redirect_behavior", "A redirect loop/repeated destination was observed."),
        ("registered_domain_change", "The redirect chain changed registered domains", 12, "medium", "redirect_behavior", "The final registered domain differs from the initial registered domain; this is a trace to review, not proof of maliciousness."),
    ):
        registry[rule] = {"rule_id": rule, "description": name, "signal_family": family,
                          "severity": severity, "weight": weight,
                          "detection_condition": "recorded redirect hop outcomes", "evidence_source": "redirect_analysis",
                          "explanation": explanation, "test_cases": ["positive", "negative", "incomplete collection"]}
    return registry


RULE_GROUPS = {
    "url_structure": "URL structure",
    "domain_intelligence": "Domain intelligence",
    "dns_tls": "DNS and TLS",
    "redirect_behavior": "Redirect behavior",
    "webpage_content": "Webpage content",
    "credential_forms": "Credential forms",
    "external_submission_destinations": "External submission destinations",
    "brand_impersonation": "Brand impersonation",
    "reputation_threat_intelligence": "Reputation and threat intelligence",
}

_RULE_GROUP_BY_ID = {
    **{rule: "url_structure" for rule, *_ in _URL_RULES},
    "multiple_redirects": "redirect_behavior", "redirect_loop": "redirect_behavior",
    "registered_domain_change": "redirect_behavior",
    "password_field": "credential_forms", "external_form_action": "external_submission_destinations",
    "external_script": "webpage_content", "many_external_links": "webpage_content",
    "expired_tls_certificate": "dns_tls", "domain_reputation_match": "reputation_threat_intelligence",
    "brand_impersonation_pattern": "brand_impersonation", "newly_registered_domain": "domain_intelligence",
}


def _load_rule_registry() -> dict[str, dict]:
    registry = _build_rule_registry()
    # These are evidence-only advisory rules until validation data supports a nonzero weight.
    advisory = (
        ("expired_tls_certificate", "TLS certificate was reported expired", "tls.verification_status == expired", "domain_analysis", "dns_tls", "A collector-reported expired certificate is recorded for review; it is not by itself proof of phishing."),
        ("domain_reputation_match", "An enabled reputation source returned a positive match", "domain_intelligence.reputation[].malicious == true", "domain_intelligence", "reputation_threat_intelligence", "Only a positive response from an explicitly enabled source qualifies; unavailable sources are not negative or positive findings."),
        ("brand_impersonation_pattern", "Brand reference and page or domain signals indicate a possible mismatch", "brand_analysis.matches[].possible_impersonation_pattern == true", "brand_analysis", "brand_impersonation", "A combined brand and destination mismatch is an analyst lead, not proof of impersonation."),
        ("newly_registered_domain", "Registration source reports a recently created domain", "domain_intelligence.registration.created_days <= configured window", "domain_intelligence", "domain_intelligence", "Registration age is contextual; only an observed registration date qualifies."),
    )
    for rule, name, condition, source, group, explanation in advisory:
        registry[rule] = {"rule_id": rule, "description": name, "signal_family": group,
                          "severity": "info", "weight": 0, "detection_condition": condition,
                          "evidence_source": source, "explanation": explanation,
                          "test_cases": ["positive", "negative", "unavailable source"]}
    for rule, item in registry.items():
        item.setdefault("rule_name", item.get("description", rule))
        item.setdefault("rule_group", _RULE_GROUP_BY_ID.get(rule, item.get("signal_family", "url_structure")))
        item.setdefault("supporting_evidence_ids", [])
        if item["rule_group"] not in RULE_GROUPS:
            raise ValueError(f"Unknown signal group for rule {rule}: {item['rule_group']}")
    registry_path = Path(os.environ.get("PHISHTRACE_RULE_REGISTRY_FILE", Path(__file__).with_name("risk_rules.json")))
    if registry_path.exists():
        try:
            configured = json.loads(registry_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"Could not read risk rule registry: {exc}") from exc
        if not isinstance(configured, dict) or configured.get("schema_version") != 1 or not isinstance(configured.get("rules"), list):
            raise ValueError("Risk rule registry must be schema_version 1 with a rules array.")
        for entry in configured["rules"]:
            if not isinstance(entry, dict):
                raise ValueError("Every risk rule entry must be an object.")
            rule = entry.get("rule_id")
            if rule not in registry:
                raise ValueError(f"Unknown configured rule ID: {rule!r}")
            for field in ("rule_name", "rule_group", "description", "detection_condition", "severity", "weight", "explanation", "test_cases"):
                if field not in entry:
                    raise ValueError(f"Configured rule {rule!r} is missing {field!r}.")
            if entry["rule_group"] not in RULE_GROUPS:
                raise ValueError(f"Invalid signal group for rule {rule!r}.")
            if isinstance(entry["weight"], bool) or not isinstance(entry["weight"], int) or not 0 <= entry["weight"] <= 100:
                raise ValueError(f"Invalid weight for configured rule {rule!r}.")
            registry[rule].update({key: entry[key] for key in ("rule_name", "rule_group", "description", "detection_condition", "severity", "weight", "explanation", "test_cases")})
    return registry


RULE_REGISTRY = _load_rule_registry()


def _configured_weights() -> dict[str, int]:
    raw = os.environ.get("PHISHTRACE_RULE_WEIGHTS", "")
    if not raw:
        return {rule: item["weight"] for rule, item in RULE_REGISTRY.items()}
    try:
        overrides = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("PHISHTRACE_RULE_WEIGHTS must be a JSON object of rule IDs to integer points.") from exc
    if not isinstance(overrides, dict):
        raise ValueError("PHISHTRACE_RULE_WEIGHTS must be a JSON object of rule IDs to integer points.")
    weights = {rule: item["weight"] for rule, item in RULE_REGISTRY.items()}
    for rule, value in overrides.items():
        if rule not in RULE_REGISTRY or isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100:
            raise ValueError(f"Invalid risk weight override for {rule!r}; use a known rule ID and integer from 0 to 100.")
        weights[rule] = value
    return weights


RULE_WEIGHTS = _configured_weights()


def _status(module_status: dict | None, module: str, fallback: str) -> str:
    if not isinstance(module_status, dict):
        return fallback
    value = module_status.get(module)
    if isinstance(value, dict):
        value = value.get("status")
    return str(value or fallback)


def _detected(status: str, observed_value, present: bool):
    """Do not report absence when the source module did not finish inspecting it."""
    if present:
        return True
    if status != "completed":
        return None
    return False


def _indicator(rule: str, name: str, observed_value, source: str, severity: str,
               weight: int, family: str, explanation: str, status: str,
               present: bool | None = None) -> dict:
    if present is None:
        present = bool(observed_value)
    detected = _detected(status, observed_value, present)
    contribution = int(weight) if detected is True else 0
    return {
        "rule": rule,
        "name": name,
        "detected": detected,
        "observed_value": observed_value,
        "source_module": source,
        "severity": severity,
        "weight": int(weight),
        "score_contribution": contribution,
        "signal_family": family,
        "explanation": explanation,
        "finding": explanation if detected is False else explanation,
        "analysis_status": status,
    }


def score_investigation(
    url_analysis: dict,
    redirect_analysis: dict,
    webpage: dict,
    categories=RISK_CATEGORIES,
    *,
    module_status: dict | None = None,
    decision_allowed: bool | None = None,
    rule_weights: dict[str, int] | None = None,
    browser_analysis: dict | None = None,
    domain_analysis: dict | None = None,
    brand_analysis: dict | None = None,
    domain_intelligence: dict | None = None,
) -> dict:
    """Score observed, distinct indicators and explicitly withhold a low-risk verdict when core evidence is incomplete.

    A numeric score represents observed heuristic points only. When destination validation,
    domain/DNS/TLS collection, redirect collection, or static page inspection is incomplete,
    `category` is INCONCLUSIVE regardless of the observed score. DNS/TLS failures do not add
    or subtract points, but a partial required stage withholds the final risk band.
    """
    url_analysis = url_analysis if isinstance(url_analysis, dict) else {}
    redirect_analysis = redirect_analysis if isinstance(redirect_analysis, dict) else {}
    webpage = webpage if isinstance(webpage, dict) else {}
    weights = dict(RULE_WEIGHTS)
    if rule_weights is not None:
        for rule, value in rule_weights.items():
            if rule not in RULE_REGISTRY or isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100:
                raise ValueError(f"Invalid risk weight override for {rule!r}; use a known rule ID and integer from 0 to 100.")
            weights[rule] = value

    url_status = _status(module_status, "url_analysis", "completed")
    redirect_status = _status(module_status, "redirect_analysis", "completed" if "redirects" in redirect_analysis else "unavailable")
    webpage_status = _status(module_status, "webpage_analysis", "completed" if webpage.get("inspection_mode") else "unavailable")
    browser_analysis = browser_analysis if isinstance(browser_analysis,dict) else {}
    domain_analysis = domain_analysis if isinstance(domain_analysis, dict) else {}
    brand_analysis = brand_analysis if isinstance(brand_analysis, dict) else {}
    domain_intelligence = domain_intelligence if isinstance(domain_intelligence, dict) else {}
    browser_status = _status(module_status,"browser_analysis",str(browser_analysis.get("status") or "completed"))
    domain_status = _status(module_status, "domain_analysis", "completed")
    destination_status = _status(module_status, "destination_validation", "completed")
    required_complete = all(value == "completed" for value in (url_status, destination_status, domain_status, redirect_status, webpage_status, browser_status))
    decision_allowed = required_complete and (decision_allowed is not False)

    source_indicators = {
        str(item.get("rule")): item
        for item in url_analysis.get("indicators", [])
        if isinstance(item, dict) and item.get("rule")
    }
    values = {
        "has_userinfo": bool(url_analysis.get("has_userinfo")),
        "is_ip_address": bool(url_analysis.get("is_ip_address")),
        "unusual_port": bool(url_analysis.get("port") and int(url_analysis.get("port")) != (443 if url_analysis.get("scheme") == "https" else 80)),
        "subdomain_count": url_analysis.get("subdomain_count") if isinstance(url_analysis.get("subdomain_count"), int) else None,
        "url_length": int(url_analysis.get("url_length") or 0),
        "contains_percent_encoding": bool(url_analysis.get("contains_percent_encoding")),
        "unicode_hostname": url_analysis.get("unicode_hostname"),
        "punycode_hostname": any(label.startswith("xn--") for label in str(url_analysis.get("hostname", "")).split(".")),
        "mixed_script_hostname": bool(url_analysis.get("mixed_script_hostname")),
        "homoglyph_hostname": any(indicator.get("rule") == "homoglyph_hostname" for indicator in url_analysis.get("indicators", []) if isinstance(indicator, dict)),
        "at_symbol": bool("@" in str(url_analysis.get("original_url", "")) and not url_analysis.get("has_userinfo")),
        "suspicious_terms": next((item.get("details", {}).get("terms", []) for item in url_analysis.get("indicators", []) if isinstance(item, dict) and item.get("rule") == "suspicious_terms"), []),
        "brand_in_subdomain": next((item.get("details", {}).get("brand_terms", []) for item in url_analysis.get("indicators", []) if isinstance(item, dict) and item.get("rule") == "brand_in_subdomain"), []),
    }
    url_status = "completed" if url_status == "completed" else url_status
    indicators: list[dict] = []
    for rule, name, key, default_weight, severity, family, explanation in _URL_RULES:
        source_item = source_indicators.get(rule)
        # Trust a parsed indicator only when its corresponding parsed value also supports it.
        value = values[key]
        actual_match = bool(source_item) and bool(value)
        indicators.append(_indicator(
            rule, name, value, "url_analysis", (source_item or {}).get("severity", severity),
            int(weights.get(rule, default_weight)), family,
            (source_item or {}).get("finding", explanation), url_status,
            present=actual_match,
        ))
        if key == "subdomain_count" and value is None:
            indicators[-1]["detected"] = None
            indicators[-1]["score_contribution"] = 0
            indicators[-1]["analysis_status"] = "unavailable"

    redirects = redirect_analysis.get("redirects", [])
    redirects = redirects if isinstance(redirects, list) else []
    followed = [item for item in redirects if isinstance(item, dict) and item.get("outcome") == "followed"]
    # Treat recorded hops as authoritative. A stale aggregate count alone is not evidence.
    redirect_count = len(followed)
    loop_detected = any(isinstance(item, dict) and item.get("outcome") == "loop" for item in redirects)
    indicators.append(_indicator(
        "multiple_redirects", "Two or more followed HTTP redirects were observed", redirect_count,
        "redirect_analysis", RULE_REGISTRY["multiple_redirects"]["severity"], weights["multiple_redirects"], "redirect_behavior",
        f"{redirect_count} followed HTTP redirect(s) were observed; two or more receive this weak rule contribution.",
        redirect_status, present=redirect_count >= 2,
    ))
    indicators.append(_indicator(
        "redirect_loop", "A repeated destination or redirect loop was observed", loop_detected,
        "redirect_analysis", RULE_REGISTRY["redirect_loop"]["severity"], weights["redirect_loop"], "redirect_behavior",
        "A redirect loop/repeated destination was observed. This is a serious behavior to investigate, but does not alone identify an operator or intent.",
        redirect_status, present=loop_detected,
    ))
    domain_change = redirect_analysis.get("registered_domain_change")
    comparison_status = redirect_analysis.get("registered_domain_status", "unavailable")
    hop_comparisons = [item for item in redirects if isinstance(item, dict)]
    hop_change_observed = any(item.get("registered_domain_change") is True for item in hop_comparisons)
    hop_comparison_incomplete = any(item.get("registered_domain_status") != "completed" for item in hop_comparisons)
    if hop_change_observed:
        domain_change = True
        comparison_status = "completed"
    elif domain_change is not True and hop_comparisons and (hop_comparison_incomplete or any(item.get("registered_domain_change") is None for item in hop_comparisons)):
        domain_change = None
        comparison_status = "unavailable"
    domain_indicator = _indicator(
        "registered_domain_change", "The redirect chain changed registered domains", domain_change,
        "redirect_analysis", "medium", weights["registered_domain_change"], "redirect_behavior",
        f"Initial registered domain: {redirect_analysis.get('original_registered_domain') or 'unavailable'}; final registered domain: {redirect_analysis.get('final_registered_domain') or 'unavailable'}.",
        redirect_status, present=(domain_change is True),
    )
    if domain_change is None or comparison_status != "completed":
        domain_indicator["detected"] = None
        domain_indicator["score_contribution"] = 0
        domain_indicator["analysis_status"] = "unavailable"
    indicators.append(domain_indicator)

    rendered_available=bool(browser_analysis) and browser_status in {"completed","partial"}
    page_observations=browser_analysis if rendered_available else webpage
    page_source_status=browser_status if rendered_available else webpage_status
    page_source="browser_inspector" if rendered_available else "webpage_analysis"
    page_values = {
        "password_field_count": int(page_observations.get("password_field_count") or 0),
        "external_form_count": int(page_observations.get("external_form_count") or 0),
        "external_script_count": sum(1 for item in page_observations.get("scripts",[]) if item.get("external")) if rendered_available else int(page_observations.get("external_script_count") or 0),
        "external_link_count": int(page_observations.get("external_link_count") or 0),
    }
    identity_provider_context=_contextual_identity_provider_form(page_observations.get("forms",[]),page_observations)
    for rule, name, key, default_weight, severity, family, explanation in _PAGE_RULES:
        observed = page_values[key]
        minimum_count = 10 if rule == "many_external_links" else 1
        present=observed >= minimum_count
        if rule=="external_form_action" and identity_provider_context:
            present=False
            explanation=("An external form action targets an HTTPS endpoint on a known identity-provider registered domain, and the page has login context and credential inputs. The destination and form remain evidence; this contextual exception avoids scoring the generic cross-host form rule by itself and does not establish legitimacy.")
        indicators.append(_indicator(
            rule, name, observed, page_source, severity, weights.get(rule, default_weight), family,
            f"{observed} observed. {explanation}", page_source_status,
            present=present,
        ))

    tls_status = str((domain_analysis.get("tls") or {}).get("verification_status", "")).lower()
    reputation_sources = [item for item in (domain_intelligence.get("reputation") or {}).values() if isinstance(item, dict)]
    def _reputation_positive(item):
        malicious = item.get("malicious")
        return (malicious is True or isinstance(malicious, int) and not isinstance(malicious, bool) and malicious > 0
                or item.get("source") == "urlhaus" and item.get("query_status") == "ok")
    reputation_matches = [item for item in reputation_sources if _reputation_positive(item)]
    reputation_complete = any((item.get("source") == "virustotal" and item.get("status") == "observed" and "malicious" in item)
                              or (item.get("source") == "urlhaus" and (item.get("status") == "no_data" or item.get("query_status") in {"ok", "no_results"}))
                              or item.get("status") in {"no_match", "clean", "no_data", "completed"} for item in reputation_sources)
    brand_matches = [item for item in brand_analysis.get("matches", [])
                     if isinstance(item, dict) and item.get("possible_impersonation_pattern") is True]
    brand_complete = _status(module_status, "brand_analysis", str(brand_analysis.get("status", "unavailable"))) == "completed"
    created_days = (domain_intelligence.get("registration") or {}).get("created_days")
    advisory_signals = (
        ("expired_tls_certificate", True if tls_status == "expired" else False if tls_status == "valid" else None, tls_status or None, "domain_analysis", "Collector reported an expired TLS certificate."),
        ("domain_reputation_match", True if reputation_matches else False if reputation_complete else None, len(reputation_matches) if reputation_complete or reputation_matches else None, "domain_intelligence", "An enabled reputation source returned an explicit positive malicious match."),
        ("brand_impersonation_pattern", True if brand_matches else False if brand_complete else None, len(brand_matches) if brand_complete or brand_matches else None, "brand_analysis", "Brand reference and destination/page evidence indicate a possible mismatch; this is not proof of impersonation."),
        ("newly_registered_domain", True if isinstance(created_days, int) and not isinstance(created_days, bool) and 0 <= created_days <= 30 else False if isinstance(created_days, int) and not isinstance(created_days, bool) and created_days > 30 else None, created_days, "domain_intelligence", "An observed registration source reports creation within 30 days; age is contextual."),
    )
    for rule, detected, observed, source, explanation in advisory_signals:
        status = "completed" if detected is not None else "unavailable"
        indicators.append(_indicator(rule, RULE_REGISTRY[rule]["rule_name"], observed, source,
            RULE_REGISTRY[rule]["severity"], weights.get(rule, 0), RULE_REGISTRY[rule]["rule_group"],
            explanation, status, present=detected is True))

    # Preserve one positive contribution per distinct rule. Indicators still disclose false or
    # unavailable checks separately, but only observed positives are scored.
    unique = {}
    for indicator in indicators:
        metadata = RULE_REGISTRY.get(indicator["rule"], {})
        indicator["rule_name"] = metadata.get("rule_name", indicator.get("name", indicator["rule"]))
        indicator["rule_group"] = metadata.get("rule_group", indicator.get("signal_family", "url_structure"))
        indicator["supporting_evidence_ids"] = list(indicator.get("evidence_ids", []))
        if indicator["detected"] is True:
            unique.setdefault(indicator["rule"], indicator)
    rules = list(unique.values())
    uncapped = sum(max(0, int(rule["score_contribution"])) for rule in rules)
    score = min(100, uncapped)
    configured_bands = {str(name).upper(): (int(low),int(high)) for low,high,name in categories}
    thresholds = {"suspicious": SUSPICIOUS_THRESHOLD, "high_risk": HIGH_RISK_THRESHOLD}
    raw_thresholds = os.environ.get("PHISHTRACE_RISK_THRESHOLDS", "")
    if raw_thresholds:
        try:
            custom_thresholds = json.loads(raw_thresholds)
        except ValueError as exc:
            raise ValueError("PHISHTRACE_RISK_THRESHOLDS must be JSON with suspicious and high_risk integer thresholds.") from exc
        if not isinstance(custom_thresholds, dict):
            raise ValueError("PHISHTRACE_RISK_THRESHOLDS must be a JSON object.")
        for key in thresholds:
            if key in custom_thresholds:
                value = custom_thresholds[key]
                if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 100:
                    raise ValueError(f"Invalid configured {key} risk threshold.")
                thresholds[key] = value
        if thresholds["high_risk"] <= thresholds["suspicious"]:
            raise ValueError("high_risk threshold must be greater than suspicious threshold.")
    suspicious_threshold = thresholds["suspicious"]
    high_risk_threshold = thresholds["high_risk"]
    families = {rule["signal_family"] for rule in rules if int(rule.get("score_contribution", 0) or 0) > 0}
    if not decision_allowed:
        category = "INCONCLUSIVE"
        explanation = (
            "Core inspection did not complete. The displayed score is only the sum of observed heuristic points; "
            "it is not a final risk verdict, and missing evidence is not evidence of safety."
        )
    elif score >= high_risk_threshold and len(families) >= 2:
        category = "HIGH RISK"
        explanation = (
            f"Observed points meet the configurable high-risk threshold ({high_risk_threshold}) and are supported "
            "by signals from at least two independent analysis families. This is a heuristic assessment, not proof."
        )
    elif score >= suspicious_threshold:
        category = "SUSPICIOUS"
        explanation = (
            f"Observed points meet the configurable suspicious threshold ({suspicious_threshold}). "
            "Review the listed evidence; a suspicious assessment is not proof of phishing."
        )
    else:
        category = "LOW RISK"
        explanation = (
            "Completed core observations did not meet the configured warning threshold. This means no sufficiently "
            "strong configured indicators were identified in the available observations; it does not prove the site is safe."
        )
    explanation += " The score is a heuristic, not a probability or proof of phishing."

    return {
        "score": score,
        "observed_score": score,
        "uncapped_score": uncapped,
        "category": category,
        "outcome": category,
        "maximum_score": 100,
        "thresholds": {"suspicious": suspicious_threshold, "high_risk": high_risk_threshold},
        "required_high_risk_families": 2,
        "corroborating_families": sorted(families),
        "coverage": "complete" if decision_allowed else "partial",
        "decision_allowed": bool(decision_allowed),
        "analysis_status": "completed" if decision_allowed else "inconclusive",
        "indicators": indicators,
        "rules": rules,
        "rule_registry": RULE_REGISTRY,
        "explanation": explanation,
    }
