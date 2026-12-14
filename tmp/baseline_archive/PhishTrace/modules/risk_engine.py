from __future__ import annotations

from config import HIGH_RISK_THRESHOLD, RISK_CATEGORIES, SUSPICIOUS_THRESHOLD

# A rule contributes at most once, regardless of how many matching elements occur.
# Weights are transparent heuristic points, not probabilities.
_URL_RULES = (
    ("url_userinfo", "User information is present in the URL", "has_userinfo", 8, "medium", "url_structure", "URL user-information can obscure the actual host. The value is recorded as a boolean; credentials are not copied into this indicator."),
    ("ip_hostname", "The hostname is an IP address", "is_ip_address", 12, "medium", "url_structure", "IP-address hosts are less common for ordinary public sites but are not inherently malicious."),
    ("many_subdomains", "The hostname has many subdomain labels", "subdomain_count", 6, "low", "url_structure", "A long hostname can be used deceptively, but subdomain count alone is weak evidence."),
    ("long_url", "The URL is unusually long", "url_length", 4, "low", "url_structure", "Long URLs can be legitimate; length alone is not proof of phishing."),
    ("percent_encoding", "Percent-encoded characters are present", "contains_percent_encoding", 3, "low", "url_structure", "Encoding is common in normal URLs and is a weak signal by itself."),
    ("unicode_hostname", "The submitted hostname contains Unicode", "unicode_hostname", 6, "medium", "url_structure", "Internationalized names can be legitimate; the hostname was normalized with IDNA."),
    ("at_symbol", "An at-sign appears outside parsed user information", "at_symbol", 3, "low", "url_structure", "An at-sign outside user-information syntax can make a URL confusing."),
    ("suspicious_terms", "Selected sensitive terms occur in the URL", "suspicious_terms", 3, "low", "url_structure", "Selected words such as login or verify are weak context clues and do not establish intent."),
)

_PAGE_RULES = (
    ("password_field", "Password input fields were present", "password_field_count", 8, "low", "page_content", "Password fields are common on legitimate sites. A login form alone does not establish phishing."),
    ("external_form_action", "A form submits to a different hostname", "external_form_count", 25, "medium", "page_content", "Cross-host form destinations warrant review; the destination is not automatically malicious."),
    ("external_script", "Script sources use a different hostname", "external_script_count", 4, "low", "page_content", "Third-party scripts are common. Their presence is recorded, not treated as proof of malicious behavior."),
    ("many_external_links", "Many hyperlinks point to different hostnames", "external_link_count", 3, "low", "page_content", "A high count of external links is weak context and may be normal page content."),
)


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
) -> dict:
    """Score observed, distinct indicators and explicitly withhold a low-risk verdict when core evidence is incomplete.

    A numeric score represents observed heuristic points only. When URL destination validation,
    redirect collection, or static page inspection is incomplete, `category` is INCONCLUSIVE
    regardless of the observed score. DNS-record and TLS failures are separately disclosed and
    do not themselves add or subtract risk points.
    """
    url_analysis = url_analysis if isinstance(url_analysis, dict) else {}
    redirect_analysis = redirect_analysis if isinstance(redirect_analysis, dict) else {}
    webpage = webpage if isinstance(webpage, dict) else {}

    url_status = _status(module_status, "url_analysis", "completed")
    redirect_status = _status(module_status, "redirect_analysis", "completed" if "redirects" in redirect_analysis else "unavailable")
    webpage_status = _status(module_status, "webpage_analysis", "completed" if webpage.get("inspection_mode") else "unavailable")
    if decision_allowed is None:
        decision_allowed = all(value == "completed" for value in (url_status, redirect_status, webpage_status))

    source_indicators = {
        str(item.get("rule")): item
        for item in url_analysis.get("indicators", [])
        if isinstance(item, dict) and item.get("rule")
    }
    values = {
        "has_userinfo": bool(url_analysis.get("has_userinfo")),
        "is_ip_address": bool(url_analysis.get("is_ip_address")),
        "subdomain_count": int(url_analysis.get("subdomain_count") or 0),
        "url_length": int(url_analysis.get("url_length") or 0),
        "contains_percent_encoding": bool(url_analysis.get("contains_percent_encoding")),
        "unicode_hostname": url_analysis.get("unicode_hostname"),
        "at_symbol": bool("@" in str(url_analysis.get("original_url", "")) and not url_analysis.get("has_userinfo")),
        "suspicious_terms": next((item.get("details", {}).get("terms", []) for item in url_analysis.get("indicators", []) if isinstance(item, dict) and item.get("rule") == "suspicious_terms"), []),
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
            int((source_item or {}).get("weight", default_weight)), family,
            (source_item or {}).get("finding", explanation), url_status,
            present=actual_match,
        ))

    redirects = redirect_analysis.get("redirects", [])
    redirects = redirects if isinstance(redirects, list) else []
    followed = [item for item in redirects if isinstance(item, dict) and item.get("outcome") == "followed"]
    # Treat recorded hops as authoritative. A stale aggregate count alone is not evidence.
    redirect_count = len(followed)
    loop_detected = any(isinstance(item, dict) and item.get("outcome") == "loop" for item in redirects)
    indicators.append(_indicator(
        "multiple_redirects", "Two or more followed HTTP redirects were observed", redirect_count,
        "redirect_analysis", "medium", 8, "redirect_behavior",
        f"{redirect_count} followed HTTP redirect(s) were observed; two or more receive this weak rule contribution.",
        redirect_status, present=redirect_count >= 2,
    ))
    indicators.append(_indicator(
        "redirect_loop", "A repeated destination or redirect loop was observed", loop_detected,
        "redirect_analysis", "high", 20, "redirect_behavior",
        "A redirect loop/repeated destination was observed. This is a serious behavior to investigate, but does not alone identify an operator or intent.",
        redirect_status, present=loop_detected,
    ))

    page_values = {
        "password_field_count": int(webpage.get("password_field_count") or 0),
        "external_form_count": int(webpage.get("external_form_count") or 0),
        "external_script_count": int(webpage.get("external_script_count") or 0),
        "external_link_count": int(webpage.get("external_link_count") or 0),
    }
    for rule, name, key, weight, severity, family, explanation in _PAGE_RULES:
        observed = page_values[key]
        minimum_count = 10 if rule == "many_external_links" else 1
        indicators.append(_indicator(
            rule, name, observed, "webpage_analysis", severity, weight, family,
            f"{observed} observed. {explanation}", webpage_status,
            present=observed >= minimum_count,
        ))

    # Preserve one positive contribution per distinct rule. Indicators still disclose false or
    # unavailable checks separately, but only observed positives are scored.
    unique = {}
    for indicator in indicators:
        if indicator["detected"] is True:
            unique.setdefault(indicator["rule"], indicator)
    rules = list(unique.values())
    uncapped = sum(max(0, int(rule["score_contribution"])) for rule in rules)
    score = min(100, uncapped)
    configured_bands = {str(name).upper(): (int(low),int(high)) for low,high,name in categories}
    suspicious_threshold = configured_bands.get("SUSPICIOUS",(SUSPICIOUS_THRESHOLD,SUSPICIOUS_THRESHOLD))[0]
    high_risk_threshold = configured_bands.get("HIGH RISK",(HIGH_RISK_THRESHOLD,HIGH_RISK_THRESHOLD))[0]
    families = {rule["signal_family"] for rule in rules}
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
        "explanation": explanation,
    }
