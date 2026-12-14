from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def create_evidence(evidence_type: str, finding: str, source_module: str, severity: str = "info", details: dict | None = None, status: str = "observed", investigation_id: str = "") -> dict:
    return {
        "id": "EV-" + uuid4().hex[:12].upper(),
        "investigation_id": investigation_id,
        "evidence_type": evidence_type,
        "collector": source_module,
        "source_info": {"module": source_module},
        "related_evidence_ids": sorted(set((details or {}).get("related_evidence_ids", []))) if isinstance((details or {}).get("related_evidence_ids", []), list) else [],
        "finding": str(finding),
        "source_module": source_module,
        "observed_at": now_iso(),
        "severity": severity,
        "details": details or {},
        "collection_status": status,
    }


def build_evidence(url_result: dict, domain: dict, redirects: dict, webpage: dict, risk: dict, investigation_id: str, webpage_status: str = "unknown", browser: dict | None = None, brands: dict | None = None, intelligence: dict | None = None) -> list[dict]:
    out = []
    rule_sources: dict[str, list[str]] = {}

    def add_rule_source(rule: str, evidence: dict) -> None:
        if rule:
            rule_sources.setdefault(rule, []).append(evidence["id"])

    browser=browser if isinstance(browser,dict) else {}
    brands=brands if isinstance(brands,dict) else {}
    intelligence=intelligence if isinstance(intelligence,dict) else {}
    for source_item in browser.get("evidence",[]):
        if isinstance(source_item,dict):
            item=dict(source_item); item["investigation_id"]=investigation_id
            out.append(item)
            details=item.get("details",{}) if isinstance(item.get("details"),dict) else {}
            if item.get("evidence_type")=="rendered_form":
                fields=details.get("inputs",[]) if isinstance(details.get("inputs"),list) else []
                if any(str(field.get("type","")).lower()=="password" for field in fields if isinstance(field,dict)): add_rule_source("password_field",item)
                if details.get("external_action") is True: add_rule_source("external_form_action",item)
            elif item.get("evidence_type")=="rendered_resource":
                if details.get("resource_type")=="script" and details.get("external"): add_rule_source("external_script",item)
            elif item.get("evidence_type")=="rendered_link" and details.get("external"):
                add_rule_source("many_external_links",item)

    for item in url_result.get("indicators", []):
        evidence = create_evidence("url_indicator", item["finding"], "url_analysis", item.get("severity", "low"), item, investigation_id=investigation_id)
        out.append(evidence)
        add_rule_source(item.get("rule", ""), evidence)
    out.append(create_evidence("submitted_url", "Submitted URL was accepted for syntactic analysis.", "url_analysis",
        details={"submitted_url":url_result.get("original_url"),"normalized_url":url_result.get("normalized_url")},
        investigation_id=investigation_id))
    out.append(create_evidence(
        "url_observation", f"Parsed {url_result['normalized_url']}", "url_analysis",
        details={k: url_result.get(k) for k in ("normalized_url", "scheme", "hostname", "registered_domain", "path", "url_length", "is_ip_address")},
        investigation_id=investigation_id,
    ))

    records = domain.get("records", {}) if isinstance(domain.get("records"), dict) else {}
    record_states = domain.get("record_status", {}) if isinstance(domain.get("record_status"), dict) else {}
    address_state = "observed" if domain.get("resolved_ips") else "unavailable" if any(item.get("type") == "address_resolution" for item in domain.get("errors", []) if isinstance(item, dict)) else "no_data"
    out.append(create_evidence(
        "resolved_addresses",
        "Public destination addresses resolved: " + (", ".join(domain.get("resolved_ips", [])) if domain.get("resolved_ips") else "no address was available."),
        "domain_analysis", "info" if address_state == "observed" else "unknown",
        {"hostname": domain.get("hostname"), "addresses": domain.get("resolved_ips", []), "outcome": address_state},
        status=address_state, investigation_id=investigation_id,
    ))
    for record_type in sorted(set(records) | set(record_states)):
        values = records.get(record_type, []) or []
        state = record_states.get(record_type, {}) or {}
        outcome = state.get("status") or ("observed" if values else "unavailable")
        if values:
            finding = f"{record_type} DNS response returned {len(values)} record(s): " + ", ".join(str(value) for value in values[:20])
            severity, collection = "info", "observed"
        elif outcome == "no_data":
            finding = f"{record_type} DNS query completed; no records were returned."
            severity, collection = "info", "no_data"
        else:
            finding = f"{record_type} DNS observation {outcome}: {state.get('error') or 'no result was available'}"
            severity, collection = "unknown", outcome
        out.append(create_evidence(
            "dns_observation", finding, "domain_analysis", severity,
            {"hostname": domain.get("hostname"), "record_type": record_type, "records": values[:50], "outcome": outcome, "error": state.get("error"), "observed_at": state.get("observed_at")},
            status=collection, investigation_id=investigation_id,
        ))

    tls = domain.get("tls", {}) or {}
    tls_state = tls.get("verification_status") or ("valid" if tls.get("verified") else "unavailable" if tls.get("attempted") else "not_applicable")
    out.append(create_evidence(
            "tls_certificate", "TLS certificate observation: " + str(tls_state) + ("." if tls.get("verified") else "; unavailable is not a negative certificate finding."),
            "domain_analysis", "info" if tls.get("verified") else "unknown", tls,
            status="observed" if tls.get("verified") else tls_state, investigation_id=investigation_id,
        ))
    for kind, observation in (domain.get("optional_observations", {}) or {}).items():
        if isinstance(observation, dict):
            out.append(create_evidence(
                f"domain_{kind}", f"{kind.title()} observation {observation.get('status', 'unavailable')}: {observation.get('error') or 'No value was collected.'}",
                "domain_analysis", "unknown", observation, status=observation.get("status", "unavailable"), investigation_id=investigation_id,
            ))
    for name, observation in (("registration",intelligence.get("registration",{})),("whois",intelligence.get("whois",{})),
                              ("dns",intelligence.get("dns",{})),("certificate",intelligence.get("certificate",{})),
                              *(intelligence.get("reputation",{}) or {}).items()):
        if not isinstance(observation,dict): continue
        details={key:value for key,value in observation.items() if key not in {"error"}}
        item=create_evidence("domain_intelligence",f"{name} source status: {observation.get('status','unavailable')}. {observation.get('error') or ''}",
            "domain_intelligence","info" if observation.get("status")=="observed" else "unknown",details,
            status=observation.get("status","unavailable"),investigation_id=investigation_id)
        item["collector"]=observation.get("collector","domain_intelligence"); out.append(item)

    browser_ids=[item["id"] for item in out if item.get("source_module")=="browser_inspector"]
    for match in brands.get("matches",[]):
        if not isinstance(match,dict): continue
        item=create_evidence("brand_pattern",f"Possible {match.get('brand')} name/visual pattern observed; destination match={match.get('destination_domain_matches_reference')}, login-like page={match.get('login_like_page')}. This is not proof of impersonation.",
            "brand_analyzer","medium" if match.get("possible_impersonation_pattern") else "info",
            {**match,"related_evidence_ids":browser_ids},status="observed",investigation_id=investigation_id)
        item["collector"]="brand_analyzer"; out.append(item)

    comparison_status = redirects.get("registered_domain_status", "unavailable")
    comparison_change = redirects.get("registered_domain_change")
    comparison = create_evidence(
        "registered_domain_comparison",
        f"Initial registered domain {redirects.get('original_registered_domain') or 'unavailable'}; final registered domain {redirects.get('final_registered_domain') or 'unavailable'}.",
        "redirect_analysis", "medium" if comparison_change is True else "info" if comparison_change is False else "unknown",
        {key: redirects.get(key) for key in ("original_registered_domain", "final_registered_domain", "registered_domain_change", "registered_domain_status")},
        status="observed" if comparison_status == "completed" else "unavailable", investigation_id=investigation_id,
    )
    out.append(comparison)
    if comparison_change is True:
        add_rule_source("registered_domain_change", comparison)
    # DNS-record failures are already represented individually above; keep other lookup errors.
    for err in domain.get("errors", []):
        if str(err.get("type", "")).startswith("dns_"):
            continue
        out.append(create_evidence("collection_error", err["error"], "domain_analysis", "unknown", err, status="unavailable", investigation_id=investigation_id))

    for redirect in redirects.get("redirects", []):
        outcome = redirect.get("outcome")
        severity = "medium" if outcome == "followed" else "high" if outcome == "blocked" else "unknown"
        evidence = create_evidence(
            "redirect", f"HTTP {redirect.get('status_code')} from {redirect.get('source_url')} to {redirect.get('destination_url')} ({outcome}).",
            "redirect_analysis", severity, redirect, status=outcome or "observed", investigation_id=investigation_id,
        )
        out.append(evidence)
        if outcome == "followed":
            add_rule_source("multiple_redirects", evidence)
        if outcome == "loop":
            add_rule_source("redirect_loop", evidence)
        if redirect.get("registered_domain_change") is True:
            add_rule_source("registered_domain_change", evidence)
    if redirects.get("error"):
        out.append(create_evidence("collection_error", redirects["error"], "redirect_analysis", "unknown", {"error": redirects["error"]}, status="unavailable", investigation_id=investigation_id))

    if webpage.get("title"):
        out.append(create_evidence("page_title", webpage["title"], "webpage_analysis", details={"page_url": webpage.get("page_url")}, investigation_id=investigation_id))
    if webpage_status in {"completed", "partial"}:
        out.append(create_evidence(
            "page_observation", "Static HTML page observation was collected.", "webpage_analysis",
            details={"page_url": webpage.get("page_url"), "title": webpage.get("title", ""), "inspection_mode": webpage.get("inspection_mode"),
                     "form_count": len(webpage.get("forms", [])), "link_count": len(webpage.get("links", [])), "script_count": len(webpage.get("scripts", []))},
            status=webpage_status, investigation_id=investigation_id,
        ))
    for form in webpage.get("forms", []):
        if form.get("external_action") is True:
            destination_state = "external destination"
        elif form.get("external_action") is False:
            destination_state = "same hostname"
        else:
            destination_state = "destination unavailable/unparseable"
        evidence = create_evidence(
            "form", f"{form['method'].upper()} form to {form.get('action', 'unavailable')} ({destination_state}); password field: {'yes' if form.get('password_field') else 'no'}.",
            "webpage_analysis", "medium" if form.get("external_action") is True else "unknown" if form.get("external_action") is None else "info",
            form, status="unavailable" if form.get("external_action") is None else "observed", investigation_id=investigation_id,
        )
        out.append(evidence)
        if form.get("password_field"):
            add_rule_source("password_field", evidence)
        if form.get("external_action") is True:
            add_rule_source("external_form_action", evidence)
    for link in webpage.get("links", []):
        evidence = create_evidence("link", f"Hyperlink to {link.get('url', 'unavailable')}", "webpage_analysis", "low" if link.get("external") else "info", link, investigation_id=investigation_id)
        out.append(evidence)
        if link.get("external"):
            add_rule_source("many_external_links", evidence)
    for script in webpage.get("scripts", []):
        evidence = create_evidence("script", f"Script source: {script['url']}", "webpage_analysis", "low" if script["external"] else "info", script, investigation_id=investigation_id)
        out.append(evidence)
        if script.get("external"):
            add_rule_source("external_script", evidence)
    for resource in webpage.get("resources", []):
        evidence=create_evidence("resource",f"Static HTML references {resource.get('type','resource')}: {resource.get('url','Unavailable')}",
            "webpage_analysis","low" if resource.get("external") else "info",resource,
            status="observed" if resource.get("url") else "unavailable",investigation_id=investigation_id)
        out.append(evidence)

    # Keep every configured indicator, including an observed absence or an unavailable check.
    # Only `detected is True` indicators carry points; all statuses remain visible and auditable.
    for indicator in risk.get("indicators", []):
        detected = indicator.get("detected")
        evidence_ids = rule_sources.get(indicator.get("rule", ""), []) if detected is True else []
        if detected is True and not evidence_ids:
            # Keep a trace even if a caller supplied an aggregate count without its
            # element-level records. Production collectors normally link the records above.
            source_module = indicator.get("source_module", "analysis")
            fallback = create_evidence(
                "analysis_observation",
                f"{indicator.get('name', indicator.get('rule', 'Indicator'))} was observed from {source_module} aggregate data.",
                source_module,
                indicator.get("severity", "unknown"),
                {"rule": indicator.get("rule"), "observed_value": indicator.get("observed_value")},
                investigation_id=investigation_id,
            )
            out.append(fallback)
            evidence_ids = [fallback["id"]]
        indicator["evidence_ids"] = sorted(set(evidence_ids))
        indicator["supporting_evidence_ids"] = indicator["evidence_ids"]
        value = indicator.get("observed_value")
        label = "detected" if detected is True else "not detected" if detected is False else "unavailable / incomplete"
        status = "observed" if detected is True else "not_detected" if detected is False else "unavailable"
        contribution = int(indicator.get("score_contribution", 0) or 0)
        finding = f"{indicator.get('name', indicator.get('rule', 'Indicator'))}: {label}; observed value={value!r}; score contribution={contribution}. {indicator.get('explanation', '')}"
        out.append(create_evidence(
            "risk_indicator", finding, indicator.get("source_module", "risk_analysis"), indicator.get("severity", "unknown"),
            {**indicator, "triggering_evidence_ids": indicator["evidence_ids"]}, status=status, investigation_id=investigation_id,
        ))

    for err in redirects.get("errors", []):
        out.append(create_evidence("collection_error", str(err), "analysis", "unknown", {}, status="unavailable", investigation_id=investigation_id))
    for err in webpage.get("parse_errors", []):
        out.append(create_evidence(
            "extraction_error", f"Skipped malformed {err.get('element', 'HTML')} {err.get('attribute', 'reference')} URL: {err.get('error', 'invalid URL')}",
            "webpage_analysis", "unknown", err, status="unavailable", investigation_id=investigation_id,
        ))
    return out
