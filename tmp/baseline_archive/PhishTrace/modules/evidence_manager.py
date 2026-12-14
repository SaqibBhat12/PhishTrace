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
        "finding": str(finding),
        "source_module": source_module,
        "observed_at": now_iso(),
        "severity": severity,
        "details": details or {},
        "collection_status": status,
    }


def build_evidence(url_result: dict, domain: dict, redirects: dict, webpage: dict, risk: dict, investigation_id: str) -> list[dict]:
    out = []
    for item in url_result.get("indicators", []):
        out.append(create_evidence("url_indicator", item["finding"], "url_analysis", item.get("severity", "low"), item, investigation_id=investigation_id))
    out.append(create_evidence(
        "url_observation", f"Parsed {url_result['normalized_url']}", "url_analysis",
        details={k: url_result.get(k) for k in ("scheme", "hostname", "path", "url_length", "is_ip_address")},
        investigation_id=investigation_id,
    ))

    records = domain.get("records", {}) if isinstance(domain.get("records"), dict) else {}
    record_states = domain.get("record_status", {}) if isinstance(domain.get("record_status"), dict) else {}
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
            {"record_type": record_type, "records": values[:50], "outcome": outcome, "error": state.get("error"), "observed_at": state.get("observed_at")},
            status=collection, investigation_id=investigation_id,
        ))

    tls = domain.get("tls", {}) or {}
    if tls.get("attempted"):
        out.append(create_evidence(
            "tls_certificate", "TLS certificate was verified." if tls.get("verified") else "TLS certificate could not be verified or retrieved.",
            "domain_analysis", "info" if tls.get("verified") else "unknown", tls,
            status="observed" if tls.get("verified") else "unavailable", investigation_id=investigation_id,
        ))
    # DNS-record failures are already represented individually above; keep other lookup errors.
    for err in domain.get("errors", []):
        if str(err.get("type", "")).startswith("dns_"):
            continue
        out.append(create_evidence("collection_error", err["error"], "domain_analysis", "unknown", err, status="unavailable", investigation_id=investigation_id))

    for redirect in redirects.get("redirects", []):
        outcome = redirect.get("outcome")
        severity = "medium" if outcome == "followed" else "high" if outcome == "blocked" else "unknown"
        out.append(create_evidence(
            "redirect", f"HTTP {redirect.get('status_code')} from {redirect.get('source_url')} to {redirect.get('destination_url')} ({outcome}).",
            "redirect_analysis", severity, redirect, status=outcome or "observed", investigation_id=investigation_id,
        ))
    if redirects.get("error"):
        out.append(create_evidence("collection_error", redirects["error"], "redirect_analysis", "unknown", {"error": redirects["error"]}, status="unavailable", investigation_id=investigation_id))

    if webpage.get("title"):
        out.append(create_evidence("page_title", webpage["title"], "webpage_analysis", details={"page_url": webpage.get("page_url")}, investigation_id=investigation_id))
    for form in webpage.get("forms", []):
        if form.get("external_action") is True:
            destination_state = "external destination"
        elif form.get("external_action") is False:
            destination_state = "same hostname"
        else:
            destination_state = "destination unavailable/unparseable"
        out.append(create_evidence(
            "form", f"{form['method'].upper()} form to {form.get('action', 'unavailable')} ({destination_state}); password field: {'yes' if form.get('password_field') else 'no'}.",
            "webpage_analysis", "medium" if form.get("external_action") is True else "unknown" if form.get("external_action") is None else "info",
            form, status="unavailable" if form.get("external_action") is None else "observed", investigation_id=investigation_id,
        ))
    for script in webpage.get("scripts", []):
        out.append(create_evidence("script", f"Script source: {script['url']}", "webpage_analysis", "low" if script["external"] else "info", script, investigation_id=investigation_id))

    # Keep every configured indicator, including an observed absence or an unavailable check.
    # Only `detected is True` indicators carry points; all statuses remain visible and auditable.
    for indicator in risk.get("indicators", []):
        detected = indicator.get("detected")
        value = indicator.get("observed_value")
        label = "detected" if detected is True else "not detected" if detected is False else "unavailable / incomplete"
        status = "observed" if detected is True else "not_detected" if detected is False else "unavailable"
        contribution = int(indicator.get("score_contribution", 0) or 0)
        finding = f"{indicator.get('name', indicator.get('rule', 'Indicator'))}: {label}; observed value={value!r}; score contribution={contribution}. {indicator.get('explanation', '')}"
        out.append(create_evidence(
            "risk_indicator", finding, indicator.get("source_module", "risk_analysis"), indicator.get("severity", "unknown"),
            indicator, status=status, investigation_id=investigation_id,
        ))

    for err in redirects.get("errors", []):
        out.append(create_evidence("collection_error", str(err), "analysis", "unknown", {}, status="unavailable", investigation_id=investigation_id))
    for err in webpage.get("parse_errors", []):
        out.append(create_evidence(
            "extraction_error", f"Skipped malformed {err.get('element', 'HTML')} {err.get('attribute', 'reference')} URL: {err.get('error', 'invalid URL')}",
            "webpage_analysis", "unknown", err, status="unavailable", investigation_id=investigation_id,
        ))
    return out
