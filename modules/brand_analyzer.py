"""Explainable brand-reference comparisons; matches are leads, never a verdict."""
from __future__ import annotations

from functools import lru_cache
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from modules.registered_domain import registered_domain
from modules.url_analyzer import _CONFUSABLES, _host_to_ascii

_DEFAULT_REFERENCE = Path(__file__).with_name("brand_reference.json")

@lru_cache(maxsize=4)
def _read_reference(path: str, stamp: int):
    data=json.loads(Path(path).read_text(encoding="utf-8"))
    brands=data.get("brands", []) if isinstance(data,dict) else []
    validated=[]
    for item in brands:
        if not isinstance(item,dict) or not item.get("name") or not isinstance(item.get("domains"),list):
            continue
        domains=[]
        for domain in item["domains"]:
            try:
                normalized=_host_to_ascii(str(domain).strip())
                if registered_domain(normalized): domains.append(registered_domain(normalized))
            except (ValueError,UnicodeError):
                continue
        if domains: validated.append({"name":str(item["name"]).strip(),"domains":sorted(set(domains))})
    return tuple(validated)

def _normalize_text(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.casefold())

def analyze_brand_claims(url_result: dict, rendered: dict | None = None, reference_path: str | None = None) -> dict:
    rendered=rendered if isinstance(rendered,dict) else {}
    path=Path(reference_path or os.environ.get("PHISHTRACE_BRAND_REFERENCE_FILE",str(_DEFAULT_REFERENCE)))
    output={"collector":"brand_analyzer","status":"unavailable","observed_at":datetime.now(timezone.utc).isoformat(),
            "reference_path":str(path),"claims":[],"matches":[],"observations":[],"limitations":[],"evidence":[]}
    try:
        brands=_read_reference(str(path.resolve()),path.stat().st_mtime_ns)
    except (OSError,ValueError,TypeError) as exc:
        output["limitations"].append(f"Brand reference list unavailable: {type(exc).__name__}.")
        return output
    output["status"]="completed"
    host=str(url_result.get("hostname", "")).lower()
    try: ascii_host=_host_to_ascii(host)
    except (ValueError,UnicodeError): ascii_host=host
    registered=url_result.get("registered_domain") or registered_domain(ascii_host)
    registered_label=(registered or "").split(".")[0].lower()
    raw_unicode=str(url_result.get("unicode_hostname") or host)
    try: unicode_host=raw_unicode.encode("ascii").decode("idna") if raw_unicode.startswith("xn--") else raw_unicode
    except (UnicodeError,ValueError): unicode_host=raw_unicode
    skeleton=_normalize_text(unicode_host.translate(_CONFUSABLES))
    hostname_text=_normalize_text(unicode_host)
    page_claim_text=_normalize_text(" ".join(str(rendered.get(key,"")) for key in ("title","meta_description","text"))[:24000])
    login_like=bool(rendered.get("password_field_count") or rendered.get("email_field_count") or rendered.get("credential_field_count") or
                    any(word in page_claim_text for word in ("login","signin","password","verifyyouraccount")))
    url_rules={item.get("rule") for item in url_result.get("indicators",[]) if isinstance(item,dict)}
    for brand in brands:
        name=brand["name"]
        token=_normalize_text(name)
        canonical=set(brand["domains"])
        domain_match=bool(registered in canonical)
        domain_claim=token in hostname_text or any(token in _normalize_text(label) for label in ascii_host.split("."))
        confusable_claim=token in skeleton and token not in hostname_text
        page_claim=token in page_claim_text
        if not (domain_claim or confusable_claim or page_claim):
            continue
        mismatch=not domain_match
        match={"brand":name,"canonical_domains":sorted(canonical),"registered_domain":registered,
               "claimed_in_domain":domain_claim,"claimed_by_confusable_domain":confusable_claim,
               "claimed_in_page":page_claim,"login_like_page":login_like,"destination_domain_matches_reference":domain_match,
               "possible_impersonation_pattern":bool(mismatch and login_like and (page_claim or domain_claim or confusable_claim)),
               "reason":"A name/visual pattern and destination mismatch are review signals only; this is not proof of impersonation, ownership or intent."}
        output["matches"].append(match)
        if page_claim: output["claims"].append({"brand":name,"source":"rendered_page_text"})
        if domain_claim or confusable_claim:
            output["observations"].append({"brand":name,"source":"hostname","confusable":confusable_claim,
                                           "registered_domain":registered,"canonical_domains":sorted(canonical)})
    output["evidence"]=[]
    return output
