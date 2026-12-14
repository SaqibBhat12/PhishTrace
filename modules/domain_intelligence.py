"""Opt-in, bounded enrichment adapters. No provider key is stored in project files."""
from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
from threading import BoundedSemaphore, Lock, Thread
from time import monotonic
from urllib.parse import quote, urlencode
import json
import os

import config
from modules.registered_domain import registered_domain
from modules.safe_network import safe_fetch, safe_request

_CACHE: dict[tuple,tuple[float,dict]] = {}
_CACHE_LOCK=Lock()
_RATE_LOCK=Lock()
_LAST_CALL: dict[str,float] = {}
_WHOIS_GATE=BoundedSemaphore(1)

def _now(): return datetime.now(timezone.utc).isoformat()

def _obs(source: str, status: str, **kwargs):
    return {"collector":"domain_intelligence","source":source,"observed_at":_now(),"status":status,**kwargs}

def _cached(key: tuple, ttl: int, fetcher):
    now=monotonic()
    with _CACHE_LOCK:
        item=_CACHE.get(key)
        if item and item[0]>now: return item[1]
    value=fetcher()
    with _CACHE_LOCK: _CACHE[key]=(now+ttl,value)
    return value

def _rate_allowed(source: str, interval: float) -> bool:
    with _RATE_LOCK:
        now=monotonic(); last=_LAST_CALL.get(source,0)
        if now-last<interval: return False
        _LAST_CALL[source]=now; return True

def _rdap(domain: str) -> dict:
    if not config.RDAP_ENABLED:
        return _obs("rdap","skipped",error="RDAP lookup is disabled; enable PHISHTRACE_RDAP_ENABLED to share the registered domain with the RDAP service.")
    def fetch():
        if not _rate_allowed("rdap",1.0): return _obs("rdap","skipped",error="Local RDAP rate limit reached.")
        try:
            result=safe_fetch("https://rdap.org/domain/"+quote(domain,safe=".-"),max_redirects=3,max_bytes=400_000)
            response=result.response
            if response is None: return _obs("rdap","unavailable",error=(result.error or "No response")[:220])
            if response.status_code==404: return _obs("rdap","no_data",http_status=404,error="RDAP service returned not found; this is unavailable registration data, not evidence of safety.")
            if response.status_code<200 or response.status_code>=300: return _obs("rdap","unavailable",http_status=response.status_code,error="RDAP service did not return a successful response.")
            data=json.loads(response.body.decode("utf-8",errors="replace"))
            events={str(item.get("eventAction","" )).lower():item.get("eventDate") for item in data.get("events",[]) if isinstance(item,dict)}
            nameservers=sorted({str(item.get("ldhName","")).lower().rstrip(".") for item in data.get("nameservers",[]) if isinstance(item,dict) and item.get("ldhName")})[:30]
            return _obs("rdap","observed",domain=data.get("ldhName") or domain,registration_date=events.get("registration"),expiration_date=events.get("expiration"),
                        last_changed=events.get("last changed"),registry_status=data.get("status",[])[:20],nameservers=nameservers,source_url="https://rdap.org/domain/"+domain)
        except Exception as exc: return _obs("rdap","unavailable",error=f"{type(exc).__name__}: {str(exc)[:180]}")
    return _cached(("rdap",domain),86400,fetch)

def _whois(domain: str) -> dict:
    if not config.WHOIS_FALLBACK_ENABLED:
        return _obs("whois","skipped",error="WHOIS fallback is disabled.")
    if not _WHOIS_GATE.acquire(blocking=False): return _obs("whois","skipped",error="A previous WHOIS request is still within its timeout window.")
    result=[]
    def run():
        try:
            import whois
            result.append(whois.whois(domain))
        except Exception as exc: result.append(exc)
        finally: _WHOIS_GATE.release()
    worker=Thread(target=run,daemon=True,name="phishtrace-whois"); worker.start(); worker.join(3.0)
    if worker.is_alive(): return _obs("whois","unavailable",error="WHOIS fallback timed out after 3 seconds.")
    if not result or isinstance(result[0],Exception): return _obs("whois","unavailable",error="Optional python-whois adapter is unavailable or returned an error.")
    data=result[0]
    def date_value(value):
        if isinstance(value,list): value=value[0] if value else None
        return value.isoformat() if hasattr(value,"isoformat") else str(value) if value else None
    return _obs("whois","observed",registrar=str(getattr(data,"registrar","") or "")[:200],registration_date=date_value(getattr(data,"creation_date",None)),
                expiration_date=date_value(getattr(data,"expiration_date",None)),registry_status=str(getattr(data,"status","") or "")[:300])

def _virustotal(domain: str) -> dict:
    key=os.environ.get("PHISHTRACE_VIRUSTOTAL_API_KEY")
    if not config.VIRUSTOTAL_ENABLED: return _obs("virustotal","skipped",error="VirusTotal integration is disabled.")
    if not key: return _obs("virustotal","unavailable",error="No API key is configured in PHISHTRACE_VIRUSTOTAL_API_KEY.")
    if os.environ.get("PHISHTRACE_VIRUSTOTAL_NONCOMMERCIAL_ACK")!="1": return _obs("virustotal","skipped",error="Public API use requires explicit acknowledgement of VirusTotal's noncommercial terms.")
    if os.environ.get("PHISHTRACE_INTEL_SHARE_TARGETS")!="1": return _obs("virustotal","skipped",error="External target sharing is not enabled; no domain was sent.")
    def fetch():
        if not _rate_allowed("virustotal",15.0): return _obs("virustotal","skipped",error="Local rate limit enforces at most four public API requests per minute.")
        try:
            response=safe_request("https://www.virustotal.com/api/v3/domains/"+quote(domain,safe=".-"),headers={"x-apikey":key},max_bytes=400_000)
            if response.status_code==404: return _obs("virustotal","no_data",http_status=404,error="No domain report was found.")
            if response.status_code!=200: return _obs("virustotal","unavailable",http_status=response.status_code,error="VirusTotal API request failed.")
            attributes=json.loads(response.body.decode("utf-8",errors="replace")).get("data",{}).get("attributes",{})
            stats=attributes.get("last_analysis_stats",{})
            return _obs("virustotal","observed",domain=domain,reputation=attributes.get("reputation"),last_analysis_stats=stats,
                        malicious=int(stats.get("malicious",0)),suspicious=int(stats.get("suspicious",0)),source_url="https://www.virustotal.com/gui/domain/"+domain)
        except Exception as exc: return _obs("virustotal","unavailable",error=f"{type(exc).__name__}: {str(exc)[:180]}")
    return _cached(("virustotal",domain),21600,fetch)

def _urlhaus(url: str, domain: str) -> dict:
    if not config.URLHAUS_ENABLED: return _obs("urlhaus","skipped",error="URLhaus integration is disabled.")
    key=os.environ.get("PHISHTRACE_URLHAUS_AUTH_KEY")
    if not key: return _obs("urlhaus","unavailable",error="No Auth-Key is configured in PHISHTRACE_URLHAUS_AUTH_KEY.")
    if os.environ.get("PHISHTRACE_URLHAUS_FAIR_USE_ACK")!="1": return _obs("urlhaus","skipped",error="Review the current URLhaus community fair-use/commercial terms before enabling this adapter.")
    if os.environ.get("PHISHTRACE_INTEL_SHARE_TARGETS")!="1": return _obs("urlhaus","skipped",error="External target sharing is not enabled; no URL was sent.")
    cache_key=("urlhaus",url)
    def fetch():
        if not _rate_allowed("urlhaus",5.0): return _obs("urlhaus","skipped",error="Local URLhaus request rate limit reached.")
        try:
            payload=urlencode({"url":url}).encode("ascii")
            response=safe_request("https://urlhaus-api.abuse.ch/v1/url/",method="POST",headers={"Auth-Key":key,"Content-Type":"application/x-www-form-urlencoded"},body=payload,max_bytes=400_000)
            if response.status_code!=200: return _obs("urlhaus","unavailable",http_status=response.status_code,error="URLhaus API request failed.")
            data=json.loads(response.body.decode("utf-8",errors="replace"))
            query_status=data.get("query_status")
            if query_status=="no_results": return _obs("urlhaus","no_data",query_status=query_status,error="URLhaus returned no matching malware-distribution URL; this is not a phishing clearance.")
            if query_status!="ok": return _obs("urlhaus","unavailable",query_status=query_status,error="URLhaus returned a non-success query status.")
            return _obs("urlhaus","observed",query_status=query_status,url_status=data.get("url_status"),threat=data.get("threat"),tags=data.get("tags",[])[:30],
                        date_added=data.get("date_added"),host=data.get("host") or domain,source_url="https://urlhaus.abuse.ch/host/"+domain)
        except Exception as exc: return _obs("urlhaus","unavailable",error=f"{type(exc).__name__}: {str(exc)[:180]}")
    return _cached(cache_key,3600,fetch)

def collect_domain_intelligence(hostname: str, url: str, dns_observation: dict | None = None, tls_observation: dict | None = None) -> dict:
    """Return registration, certificate/DNS context and opt-in reputation observations."""
    domain=registered_domain(hostname)
    if not domain:
        return {"collector":"domain_intelligence","observed_at":_now(),"status":"partial","registration":_obs("rdap","unavailable",error="A registered domain could not be determined."),
                "whois":_obs("whois","skipped"),"reputation":{"virustotal":_obs("virustotal","skipped"),"urlhaus":_obs("urlhaus","skipped")}}
    registration=_rdap(domain)
    if registration.get("status")=="observed":
        whois=_obs("whois","skipped",error="RDAP supplied registration data; WHOIS fallback was not needed.")
    elif config.WHOIS_FALLBACK_ENABLED:
        whois=_cached(("whois",domain),86400,lambda:_whois(domain))
    else:
        whois=_whois(domain)
    reputation={"virustotal":_virustotal(domain),"urlhaus":_urlhaus(url,domain)}
    dns_observation=dns_observation if isinstance(dns_observation,dict) else {}
    tls_observation=tls_observation if isinstance(tls_observation,dict) else {}
    record_status=dns_observation.get("record_status",{})
    dns_states=[item.get("status") for item in record_status.values() if isinstance(item,dict)]
    dns_adapter=_obs("local_dns_collector","observed" if any(state in {"observed","no_data"} for state in dns_states) else "unavailable",
                     record_types={key:{"status":value.get("status"),"count":len(dns_observation.get("records",{}).get(key,[]))} for key,value in record_status.items() if isinstance(value,dict)},
                     resolved_ip_count=len(dns_observation.get("resolved_ips",[])),error_count=len(dns_observation.get("errors",[])))
    tls_status=tls_observation.get("verification_status") or ("valid" if tls_observation.get("verified") else "unavailable" if tls_observation.get("attempted") else "not_applicable")
    certificate=_obs("local_tls_collector","observed" if tls_observation.get("verified") else "unavailable" if tls_observation.get("attempted") else "not_applicable",
                     verification_status=tls_status,hostname=tls_observation.get("hostname") or hostname,issuer=tls_observation.get("issuer"),
                     subject=tls_observation.get("subject"),not_before=tls_observation.get("not_before"),not_after=tls_observation.get("not_after"),
                     error_kind=tls_observation.get("error_kind"),error=tls_observation.get("error"))
    states=[registration.get("status"),whois.get("status"),*(item.get("status") for item in reputation.values())]
    return {"collector":"domain_intelligence","observed_at":_now(),"status":"completed" if "observed" in states else "unavailable","registered_domain":domain,
            "registration":registration,"whois":whois,"dns":dns_adapter,"certificate":certificate,"reputation":reputation}
