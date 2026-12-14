from __future__ import annotations
from datetime import datetime,timezone
import socket,ssl
from modules.safe_network import resolve_public

RECORD_TYPES=("A","AAAA","MX","NS","TXT")

def utc_now(): return datetime.now(timezone.utc).isoformat()

def analyze_domain(hostname:str,port:int=443)->dict:
    result={"hostname":hostname,"observed_at":utc_now(),"records":{},"record_status":{},"resolved_ips":[],"tls":{"attempted":False,"verified":False,"error":"TLS inspection is performed only for HTTPS URLs."},"errors":[]}
    try:
        result["resolved_ips"]=resolve_public(hostname,port)
    except Exception as exc:
        result["errors"].append({"type":"address_resolution","observed_at":utc_now(),"error":str(exc)[:250]})
    try:
        import dns.resolver
        resolver=dns.resolver.Resolver(); resolver.timeout=2.0; resolver.lifetime=3.0
        for record_type in RECORD_TYPES:
            observed_at=utc_now()
            try:
                answer=resolver.resolve(hostname,record_type,raise_on_no_answer=False)
                values=[record.to_text() for record in answer] if answer.rrset else []
                status="observed" if values else "no_data"
                result["records"][record_type]=values
                result["record_status"][record_type]={"status":status,"observed_at":observed_at,"error":None}
            except Exception as exc:
                message=type(exc).__name__+": "+str(exc)[:200]
                result["records"][record_type]=[]
                result["record_status"][record_type]={"status":"error","observed_at":observed_at,"error":message}
                result["errors"].append({"type":f"dns_{record_type}","observed_at":observed_at,"error":message})
    except ImportError:
        observed_at=utc_now()
        result["errors"].append({"type":"dns_library","observed_at":observed_at,"error":"dnspython is not installed; DNS record queries were unavailable."})
        for record_type in RECORD_TYPES:
            result["records"][record_type]=[]
            result["record_status"][record_type]={"status":"unavailable","observed_at":observed_at,"error":"dnspython is not installed."}
    return result

def inspect_tls(hostname:str,port:int=443)->dict:
    observation={"attempted":True,"verified":False,"observed_at":utc_now()}
    try:
        addresses=resolve_public(hostname,port)
        context=ssl.create_default_context(); last_error=None
        for address in addresses:
            try:
                with socket.create_connection((address,port),timeout=4) as raw:
                    with context.wrap_socket(raw,server_hostname=hostname) as tls:
                        cert=tls.getpeercert()
                        observation.update({"verified":True,"subject":cert.get("subject",[]),"issuer":cert.get("issuer",[]),"not_before":cert.get("notBefore"),"not_after":cert.get("notAfter"),"protocol":tls.version(),"cipher":tls.cipher()[0] if tls.cipher() else None})
                        return observation
            except Exception as exc: last_error=exc
        raise last_error or OSError("No public address could be checked")
    except Exception as exc:
        observation["error"]=type(exc).__name__+": "+str(exc)[:250]
        return observation
