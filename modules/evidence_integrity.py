"""Evidence content digests and a local SHA-256 linked log.

This detects changes to stored evidence when compared with an independently retained
log. It is not a digital signature or legal chain-of-custody service.
"""
from __future__ import annotations

import hashlib
import json

_ZERO_HASH = "0" * 64


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def build_integrity_log(evidence: list[dict]) -> dict:
    previous = _ZERO_HASH
    entries = []
    for sequence, item in enumerate(evidence, 1):
        evidence_hash = hashlib.sha256(_canonical(item)).hexdigest()
        entry_payload = {"sequence": sequence, "evidence_id": item.get("id"), "evidence_sha256": evidence_hash, "previous_hash": previous}
        entry_hash = hashlib.sha256(_canonical(entry_payload)).hexdigest()
        entry = {**entry_payload, "entry_sha256": entry_hash}
        entries.append(entry)
        previous = entry_hash
    return {"algorithm": "SHA-256", "entry_count": len(entries), "head_sha256": previous, "entries": entries}


def verify_integrity_log(evidence: list[dict], log: dict | None) -> dict:
    if not isinstance(log, dict) or not isinstance(log.get("entries"), list):
        return {"verified": False, "checked": 0, "error": "Evidence integrity log is unavailable or malformed."}
    expected = build_integrity_log(evidence if isinstance(evidence, list) else [])
    if log.get("algorithm") != expected["algorithm"]:
        return {"verified": False, "checked": 0, "error": "Unsupported integrity algorithm."}
    if log.get("entries") != expected["entries"] or log.get("entry_count") != expected["entry_count"] or log.get("head_sha256") != expected["head_sha256"]:
        return {"verified": False, "checked": min(len(log["entries"]), len(expected["entries"])), "error": "Evidence or linked integrity log entries do not match."}
    return {"verified": True, "checked": expected["entry_count"], "head_sha256": expected["head_sha256"], "error": None}


def _case_records(evidence: list[dict], timeline: list[dict], artifacts: list[dict]) -> list[tuple[str, str, str, dict]]:
    records=[]
    for item in evidence if isinstance(evidence,list) else []:
        if isinstance(item,dict) and item.get("id"):
            records.append((str(item.get("observed_at", "")),"evidence",str(item["id"]),item))
    for item in timeline if isinstance(timeline,list) else []:
        if isinstance(item,dict) and item.get("id"):
            records.append((str(item.get("time", "")),"timeline",str(item["id"]),item))
    for item in artifacts if isinstance(artifacts,list) else []:
        if isinstance(item,dict) and item.get("artifact_id") and item.get("artifact_type") != "report_pdf":
            records.append((str(item.get("created_at", "")),"artifact",str(item["artifact_id"]),item))
    records.sort(key=lambda row:(row[0],row[1],row[2]))
    return [(kind,record_id,value) for _,kind,record_id,value in records]


def build_investigation_integrity_log(evidence: list[dict], timeline: list[dict], artifacts: list[dict]) -> dict:
    """Hash evidence, timeline events and non-report artifacts in one deterministic chain.

    Report PDF bytes are independently SHA-256 hashed and verified by report metadata;
    including the PDF in the report's own chain would create a self-referential digest.
    """
    previous=_ZERO_HASH; entries=[]
    for sequence,(record_type,record_id,value) in enumerate(_case_records(evidence,timeline,artifacts),1):
        content_hash=hashlib.sha256(_canonical(value)).hexdigest()
        payload={"sequence":sequence,"record_type":record_type,"record_id":record_id,
                 "content_sha256":content_hash,"previous_hash":previous}
        entry_hash=hashlib.sha256(_canonical(payload)).hexdigest()
        entries.append({**payload,"entry_sha256":entry_hash}); previous=entry_hash
    return {"algorithm":"SHA-256","entry_count":len(entries),"head_sha256":previous,"entries":entries}


def verify_investigation_integrity_log(evidence: list[dict], timeline: list[dict], artifacts: list[dict], log: dict | None) -> dict:
    if not isinstance(log,dict) or not isinstance(log.get("entries"),list):
        return {"verified":False,"checked":0,"error":"Investigation integrity chain is unavailable or malformed."}
    expected=build_investigation_integrity_log(evidence,timeline,artifacts)
    if log.get("algorithm")!=expected["algorithm"]:
        return {"verified":False,"checked":0,"error":"Unsupported investigation integrity algorithm."}
    if log.get("entries")!=expected["entries"] or log.get("entry_count")!=expected["entry_count"] or log.get("head_sha256")!=expected["head_sha256"]:
        return {"verified":False,"checked":min(len(log["entries"]),len(expected["entries"])),"error":"Evidence, timeline, or artifact metadata do not match the retained chain."}
    return {"verified":True,"checked":expected["entry_count"],"head_sha256":expected["head_sha256"],"error":None}
