"""Prepare a provenance-preserving, domain-deduplicated CSV without fetching URLs."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from modules.registered_domain import registered_domain
from modules.url_analyzer import analyze_url
from modules.url_features import FEATURE_NAMES, features_from_analysis


def _rows(path: Path, kind: str):
    if kind == "openphish":
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                yield {"url": line.strip(), "label": "1", "category": "confirmed_phishing"}
    elif kind == "phishtank":
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                verified = str(row.get("verified", "yes")).strip().lower() in {"yes", "true", "1"}
                online = str(row.get("online", "yes")).strip().lower() in {"yes", "true", "1"}
                if verified and online and row.get("url"):
                    yield {**row, "label": "1", "category": row.get("category") or "confirmed_phishing",
                           "source_timestamp": row.get("submission_time") or row.get("verification_time") or ""}
    elif kind == "phiusiil":
        # UCI PhiUSIIL convention is reversed from this project: source label 1 is
        # legitimate and 0 is phishing. Normalize our internal convention to 1=phish.
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                source_label = str(row.get("label", "")).strip()
                if source_label not in {"0", "1"} or not row.get("URL"):
                    continue
                phishing = "1" if source_label == "0" else "0"
                yield {"url": row["URL"], "label": phishing,
                       "category": "confirmed_phishing" if phishing == "1" else "benign",
                       "source_label": source_label}
    else:
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                yield row


def prepare(sources: list[dict], output: Path, manifest_path: Path):
    kept, rejected, seen_urls, conflicting_urls = [], [], {}, set()
    manifest_sources = []
    for source in sources:
        path = Path(source["path"])
        kind = source["format"]
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest_sources.append({"path": str(path.resolve()), "format": kind, "sha256": digest,
                                 "source_name": source["name"], "collected_at": source["collected_at"],
                                 "terms_reference": source.get("terms_reference", "unspecified; analyst must verify permission")})
        for row_number, row in enumerate(_rows(path, kind), start=1):
            raw_url = str(row.get("url", "")).strip()
            label = "" if kind == "urlhaus" else str(row.get("label", "")).strip().lower()
            if label in {"benign", "legitimate", "0", "false"}: label = "0"
            elif label in {"phishing", "phish", "1", "true"}: label = "1"
            elif kind == "urlhaus": label = ""
            if not raw_url:
                rejected.append({"source": source["name"], "row": row_number, "reason": "missing_url"}); continue
            if label not in {"0", "1", ""}:
                rejected.append({"source": source["name"], "row": row_number, "reason": "unsupported_label"}); continue
            try:
                parsed = analyze_url(raw_url)
            except ValueError as exc:
                rejected.append({"source": source["name"], "row": row_number, "reason": f"invalid_url:{exc}"}); continue
            normalized = parsed["normalized_url"]
            if normalized in conflicting_urls:
                rejected.append({"source": source["name"], "row": row_number, "reason": "conflicting_duplicate_url"}); continue
            if normalized in seen_urls:
                old_index, old_label = seen_urls[normalized]
                if old_label != label and old_label in {"0", "1"} and label in {"0", "1"}:
                    previous = kept[old_index]
                    rejected.append({"source": previous["source"], "row": previous["source_row"], "reason": "conflicting_duplicate_url"})
                    rejected.append({"source": source["name"], "row": row_number, "reason": "conflicting_duplicate_url"})
                    kept.pop(old_index)
                    for duplicate_url, (index, old_value) in list(seen_urls.items()):
                        if index > old_index:
                            seen_urls[duplicate_url] = (index - 1, old_value)
                    del seen_urls[normalized]
                    conflicting_urls.add(normalized)
                else:
                    rejected.append({"source": source["name"], "row": row_number, "reason": "duplicate_normalized_url"})
                continue
            host = parsed["hostname"]
            domain = parsed.get("registered_domain") or registered_domain(host) or host
            model_features, rule_score = features_from_analysis(raw_url, parsed)
            kept.append({"url": normalized, "label": label, "category": row.get("category") or source.get("category") or ("unknown" if label == "" else "phishing" if label == "1" else "benign"),
                         "source": source["name"], "collected_at": source["collected_at"], "source_row": row_number,
                         "source_timestamp": row.get("source_timestamp", ""), "hostname": host, "group_domain": domain,
                         "url_sha256": hashlib.sha256(normalized.encode()).hexdigest(),
                         "model_features": model_features, "rule_url_score": rule_score})
            seen_urls[normalized] = (len(kept) - 1, label)
    output.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["url", "label", "category", "source", "collected_at", "source_row", "source_timestamp", "hostname", "group_domain", "url_sha256"] + [f"feature_{name}" for name in FEATURE_NAMES] + ["rule_url_score"]
    with output.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames); writer.writeheader()
        for item in kept:
            row={key:value for key,value in item.items() if key!="model_features"}
            row.update({f"feature_{name}":value for name,value in zip(FEATURE_NAMES,item["model_features"])})
            writer.writerow(row)
    manifest = {"schema_version": 1, "prepared_at": date.today().isoformat(), "row_count": len(kept),
                "binary_labeled_count": sum(item["label"] in {"0", "1"} for item in kept),
                "label_counts": {label: sum(item["label"] == label for item in kept) for label in ("0", "1", "")},
                "internal_label_convention": "1=phishing, 0=legitimate; PhiUSIIL source labels are inverted from its documented 0=phishing, 1=legitimate convention",
                "model_features": list(FEATURE_NAMES),
                "rejected_count": len(rejected), "sources": manifest_sources, "deduplication": "normalized URL exact; evaluation split groups by PSL registered domain (host fallback for reserved/unknown suffixes)",
                "urlhaus_note": "URLhaus reports malware distribution, not phishing. Its records are unlabeled for the phishing-vs-benign task and excluded from binary evaluation."}
    manifest_path.write_text(json.dumps({**manifest, "rejections": rejected}, indent=2), encoding="utf-8")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="append", nargs=5, metavar=("FORMAT", "NAME", "DATE", "TERMS_URL", "PATH"), required=True,
                        help="Repeat: FORMAT is csv, benign-csv, phishtank, phiusiil, openphish, or urlhaus. CSV requires url,label; PhiUSIIL labels are inverted to 1=phishing; URLhaus rows remain unlabeled.")
    parser.add_argument("--output", type=Path, default=Path("evaluation/data/prepared.csv"))
    parser.add_argument("--manifest", type=Path, default=Path("evaluation/data/manifest.json"))
    args = parser.parse_args()
    sources=[]
    for fmt, name, collected, terms, path in args.source:
        fmt=fmt.lower()
        if fmt not in {"csv", "benign-csv", "phishtank", "phiusiil", "openphish", "urlhaus"}:
            parser.error(f"unsupported format: {fmt}")
        sources.append({"format": "csv" if fmt == "benign-csv" else fmt, "name": name, "collected_at": collected,
                        "terms_reference": terms, "path": path, "category": "benign" if fmt == "benign-csv" else None})
    print(json.dumps(prepare(sources, args.output, args.manifest), indent=2))


if __name__ == "__main__": main()
