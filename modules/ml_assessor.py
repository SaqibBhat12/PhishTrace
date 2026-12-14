"""Optional, offline Random Forest URL-pattern advisory (separate from rule risk)."""
from __future__ import annotations

from functools import lru_cache
import hashlib
import json
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

import config
from modules.url_features import extract_url_features

MODEL_DIR=Path(__file__).resolve().parents[1]/"evaluation"/"results"/"user_contributed_2026-11-final"
MODEL_PATH=MODEL_DIR/"candidate_model.joblib"
CARD_PATH=MODEL_DIR/"model_card.json"


@lru_cache(maxsize=1)
def _load_candidate():
    card=json.loads(CARD_PATH.read_text(encoding="utf-8"))
    digest=hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()
    if digest!=card.get("artifact_sha256"):
        raise ValueError("The saved model hash does not match its model card.")
    import joblib
    return joblib.load(MODEL_PATH),card


def assess_url(url: str) -> dict:
    """Classify URL structure only; never changes evidence score or verdict."""
    if not config.ML_ENABLED:
        return {"status":"disabled","model":"random_forest_url_v1","prediction":None,
                "explanation":"The optional URL-model advisory is disabled."}
    try:
        model,card=_load_candidate()
        vector,_=extract_url_features(url)
        score=float(model.predict_proba([vector])[0][1])
        threshold=float(card["validation_threshold"])
        phishing=score>=threshold
        return {"status":"completed","model":"random_forest_url_v1",
                "prediction":"PHISHING_LIKE_URL" if phishing else "NO_PHISHING_LIKE_URL_PATTERN",
                "model_score":score,"model_score_scale":"0_to_1_uncalibrated",
                "threshold":threshold,"positive_label":"phishing",
                "explanation":"The URL-only Random Forest flagged a phishing-like pattern." if phishing else "The URL-only Random Forest did not flag a phishing-like pattern; this is not a safety finding.",
                "advisory_only":True,"dataset_sha256":card.get("dataset_sha256"),
                "artifact_sha256":card.get("artifact_sha256"),"model_version":card.get("model_version")}
    except Exception as exc:
        return {"status":"unavailable","model":"random_forest_url_v1","prediction":None,
                "explanation":f"The optional URL-model advisory is unavailable ({type(exc).__name__}). Rule-based analysis continues independently."}


def assess_redirect_chain(submitted_url: str, redirects: dict | None) -> dict:
    """Score the submitted URL and every observed redirect destination offline.

    Redirect targets are only passed to URL feature extraction; this function never
    makes a network request. Raw destination URLs are deliberately omitted from the
    returned summary because they may contain investigation tokens or identifiers.
    """
    candidates: list[tuple[str, int | None, str]] = [(submitted_url, None, "submitted URL")]
    redirect_data = redirects if isinstance(redirects, dict) else {}
    for index, hop in enumerate(redirect_data.get("redirects", []), 1):
        if isinstance(hop, dict):
            destination = hop.get("destination_url")
            if isinstance(destination, str) and destination:
                candidates.append((destination, index, f"redirect destination {index}"))
    final_url = redirect_data.get("final_url")
    if isinstance(final_url, str) and final_url:
        candidates.append((final_url, None, "final destination"))

    # Ad/click-tracker URLs commonly carry their next destination in a query
    # parameter. Decode and score those URL strings as data only; do not follow them.
    source_candidates = list(candidates)
    for source, hop_index, source_role in source_candidates:
        try:
            fields = parse_qsl(urlsplit(source).query, keep_blank_values=False, max_num_fields=40)
        except (TypeError, ValueError):
            continue
        for key, value in fields:
            decoded = value
            for _ in range(3):
                try:
                    parsed_value = urlsplit(decoded)
                except ValueError:
                    break
                if parsed_value.scheme.lower() in {"http", "https"} and parsed_value.hostname:
                    candidates.append((decoded, hop_index, f"embedded URL ({key[:32]}) from {source_role}"))
                    break
                next_value = unquote(decoded)
                if next_value == decoded:
                    break
                decoded = next_value
            if len(candidates) >= 60:
                break
        if len(candidates) >= 60:
            break

    seen: set[str] = set()
    assessments = []
    full_results = []
    for candidate, hop_index, role in candidates:
        try:
            parsed = urlsplit(candidate)
            key = urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", parsed.query, ""))
        except (TypeError, ValueError):
            key = candidate
        if key in seen:
            continue
        seen.add(key)
        result = assess_url(candidate)
        full_results.append(result)
        assessments.append({"role": role, "hop_index": hop_index, "status": result.get("status"),
                            "prediction": result.get("prediction"), "model_score": result.get("model_score"),
                            "threshold": result.get("threshold"), "explanation": result.get("explanation")})

    completed = [item for item in assessments if item.get("status") == "completed" and isinstance(item.get("model_score"), (int, float))]
    if not completed:
        base = full_results[0] if full_results else assess_url(submitted_url)
        base.update({"urls_assessed": len(assessments), "chain_assessments": assessments,
                     "strongest_match": None})
        return base

    strongest = max(completed, key=lambda item: float(item["model_score"]))
    threshold = float(strongest.get("threshold") or 0.5)
    flagged = float(strongest["model_score"]) >= threshold
    strongest_position = assessments.index(strongest)
    base = dict(full_results[strongest_position])
    base.update({"status": "completed", "prediction": "PHISHING_LIKE_URL" if flagged else "NO_PHISHING_LIKE_URL_PATTERN",
                 "model_score": float(strongest["model_score"]), "model_score_scale": "0_to_1_uncalibrated",
                 "threshold": threshold, "explanation": ("The URL-only Random Forest flagged a phishing-like pattern in the " + strongest["role"] + "." if flagged else "The URL-only Random Forest did not flag a phishing-like pattern in the observed URLs; this is not a safety finding."),
                 "urls_assessed": len(assessments), "chain_assessments": assessments,
                 "strongest_match": {"role": strongest["role"], "hop_index": strongest["hop_index"]}})
    return base
