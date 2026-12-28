"""Microsoft Presidio REST API compatibility (/analyze and /anonymize)."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from .detectors import ALL_TYPES, HybridPiiDetector, PolicyConfig

KOTAG_TO_PRESIDIO: dict[str, str] = {
    "NAME": "PERSON",
    "PHONE": "PHONE_NUMBER",
    "EMAIL": "EMAIL_ADDRESS",
    "RRN": "KR_RRN",
    "CARD": "CREDIT_CARD",
    "ACCOUNT": "KR_BANK_ACCOUNT",
    "ADDRESS": "LOCATION",
    "API_KEY": "API_KEY",
    "PRIVATE_KEY": "PRIVATE_KEY",
    "BIZ_REG": "KR_BIZ_REG",
    "CUSTOM": "CUSTOM",
}

PRESIDIO_TO_KOTAG: dict[str, str] = {
    **{v: k for k, v in KOTAG_TO_PRESIDIO.items()},
    **{k: k for k in ALL_TYPES},
    "US_SSN": "RRN",
    "IBAN_CODE": "ACCOUNT",
    "NRP": "NAME",
}


def map_presidio_entities(entities: list[str] | None) -> list[str] | None:
    if not entities:
        return None
    mapped: list[str] = []
    for ent in entities:
        key = ent.strip().upper()
        k = PRESIDIO_TO_KOTAG.get(key)
        if k and k not in mapped:
            mapped.append(k)
    return mapped


def analyze_presidio(
    text: str,
    detector: HybridPiiDetector,
    base_policy: PolicyConfig,
    *,
    entities: list[str] | None = None,
    score_threshold: float | None = None,
    return_decision_process: bool = False,
) -> list[dict[str, Any]]:
    mapped_types = map_presidio_entities(entities)
    pol = replace(
        base_policy,
        types=mapped_types if mapped_types is not None else base_policy.types,
        min_confidence=score_threshold if score_threshold is not None else base_policy.min_confidence,
        block_types=list(base_policy.block_types),
        allowlist=list(base_policy.allowlist),
        denylist=list(base_policy.denylist),
    )
    spans, _ = detector.detect(text, pol)
    results: list[dict[str, Any]] = []
    for sp in spans:
        ent_name = KOTAG_TO_PRESIDIO.get(sp.entity_type, sp.entity_type)
        item: dict[str, Any] = {
            "entity_type": ent_name,
            "start": sp.start,
            "end": sp.end,
            "score": round(float(sp.confidence), 4),
        }
        if return_decision_process:
            expl: dict[str, Any] = {
                "recognizer": f"kotag_guard.{sp.source}",
                "original_score": round(float(sp.confidence), 4),
                "kotag_type": sp.entity_type,
            }
            if sp.detail:
                expl["detail"] = sp.detail
            item["analysis_explanation"] = expl
        results.append(item)
    return results


def _apply_operator(original: str, entity_type: str, cfg: dict[str, Any]) -> tuple[str, str]:
    op = str(cfg.get("type", "replace")).lower()
    if op == "redact":
        return "", "redact"
    if op == "mask":
        mask_char = str(cfg.get("masking_char", "*")) or "*"
        chars_to_mask = cfg.get("chars_to_mask")
        from_end = bool(cfg.get("from_end", False))
        n = len(original) if chars_to_mask is None else max(0, min(len(original), int(chars_to_mask)))
        if from_end:
            return original[: len(original) - n] + (mask_char * n), "mask"
        return (mask_char * n) + original[n:], "mask"
    if op == "hash":
        import hashlib

        return hashlib.sha256(original.encode("utf-8")).hexdigest()[:16], "hash"
    new_value = cfg.get("new_value")
    if isinstance(new_value, str):
        return new_value, "replace"
    return f"<{entity_type}>", "replace"


def anonymize_presidio(
    text: str,
    analyzer_results: list[dict[str, Any]],
    anonymizers: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Apply Presidio-style anonymizer operators and return {text, items}."""
    if not text or not analyzer_results:
        return {"text": text, "items": []}

    ops = anonymizers or {}
    default_cfg = ops.get("DEFAULT", {"type": "replace"})
    # Deduplicate overlapping spans (keep earliest, longer span) and apply from left to right.
    sorted_spans = sorted(
        analyzer_results,
        key=lambda r: (int(r["start"]), -(int(r["end"]) - int(r["start"]))),
    )
    clean_spans: list[dict[str, Any]] = []
    cursor = 0
    for sp in sorted_spans:
        s, e = int(sp["start"]), int(sp["end"])
        if s < cursor or e <= s or e > len(text):
            continue
        clean_spans.append(sp)
        cursor = e

    out_parts: list[str] = []
    items: list[dict[str, Any]] = []
    orig_pos = 0
    new_pos = 0
    for sp in clean_spans:
        s, e = int(sp["start"]), int(sp["end"])
        ent = str(sp["entity_type"])
        gap = text[orig_pos:s]
        out_parts.append(gap)
        new_pos += len(gap)

        cfg = ops.get(ent, default_cfg)
        replacement, op_name = _apply_operator(text[s:e], ent, cfg)
        out_parts.append(replacement)
        items.append(
            {
                "operator": op_name,
                "entity_type": ent,
                "start": new_pos,
                "end": new_pos + len(replacement),
                "text": replacement,
            }
        )
        new_pos += len(replacement)
        orig_pos = e

    out_parts.append(text[orig_pos:])
    return {"text": "".join(out_parts), "items": items}
