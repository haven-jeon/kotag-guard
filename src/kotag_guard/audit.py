"""Zero-PII compliance audit logger for KoTag Guard."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import Counter, deque
from pathlib import Path
from typing import Any

from .detectors import PiiSpan
from .secrets import SECRET_ENTITY_TYPES, mask_secret_hint


def _fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:10]


class AuditLogger:
    """Stores aggregate metrics and recent PII events without retaining raw PII."""

    def __init__(self, max_events: int = 500, log_file: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        self._events: deque[dict[str, Any]] = deque(maxlen=max_events)
        self._log_file = Path(log_file) if log_file else None
        self._total_requests = 0
        self._blocked_requests = 0
        self._total_spans = 0
        self._sum_detect_ms = 0.0
        self._by_type: Counter[str] = Counter()
        self._by_source: Counter[str] = Counter()

    def record(
        self,
        *,
        request_id: str,
        endpoint: str,
        mode: str,
        action: str,
        model: str,
        spans: list[PiiSpan],
        detect_ms: float,
        total_ms: float,
        blocked_types: list[str] | None = None,
    ) -> dict[str, Any]:
        type_counts = Counter(s.entity_type for s in spans)
        source_counts = Counter(s.source for s in spans)
        event = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "request_id": request_id,
            "endpoint": endpoint,
            "mode": mode,
            "action": action,
            "model": model,
            "detect_ms": round(detect_ms, 2),
            "total_ms": round(total_ms, 2),
            "span_count": len(spans),
            "by_type": dict(type_counts),
            "by_source": dict(source_counts),
            "blocked_types": blocked_types or [],
            "fingerprints": [
                {
                    "type": s.entity_type,
                    "source": s.source,
                    "length": len(s.text),
                    "sha256_10": _fingerprint(s.text),
                    "confidence": round(s.confidence, 3),
                    **({"detail": s.detail} if s.detail else {}),
                    **({"hint": mask_secret_hint(s.text)} if s.entity_type in SECRET_ENTITY_TYPES else {}),
                }
                for s in spans
            ],
        }
        with self._lock:
            self._events.appendleft(event)
            self._total_requests += 1
            if action == "blocked":
                self._blocked_requests += 1
            self._total_spans += len(spans)
            self._sum_detect_ms += detect_ms
            self._by_type.update(type_counts)
            self._by_source.update(source_counts)
            if self._log_file is not None:
                self._log_file.parent.mkdir(parents=True, exist_ok=True)
                with self._log_file.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(event, ensure_ascii=False) + "\n")
        return event

    def summary(self) -> dict[str, Any]:
        with self._lock:
            avg_ms = (self._sum_detect_ms / self._total_requests) if self._total_requests else 0.0
            return {
                "total_requests": self._total_requests,
                "blocked_requests": self._blocked_requests,
                "total_spans_protected": self._total_spans,
                "avg_detect_ms": round(avg_ms, 2),
                "by_type": dict(self._by_type),
                "by_source": dict(self._by_source),
            }

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)[:limit]
