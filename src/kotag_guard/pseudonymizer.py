"""Session-scoped pseudonymization with TTL/LRU cap, redaction, and SSE rehydration."""

from __future__ import annotations

import copy
import re
import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from .detectors import HybridPiiDetector, PiiSpan, PolicyConfig

PLACEHOLDER_OPEN = "⟦"
PLACEHOLDER_CLOSE = "⟧"
PLACEHOLDER_RE = re.compile(r"⟦[A-Z0-9_]+_\d+⟧")


def _normalize_key(entity_type: str, text: str) -> tuple[str, str]:
    cleaned = re.sub(r"\s+", " ", text.strip())
    return entity_type, cleaned


class SessionVault:
    """Thread-safe bidirectional mapping from PII originals to session placeholders with TTL & LRU cap."""

    def __init__(self, ttl_seconds: int = 3600, max_sessions: int = 10_000) -> None:
        self.ttl_seconds = max(1, ttl_seconds)
        self.max_sessions = max(1, max_sessions)
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def _gc_locked(self, now: float) -> None:
        expired = [sid for sid, state in self._sessions.items() if now - state["updated_at"] > self.ttl_seconds]
        for sid in expired:
            del self._sessions[sid]
        while len(self._sessions) > self.max_sessions:
            self._sessions.popitem(last=False)

    def _get_or_create_locked(self, session_id: str) -> dict[str, Any]:
        now = time.time()
        self._gc_locked(now)
        state = self._sessions.get(session_id)
        if state is None:
            while len(self._sessions) >= self.max_sessions:
                self._sessions.popitem(last=False)
            state = {
                "updated_at": now,
                "counters": {},
                "key_to_token": {},
                "token_to_orig": {},
            }
            self._sessions[session_id] = state
        else:
            state["updated_at"] = now
            self._sessions.move_to_end(session_id)
        return state

    def assign(self, session_id: str, entity_type: str, original_text: str) -> str:
        key = _normalize_key(entity_type, original_text)
        with self._lock:
            state = self._get_or_create_locked(session_id)
            token = state["key_to_token"].get(key)
            if token is None:
                n = state["counters"].get(entity_type, 0) + 1
                state["counters"][entity_type] = n
                token = f"{PLACEHOLDER_OPEN}{entity_type}_{n}{PLACEHOLDER_CLOSE}"
                state["key_to_token"][key] = token
                state["token_to_orig"][token] = original_text
            return token

    def get_mapping(self, session_id: str) -> dict[str, str]:
        with self._lock:
            now = time.time()
            self._gc_locked(now)
            state = self._sessions.get(session_id)
            if state is None:
                return {}
            state["updated_at"] = now
            self._sessions.move_to_end(session_id)
            return dict(state["token_to_orig"])

    def session_count(self) -> int:
        with self._lock:
            self._gc_locked(time.time())
            return len(self._sessions)


@dataclass
class ProcessResult:
    original: str
    transformed: str
    spans: list[PiiSpan]
    mapping: dict[str, str]
    blocked: bool
    blocked_types: list[str]
    detect_ms: float


def _apply_spans(
    text: str,
    spans: list[PiiSpan],
    mode: str,
    vault: SessionVault,
    session_id: str,
) -> str:
    if not spans:
        return text
    parts: list[str] = []
    last = 0
    for sp in spans:
        parts.append(text[last:sp.start])
        if mode == "redact":
            parts.append(f"[{sp.entity_type}]")
        else:
            parts.append(vault.assign(session_id, sp.entity_type, sp.text))
        last = sp.end
    parts.append(text[last:])
    return "".join(parts)


class StreamingRehydrator:
    """Restores ⟦TYPE_N⟧ placeholders across arbitrary token/SSE chunk boundaries."""

    def __init__(self, mapping: dict[str, str], max_buffer: int = 32) -> None:
        self.mapping = mapping
        self.max_buffer = max_buffer
        self._buf = ""

    def feed(self, chunk: str) -> str:
        if not chunk or not self.mapping:
            return chunk
        out: list[str] = []
        for ch in chunk:
            if self._buf:
                self._buf += ch
                if ch == PLACEHOLDER_CLOSE:
                    out.append(self.mapping.get(self._buf, self._buf))
                    self._buf = ""
                elif ch == PLACEHOLDER_OPEN:
                    out.append(self._buf[:-1])
                    self._buf = ch
                elif ch.isspace() or len(self._buf) > self.max_buffer:
                    out.append(self._buf)
                    self._buf = ""
            elif ch == PLACEHOLDER_OPEN:
                self._buf = ch
            else:
                out.append(ch)
        return "".join(out)

    def flush(self) -> str:
        rem = self._buf
        self._buf = ""
        return rem


def rehydrate_text(text: str, mapping: dict[str, str]) -> str:
    if not text or not mapping or PLACEHOLDER_OPEN not in text:
        return text
    return PLACEHOLDER_RE.sub(lambda m: mapping.get(m.group(0), m.group(0)), text)


class PiiProcessor:
    """Coordinates detection, policy enforcement, pseudonymization, and rehydration."""

    def __init__(self, detector: HybridPiiDetector, vault: SessionVault | None = None) -> None:
        self.detector = detector
        self.vault = vault or SessionVault()

    def process_text(
        self,
        text: str,
        policy: PolicyConfig,
        session_id: str | None = None,
    ) -> ProcessResult:
        sid = session_id or f"req-{uuid.uuid4().hex[:12]}"
        spans, detect_ms = self.detector.detect(text, policy)
        block_set = set(policy.block_types)
        blocked_types = sorted({s.entity_type for s in spans if policy.mode == "block" and s.entity_type in block_set})
        if policy.mode == "block" and not block_set and spans:
            blocked_types = sorted({s.entity_type for s in spans})
        blocked = bool(blocked_types)

        transformed = _apply_spans(text, spans, "redact" if blocked else policy.mode, self.vault, sid)
        mapping = self.vault.get_mapping(sid) if policy.mode == "pseudonymize" and not blocked else {}
        return ProcessResult(
            original=text,
            transformed=transformed,
            spans=spans,
            mapping=mapping,
            blocked=blocked,
            blocked_types=blocked_types,
            detect_ms=detect_ms,
        )

    def process_messages(
        self,
        messages: list[dict[str, Any]],
        policy: PolicyConfig,
        session_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], list[PiiSpan], dict[str, str], bool, list[str], float]:
        sid = session_id or f"req-{uuid.uuid4().hex[:12]}"
        out_messages: list[dict[str, Any]] = []
        all_spans: list[PiiSpan] = []
        total_detect_ms = 0.0
        blocked_types_set: set[str] = set()
        block_set = set(policy.block_types)

        for msg in messages:
            cloned = copy.deepcopy(msg)
            content = cloned.get("content")
            if isinstance(content, str) and content:
                spans, ms = self.detector.detect(content, policy)
                total_detect_ms += ms
                all_spans.extend(spans)
                if policy.mode == "block":
                    for s in spans:
                        if not block_set or s.entity_type in block_set:
                            blocked_types_set.add(s.entity_type)
                cloned["content"] = _apply_spans(
                    content,
                    spans,
                    "redact" if policy.mode == "block" else policy.mode,
                    self.vault,
                    sid,
                )
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                        t = part["text"]
                        spans, ms = self.detector.detect(t, policy)
                        total_detect_ms += ms
                        all_spans.extend(spans)
                        if policy.mode == "block":
                            for s in spans:
                                if not block_set or s.entity_type in block_set:
                                    blocked_types_set.add(s.entity_type)
                        part["text"] = _apply_spans(
                            t,
                            spans,
                            "redact" if policy.mode == "block" else policy.mode,
                            self.vault,
                            sid,
                        )
            out_messages.append(cloned)

        blocked_types = sorted(blocked_types_set)
        blocked = bool(blocked_types)
        mapping = self.vault.get_mapping(sid) if policy.mode == "pseudonymize" and not blocked else {}
        return out_messages, all_spans, mapping, blocked, blocked_types, round(total_detect_ms, 2)
