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
from .secrets import PROVIDER_REVOKE_URLS, SECRET_ENTITY_TYPES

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


def collect_revoke_urls(spans: list[PiiSpan]) -> dict[str, str]:
    """Return provider revoke URLs for detected secret spans."""
    urls: dict[str, str] = {}
    for sp in spans:
        if sp.entity_type in SECRET_ENTITY_TYPES and sp.detail:
            url = PROVIDER_REVOKE_URLS.get(sp.detail)
            if url:
                urls[sp.detail] = url
    return urls


def _redact_label(sp: PiiSpan) -> str:
    if sp.entity_type in SECRET_ENTITY_TYPES:
        tag = sp.detail.upper() if sp.detail else sp.entity_type
        return f"[REDACTED:{tag}]"
    return f"[{sp.entity_type}]"


def _blocked_types_for_spans(spans: list[PiiSpan], policy: PolicyConfig) -> list[str]:
    blocked: set[str] = set()
    block_set = set(policy.block_types)
    for sp in spans:
        if sp.entity_type in SECRET_ENTITY_TYPES and policy.secret_policy == "block":
            blocked.add(sp.entity_type)
        elif policy.mode == "block" and (not block_set or sp.entity_type in block_set):
            blocked.add(sp.entity_type)
    return sorted(blocked)


def _apply_spans(
    text: str,
    spans: list[PiiSpan],
    mode: str,
    vault: SessionVault,
    session_id: str,
    secret_policy: str = "block",
) -> str:
    if not spans:
        return text
    parts: list[str] = []
    last = 0
    for sp in spans:
        parts.append(text[last:sp.start])
        is_secret = sp.entity_type in SECRET_ENTITY_TYPES
        if is_secret and secret_policy != "follow_mode":
            parts.append(_redact_label(sp))
        elif mode == "redact":
            parts.append(_redact_label(sp))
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

    def _process_str(
        self,
        text: str,
        policy: PolicyConfig,
        sid: str,
        all_spans: list[PiiSpan],
        blocked_types_set: set[str],
    ) -> tuple[str, float]:
        if not text:
            return text, 0.0
        spans, ms = self.detector.detect(text, policy)
        all_spans.extend(spans)
        blocked_types_set.update(_blocked_types_for_spans(spans, policy))
        effective_mode = "redact" if policy.mode == "block" else policy.mode
        transformed = _apply_spans(
            text,
            spans,
            effective_mode,
            self.vault,
            sid,
            secret_policy=policy.secret_policy,
        )
        return transformed, ms

    def _process_value(
        self,
        value: Any,
        policy: PolicyConfig,
        sid: str,
        all_spans: list[PiiSpan],
        blocked_types_set: set[str],
    ) -> tuple[Any, float]:
        if isinstance(value, str):
            return self._process_str(value, policy, sid, all_spans, blocked_types_set)
        total_ms = 0.0
        if isinstance(value, list):
            out_list = []
            for item in value:
                new_item, ms = self._process_value(item, policy, sid, all_spans, blocked_types_set)
                total_ms += ms
                out_list.append(new_item)
            return out_list, total_ms
        if isinstance(value, dict):
            out_dict: dict[str, Any] = {}
            for k, v in value.items():
                new_v, ms = self._process_value(v, policy, sid, all_spans, blocked_types_set)
                total_ms += ms
                out_dict[k] = new_v
            return out_dict, total_ms
        return value, 0.0

    def process_text(
        self,
        text: str,
        policy: PolicyConfig,
        session_id: str | None = None,
    ) -> ProcessResult:
        sid = session_id or f"req-{uuid.uuid4().hex[:12]}"
        spans, detect_ms = self.detector.detect(text, policy)
        blocked_types = _blocked_types_for_spans(spans, policy)
        blocked = bool(blocked_types)

        transformed = _apply_spans(
            text,
            spans,
            "redact" if (blocked or policy.mode == "block") else policy.mode,
            self.vault,
            sid,
            secret_policy=policy.secret_policy,
        )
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

        for msg in messages:
            cloned = copy.deepcopy(msg)
            content = cloned.get("content")
            if isinstance(content, str) and content:
                cloned["content"], ms = self._process_str(content, policy, sid, all_spans, blocked_types_set)
                total_detect_ms += ms
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                        part["text"], ms = self._process_str(part["text"], policy, sid, all_spans, blocked_types_set)
                        total_detect_ms += ms

            tool_calls = cloned.get("tool_calls")
            if isinstance(tool_calls, list):
                for tc in tool_calls:
                    if isinstance(tc, dict):
                        fn = tc.get("function")
                        if isinstance(fn, dict) and "arguments" in fn:
                            fn["arguments"], ms = self._process_value(
                                fn["arguments"], policy, sid, all_spans, blocked_types_set
                            )
                            total_detect_ms += ms

            func_call = cloned.get("function_call")
            if isinstance(func_call, dict) and "arguments" in func_call:
                func_call["arguments"], ms = self._process_value(
                    func_call["arguments"], policy, sid, all_spans, blocked_types_set
                )
                total_detect_ms += ms

            out_messages.append(cloned)

        blocked_types = sorted(blocked_types_set)
        blocked = bool(blocked_types)
        mapping = self.vault.get_mapping(sid) if policy.mode == "pseudonymize" and not blocked else {}
        return out_messages, all_spans, mapping, blocked, blocked_types, round(total_detect_ms, 2)

    def process_anthropic_payload(
        self,
        body: dict[str, Any],
        policy: PolicyConfig,
        session_id: str | None = None,
    ) -> tuple[dict[str, Any], list[PiiSpan], dict[str, str], bool, list[str], float]:
        """Sanitize an Anthropic /v1/messages request body (system, messages, tool_use, tool_result)."""
        sid = session_id or f"req-{uuid.uuid4().hex[:12]}"
        cloned = copy.deepcopy(body)
        all_spans: list[PiiSpan] = []
        total_detect_ms = 0.0
        blocked_types_set: set[str] = set()

        def _process_blocks(blocks: Any) -> Any:
            nonlocal total_detect_ms
            if isinstance(blocks, str):
                new_t, ms = self._process_str(blocks, policy, sid, all_spans, blocked_types_set)
                total_detect_ms += ms
                return new_t
            if not isinstance(blocks, list):
                return blocks
            for blk in blocks:
                if not isinstance(blk, dict):
                    continue
                btype = blk.get("type")
                if btype == "text" and isinstance(blk.get("text"), str):
                    blk["text"], ms = self._process_str(blk["text"], policy, sid, all_spans, blocked_types_set)
                    total_detect_ms += ms
                elif btype == "tool_use" and "input" in blk:
                    blk["input"], ms = self._process_value(blk["input"], policy, sid, all_spans, blocked_types_set)
                    total_detect_ms += ms
                elif btype == "tool_result" and "content" in blk:
                    blk["content"] = _process_blocks(blk["content"])
            return blocks

        if "system" in cloned:
            cloned["system"] = _process_blocks(cloned["system"])

        messages = cloned.get("messages")
        if isinstance(messages, list):
            for msg in messages:
                if isinstance(msg, dict) and "content" in msg:
                    msg["content"] = _process_blocks(msg["content"])

        blocked_types = sorted(blocked_types_set)
        blocked = bool(blocked_types)
        mapping = self.vault.get_mapping(sid) if policy.mode == "pseudonymize" and not blocked else {}
        return cloned, all_spans, mapping, blocked, blocked_types, round(total_detect_ms, 2)

    def process_responses_payload(
        self,
        body: dict[str, Any],
        policy: PolicyConfig,
        session_id: str | None = None,
    ) -> tuple[dict[str, Any], list[PiiSpan], dict[str, str], bool, list[str], float]:
        """Sanitize an OpenAI Responses /v1/responses request body (instructions, input)."""
        sid = session_id or f"req-{uuid.uuid4().hex[:12]}"
        cloned = copy.deepcopy(body)
        all_spans: list[PiiSpan] = []
        total_detect_ms = 0.0
        blocked_types_set: set[str] = set()

        if isinstance(cloned.get("instructions"), str):
            cloned["instructions"], ms = self._process_str(
                cloned["instructions"], policy, sid, all_spans, blocked_types_set
            )
            total_detect_ms += ms

        inp = cloned.get("input")
        if isinstance(inp, str):
            cloned["input"], ms = self._process_str(inp, policy, sid, all_spans, blocked_types_set)
            total_detect_ms += ms
        elif isinstance(inp, list):
            for idx, item in enumerate(inp):
                if isinstance(item, str):
                    inp[idx], ms = self._process_str(item, policy, sid, all_spans, blocked_types_set)
                    total_detect_ms += ms
                    continue
                if not isinstance(item, dict):
                    continue
                itype = item.get("type")
                if itype == "function_call" and "arguments" in item:
                    item["arguments"], ms = self._process_value(
                        item["arguments"], policy, sid, all_spans, blocked_types_set
                    )
                    total_detect_ms += ms
                elif itype == "function_call_output" and "output" in item:
                    item["output"], ms = self._process_value(
                        item["output"], policy, sid, all_spans, blocked_types_set
                    )
                    total_detect_ms += ms
                elif "content" in item:
                    content = item["content"]
                    if isinstance(content, str):
                        item["content"], ms = self._process_str(content, policy, sid, all_spans, blocked_types_set)
                        total_detect_ms += ms
                    elif isinstance(content, list):
                        for part in content:
                            if isinstance(part, dict) and isinstance(part.get("text"), str):
                                part["text"], ms = self._process_str(
                                    part["text"], policy, sid, all_spans, blocked_types_set
                                )
                                total_detect_ms += ms

        blocked_types = sorted(blocked_types_set)
        blocked = bool(blocked_types)
        mapping = self.vault.get_mapping(sid) if policy.mode == "pseudonymize" and not blocked else {}
        return cloned, all_spans, mapping, blocked, blocked_types, round(total_detect_ms, 2)

    def process_gemini_payload(
        self,
        body: dict[str, Any],
        policy: PolicyConfig,
        session_id: str | None = None,
    ) -> tuple[dict[str, Any], list[PiiSpan], dict[str, str], bool, list[str], float]:
        """Sanitize a Google Gemini generateContent request body (systemInstruction, contents)."""
        sid = session_id or f"req-{uuid.uuid4().hex[:12]}"
        cloned = copy.deepcopy(body)
        all_spans: list[PiiSpan] = []
        total_detect_ms = 0.0
        blocked_types_set: set[str] = set()

        def _process_parts(parts: Any) -> None:
            nonlocal total_detect_ms
            if not isinstance(parts, list):
                return
            for part in parts:
                if not isinstance(part, dict):
                    continue
                if isinstance(part.get("text"), str):
                    part["text"], ms = self._process_str(part["text"], policy, sid, all_spans, blocked_types_set)
                    total_detect_ms += ms
                fc = part.get("functionCall")
                if isinstance(fc, dict) and "args" in fc:
                    fc["args"], ms = self._process_value(fc["args"], policy, sid, all_spans, blocked_types_set)
                    total_detect_ms += ms
                fr = part.get("functionResponse")
                if isinstance(fr, dict) and "response" in fr:
                    fr["response"], ms = self._process_value(fr["response"], policy, sid, all_spans, blocked_types_set)
                    total_detect_ms += ms

        sys_inst = cloned.get("systemInstruction") or cloned.get("system_instruction")
        if isinstance(sys_inst, dict):
            _process_parts(sys_inst.get("parts"))

        contents = cloned.get("contents")
        if isinstance(contents, list):
            for item in contents:
                if isinstance(item, dict):
                    _process_parts(item.get("parts"))

        blocked_types = sorted(blocked_types_set)
        blocked = bool(blocked_types)
        mapping = self.vault.get_mapping(sid) if policy.mode == "pseudonymize" and not blocked else {}
        return cloned, all_spans, mapping, blocked, blocked_types, round(total_detect_ms, 2)
