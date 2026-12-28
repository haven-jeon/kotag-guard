"""FastAPI OpenAI-compatible Local Korean LLM PII Security Proxy + Presidio API."""

from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
from dataclasses import replace
from typing import Any, Literal

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from .audit import AuditLogger
from .detectors import HybridPiiDetector, PiiSpan, PolicyConfig
from .presidio import analyze_presidio, anonymize_presidio
from .pseudonymizer import (
    PiiProcessor,
    SessionVault,
    StreamingRehydrator,
    collect_revoke_urls,
    rehydrate_text,
)
from .secrets import SECRET_ENTITY_TYPES, mask_secret_hint
from .ui import PLAYGROUND_HTML

PACKAGE_VERSION = "0.2.0"


class InspectRequest(BaseModel):
    text: str
    mode: Literal["pseudonymize", "redact", "block"] | None = None
    context_mode: Literal["assistant", "strict"] | None = None
    secret_policy: Literal["block", "redact", "follow_mode"] | None = None
    types: list[str] | None = None
    block_types: list[str] | None = None
    allowlist: list[str] | None = None
    denylist: list[str] | None = None
    min_confidence: float | None = None
    use_regex: bool | None = None
    use_kotag: bool | None = None
    session_id: str | None = None
    audit: bool = False


class PolicyUpdateRequest(BaseModel):
    mode: Literal["pseudonymize", "redact", "block"] | None = None
    context_mode: Literal["assistant", "strict"] | None = None
    secret_policy: Literal["block", "redact", "follow_mode"] | None = None
    types: list[str] | None = None
    block_types: list[str] | None = None
    allowlist: list[str] | None = None
    denylist: list[str] | None = None
    min_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    use_regex: bool | None = None
    use_kotag: bool | None = None


class PresidioAnalyzeRequest(BaseModel):
    text: str
    language: str = "ko"
    entities: list[str] | None = None
    score_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    return_decision_process: bool = False


class PresidioAnonymizeRequest(BaseModel):
    text: str
    analyzer_results: list[dict[str, Any]] | None = None
    anonymizers: dict[str, dict[str, Any]] | None = None
    entities: list[str] | None = None
    score_threshold: float | None = Field(default=None, ge=0.0, le=1.0)


def _extract_last_user_text(messages: list[dict[str, Any]]) -> str:
    for msg in reversed(messages):
        if msg.get("role") == "user":
            content = msg.get("content", "")
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                return " ".join(p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text")
    return ""


def _build_mock_reply(sanitized_messages: list[dict[str, Any]], mode: str) -> str:
    sanitized_user = _extract_last_user_text(sanitized_messages)
    mode_note = (
        "외부 LLM에는 가명 토큰만 전달되었고, 응답 스트림에서 실시간으로 원래 값으로 복원됩니다."
        if mode == "pseudonymize"
        else "외부 LLM에는 영구 비식별화된 텍스트만 전달되었습니다."
    )
    return (
        f"[외부 LLM 수신 요약] {mode_note}\n"
        f"- 수신 프롬프트: {sanitized_user}\n"
        f"- 처리 안내: 요청하신 내용 확인이 완료되었습니다. 관련 담당자가 후속 안내를 진행할 예정입니다."
    )


def _split_mock_tokens(text: str) -> list[str]:
    """Split text into chunks including mid-placeholder splits to verify SSE rehydration."""
    tokens: list[str] = []
    i = 0
    while i < len(text):
        if text[i] == "⟦":
            end = text.find("⟧", i)
            if end != -1 and end - i <= 24:
                mid = i + max(2, (end - i) // 2)
                tokens.append(text[i:mid])
                tokens.append(text[mid : end + 1])
                i = end + 1
                continue
        step = 4
        tokens.append(text[i : i + step])
        i += step
    return tokens


def _policy_to_dict(policy: PolicyConfig) -> dict[str, Any]:
    return {
        "mode": policy.mode,
        "context_mode": policy.context_mode,
        "secret_policy": policy.secret_policy,
        "types": policy.types,
        "active_types": policy.active_types(),
        "block_types": policy.block_types,
        "allowlist": policy.allowlist,
        "denylist": policy.denylist,
        "min_confidence": policy.min_confidence,
        "use_regex": policy.use_regex,
        "use_kotag": policy.use_kotag,
    }


def _blocked_error_payload(blocked_types: list[str], spans: list[PiiSpan]) -> dict[str, Any]:
    secret_providers = sorted({s.detail for s in spans if s.entity_type in SECRET_ENTITY_TYPES and s.detail})
    revoke_urls = collect_revoke_urls(spans)
    err: dict[str, Any] = {
        "message": f"Request blocked by PII/secret policy due to detected types: {', '.join(blocked_types)}",
        "type": "pii_policy_blocked",
        "code": "pii_blocked",
        "blocked_types": blocked_types,
    }
    if secret_providers:
        err["secret_providers"] = secret_providers
    if revoke_urls:
        err["revoke_urls"] = revoke_urls
    return {"error": err}


def _sec_headers(
    request_id: str,
    pol: PolicyConfig,
    action: str,
    span_count: int,
    detect_ms: float,
) -> dict[str, str]:
    return {
        "X-PII-Request-Id": request_id,
        "X-PII-Mode": pol.mode,
        "X-PII-Context-Mode": pol.context_mode,
        "X-PII-Secret-Policy": pol.secret_policy,
        "X-PII-Action": action,
        "X-PII-Detected": str(span_count),
        "X-PII-Detect-Ms": f"{detect_ms:.2f}",
    }


def _extract_last_anthropic_text(body: dict[str, Any]) -> str:
    messages = body.get("messages")
    if not isinstance(messages, list):
        return ""
    for msg in reversed(messages):
        if isinstance(msg, dict) and msg.get("role") == "user":
            content = msg.get("content", "")
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                return " ".join(p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text")
    return ""


def _extract_last_responses_text(body: dict[str, Any]) -> str:
    inp = body.get("input")
    if isinstance(inp, str):
        return inp
    if isinstance(inp, list):
        for item in reversed(inp):
            if isinstance(item, str):
                return item
            if isinstance(item, dict):
                content = item.get("content")
                if isinstance(content, str):
                    return content
                if isinstance(content, list):
                    texts = [p.get("text", "") for p in content if isinstance(p, dict) and isinstance(p.get("text"), str)]
                    if texts:
                        return " ".join(texts)
    return ""


def _extract_last_gemini_text(body: dict[str, Any]) -> str:
    contents = body.get("contents")
    if not isinstance(contents, list):
        return ""
    for item in reversed(contents):
        if isinstance(item, dict):
            parts = item.get("parts")
            if isinstance(parts, list):
                texts = [p.get("text", "") for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)]
                if texts:
                    return " ".join(texts)
    return ""


def _build_mock_reply_for_text(sanitized_user: str, mode: str) -> str:
    mode_note = (
        "외부 LLM에는 가명 토큰만 전달되었고, 응답 스트림에서 실시간으로 원래 값으로 복원됩니다."
        if mode == "pseudonymize"
        else "외부 LLM에는 영구 비식별화된 텍스트만 전달되었습니다."
    )
    return (
        f"[외부 LLM 수신 요약] {mode_note}\n"
        f"- 수신 프롬프트: {sanitized_user}\n"
        f"- 처리 안내: 요청하신 내용 확인이 완료되었습니다. 관련 담당자가 후속 안내를 진행할 예정입니다."
    )


def _rehydrate_anthropic_response(data: dict[str, Any], mapping: dict[str, str]) -> dict[str, Any]:
    if not mapping:
        return data
    content = data.get("content")
    if isinstance(content, list):
        for blk in content:
            if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str):
                blk["text"] = rehydrate_text(blk["text"], mapping)
    return data


def _rehydrate_responses_response(data: dict[str, Any], mapping: dict[str, str]) -> dict[str, Any]:
    if not mapping:
        return data
    if isinstance(data.get("output_text"), str):
        data["output_text"] = rehydrate_text(data["output_text"], mapping)
    output = data.get("output")
    if isinstance(output, list):
        for item in output:
            if not isinstance(item, dict):
                continue
            content = item.get("content")
            if isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        part["text"] = rehydrate_text(part["text"], mapping)
    return data


def _rehydrate_gemini_response(data: dict[str, Any], mapping: dict[str, str]) -> dict[str, Any]:
    if not mapping:
        return data
    candidates = data.get("candidates")
    if isinstance(candidates, list):
        for cand in candidates:
            if not isinstance(cand, dict):
                continue
            content = cand.get("content")
            if isinstance(content, dict) and isinstance(content.get("parts"), list):
                for part in content["parts"]:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        part["text"] = rehydrate_text(part["text"], mapping)
    return data


def _join_v1_url(upstream: str, path_after_v1: str) -> str:
    base = upstream.rstrip("/")
    if base.endswith("/v1"):
        return f"{base}/{path_after_v1.lstrip('/')}"
    return f"{base}/v1/{path_after_v1.lstrip('/')}"


def _rehydrate_chat_response(data: dict[str, Any], mapping: dict[str, str]) -> dict[str, Any]:
    if not mapping:
        return data
    choices = data.get("choices")
    if not isinstance(choices, list):
        return data
    for ch in choices:
        if not isinstance(ch, dict):
            continue
        msg = ch.get("message")
        if isinstance(msg, dict) and isinstance(msg.get("content"), str):
            msg["content"] = rehydrate_text(msg["content"], mapping)
        if isinstance(ch.get("text"), str):
            ch["text"] = rehydrate_text(ch["text"], mapping)
    return data


def create_app(
    detector: HybridPiiDetector,
    default_policy: PolicyConfig | None = None,
    audit_logger: AuditLogger | None = None,
    upstream_url: str = "mock",
    upstream_api_key: str | None = None,
    session_ttl_seconds: int = 3600,
    max_sessions: int = 10_000,
) -> FastAPI:
    app = FastAPI(title="KoTag Guard", version=PACKAGE_VERSION)
    policy_lock = threading.Lock()
    state: dict[str, Any] = {
        "policy": default_policy or PolicyConfig(),
        "upstream_url": upstream_url,
    }
    vault = SessionVault(ttl_seconds=session_ttl_seconds, max_sessions=max_sessions)
    processor = PiiProcessor(detector=detector, vault=vault)
    auditor = audit_logger or AuditLogger()

    def get_effective_policy(
        *,
        mode: str | None = None,
        context_mode: str | None = None,
        secret_policy: str | None = None,
        types: list[str] | None = None,
        block_types: list[str] | None = None,
        allowlist: list[str] | None = None,
        denylist: list[str] | None = None,
        min_confidence: float | None = None,
        use_regex: bool | None = None,
        use_kotag: bool | None = None,
    ) -> PolicyConfig:
        with policy_lock:
            p = replace(
                state["policy"],
                block_types=list(state["policy"].block_types),
                allowlist=list(state["policy"].allowlist),
                denylist=list(state["policy"].denylist),
                types=list(state["policy"].types) if state["policy"].types is not None else None,
            )
        if mode in ("pseudonymize", "redact", "block"):
            p.mode = mode  # type: ignore[assignment]
        if context_mode in ("assistant", "strict"):
            p.context_mode = context_mode  # type: ignore[assignment]
        if secret_policy in ("block", "redact", "follow_mode"):
            p.secret_policy = secret_policy  # type: ignore[assignment]
        if types is not None:
            p.types = types
        if block_types is not None:
            p.block_types = block_types
        if allowlist is not None:
            p.allowlist = allowlist
        if denylist is not None:
            p.denylist = denylist
        if min_confidence is not None:
            p.min_confidence = min_confidence
        if use_regex is not None:
            p.use_regex = use_regex
        if use_kotag is not None:
            p.use_kotag = use_kotag
        return p

    @app.get("/", response_class=HTMLResponse)
    async def playground() -> HTMLResponse:
        return HTMLResponse(PLAYGROUND_HTML)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        with policy_lock:
            pol = state["policy"]
            up = state["upstream_url"]
        kd = detector.kotag_detector
        return {
            "ok": True,
            "version": PACKAGE_VERSION,
            "kotag_loaded": kd is not None,
            "model_id": kd.model_id if kd is not None else None,
            "revision": kd.revision if kd is not None else None,
            "device": (kd._resolved_device or kd.device) if kd is not None else None,
            "active_sessions": vault.session_count(),
            "upstream": up,
            "policy": _policy_to_dict(pol),
        }

    @app.get("/api/policy")
    async def get_policy() -> dict[str, Any]:
        return _policy_to_dict(get_effective_policy())

    @app.post("/api/policy")
    async def update_policy(req: PolicyUpdateRequest) -> dict[str, Any]:
        with policy_lock:
            p = state["policy"]
            if req.mode is not None:
                p.mode = req.mode
            if req.context_mode is not None:
                p.context_mode = req.context_mode
            if req.secret_policy is not None:
                p.secret_policy = req.secret_policy
            if req.types is not None:
                p.types = req.types
            if req.block_types is not None:
                p.block_types = req.block_types
            if req.allowlist is not None:
                p.allowlist = req.allowlist
            if req.denylist is not None:
                p.denylist = req.denylist
            if req.min_confidence is not None:
                p.min_confidence = req.min_confidence
            if req.use_regex is not None:
                p.use_regex = req.use_regex
            if req.use_kotag is not None:
                p.use_kotag = req.use_kotag
            return _policy_to_dict(p)

    @app.post("/api/inspect")
    async def inspect_text(req: InspectRequest) -> dict[str, Any]:
        t0 = time.perf_counter()
        pol = get_effective_policy(
            mode=req.mode,
            context_mode=req.context_mode,
            secret_policy=req.secret_policy,
            types=req.types,
            block_types=req.block_types,
            allowlist=req.allowlist,
            denylist=req.denylist,
            min_confidence=req.min_confidence,
            use_regex=req.use_regex,
            use_kotag=req.use_kotag,
        )
        res = processor.process_text(req.text, pol, session_id=req.session_id)
        action = "blocked" if res.blocked else (pol.mode if res.spans else "passthrough")
        if req.audit:
            auditor.record(
                request_id=f"insp-{uuid.uuid4().hex[:10]}",
                endpoint="/api/inspect",
                mode=pol.mode,
                action=action,
                model="local-inspect",
                spans=res.spans,
                detect_ms=res.detect_ms,
                total_ms=(time.perf_counter() - t0) * 1000.0,
                blocked_types=res.blocked_types,
            )
        return {
            "action": action,
            "mode": pol.mode,
            "context_mode": pol.context_mode,
            "secret_policy": pol.secret_policy,
            "blocked": res.blocked,
            "blocked_types": res.blocked_types,
            "revoke_urls": collect_revoke_urls(res.spans),
            "detect_ms": res.detect_ms,
            "transformed": res.transformed,
            "mapping": res.mapping,
            "spans": [
                {
                    "start": s.start,
                    "end": s.end,
                    "text": s.text,
                    "entity_type": s.entity_type,
                    "source": s.source,
                    "confidence": s.confidence,
                    **({"detail": s.detail} if s.detail else {}),
                    **({"hint": mask_secret_hint(s.text)} if s.entity_type in SECRET_ENTITY_TYPES else {}),
                }
                for s in res.spans
            ],
        }

    @app.get("/api/audit")
    async def get_audit() -> dict[str, Any]:
        return {"summary": auditor.summary(), "events": auditor.recent(50)}

    @app.post("/analyze")
    async def presidio_analyze(req: PresidioAnalyzeRequest) -> list[dict[str, Any]]:
        pol = get_effective_policy()
        return analyze_presidio(
            req.text,
            detector,
            pol,
            entities=req.entities,
            score_threshold=req.score_threshold,
            return_decision_process=req.return_decision_process,
        )

    @app.post("/anonymize")
    async def presidio_anonymize(req: PresidioAnonymizeRequest) -> dict[str, Any]:
        results = req.analyzer_results
        if results is None:
            pol = get_effective_policy()
            results = analyze_presidio(
                req.text,
                detector,
                pol,
                entities=req.entities,
                score_threshold=req.score_threshold,
            )
        return anonymize_presidio(req.text, results, anonymizers=req.anonymizers)

    @app.get("/v1/models")
    async def list_models(request: Request) -> JSONResponse:
        with policy_lock:
            up = state["upstream_url"]
        up_hdr = request.headers.get("X-PII-Upstream")
        target = up_hdr or up
        if target == "mock":
            return JSONResponse(
                {
                    "object": "list",
                    "data": [
                        {"id": "gpt-4o-mini", "object": "model", "owned_by": "kotag-guard-mock"},
                        {"id": "gpt-4.1", "object": "model", "owned_by": "kotag-guard-mock"},
                    ],
                }
            )
        headers = {}
        auth = request.headers.get("Authorization") or (f"Bearer {upstream_api_key}" if upstream_api_key else None)
        if auth:
            headers["Authorization"] = auth
        async with httpx.AsyncClient(timeout=30.0) as client:
            r = await client.get(f"{target.rstrip('/')}/models", headers=headers)
        return JSONResponse(status_code=r.status_code, content=r.json())

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request):
        t0 = time.perf_counter()
        request_id = f"chatcmpl-{uuid.uuid4().hex[:12]}"
        body = await request.json()
        messages = body.get("messages")
        if not isinstance(messages, list):
            raise HTTPException(status_code=400, detail="`messages` must be a list")

        session_id = request.headers.get("X-PII-Session-Id")
        pol = get_effective_policy(
            mode=request.headers.get("X-PII-Mode"),
            context_mode=request.headers.get("X-PII-Context-Mode"),
            secret_policy=request.headers.get("X-PII-Secret-Policy"),
        )
        upstream = request.headers.get("X-PII-Upstream") or state["upstream_url"]
        model_name = str(body.get("model", "gpt-4o-mini"))
        stream = bool(body.get("stream", False))

        sanitized_messages, spans, mapping, blocked, blocked_types, detect_ms = processor.process_messages(
            messages, pol, session_id=session_id
        )
        action = "blocked" if blocked else (pol.mode if spans else "passthrough")
        sec_headers = _sec_headers(request_id, pol, action, len(spans), detect_ms)

        if blocked:
            total_ms = (time.perf_counter() - t0) * 1000.0
            auditor.record(
                request_id=request_id,
                endpoint="/v1/chat/completions",
                mode=pol.mode,
                action="blocked",
                model=model_name,
                spans=spans,
                detect_ms=detect_ms,
                total_ms=total_ms,
                blocked_types=blocked_types,
            )
            return JSONResponse(
                status_code=422,
                headers=sec_headers,
                content=_blocked_error_payload(blocked_types, spans),
            )

        if upstream == "mock":
            raw_reply = _build_mock_reply(sanitized_messages, pol.mode)
            created = int(time.time())
            if not stream:
                rehydrated_reply = rehydrate_text(raw_reply, mapping)
                total_ms = (time.perf_counter() - t0) * 1000.0
                auditor.record(
                    request_id=request_id,
                    endpoint="/v1/chat/completions",
                    mode=pol.mode,
                    action=action,
                    model=model_name,
                    spans=spans,
                    detect_ms=detect_ms,
                    total_ms=total_ms,
                )
                return JSONResponse(
                    headers=sec_headers,
                    content={
                        "id": request_id,
                        "object": "chat.completion",
                        "created": created,
                        "model": model_name,
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": rehydrated_reply},
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
                    },
                )

            delay_ms = float(request.headers.get("X-PII-Mock-Delay", "12"))

            async def mock_sse_stream():
                rehydrator = StreamingRehydrator(mapping)
                try:
                    chunks = _split_mock_tokens(raw_reply)
                    for idx, piece in enumerate(chunks):
                        out_piece = rehydrator.feed(piece)
                        if idx == len(chunks) - 1:
                            out_piece += rehydrator.flush()
                        if out_piece:
                            frame = {
                                "id": request_id,
                                "object": "chat.completion.chunk",
                                "created": created,
                                "model": model_name,
                                "choices": [{"index": 0, "delta": {"content": out_piece}, "finish_reason": None}],
                            }
                            yield f"data: {json.dumps(frame, ensure_ascii=False)}\n\n"
                        if delay_ms > 0:
                            await asyncio.sleep(delay_ms / 1000.0)
                    rem = rehydrator.flush()
                    if rem:
                        frame = {
                            "id": request_id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": model_name,
                            "choices": [{"index": 0, "delta": {"content": rem}, "finish_reason": None}],
                        }
                        yield f"data: {json.dumps(frame, ensure_ascii=False)}\n\n"
                    done_frame = {
                        "id": request_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model_name,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    }
                    yield f"data: {json.dumps(done_frame, ensure_ascii=False)}\n\n"
                    yield "data: [DONE]\n\n"
                finally:
                    total_ms = (time.perf_counter() - t0) * 1000.0
                    auditor.record(
                        request_id=request_id,
                        endpoint="/v1/chat/completions",
                        mode=pol.mode,
                        action=action,
                        model=model_name,
                        spans=spans,
                        detect_ms=detect_ms,
                        total_ms=total_ms,
                    )

            return StreamingResponse(mock_sse_stream(), media_type="text/event-stream", headers=sec_headers)

        forward_body = dict(body)
        forward_body["messages"] = sanitized_messages
        headers = {"Content-Type": "application/json"}
        auth = request.headers.get("Authorization") or (f"Bearer {upstream_api_key}" if upstream_api_key else None)
        if auth:
            headers["Authorization"] = auth
        target_url = f"{upstream.rstrip('/')}/chat/completions"

        if not stream:
            async with httpx.AsyncClient(timeout=120.0) as client:
                up_resp = await client.post(target_url, headers=headers, json=forward_body)
            total_ms = (time.perf_counter() - t0) * 1000.0
            auditor.record(
                request_id=request_id,
                endpoint="/v1/chat/completions",
                mode=pol.mode,
                action=action,
                model=model_name,
                spans=spans,
                detect_ms=detect_ms,
                total_ms=total_ms,
            )
            if up_resp.status_code >= 400:
                return JSONResponse(status_code=up_resp.status_code, content=up_resp.json(), headers=sec_headers)
            return JSONResponse(
                status_code=up_resp.status_code,
                content=_rehydrate_chat_response(up_resp.json(), mapping),
                headers=sec_headers,
            )

        async def upstream_sse_stream():
            rehydrators: dict[int, StreamingRehydrator] = {}
            try:
                async with httpx.AsyncClient(timeout=120.0) as client:
                    async with client.stream("POST", target_url, headers=headers, json=forward_body) as up_resp:
                        if up_resp.status_code >= 400:
                            err_body = await up_resp.aread()
                            yield f"data: {err_body.decode('utf-8', errors='replace')}\n\n"
                            yield "data: [DONE]\n\n"
                            return
                        async for raw_line in up_resp.aiter_lines():
                            if not raw_line:
                                continue
                            if not raw_line.startswith("data:"):
                                yield raw_line + "\n"
                                continue
                            payload = raw_line[5:].strip()
                            if payload == "[DONE]":
                                for idx, reh in list(rehydrators.items()):
                                    rem = reh.flush()
                                    if rem:
                                        flush_frame = {
                                            "id": request_id,
                                            "object": "chat.completion.chunk",
                                            "created": int(time.time()),
                                            "model": model_name,
                                            "choices": [{"index": idx, "delta": {"content": rem}, "finish_reason": None}],
                                        }
                                        yield f"data: {json.dumps(flush_frame, ensure_ascii=False)}\n\n"
                                yield "data: [DONE]\n\n"
                                continue
                            try:
                                obj = json.loads(payload)
                            except json.JSONDecodeError:
                                yield raw_line + "\n\n"
                                continue
                            for ch in obj.get("choices", []):
                                idx = int(ch.get("index", 0))
                                reh = rehydrators.setdefault(idx, StreamingRehydrator(mapping))
                                delta = ch.get("delta")
                                if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                                    delta["content"] = reh.feed(delta["content"])
                                if ch.get("finish_reason") is not None:
                                    rem = reh.flush()
                                    if rem:
                                        if not isinstance(delta, dict):
                                            ch["delta"] = {"content": rem}
                                        else:
                                            delta["content"] = (delta.get("content") or "") + rem
                            yield f"data: {json.dumps(obj, ensure_ascii=False)}\n\n"
            finally:
                total_ms = (time.perf_counter() - t0) * 1000.0
                auditor.record(
                    request_id=request_id,
                    endpoint="/v1/chat/completions",
                    mode=pol.mode,
                    action=action,
                    model=model_name,
                    spans=spans,
                    detect_ms=detect_ms,
                    total_ms=total_ms,
                )

        return StreamingResponse(upstream_sse_stream(), media_type="text/event-stream", headers=sec_headers)

    @app.post("/v1/messages")
    async def anthropic_messages(request: Request):
        t0 = time.perf_counter()
        request_id = f"msg_{uuid.uuid4().hex[:16]}"
        body = await request.json()
        if not isinstance(body.get("messages"), list):
            raise HTTPException(status_code=400, detail="`messages` must be a list")

        session_id = request.headers.get("X-PII-Session-Id")
        pol = get_effective_policy(
            mode=request.headers.get("X-PII-Mode"),
            context_mode=request.headers.get("X-PII-Context-Mode"),
            secret_policy=request.headers.get("X-PII-Secret-Policy"),
        )
        upstream = request.headers.get("X-PII-Upstream") or state["upstream_url"]
        model_name = str(body.get("model", "claude-sonnet-4-20250514"))
        stream = bool(body.get("stream", False))

        sanitized_body, spans, mapping, blocked, blocked_types, detect_ms = processor.process_anthropic_payload(
            body, pol, session_id=session_id
        )
        action = "blocked" if blocked else (pol.mode if spans else "passthrough")
        sec_headers = _sec_headers(request_id, pol, action, len(spans), detect_ms)

        if blocked:
            total_ms = (time.perf_counter() - t0) * 1000.0
            auditor.record(
                request_id=request_id,
                endpoint="/v1/messages",
                mode=pol.mode,
                action="blocked",
                model=model_name,
                spans=spans,
                detect_ms=detect_ms,
                total_ms=total_ms,
                blocked_types=blocked_types,
            )
            return JSONResponse(
                status_code=422,
                headers=sec_headers,
                content=_blocked_error_payload(blocked_types, spans),
            )

        if upstream == "mock":
            raw_reply = _build_mock_reply_for_text(_extract_last_anthropic_text(sanitized_body), pol.mode)
            if not stream:
                rehydrated_reply = rehydrate_text(raw_reply, mapping)
                auditor.record(
                    request_id=request_id,
                    endpoint="/v1/messages",
                    mode=pol.mode,
                    action=action,
                    model=model_name,
                    spans=spans,
                    detect_ms=detect_ms,
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )
                return JSONResponse(
                    headers=sec_headers,
                    content={
                        "id": request_id,
                        "type": "message",
                        "role": "assistant",
                        "model": model_name,
                        "content": [{"type": "text", "text": rehydrated_reply}],
                        "stop_reason": "end_turn",
                        "stop_sequence": None,
                        "usage": {"input_tokens": 0, "output_tokens": 0},
                    },
                )

            delay_ms = float(request.headers.get("X-PII-Mock-Delay", "12"))

            async def mock_anthropic_sse():
                rehydrator = StreamingRehydrator(mapping)
                try:
                    msg_start = {
                        "type": "message_start",
                        "message": {
                            "id": request_id,
                            "type": "message",
                            "role": "assistant",
                            "model": model_name,
                            "content": [],
                            "usage": {"input_tokens": 0, "output_tokens": 0},
                        },
                    }
                    yield f"event: message_start\ndata: {json.dumps(msg_start, ensure_ascii=False)}\n\n"
                    yield (
                        "event: content_block_start\n"
                        f"data: {json.dumps({'type': 'content_block_start', 'index': 0, 'content_block': {'type': 'text', 'text': ''}})}\n\n"
                    )
                    chunks = _split_mock_tokens(raw_reply)
                    for idx, piece in enumerate(chunks):
                        out_piece = rehydrator.feed(piece)
                        if idx == len(chunks) - 1:
                            out_piece += rehydrator.flush()
                        if out_piece:
                            ev = {
                                "type": "content_block_delta",
                                "index": 0,
                                "delta": {"type": "text_delta", "text": out_piece},
                            }
                            yield f"event: content_block_delta\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n"
                        if delay_ms > 0:
                            await asyncio.sleep(delay_ms / 1000.0)
                    yield f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': 0})}\n\n"
                    yield (
                        "event: message_delta\n"
                        f"data: {json.dumps({'type': 'message_delta', 'delta': {'stop_reason': 'end_turn', 'stop_sequence': None}, 'usage': {'output_tokens': 0}})}\n\n"
                    )
                    yield f"event: message_stop\ndata: {json.dumps({'type': 'message_stop'})}\n\n"
                finally:
                    auditor.record(
                        request_id=request_id,
                        endpoint="/v1/messages",
                        mode=pol.mode,
                        action=action,
                        model=model_name,
                        spans=spans,
                        detect_ms=detect_ms,
                        total_ms=(time.perf_counter() - t0) * 1000.0,
                    )

            return StreamingResponse(mock_anthropic_sse(), media_type="text/event-stream", headers=sec_headers)

        headers = {"Content-Type": "application/json"}
        for hdr in ("x-api-key", "anthropic-version", "anthropic-beta", "Authorization"):
            val = request.headers.get(hdr)
            if val:
                headers[hdr] = val
        if "anthropic-version" not in {k.lower() for k in headers}:
            headers["anthropic-version"] = "2023-06-01"
        if "x-api-key" not in {k.lower() for k in headers} and "authorization" not in {k.lower() for k in headers}:
            if upstream_api_key:
                headers["x-api-key"] = upstream_api_key
        target_url = _join_v1_url(upstream, "messages")

        if not stream:
            async with httpx.AsyncClient(timeout=120.0) as client:
                up_resp = await client.post(target_url, headers=headers, json=sanitized_body)
            auditor.record(
                request_id=request_id,
                endpoint="/v1/messages",
                mode=pol.mode,
                action=action,
                model=model_name,
                spans=spans,
                detect_ms=detect_ms,
                total_ms=(time.perf_counter() - t0) * 1000.0,
            )
            if up_resp.status_code >= 400:
                return JSONResponse(status_code=up_resp.status_code, content=up_resp.json(), headers=sec_headers)
            return JSONResponse(
                status_code=up_resp.status_code,
                content=_rehydrate_anthropic_response(up_resp.json(), mapping),
                headers=sec_headers,
            )

        async def upstream_anthropic_sse():
            rehydrators: dict[int, StreamingRehydrator] = {}
            try:
                async with httpx.AsyncClient(timeout=120.0) as client:
                    async with client.stream("POST", target_url, headers=headers, json=sanitized_body) as up_resp:
                        if up_resp.status_code >= 400:
                            err_body = await up_resp.aread()
                            yield f"event: error\ndata: {err_body.decode('utf-8', errors='replace')}\n\n"
                            return
                        async for raw_line in up_resp.aiter_lines():
                            if not raw_line:
                                yield "\n"
                                continue
                            if not raw_line.startswith("data:"):
                                yield raw_line + "\n"
                                continue
                            payload = raw_line[5:].strip()
                            try:
                                obj = json.loads(payload)
                            except json.JSONDecodeError:
                                yield raw_line + "\n"
                                continue
                            ev_type = obj.get("type")
                            if ev_type == "content_block_delta":
                                idx = int(obj.get("index", 0))
                                delta = obj.get("delta")
                                if isinstance(delta, dict) and delta.get("type") == "text_delta" and isinstance(delta.get("text"), str):
                                    reh = rehydrators.setdefault(idx, StreamingRehydrator(mapping))
                                    delta["text"] = reh.feed(delta["text"])
                            elif ev_type == "content_block_stop":
                                idx = int(obj.get("index", 0))
                                reh = rehydrators.get(idx)
                                if reh is not None:
                                    rem = reh.flush()
                                    if rem:
                                        flush_ev = {
                                            "type": "content_block_delta",
                                            "index": idx,
                                            "delta": {"type": "text_delta", "text": rem},
                                        }
                                        yield f"event: content_block_delta\ndata: {json.dumps(flush_ev, ensure_ascii=False)}\n\n"
                            yield f"data: {json.dumps(obj, ensure_ascii=False)}\n"
            finally:
                auditor.record(
                    request_id=request_id,
                    endpoint="/v1/messages",
                    mode=pol.mode,
                    action=action,
                    model=model_name,
                    spans=spans,
                    detect_ms=detect_ms,
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

        return StreamingResponse(upstream_anthropic_sse(), media_type="text/event-stream", headers=sec_headers)

    @app.post("/v1/responses")
    async def openai_responses(request: Request):
        t0 = time.perf_counter()
        request_id = f"resp_{uuid.uuid4().hex[:16]}"
        body = await request.json()
        if "input" not in body:
            raise HTTPException(status_code=400, detail="`input` is required")

        session_id = request.headers.get("X-PII-Session-Id")
        pol = get_effective_policy(
            mode=request.headers.get("X-PII-Mode"),
            context_mode=request.headers.get("X-PII-Context-Mode"),
            secret_policy=request.headers.get("X-PII-Secret-Policy"),
        )
        upstream = request.headers.get("X-PII-Upstream") or state["upstream_url"]
        model_name = str(body.get("model", "gpt-5-codex"))
        stream = bool(body.get("stream", False))

        sanitized_body, spans, mapping, blocked, blocked_types, detect_ms = processor.process_responses_payload(
            body, pol, session_id=session_id
        )
        action = "blocked" if blocked else (pol.mode if spans else "passthrough")
        sec_headers = _sec_headers(request_id, pol, action, len(spans), detect_ms)

        if blocked:
            total_ms = (time.perf_counter() - t0) * 1000.0
            auditor.record(
                request_id=request_id,
                endpoint="/v1/responses",
                mode=pol.mode,
                action="blocked",
                model=model_name,
                spans=spans,
                detect_ms=detect_ms,
                total_ms=total_ms,
                blocked_types=blocked_types,
            )
            return JSONResponse(
                status_code=422,
                headers=sec_headers,
                content=_blocked_error_payload(blocked_types, spans),
            )

        if upstream == "mock":
            raw_reply = _build_mock_reply_for_text(_extract_last_responses_text(sanitized_body), pol.mode)
            created_at = int(time.time())
            if not stream:
                rehydrated_reply = rehydrate_text(raw_reply, mapping)
                auditor.record(
                    request_id=request_id,
                    endpoint="/v1/responses",
                    mode=pol.mode,
                    action=action,
                    model=model_name,
                    spans=spans,
                    detect_ms=detect_ms,
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )
                return JSONResponse(
                    headers=sec_headers,
                    content={
                        "id": request_id,
                        "object": "response",
                        "created_at": created_at,
                        "model": model_name,
                        "status": "completed",
                        "output": [
                            {
                                "id": f"msg_{uuid.uuid4().hex[:12]}",
                                "type": "message",
                                "role": "assistant",
                                "status": "completed",
                                "content": [{"type": "output_text", "text": rehydrated_reply, "annotations": []}],
                            }
                        ],
                        "output_text": rehydrated_reply,
                        "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
                    },
                )

            delay_ms = float(request.headers.get("X-PII-Mock-Delay", "12"))

            async def mock_responses_sse():
                rehydrator = StreamingRehydrator(mapping)
                full_out: list[str] = []
                try:
                    chunks = _split_mock_tokens(raw_reply)
                    for idx, piece in enumerate(chunks):
                        out_piece = rehydrator.feed(piece)
                        if idx == len(chunks) - 1:
                            out_piece += rehydrator.flush()
                        if out_piece:
                            full_out.append(out_piece)
                            ev = {
                                "type": "response.output_text.delta",
                                "item_id": request_id,
                                "output_index": 0,
                                "content_index": 0,
                                "delta": out_piece,
                            }
                            yield f"event: response.output_text.delta\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n"
                        if delay_ms > 0:
                            await asyncio.sleep(delay_ms / 1000.0)
                    done_ev = {
                        "type": "response.completed",
                        "response": {
                            "id": request_id,
                            "object": "response",
                            "status": "completed",
                            "model": model_name,
                            "output_text": "".join(full_out),
                        },
                    }
                    yield f"event: response.completed\ndata: {json.dumps(done_ev, ensure_ascii=False)}\n\n"
                finally:
                    auditor.record(
                        request_id=request_id,
                        endpoint="/v1/responses",
                        mode=pol.mode,
                        action=action,
                        model=model_name,
                        spans=spans,
                        detect_ms=detect_ms,
                        total_ms=(time.perf_counter() - t0) * 1000.0,
                    )

            return StreamingResponse(mock_responses_sse(), media_type="text/event-stream", headers=sec_headers)

        headers = {"Content-Type": "application/json"}
        auth = request.headers.get("Authorization") or (f"Bearer {upstream_api_key}" if upstream_api_key else None)
        if auth:
            headers["Authorization"] = auth
        target_url = _join_v1_url(upstream, "responses")

        if not stream:
            async with httpx.AsyncClient(timeout=120.0) as client:
                up_resp = await client.post(target_url, headers=headers, json=sanitized_body)
            auditor.record(
                request_id=request_id,
                endpoint="/v1/responses",
                mode=pol.mode,
                action=action,
                model=model_name,
                spans=spans,
                detect_ms=detect_ms,
                total_ms=(time.perf_counter() - t0) * 1000.0,
            )
            if up_resp.status_code >= 400:
                return JSONResponse(status_code=up_resp.status_code, content=up_resp.json(), headers=sec_headers)
            return JSONResponse(
                status_code=up_resp.status_code,
                content=_rehydrate_responses_response(up_resp.json(), mapping),
                headers=sec_headers,
            )

        async def upstream_responses_sse():
            rehydrators: dict[tuple[int, int], StreamingRehydrator] = {}
            try:
                async with httpx.AsyncClient(timeout=120.0) as client:
                    async with client.stream("POST", target_url, headers=headers, json=sanitized_body) as up_resp:
                        if up_resp.status_code >= 400:
                            err_body = await up_resp.aread()
                            yield f"event: error\ndata: {err_body.decode('utf-8', errors='replace')}\n\n"
                            return
                        async for raw_line in up_resp.aiter_lines():
                            if not raw_line:
                                yield "\n"
                                continue
                            if not raw_line.startswith("data:"):
                                yield raw_line + "\n"
                                continue
                            payload = raw_line[5:].strip()
                            if payload == "[DONE]":
                                yield "data: [DONE]\n"
                                continue
                            try:
                                obj = json.loads(payload)
                            except json.JSONDecodeError:
                                yield raw_line + "\n"
                                continue
                            ev_type = obj.get("type")
                            if ev_type == "response.output_text.delta" and isinstance(obj.get("delta"), str):
                                key = (int(obj.get("output_index", 0)), int(obj.get("content_index", 0)))
                                reh = rehydrators.setdefault(key, StreamingRehydrator(mapping))
                                obj["delta"] = reh.feed(obj["delta"])
                            elif ev_type == "response.output_text.done":
                                key = (int(obj.get("output_index", 0)), int(obj.get("content_index", 0)))
                                reh = rehydrators.get(key)
                                if reh is not None:
                                    rem = reh.flush()
                                    if rem:
                                        flush_ev = {
                                            "type": "response.output_text.delta",
                                            "output_index": key[0],
                                            "content_index": key[1],
                                            "delta": rem,
                                        }
                                        yield f"event: response.output_text.delta\ndata: {json.dumps(flush_ev, ensure_ascii=False)}\n\n"
                                if isinstance(obj.get("text"), str):
                                    obj["text"] = rehydrate_text(obj["text"], mapping)
                            elif ev_type == "response.completed" and isinstance(obj.get("response"), dict):
                                _rehydrate_responses_response(obj["response"], mapping)
                            yield f"data: {json.dumps(obj, ensure_ascii=False)}\n"
            finally:
                auditor.record(
                    request_id=request_id,
                    endpoint="/v1/responses",
                    mode=pol.mode,
                    action=action,
                    model=model_name,
                    spans=spans,
                    detect_ms=detect_ms,
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

        return StreamingResponse(upstream_responses_sse(), media_type="text/event-stream", headers=sec_headers)

    @app.post("/v1beta/models/{model_action:path}")
    async def gemini_generate_content(model_action: str, request: Request):
        if ":" not in model_action:
            raise HTTPException(status_code=400, detail="Expected `{model}:generateContent` or `{model}:streamGenerateContent`")
        model_name, action_name = model_action.rsplit(":", 1)
        if action_name not in ("generateContent", "streamGenerateContent"):
            raise HTTPException(status_code=404, detail=f"Unsupported Gemini action: {action_name}")
        stream = action_name == "streamGenerateContent"

        t0 = time.perf_counter()
        request_id = f"gem_{uuid.uuid4().hex[:14]}"
        body = await request.json()

        session_id = request.headers.get("X-PII-Session-Id")
        pol = get_effective_policy(
            mode=request.headers.get("X-PII-Mode"),
            context_mode=request.headers.get("X-PII-Context-Mode"),
            secret_policy=request.headers.get("X-PII-Secret-Policy"),
        )
        upstream = request.headers.get("X-PII-Upstream") or state["upstream_url"]

        sanitized_body, spans, mapping, blocked, blocked_types, detect_ms = processor.process_gemini_payload(
            body, pol, session_id=session_id
        )
        action = "blocked" if blocked else (pol.mode if spans else "passthrough")
        sec_headers = _sec_headers(request_id, pol, action, len(spans), detect_ms)
        endpoint = f"/v1beta/models/:{action_name}"

        if blocked:
            auditor.record(
                request_id=request_id,
                endpoint=endpoint,
                mode=pol.mode,
                action="blocked",
                model=model_name,
                spans=spans,
                detect_ms=detect_ms,
                total_ms=(time.perf_counter() - t0) * 1000.0,
                blocked_types=blocked_types,
            )
            return JSONResponse(
                status_code=422,
                headers=sec_headers,
                content=_blocked_error_payload(blocked_types, spans),
            )

        if upstream == "mock":
            raw_reply = _build_mock_reply_for_text(_extract_last_gemini_text(sanitized_body), pol.mode)
            if not stream:
                rehydrated_reply = rehydrate_text(raw_reply, mapping)
                auditor.record(
                    request_id=request_id,
                    endpoint=endpoint,
                    mode=pol.mode,
                    action=action,
                    model=model_name,
                    spans=spans,
                    detect_ms=detect_ms,
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )
                return JSONResponse(
                    headers=sec_headers,
                    content={
                        "candidates": [
                            {
                                "index": 0,
                                "content": {"role": "model", "parts": [{"text": rehydrated_reply}]},
                                "finishReason": "STOP",
                            }
                        ]
                    },
                )

            delay_ms = float(request.headers.get("X-PII-Mock-Delay", "12"))

            async def mock_gemini_sse():
                rehydrator = StreamingRehydrator(mapping)
                try:
                    chunks = _split_mock_tokens(raw_reply)
                    for idx, piece in enumerate(chunks):
                        out_piece = rehydrator.feed(piece)
                        if idx == len(chunks) - 1:
                            out_piece += rehydrator.flush()
                        if out_piece:
                            frame = {
                                "candidates": [
                                    {
                                        "index": 0,
                                        "content": {"role": "model", "parts": [{"text": out_piece}]},
                                    }
                                ]
                            }
                            yield f"data: {json.dumps(frame, ensure_ascii=False)}\n\n"
                        if delay_ms > 0:
                            await asyncio.sleep(delay_ms / 1000.0)
                    done_frame = {
                        "candidates": [
                            {"index": 0, "content": {"role": "model", "parts": []}, "finishReason": "STOP"}
                        ]
                    }
                    yield f"data: {json.dumps(done_frame, ensure_ascii=False)}\n\n"
                finally:
                    auditor.record(
                        request_id=request_id,
                        endpoint=endpoint,
                        mode=pol.mode,
                        action=action,
                        model=model_name,
                        spans=spans,
                        detect_ms=detect_ms,
                        total_ms=(time.perf_counter() - t0) * 1000.0,
                    )

            return StreamingResponse(mock_gemini_sse(), media_type="text/event-stream", headers=sec_headers)

        base = upstream.rstrip("/")
        if base.endswith("/v1beta"):
            target_url = f"{base}/models/{model_action}"
        else:
            target_url = f"{base}/v1beta/models/{model_action}"
        params: dict[str, str] = {}
        query_key = request.query_params.get("key")
        if query_key:
            params["key"] = query_key
        if stream and request.query_params.get("alt"):
            params["alt"] = request.query_params["alt"]
        headers = {"Content-Type": "application/json"}
        goog_key = request.headers.get("x-goog-api-key")
        if goog_key:
            headers["x-goog-api-key"] = goog_key
        elif not query_key and upstream_api_key:
            headers["x-goog-api-key"] = upstream_api_key

        if not stream:
            async with httpx.AsyncClient(timeout=120.0) as client:
                up_resp = await client.post(target_url, headers=headers, params=params or None, json=sanitized_body)
            auditor.record(
                request_id=request_id,
                endpoint=endpoint,
                mode=pol.mode,
                action=action,
                model=model_name,
                spans=spans,
                detect_ms=detect_ms,
                total_ms=(time.perf_counter() - t0) * 1000.0,
            )
            if up_resp.status_code >= 400:
                return JSONResponse(status_code=up_resp.status_code, content=up_resp.json(), headers=sec_headers)
            return JSONResponse(
                status_code=up_resp.status_code,
                content=_rehydrate_gemini_response(up_resp.json(), mapping),
                headers=sec_headers,
            )

        async def upstream_gemini_sse():
            rehydrators: dict[int, StreamingRehydrator] = {}
            try:
                async with httpx.AsyncClient(timeout=120.0) as client:
                    async with client.stream(
                        "POST", target_url, headers=headers, params=params or None, json=sanitized_body
                    ) as up_resp:
                        if up_resp.status_code >= 400:
                            err_body = await up_resp.aread()
                            yield f"data: {err_body.decode('utf-8', errors='replace')}\n\n"
                            return
                        async for raw_line in up_resp.aiter_lines():
                            if not raw_line:
                                continue
                            if not raw_line.startswith("data:"):
                                yield raw_line + "\n"
                                continue
                            payload = raw_line[5:].strip()
                            try:
                                obj = json.loads(payload)
                            except json.JSONDecodeError:
                                yield raw_line + "\n\n"
                                continue
                            for cand in obj.get("candidates", []):
                                if not isinstance(cand, dict):
                                    continue
                                idx = int(cand.get("index", 0))
                                reh = rehydrators.setdefault(idx, StreamingRehydrator(mapping))
                                content = cand.get("content")
                                if isinstance(content, dict) and isinstance(content.get("parts"), list):
                                    for part in content["parts"]:
                                        if isinstance(part, dict) and isinstance(part.get("text"), str):
                                            part["text"] = reh.feed(part["text"])
                                if cand.get("finishReason"):
                                    rem = reh.flush()
                                    if rem and isinstance(content, dict):
                                        parts = content.setdefault("parts", [])
                                        parts.append({"text": rem})
                            yield f"data: {json.dumps(obj, ensure_ascii=False)}\n\n"
            finally:
                auditor.record(
                    request_id=request_id,
                    endpoint=endpoint,
                    mode=pol.mode,
                    action=action,
                    model=model_name,
                    spans=spans,
                    detect_ms=detect_ms,
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

        return StreamingResponse(upstream_gemini_sse(), media_type="text/event-stream", headers=sec_headers)

    return app
