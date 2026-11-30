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
from .detectors import HybridPiiDetector, PolicyConfig
from .presidio import analyze_presidio, anonymize_presidio
from .pseudonymizer import PiiProcessor, SessionVault, StreamingRehydrator, rehydrate_text
from .ui import PLAYGROUND_HTML

PACKAGE_VERSION = "0.1.0"


class InspectRequest(BaseModel):
    text: str
    mode: Literal["pseudonymize", "redact", "block"] | None = None
    context_mode: Literal["assistant", "strict"] | None = None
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
        "types": policy.types,
        "active_types": policy.active_types(),
        "block_types": policy.block_types,
        "allowlist": policy.allowlist,
        "denylist": policy.denylist,
        "min_confidence": policy.min_confidence,
        "use_regex": policy.use_regex,
        "use_kotag": policy.use_kotag,
    }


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
            "blocked": res.blocked,
            "blocked_types": res.blocked_types,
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
        )
        upstream = request.headers.get("X-PII-Upstream") or state["upstream_url"]
        model_name = str(body.get("model", "gpt-4o-mini"))
        stream = bool(body.get("stream", False))

        sanitized_messages, spans, mapping, blocked, blocked_types, detect_ms = processor.process_messages(
            messages, pol, session_id=session_id
        )
        action = "blocked" if blocked else (pol.mode if spans else "passthrough")
        sec_headers = {
            "X-PII-Request-Id": request_id,
            "X-PII-Mode": pol.mode,
            "X-PII-Context-Mode": pol.context_mode,
            "X-PII-Action": action,
            "X-PII-Detected": str(len(spans)),
            "X-PII-Detect-Ms": f"{detect_ms:.2f}",
        }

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
                content={
                    "error": {
                        "message": f"Request blocked by PII policy due to detected types: {', '.join(blocked_types)}",
                        "type": "pii_policy_blocked",
                        "code": "pii_blocked",
                        "blocked_types": blocked_types,
                    }
                },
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

    return app
