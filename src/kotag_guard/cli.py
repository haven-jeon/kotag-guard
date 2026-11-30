"""CLI entry point for KoTag Guard (`kotag-guard serve` and `kotag-guard inspect`)."""

from __future__ import annotations

import argparse
import json
import os

import uvicorn

from .audit import AuditLogger
from .detectors import HybridPiiDetector, KotagDetector, PolicyConfig, RegexDetector
from .pseudonymizer import PiiProcessor, SessionVault
from .server import create_app


def _env(name: str, default: str | None = None) -> str | None:
    val = os.environ.get(name)
    if val is None or val == "":
        return default
    return val


def _build_detector(model: str, revision: str | None, device: str, dtype: str | None, threads: int | None) -> HybridPiiDetector:
    kotag_det = None
    if model.lower() != "none":
        kotag_det = KotagDetector(
            model_id=model,
            revision=revision,
            device=device,
            dtype=dtype,
            threads=threads,
            lazy=False,
        )
    return HybridPiiDetector(regex_detector=RegexDetector(), kotag_detector=kotag_det)


def _cmd_serve(args: argparse.Namespace) -> None:
    detector = _build_detector(args.model, args.revision, args.device, args.dtype, args.threads)
    policy = PolicyConfig(mode=args.mode, context_mode=args.context_mode)
    auditor = AuditLogger(log_file=args.audit_file)
    app = create_app(
        detector=detector,
        default_policy=policy,
        audit_logger=auditor,
        upstream_url=args.upstream,
        upstream_api_key=args.upstream_key,
        session_ttl_seconds=args.session_ttl,
        max_sessions=args.max_sessions,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


def _cmd_inspect(args: argparse.Namespace) -> None:
    detector = _build_detector(args.model, args.revision, args.device, args.dtype, args.threads)
    policy = PolicyConfig(
        mode=args.mode,
        context_mode=args.context_mode,
        allowlist=[x.strip() for x in (args.allowlist or "").split(",") if x.strip()],
        denylist=[x.strip() for x in (args.denylist or "").split(",") if x.strip()],
    )
    processor = PiiProcessor(detector=detector, vault=SessionVault())
    res = processor.process_text(args.text, policy, session_id="cli")
    payload = {
        "mode": policy.mode,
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
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    print(f"Transformed ({res.detect_ms:.1f} ms): {res.transformed}")
    if res.blocked:
        print(f"Blocked types: {', '.join(res.blocked_types)}")
    for sp in res.spans:
        print(f"  - [{sp.entity_type}/{sp.source}] {sp.text!r} ({sp.start}:{sp.end}, conf={sp.confidence:.2f})")


def _add_model_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--model",
        default=_env("KOTAG_MODEL", "gogamza/kotag-guard-0.8b"),
        help="HF repo id, local model directory, or 'none' for regex-only (env: KOTAG_MODEL)",
    )
    parser.add_argument(
        "--revision",
        default=_env("KOTAG_REVISION", "v1.0"),
        help="HF Hub model revision/tag (env: KOTAG_REVISION)",
    )
    parser.add_argument(
        "--device",
        default=_env("KOTAG_DEVICE", "auto"),
        choices=["auto", "cpu", "cuda", "mps"],
        help="Inference device (env: KOTAG_DEVICE)",
    )
    parser.add_argument(
        "--dtype",
        default=_env("KOTAG_DTYPE"),
        choices=["bfloat16", "float32"],
        help="Optional torch dtype override (env: KOTAG_DTYPE)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=int(_env("KOTAG_THREADS")) if _env("KOTAG_THREADS") else None,
        help="CPU inference thread count (env: KOTAG_THREADS)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kotag-guard",
        description="KoTag Guard: Local Korean LLM PII Security Proxy & Presidio API",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start the FastAPI proxy server & Web Playground")
    _add_model_args(p_serve)
    p_serve.add_argument("--host", default=_env("KOTAG_HOST", "127.0.0.1"), help="Bind host (env: KOTAG_HOST)")
    p_serve.add_argument("--port", type=int, default=int(_env("KOTAG_PORT", "8090")), help="Port (env: KOTAG_PORT)")
    p_serve.add_argument(
        "--upstream",
        default=_env("KOTAG_UPSTREAM", "mock"),
        help="'mock' or OpenAI-compatible base URL (env: KOTAG_UPSTREAM)",
    )
    p_serve.add_argument(
        "--upstream-key",
        default=_env("KOTAG_UPSTREAM_KEY"),
        help="Fallback upstream Bearer API key (env: KOTAG_UPSTREAM_KEY)",
    )
    p_serve.add_argument(
        "--mode",
        default=_env("KOTAG_MODE", "pseudonymize"),
        choices=["pseudonymize", "redact", "block"],
        help="Default PII handling mode (env: KOTAG_MODE)",
    )
    p_serve.add_argument(
        "--context-mode",
        default=_env("KOTAG_CONTEXT_MODE", "assistant"),
        choices=["assistant", "strict"],
        help="Contextual disambiguation mode: 'assistant' preserves public figures, 'strict' masks all names (env: KOTAG_CONTEXT_MODE)",
    )
    p_serve.add_argument("--audit-file", default=_env("KOTAG_AUDIT_FILE"), help="Zero-PII JSONL audit log path")
    p_serve.add_argument(
        "--session-ttl",
        type=int,
        default=int(_env("KOTAG_SESSION_TTL", "3600")),
        help="Session vault TTL in seconds (env: KOTAG_SESSION_TTL)",
    )
    p_serve.add_argument(
        "--max-sessions",
        type=int,
        default=int(_env("KOTAG_MAX_SESSIONS", "10000")),
        help="Maximum active sessions retained in LRU vault (env: KOTAG_MAX_SESSIONS)",
    )
    p_serve.set_defaults(func=_cmd_serve)

    p_insp = sub.add_parser("inspect", help="Inspect and mask a single text snippet from the CLI")
    p_insp.add_argument("text", help="Input Korean/English text to scan")
    _add_model_args(p_insp)
    p_insp.add_argument("--mode", default="pseudonymize", choices=["pseudonymize", "redact", "block"])
    p_insp.add_argument(
        "--context-mode",
        default=_env("KOTAG_CONTEXT_MODE", "assistant"),
        choices=["assistant", "strict"],
        help="Contextual disambiguation mode (env: KOTAG_CONTEXT_MODE)",
    )
    p_insp.add_argument("--allowlist", default="", help="Comma-separated allowlist terms")
    p_insp.add_argument("--denylist", default="", help="Comma-separated denylist terms")
    p_insp.add_argument("--json", action="store_true", help="Print JSON result")
    p_insp.set_defaults(func=_cmd_inspect)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
