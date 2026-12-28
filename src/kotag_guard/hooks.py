"""Coding-agent hook evaluators (Claude Code, Gemini CLI, Codex) and Git secret scanner."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

from .detectors import HybridPiiDetector, PolicyConfig, RegexDetector
from .secrets import (
    PROVIDER_REVOKE_URLS,
    SECRET_ENTITY_TYPES,
    check_sensitive_command,
    check_sensitive_path,
    detect_secrets,
    mask_secret_hint,
)

_PATH_KEYS = ("file_path", "path", "target_file", "filename", "absolute_path")
_CMD_KEYS = ("command", "cmd", "script")
_TEXT_KEYS = (
    "prompt",
    "message",
    "user_prompt",
    "content",
    "text",
    "new_string",
    "old_string",
    "patch",
    "diff",
    "body",
    "input",
    "output",
    "tool_response",
    "tool_output",
)


def _iter_strings_for_keys(obj: Any, keys: tuple[str, ...]) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if not isinstance(obj, dict):
        return found
    for k, v in obj.items():
        if k in keys:
            if isinstance(v, str) and v.strip():
                found.append((k, v))
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, str) and item.strip():
                        found.append((k, item))
        elif isinstance(v, dict):
            found.extend(_iter_strings_for_keys(v, keys))
    return found


def _collect_all_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        if obj:
            out.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_collect_all_strings(item))
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_collect_all_strings(v))
    return out


def _scan_text_for_findings(
    text: str,
    *,
    include_pii: bool = False,
    detector: HybridPiiDetector | None = None,
    policy: PolicyConfig | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if include_pii and detector is not None:
        pol = policy or PolicyConfig(mode="block")
        spans, _ = detector.detect(text, pol)
    else:
        spans = detect_secrets(text, set(SECRET_ENTITY_TYPES))

    for sp in spans:
        entry: dict[str, Any] = {
            "kind": "secret" if sp.entity_type in SECRET_ENTITY_TYPES else "pii",
            "entity_type": sp.entity_type,
            "source": sp.source,
        }
        if sp.detail:
            entry["detail"] = sp.detail
            if sp.detail in PROVIDER_REVOKE_URLS:
                entry["revoke_url"] = PROVIDER_REVOKE_URLS[sp.detail]
        if sp.entity_type in SECRET_ENTITY_TYPES:
            entry["hint"] = mask_secret_hint(sp.text)
        else:
            entry["length"] = len(sp.text)
        findings.append(entry)
    return findings


def evaluate_hook_payload(
    payload: dict[str, Any],
    agent: str = "generic",
    *,
    include_pii: bool = False,
    detector: HybridPiiDetector | None = None,
    policy: PolicyConfig | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Evaluate a coding-agent hook event JSON payload without echoing raw secrets."""
    event = str(payload.get("hook_event_name") or payload.get("event") or "unknown")
    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}

    reasons: list[dict[str, Any]] = []
    revoke_urls: dict[str, str] = {}

    # 1. Check file paths
    path_candidates = _iter_strings_for_keys(tool_input, _PATH_KEYS)
    for k in _PATH_KEYS:
        val = payload.get(k)
        if isinstance(val, str) and val.strip():
            path_candidates.append((k, val))
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    path_candidates.append((k, item))
    if isinstance(tool_input.get("paths"), list):
        for item in tool_input["paths"]:
            if isinstance(item, str) and item.strip():
                path_candidates.append(("paths", item))

    seen_paths: set[str] = set()
    for _, path_val in path_candidates:
        if path_val in seen_paths:
            continue
        seen_paths.add(path_val)
        sensitive, reason = check_sensitive_path(path_val)
        if sensitive:
            reasons.append(
                {
                    "kind": "sensitive_path",
                    "detail": reason or "sensitive_file",
                    "tool": tool_name or None,
                    "path": Path(path_val).name,
                }
            )

    # 2. Check shell commands
    cmd_candidates = _iter_strings_for_keys(tool_input, _CMD_KEYS)
    for k in _CMD_KEYS:
        val = payload.get(k)
        if isinstance(val, str) and val.strip():
            cmd_candidates.append((k, val))
    for _, cmd_val in cmd_candidates:
        sensitive, reason = check_sensitive_command(cmd_val)
        if sensitive:
            reasons.append(
                {
                    "kind": "sensitive_command",
                    "detail": reason or "sensitive_command",
                    "tool": tool_name or None,
                }
            )

    # 3. Scan prompt / content / tool_response / tool_input strings for secrets (and optional PII)
    texts: list[str] = []
    for _, v in _iter_strings_for_keys(payload, _TEXT_KEYS):
        texts.append(v)
    if tool_input:
        texts.extend(_collect_all_strings(tool_input))

    seen_hashes: set[tuple[str, str | None, str | None]] = set()
    for txt in texts:
        for finding in _scan_text_for_findings(txt, include_pii=include_pii, detector=detector, policy=policy):
            sig = (finding["entity_type"], finding.get("detail"), finding.get("hint"))
            if sig in seen_hashes:
                continue
            seen_hashes.add(sig)
            if "revoke_url" in finding and finding.get("detail"):
                revoke_urls[finding["detail"]] = finding["revoke_url"]
            reasons.append(finding)

    blocked = bool(reasons)
    if blocked:
        summary_parts = []
        for r in reasons[:5]:
            if r["kind"] == "sensitive_path":
                summary_parts.append(f"sensitive_path:{r['detail']}({r['path']})")
            elif r["kind"] == "sensitive_command":
                summary_parts.append(f"sensitive_command:{r['detail']}")
            else:
                hint = r.get("hint")
                detail = r.get("detail") or r["entity_type"]
                summary_parts.append(f"{r['entity_type']}:{detail}" + (f" ({hint})" if hint else ""))
        message = "Blocked by KoTag Guard: " + ", ".join(summary_parts)
    else:
        message = "Allowed by KoTag Guard"

    result: dict[str, Any] = {
        "blocked": blocked,
        "decision": "deny" if blocked else "allow",
        "agent": agent,
        "event": event,
        "message": message,
        "reason": message,
        "reasons": reasons,
        "revoke_urls": revoke_urls,
    }

    if agent == "claude" and blocked:
        result["hookSpecificOutput"] = {
            "hookEventName": event if event != "unknown" else "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": message,
        }
    elif agent == "gemini" and blocked:
        result["decision"] = "deny"
        result["reason"] = message

    return blocked, result


def render_hook_config(agent: str) -> dict[str, Any]:
    """Return copy-pasteable hook configuration JSON for Claude Code or Gemini CLI."""
    if agent == "claude":
        return {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Read|Write|Edit|MultiEdit|Bash|Grep",
                        "hooks": [{"type": "command", "command": "kotag-guard hook claude"}],
                    }
                ],
                "UserPromptSubmit": [
                    {
                        "hooks": [{"type": "command", "command": "kotag-guard hook claude"}],
                    }
                ],
                "PostToolUse": [
                    {
                        "matcher": "Bash|Read|WebFetch",
                        "hooks": [{"type": "command", "command": "kotag-guard hook claude"}],
                    }
                ],
            }
        }
    if agent == "gemini":
        return {
            "hooks": {
                "BeforeTool": [
                    {
                        "matcher": ".*",
                        "hooks": [{"type": "command", "command": "kotag-guard hook gemini"}],
                    }
                ],
                "AfterTool": [
                    {
                        "matcher": ".*",
                        "hooks": [{"type": "command", "command": "kotag-guard hook gemini"}],
                    }
                ],
            }
        }
    raise ValueError(f"Unsupported hook-config agent: {agent}")


def scan_text_lines(
    text: str,
    source: str = "<input>",
    *,
    include_pii: bool = False,
    detector: HybridPiiDetector | None = None,
    policy: PolicyConfig | None = None,
) -> list[dict[str, Any]]:
    """Scan text line-by-line and return findings without revealing raw secret values."""
    findings: list[dict[str, Any]] = []
    if not text:
        return findings

    if include_pii and detector is not None:
        pol = policy or PolicyConfig(mode="block")
        spans, _ = detector.detect(text, pol)
    else:
        spans = detect_secrets(text, set(SECRET_ENTITY_TYPES))

    if not spans:
        return findings

    for sp in spans:
        line_no = text.count("\n", 0, sp.start) + 1
        item: dict[str, Any] = {
            "file": source,
            "line": line_no,
            "entity_type": sp.entity_type,
            "source": sp.source,
        }
        if sp.detail:
            item["detail"] = sp.detail
            if sp.detail in PROVIDER_REVOKE_URLS:
                item["revoke_url"] = PROVIDER_REVOKE_URLS[sp.detail]
        if sp.entity_type in SECRET_ENTITY_TYPES:
            item["hint"] = mask_secret_hint(sp.text)
        else:
            item["length"] = len(sp.text)
        findings.append(item)
    return findings


def _parse_unified_diff_added_lines(diff_text: str) -> list[tuple[str, int, str]]:
    """Extract (file_path, new_line_no, added_content) tuples from `git diff --unified=0`."""
    added: list[tuple[str, int, str]] = []
    current_file = "<diff>"
    current_line = 0
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            current_line = 0
        elif line.startswith("+++ /dev/null"):
            current_file = ""
        elif line.startswith("@@"):
            m = hunk_re.match(line)
            if m:
                current_line = int(m.group(1))
        elif line.startswith("+") and not line.startswith("+++"):
            if current_file:
                added.append((current_file, current_line, line[1:]))
            current_line += 1
    return added


def scan_git_staged(
    repo: str | Path = ".",
    *,
    paths: list[str] | None = None,
    include_pii: bool = False,
    detector: HybridPiiDetector | None = None,
    policy: PolicyConfig | None = None,
) -> list[dict[str, Any]]:
    """Scan staged git diff additions (or explicit file paths) for secrets and optional PII."""
    det = detector
    if include_pii and det is None:
        det = HybridPiiDetector(regex_detector=RegexDetector(), kotag_detector=None)

    findings: list[dict[str, Any]] = []
    if paths:
        for p_str in paths:
            p = Path(p_str)
            if not p.is_file():
                continue
            sensitive, reason = check_sensitive_path(str(p))
            if sensitive:
                findings.append(
                    {
                        "file": str(p),
                        "line": 0,
                        "entity_type": "SENSITIVE_FILE",
                        "detail": reason or "sensitive_file",
                        "source": "path_policy",
                    }
                )
            content = p.read_text(encoding="utf-8", errors="replace")
            findings.extend(
                scan_text_lines(content, source=str(p), include_pii=include_pii, detector=det, policy=policy)
            )
        return findings

    repo_path = str(Path(repo).resolve())
    names_proc = subprocess.run(
        ["git", "-C", repo_path, "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        capture_output=True,
        text=True,
        check=False,
    )
    if names_proc.returncode == 0:
        for fname in names_proc.stdout.splitlines():
            fname = fname.strip()
            if not fname:
                continue
            sensitive, reason = check_sensitive_path(fname)
            if sensitive:
                findings.append(
                    {
                        "file": fname,
                        "line": 0,
                        "entity_type": "SENSITIVE_FILE",
                        "detail": reason or "sensitive_file",
                        "source": "path_policy",
                    }
                )

    diff_proc = subprocess.run(
        ["git", "-C", repo_path, "diff", "--cached", "--unified=0", "--no-color"],
        capture_output=True,
        text=True,
        check=False,
    )
    if diff_proc.returncode != 0:
        raise RuntimeError(diff_proc.stderr.strip() or f"git diff failed in {repo_path}")

    file_blocks: dict[str, list[tuple[int, str]]] = {}
    for fname, line_no, text in _parse_unified_diff_added_lines(diff_proc.stdout):
        file_blocks.setdefault(fname, []).append((line_no, text))

    for fname, lines in file_blocks.items():
        # Join added lines to catch multi-line secrets like PEM private keys
        joined = "\n".join(text for _, text in lines)
        line_map = [line_no for line_no, _ in lines]
        raw_findings = scan_text_lines(joined, source=fname, include_pii=include_pii, detector=det, policy=policy)
        for item in raw_findings:
            rel_idx = item["line"] - 1
            if 0 <= rel_idx < len(line_map):
                item["line"] = line_map[rel_idx]
            findings.append(item)

    return findings
