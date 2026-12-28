"""Deterministic API key, token, private key, and coding-agent secret detector."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .detectors import PiiSpan

SECRET_ENTITY_TYPES: frozenset[str] = frozenset({"API_KEY", "PRIVATE_KEY"})

PROVIDER_REVOKE_URLS: dict[str, str] = {
    "anthropic": "https://console.anthropic.com/settings/keys",
    "google_gemini": "https://aistudio.google.com/app/apikey",
    "google_oauth": "https://myaccount.google.com/permissions",
    "openai_codex": "https://platform.openai.com/api-keys",
    "openrouter": "https://openrouter.ai/keys",
    "github": "https://github.com/settings/tokens",
    "huggingface": "https://huggingface.co/settings/tokens",
    "aws": "https://console.aws.amazon.com/iam/home#/security_credentials",
    "slack": "https://api.slack.com/apps",
    "stripe": "https://dashboard.stripe.com/apikeys",
    "xai": "https://console.x.ai",
    "groq": "https://console.groq.com/keys",
    "perplexity": "https://www.perplexity.ai/settings/api",
    "npm": "https://www.npmjs.com/settings/tokens",
    "pypi": "https://pypi.org/manage/account/token/",
}

_PLACEHOLDER_SUBSTRINGS = (
    "your_api_key",
    "your-api-key",
    "your_key",
    "your-key",
    "your_token",
    "your-token",
    "your_secret",
    "your-secret",
    "api_key_here",
    "token_here",
    "secret_here",
    "insert_",
    "replace_",
    "replace-with",
    "changeme",
    "change_me",
    "placeholder",
    "dummy",
    "sample",
    "fake_key",
    "fake-key",
    "test_only",
    "redacted",
    "none",
    "null",
    "undefined",
    "todo",
    "example_key",
    "example-key",
    "my-api-key",
    "my_api_key",
)

_ENV_SAFE_SUFFIXES = frozenset({".example", ".sample", ".template", ".dist", ".schema", ".defaults"})

_SENSITIVE_KEY_NAME_RE = re.compile(
    r"(?:"
    r"ANTHROPIC_API_KEY|CLAUDE_API_KEY|CLAUDE_CODE_OAUTH_TOKEN|"
    r"OPENAI_API_KEY|CODEX_API_KEY|"
    r"GEMINI_API_KEY|GOOGLE_API_KEY|GOOGLE_GENAI_API_KEY|"
    r"OPENROUTER_API_KEY|XAI_API_KEY|GROQ_API_KEY|PERPLEXITY_API_KEY|PPLX_API_KEY|"
    r"HF_TOKEN|HUGGING_?FACE_HUB_TOKEN|HUGGINGFACE_TOKEN|"
    r"GITHUB_TOKEN|GH_TOKEN|GITHUB_PAT|"
    r"AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AWS_ACCESS_KEY_ID|"
    r"SLACK_BOT_TOKEN|SLACK_USER_TOKEN|SLACK_APP_TOKEN|SLACK_TOKEN|"
    r"STRIPE_SECRET_KEY|STRIPE_API_KEY|"
    r"NPM_TOKEN|PYPI_TOKEN|TWINE_PASSWORD|"
    r"DATABASE_PASSWORD|DB_PASSWORD|DB_PASS|POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|REDIS_PASSWORD|"
    r"[A-Z0-9_]*(?:API_KEY|API_TOKEN|ACCESS_TOKEN|AUTH_TOKEN|REFRESH_TOKEN|ID_TOKEN|"
    r"CLIENT_SECRET|SECRET_KEY|PRIVATE_KEY|APP_SECRET|SIGNING_SECRET|WEBHOOK_SECRET|"
    r"SESSION_SECRET|JWT_SECRET|BEARER_TOKEN|PASSWORD|PASSWD)"
    r")",
    re.IGNORECASE,
)

# High-confidence provider prefix patterns: (priority, entity_type, detail, compiled_regex)
_PROVIDER_PATTERNS: list[tuple[int, str, str, re.Pattern[str]]] = [
    (
        100,
        "PRIVATE_KEY",
        "private_key",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
            r"(?:[\s\S]{16,}?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|[\s\S]{30,}?(?=\n\n|\Z))"
        ),
    ),
    (
        95,
        "API_KEY",
        "anthropic",
        re.compile(r"(?<![A-Za-z0-9_-])(sk-ant-oat01-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        95,
        "API_KEY",
        "anthropic",
        re.compile(r"(?<![A-Za-z0-9_-])(sk-ant-(?:api\d{2}|admin\d{2}|sid\d{2}|ort\d{2}|usr\d{2})?-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        94,
        "API_KEY",
        "anthropic",
        re.compile(r"(?<![A-Za-z0-9_-])(sk-ant-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        95,
        "API_KEY",
        "google_gemini",
        re.compile(r"(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])"),
    ),
    (
        94,
        "API_KEY",
        "google_oauth",
        re.compile(r"(?<![A-Za-z0-9._-])(ya29\.[0-9A-Za-z._-]{20,})(?![A-Za-z0-9._-])"),
    ),
    (
        95,
        "API_KEY",
        "openai_codex",
        re.compile(r"(?<![A-Za-z0-9_-])(sk-(?:proj|svcacct|admin|live|test)-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        94,
        "API_KEY",
        "openai_codex",
        re.compile(r"(?<![A-Za-z0-9_-])(sk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        95,
        "API_KEY",
        "openrouter",
        re.compile(r"(?<![A-Za-z0-9_-])(sk-or-v1-[A-Za-z0-9]{32,})(?![A-Za-z0-9_-])"),
    ),
    (
        94,
        "API_KEY",
        "xai",
        re.compile(r"(?<![A-Za-z0-9_-])(xai-[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        94,
        "API_KEY",
        "perplexity",
        re.compile(r"(?<![A-Za-z0-9_-])(pplx-[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        94,
        "API_KEY",
        "groq",
        re.compile(r"(?<![A-Za-z0-9_-])(gsk_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        94,
        "API_KEY",
        "huggingface",
        re.compile(r"(?<![A-Za-z0-9_-])(hf_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        94,
        "API_KEY",
        "github",
        re.compile(r"(?<![A-Za-z0-9_-])(github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        94,
        "API_KEY",
        "github",
        re.compile(r"(?<![A-Za-z0-9_-])(gh[pousr]_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        93,
        "API_KEY",
        "aws",
        re.compile(r"(?<![A-Za-z0-9_-])((?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Za-z0-9_-])"),
    ),
    (
        93,
        "API_KEY",
        "slack",
        re.compile(r"(?<![A-Za-z0-9_-])(xox[baprs]-[0-9A-Za-z-]{10,})(?![A-Za-z0-9_-])"),
    ),
    (
        93,
        "API_KEY",
        "stripe",
        re.compile(r"(?<![A-Za-z0-9_-])((?:sk|rk)_live_[0-9A-Za-z]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        92,
        "API_KEY",
        "npm",
        re.compile(r"(?<![A-Za-z0-9_-])(npm_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])"),
    ),
    (
        92,
        "API_KEY",
        "pypi",
        re.compile(r"(?<![A-Za-z0-9_-])(pypi-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"),
    ),
]

_GENERIC_SK_RE = re.compile(r"(?<![A-Za-z0-9_-])(sk-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])")
_DB_URI_PASS_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://"
    r"[^:/@\s]+:([^@\s/]{4,})@[^\s/]+"
)
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})(?![A-Za-z0-9_-])")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(?:"
    r"authorization[\"']?\s*[:=]\s*[\"']?(?:bearer|basic|token)\s+|"
    r"(?:x-api-key|x-goog-api-key|anthropic-api-key|openai-api-key)[\"']?\s*[:=]\s*[\"']?"
    r")([A-Za-z0-9._~+/-]{16,}=*)"
)
_ENV_ASSIGN_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?:export\s+)?"
    r"([\"']?)(" + _SENSITIVE_KEY_NAME_RE.pattern + r")\1"
    r"\s*[:=]\s*"
    r"([\"']?)([^\s\"'#,;}{)\]]{12,})\3"
)

_SENSITIVE_PATH_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:^|/)\.claude/\.credentials\.json$"), "claude_credentials"),
    (re.compile(r"(?:^|/)\.codex/auth\.json$"), "codex_auth"),
    (re.compile(r"(?:^|/)\.gemini/(?:oauth_creds|google_accounts)\.json$"), "gemini_oauth"),
    (re.compile(r"(?:^|/)\.aws/(?:credentials|config)$"), "aws_credentials"),
    (re.compile(r"(?:^|/)\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|id_dsa)$"), "ssh_private_key"),
    (re.compile(r"(?:^|/)\.(?:netrc|npmrc|pypirc|git-credentials|pgpass)$"), "credentials_file"),
    (re.compile(r"(?:^|/)\.kube/config$"), "kubeconfig"),
    (re.compile(r"(?:^|/)\.docker/config\.json$"), "docker_config"),
    (re.compile(r"(?:^|/)(?:credentials|service[-_]?account[^/]*)\.json$", re.IGNORECASE), "credentials_json"),
    (re.compile(r"\.(?:pem|key|p12|pfx|jks)$", re.IGNORECASE), "private_key_file"),
]

_ENV_DUMP_CMD_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:printenv\b|export\s+-p\b|declare\s+-px\b|env(?:\s*$|\s*[|>]))",
    re.IGNORECASE,
)
_ECHO_SECRET_ENV_RE = re.compile(
    r"\b(?:echo|printf)\b[^;&|\n]*\$\{?[A-Za-z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIALS)[A-Za-z0-9_]*\}?",
    re.IGNORECASE,
)
_READ_CMD_RE = re.compile(
    r"\b(?:cat|head|tail|less|more|bat|sed|awk|grep|rg|jq|base64|xxd|od|strings|cp|scp|curl|type|Get-Content)\b",
    re.IGNORECASE,
)
_PATH_TOKEN_RE = re.compile(r"""["']?([~./A-Za-z0-9_-]*[./][A-Za-z0-9._/-]+|\.env(?:\.[A-Za-z0-9_-]+)?)["']?""")


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = float(len(value))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_placeholder_secret(value: str) -> bool:
    """Return True for obvious template/placeholder values (not real secrets)."""
    s = value.strip()
    if not s:
        return True
    if s.startswith(("${", "<", "{{", "%(")) and s.endswith(("}", ">", ")s")):
        return True
    if s.startswith("$") and re.fullmatch(r"\$\{?[A-Z0-9_]+\}?", s):
        return True
    low = s.lower()
    if any(sub in low for sub in _PLACEHOLDER_SUBSTRINGS):
        return True
    if re.fullmatch(r"(.)\1{7,}", s):
        return True
    if re.fullmatch(r"[xX*._-]{6,}", s):
        return True
    return False


def mask_secret_hint(secret: str) -> str:
    """Return a safe masked hint revealing at most 6 prefix chars and <= 25% of length."""
    if not secret:
        return "***"
    n = len(secret)
    if n <= 8:
        return "***"
    prefix_len = min(6, n // 4)
    if prefix_len <= 0:
        return "***"
    return f"{secret[:prefix_len]}***"


def _infer_provider_from_key_name(key_name: str) -> str:
    k = key_name.upper()
    if "ANTHROPIC" in k or "CLAUDE" in k:
        return "anthropic"
    if "GEMINI" in k or "GOOGLE" in k:
        return "google_gemini"
    if "OPENAI" in k or "CODEX" in k:
        return "openai_codex"
    if "OPENROUTER" in k:
        return "openrouter"
    if "GITHUB" in k or k.startswith("GH_"):
        return "github"
    if k.startswith("HF_") or "HUGGING" in k:
        return "huggingface"
    if "AWS" in k:
        return "aws"
    if "SLACK" in k:
        return "slack"
    if "STRIPE" in k:
        return "stripe"
    if "XAI" in k:
        return "xai"
    if "GROQ" in k:
        return "groq"
    if "PERPLEXITY" in k or "PPLX" in k:
        return "perplexity"
    if "NPM" in k:
        return "npm"
    if "PYPI" in k:
        return "pypi"
    return "env_secret"


def detect_secrets(text: str, enabled_types: set[str]) -> list[PiiSpan]:
    """Detect API keys, OAuth tokens, JWTs, DB URIs, PEM private keys, and contextual env secrets."""
    if not text:
        return []
    want_api = "API_KEY" in enabled_types
    want_pk = "PRIVATE_KEY" in enabled_types
    if not want_api and not want_pk:
        return []

    from .detectors import PiiSpan

    # (priority, span)
    raw: list[tuple[int, PiiSpan]] = []

    for prio, ent_type, detail, pattern in _PROVIDER_PATTERNS:
        if ent_type == "API_KEY" and not want_api:
            continue
        if ent_type == "PRIVATE_KEY" and not want_pk:
            continue
        for m in pattern.finditer(text):
            val = m.group(1) if m.lastindex else m.group(0)
            s = m.start(1) if m.lastindex else m.start()
            e = m.end(1) if m.lastindex else m.end()
            raw.append((prio, PiiSpan(s, e, val, ent_type, "regex", 1.0, detail=detail)))

    if want_api:
        for m in _GENERIC_SK_RE.finditer(text):
            val = m.group(1)
            if is_placeholder_secret(val) or shannon_entropy(val) < 3.0:
                continue
            raw.append((70, PiiSpan(m.start(1), m.end(1), val, "API_KEY", "regex", 0.9, detail="generic_sk")))

        for m in _DB_URI_PASS_RE.finditer(text):
            val = m.group(1)
            if is_placeholder_secret(val):
                continue
            raw.append((85, PiiSpan(m.start(1), m.end(1), val, "API_KEY", "regex", 0.98, detail="db_uri")))

        for m in _JWT_RE.finditer(text):
            val = m.group(1)
            if shannon_entropy(val) < 3.5:
                continue
            raw.append((80, PiiSpan(m.start(1), m.end(1), val, "API_KEY", "regex", 0.95, detail="jwt")))

        for m in _AUTH_HEADER_RE.finditer(text):
            val = m.group(1)
            if is_placeholder_secret(val) or shannon_entropy(val) < 3.4:
                continue
            raw.append((65, PiiSpan(m.start(1), m.end(1), val, "API_KEY", "regex", 0.92, detail="auth_header")))

        for m in _ENV_ASSIGN_RE.finditer(text):
            key_name = m.group(2)
            val = m.group(4)
            if is_placeholder_secret(val) or shannon_entropy(val) < 3.3:
                continue
            detail = _infer_provider_from_key_name(key_name)
            raw.append((55, PiiSpan(m.start(4), m.end(4), val, "API_KEY", "regex", 0.9, detail=detail)))

    if not raw:
        return []

    raw.sort(key=lambda item: (-item[0], -(item[1].end - item[1].start), -item[1].confidence, item[1].start))
    accepted: list[PiiSpan] = []
    for _, cand in raw:
        if any(not (cand.end <= a.start or a.end <= cand.start) for a in accepted):
            continue
        accepted.append(cand)
    accepted.sort(key=lambda sp: (sp.start, sp.end))
    return accepted


def check_sensitive_path(path: str) -> tuple[bool, str | None]:
    """Return (is_sensitive, reason) for a file path accessed by a coding agent."""
    if not path or not path.strip():
        return False, None
    norm = path.strip().replace("\\", "/")
    if norm.startswith("~"):
        norm = norm[1:]
    base = PurePosixPath(norm).name
    low_base = base.lower()

    if low_base.endswith(".pub"):
        return False, None

    if low_base == ".env":
        return True, "env_file"
    if low_base.startswith(".env."):
        suffix = low_base[4:]  # e.g. ".example"
        if suffix in _ENV_SAFE_SUFFIXES:
            return False, None
        return True, "env_file"

    for pat, reason in _SENSITIVE_PATH_PATTERNS:
        if pat.search(norm):
            return True, reason

    return False, None


def check_sensitive_command(command: str) -> tuple[bool, str | None]:
    """Return (is_sensitive, reason) for a shell command run by a coding agent."""
    if not command or not command.strip():
        return False, None
    cmd = command.strip()

    if _ENV_DUMP_CMD_RE.search(cmd) and "/usr/bin/env" not in cmd:
        return True, "env_dump"
    if _ECHO_SECRET_ENV_RE.search(cmd):
        return True, "env_secret_echo"

    if _READ_CMD_RE.search(cmd):
        for m in _PATH_TOKEN_RE.finditer(cmd):
            token = m.group(1)
            sensitive, reason = check_sensitive_path(token)
            if sensitive:
                return True, f"read_{reason}"

    return False, None
