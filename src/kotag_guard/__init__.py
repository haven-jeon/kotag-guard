"""KoTag Guard — Local Korean LLM PII Security Proxy."""

from .audit import AuditLogger
from .detectors import (
    ALL_TYPES,
    CORE_TYPES,
    EXTRA_REGEX_TYPES,
    GUARD_CORE_TYPES,
    HybridPiiDetector,
    KotagDetector,
    PiiSpan,
    PolicyConfig,
    RegexDetector,
)
from .hooks import evaluate_hook_payload, render_hook_config, scan_git_staged, scan_text_lines
from .pseudonymizer import (
    PiiProcessor,
    ProcessResult,
    SessionVault,
    StreamingRehydrator,
    collect_revoke_urls,
    rehydrate_text,
)
from .secrets import (
    PROVIDER_REVOKE_URLS,
    SECRET_ENTITY_TYPES,
    check_sensitive_command,
    check_sensitive_path,
    detect_secrets,
    is_placeholder_secret,
    mask_secret_hint,
    shannon_entropy,
)

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "ALL_TYPES",
    "CORE_TYPES",
    "EXTRA_REGEX_TYPES",
    "GUARD_CORE_TYPES",
    "PROVIDER_REVOKE_URLS",
    "SECRET_ENTITY_TYPES",
    "AuditLogger",
    "HybridPiiDetector",
    "KotagDetector",
    "PiiProcessor",
    "PiiSpan",
    "PolicyConfig",
    "ProcessResult",
    "RegexDetector",
    "SessionVault",
    "StreamingRehydrator",
    "check_sensitive_command",
    "check_sensitive_path",
    "collect_revoke_urls",
    "detect_secrets",
    "evaluate_hook_payload",
    "is_placeholder_secret",
    "mask_secret_hint",
    "rehydrate_text",
    "render_hook_config",
    "scan_git_staged",
    "scan_text_lines",
    "shannon_entropy",
]
