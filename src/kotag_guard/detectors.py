"""2-Layer hybrid Korean PII detector: deterministic regex/checksums + kotag-guard-0.8B."""

from __future__ import annotations

import hashlib
import importlib.util
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .secrets import detect_secrets

CORE_TYPES: dict[str, str] = {
    "NAME": "사람 이름",
    "PHONE": "전화번호",
    "EMAIL": "이메일 주소",
    "RRN": "주민등록번호",
    "CARD": "카드 번호",
    "ACCOUNT": "계좌 번호",
    "ADDRESS": "주소",
}

GUARD_CORE_TYPES: dict[str, str] = {
    "NAME": "보호해야 할 일반 개인 이름 (고객, 임직원, 환자, 지인)",
    "PHONE": "전화번호",
    "EMAIL": "이메일 주소",
    "RRN": "주민등록번호",
    "CARD": "카드 번호",
    "ACCOUNT": "계좌 번호",
    "ADDRESS": "개인의 상세 주소 (거주지, 배송지, 동호수)",
}

EXTRA_REGEX_TYPES: dict[str, str] = {
    "API_KEY": "API 키·시크릿",
    "PRIVATE_KEY": "개인키·인증서",
    "BIZ_REG": "사업자등록번호",
}

ALL_TYPES: dict[str, str] = {**CORE_TYPES, **EXTRA_REGEX_TYPES}

SOURCE_PRIORITY: dict[str, int] = {
    "denylist": 3,
    "regex": 2,
    "kotag": 1,
}

_BANK_PREFIX = (
    r"(?:KB국민은행|NH농협은행|IBK기업은행|SC제일은행|"
    r"(?:신한|국민|하나|우리|농협|기업|씨티|시티|수협|대구|부산|경남|광주|전북|제주)은행|"
    r"카카오뱅크|토스뱅크|케이뱅크|새마을금고|신협|우체국|"
    r"신한|국민|우리|하나|농협|기업|씨티|시티)"
)


@dataclass
class PiiSpan:
    """Detected PII character span in source text."""

    start: int
    end: int
    text: str
    entity_type: str
    source: Literal["regex", "kotag", "denylist"]
    confidence: float
    detail: str | None = None


@dataclass
class PolicyConfig:
    """Configurable PII protection policy (Core 7 + Regex + Secrets)."""

    mode: Literal["pseudonymize", "redact", "block"] = "pseudonymize"
    context_mode: Literal["assistant", "strict"] = "assistant"
    types: list[str] | None = None
    block_types: list[str] = field(default_factory=lambda: ["RRN", "CARD", "API_KEY", "PRIVATE_KEY"])
    secret_policy: Literal["block", "redact", "follow_mode"] = "block"
    allowlist: list[str] = field(default_factory=list)
    denylist: list[str] = field(default_factory=list)
    min_confidence: float = 0.50
    use_regex: bool = True
    use_kotag: bool = True

    def active_types(self) -> list[str]:
        if self.types is not None:
            return [t for t in self.types if t in ALL_TYPES or t == "CUSTOM"]
        return list(ALL_TYPES)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _valid_rrn_date(yy: str, mm: str, dd: str) -> bool:
    del yy
    month = int(mm)
    day = int(dd)
    if not (1 <= month <= 12):
        return False
    max_days = (0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month]
    return 1 <= day <= max_days


def _valid_kr_biz_reg(digits: str) -> bool:
    if len(digits) != 10 or not digits.isdigit():
        return False
    weights = (1, 3, 7, 1, 3, 7, 1, 3, 5)
    total = sum(int(d) * w for d, w in zip(digits[:9], weights))
    total += (int(digits[8]) * 5) // 10
    check = (10 - (total % 10)) % 10
    return check == int(digits[9])


class RegexDetector:
    """Layer 1: Deterministic regex, checksum, and secret detector."""

    _RRN_RE = re.compile(r"(?<!\d)(\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])[-\s]?([1-8]\d{6})(?!\d)")
    _CARD_RE = re.compile(r"(?<!\d)(\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{3,4})(?!\d)")
    _BIZ_REG_RE = re.compile(r"(?<!\d)(\d{3}-\d{2}-\d{5})(?!\d)")
    _EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9._%+-])")
    _PHONE_RE = re.compile(
        r"(?<!\d)("
        r"01[016789][-\s]?\d{3,4}[-\s]?\d{4}|"
        r"02[-\s]?\d{3,4}[-\s]?\d{4}|"
        r"0(?:3[1-3]|4[1-4]|5[1-5]|6[1-4])[-\s]?\d{3,4}[-\s]?\d{4}|"
        r"(?:15|16|18)\d{2}[-\s]?\d{4}"
        r")(?!\d)"
    )
    _BANK_ACCOUNT_RE = re.compile(rf"(?:{_BANK_PREFIX}\s+|계좌(?:번호)?\s*[:：]?\s*)(\d{{2,6}}-\d{{2,6}}-\d{{2,6}}(?:-\d{{1,3}})?)")
    _GENERAL_ACCOUNT_RE = re.compile(r"(?<!\d)(\d{3,4}-\d{2,4}-\d{5,7})(?!\d)")

    def detect(
        self,
        text: str,
        enabled_types: set[str],
        denylist: list[str] | None = None,
    ) -> list[PiiSpan]:
        if not text:
            return []
        spans: list[PiiSpan] = []

        if denylist:
            for term in sorted({t.strip() for t in denylist if t and t.strip()}, key=len, reverse=True):
                for m in re.finditer(re.escape(term), text):
                    spans.append(PiiSpan(m.start(), m.end(), m.group(0), "CUSTOM", "denylist", 1.0))

        if "API_KEY" in enabled_types or "PRIVATE_KEY" in enabled_types:
            spans.extend(detect_secrets(text, enabled_types))

        if "RRN" in enabled_types:
            for m in self._RRN_RE.finditer(text):
                if _valid_rrn_date(m.group(1), m.group(2), m.group(3)):
                    spans.append(PiiSpan(m.start(), m.end(), m.group(0), "RRN", "regex", 1.0))

        if "CARD" in enabled_types:
            for m in self._CARD_RE.finditer(text):
                digits = re.sub(r"\D", "", m.group(1))
                if len(digits) in (15, 16) and _luhn_valid(digits):
                    spans.append(PiiSpan(m.start(), m.end(), m.group(0), "CARD", "regex", 1.0))

        if "BIZ_REG" in enabled_types:
            for m in self._BIZ_REG_RE.finditer(text):
                digits = re.sub(r"\D", "", m.group(1))
                if _valid_kr_biz_reg(digits):
                    spans.append(PiiSpan(m.start(), m.end(), m.group(0), "BIZ_REG", "regex", 1.0))

        if "EMAIL" in enabled_types:
            for m in self._EMAIL_RE.finditer(text):
                spans.append(PiiSpan(m.start(), m.end(), m.group(0), "EMAIL", "regex", 1.0))

        if "PHONE" in enabled_types:
            for m in self._PHONE_RE.finditer(text):
                spans.append(PiiSpan(m.start(), m.end(), m.group(0), "PHONE", "regex", 1.0))

        if "ACCOUNT" in enabled_types:
            covered_digits: set[tuple[int, int]] = set()
            for m in self._BANK_ACCOUNT_RE.finditer(text):
                full = m.group(0)
                if full.startswith("계좌"):
                    s, e = m.start(1), m.end(1)
                else:
                    s, e = m.start(), m.end()
                covered_digits.add((m.start(1), m.end(1)))
                spans.append(PiiSpan(s, e, text[s:e], "ACCOUNT", "regex", 1.0))
            for m in self._GENERAL_ACCOUNT_RE.finditer(text):
                s, e = m.start(1), m.end(1)
                if any(not (e <= cs or ce <= s) for cs, ce in covered_digits):
                    continue
                if re.match(r"^01[016789]-", m.group(1)):
                    continue
                spans.append(PiiSpan(s, e, m.group(1), "ACCOUNT", "regex", 0.95))

        return spans


def _chunk_text_with_offsets(text: str, max_chars: int = 360) -> list[tuple[int, str]]:
    """Split long text cleanly into <=max_chars slices returning (base_offset, chunk)."""
    if len(text) <= max_chars:
        return [(0, text)]
    chunks: list[tuple[int, str]] = []
    pos = 0
    n = len(text)
    while pos < n:
        if n - pos <= max_chars:
            chunks.append((pos, text[pos:]))
            break
        end = pos + max_chars
        cut = end
        for sep in ("\n", ". ", "! ", "? ", " "):
            idx = text.rfind(sep, pos + max_chars // 2, end)
            if idx != -1:
                cut = idx + (0 if sep == "\n" else len(sep.rstrip()))
                if cut <= pos:
                    cut = idx + len(sep)
                break
        chunk = text[pos:cut]
        if chunk.strip():
            chunks.append((pos, chunk))
        pos = cut
        while pos < n and text[pos].isspace():
            pos += 1
    return chunks


def _build_chunk_contexts(
    chunks: list[tuple[int, str]],
    head_chars: int = 90,
    tail_chars: int = 90,
) -> list[dict[str, str] | None]:
    """Attach a concise summary of the preceding chunk as Context so split entities keep disambiguation cues."""
    contexts: list[dict[str, str] | None] = [None]
    for i in range(1, len(chunks)):
        prev = chunks[i - 1][1].strip()
        if not prev:
            contexts.append(None)
            continue
        if len(prev) <= head_chars + tail_chars + 10:
            summary = prev
        else:
            summary = f"{prev[:head_chars].rstrip()} ... {prev[-tail_chars:].lstrip()}"
        contexts.append({"이전 문맥": summary})
    return contexts


def _resolve_device(device: str | None) -> str:
    if device and device != "auto":
        return device
    import torch

    if torch.cuda.is_available():
        return "cuda"
    mps = getattr(torch.backends, "mps", None)
    if mps is not None and mps.is_available():
        return "mps"
    return "cpu"


class KotagDetector:
    """Layer 2: Contextual Korean PII detector backed by gogamza/kotag-guard-0.8b."""

    def __init__(
        self,
        model_id: str | Path = "gogamza/kotag-guard-0.8b",
        revision: str | None = "v1.0.1",
        device: str | None = "auto",
        dtype: str | None = None,
        threads: int | None = None,
        token_budget: int = 16384,
        lazy: bool = False,
    ) -> None:
        self.model_id = str(model_id)
        self.revision = None if Path(self.model_id).expanduser().is_dir() else revision
        self.device = device or "auto"
        self.dtype = dtype
        self.threads = threads
        self.token_budget = token_budget
        self._lock = threading.Lock()
        self._resolved_dir: Path | None = None
        self._resolved_device: str | None = None
        self._tagger: Any = None
        if not lazy:
            self._ensure_loaded()
            self.warmup()

    def _resolve_model_dir(self) -> Path:
        local = Path(self.model_id).expanduser()
        if local.is_dir():
            return local
        from huggingface_hub import snapshot_download

        downloaded = snapshot_download(repo_id=self.model_id, revision=self.revision)
        return Path(downloaded)

    def warmup(self) -> None:
        """Warm up kernels and prompt prefix cache for Core 7 PII types."""
        tagger = self._ensure_loaded()
        with self._lock:
            tagger.tag(
                ["홍길동"],
                self.build_question(list(CORE_TYPES), context_mode="assistant"),
                token_budget=self.token_budget,
                prefix_cache=True,
            )

    def _ensure_loaded(self) -> Any:
        if self._tagger is not None:
            return self._tagger
        with self._lock:
            if self._tagger is not None:
                return self._tagger
            model_dir = self._resolve_model_dir()
            kotag_py = model_dir / "kotag.py"
            if not kotag_py.is_file():
                raise FileNotFoundError(f"kotag.py not found in resolved model directory: {model_dir}")
            mod_hash = hashlib.sha1(str(model_dir.resolve()).encode("utf-8")).hexdigest()[:12]
            mod_name = f"kotag_hf_{mod_hash}"
            module = sys.modules.get(mod_name)
            if module is None:
                spec = importlib.util.spec_from_file_location(mod_name, kotag_py)
                if spec is None or spec.loader is None:
                    raise RuntimeError(f"Failed to load module spec from {kotag_py}")
                module = importlib.util.module_from_spec(spec)
                sys.modules[mod_name] = module
                spec.loader.exec_module(module)
            dev = _resolve_device(self.device)
            dtype = self.dtype or ("bfloat16" if dev == "cpu" else None)
            self._resolved_dir = model_dir
            self._resolved_device = dev
            self._tagger = module.KoTagger.from_pretrained(
                str(model_dir),
                device=dev,
                dtype=dtype,
                threads=self.threads,
            )
            return self._tagger

    @staticmethod
    def build_question(
        types: list[str],
        context_mode: Literal["assistant", "strict"] = "assistant",
    ) -> dict[str, Any]:
        if context_mode == "assistant":
            ask_types = [t for t in types if t in GUARD_CORE_TYPES] or list(GUARD_CORE_TYPES)
            descriptions = {t: GUARD_CORE_TYPES[t] for t in ask_types}
            return {
                "type": "tag",
                "unit": "char",
                "instructions": (
                    "일반 개인의 개인정보만 찾아라(역사적 인물·공인·유명인·가상인물 및 공개 지명·랜드마크 제외): "
                    + ", ".join(descriptions.values())
                ),
                "criteria": {
                    "O": "개인정보 아님 (역사적 인물, 공인, 유명인, 가상인물, 공개 지명 포함)",
                    **descriptions,
                },
            }
        ask_types = [t for t in types if t in CORE_TYPES] or list(CORE_TYPES)
        descriptions = {t: CORE_TYPES[t] for t in ask_types}
        return {
            "type": "tag",
            "unit": "char",
            "instructions": "개인정보를 찾아라: " + ", ".join(descriptions.values()),
            "criteria": {"O": "개인정보 아님", **descriptions},
        }

    def detect(
        self,
        text: str,
        enabled_types: set[str],
        min_confidence: float = 0.50,
        context_mode: Literal["assistant", "strict"] = "assistant",
    ) -> list[PiiSpan]:
        if not text or not text.strip():
            return []
        ask_types = [t for t in CORE_TYPES if t in enabled_types]
        if not ask_types:
            return []
        question = self.build_question(ask_types, context_mode=context_mode)
        chunks = _chunk_text_with_offsets(text, max_chars=360)
        tag_kwargs: dict[str, Any] = {
            "token_budget": self.token_budget,
            "prefix_cache": True,
        }
        if len(chunks) > 1:
            tag_kwargs["contexts"] = _build_chunk_contexts(chunks)
        tagger = self._ensure_loaded()
        with self._lock:
            results = tagger.tag(
                [chunk for _, chunk in chunks],
                question,
                **tag_kwargs,
            )

        spans: list[PiiSpan] = []
        for (base_offset, _), raw_res in zip(chunks, results):
            res = raw_res.decoded(1.0)
            for first, end, kind in res.spans("O"):
                start = base_offset + res.offsets[first][0]
                stop = base_offset + res.offsets[end - 1][1]
                probs = [res.probabilities[i].get(kind, 0.0) for i in range(first, end)]
                conf = sum(probs) / len(probs) if probs else 0.0
                if conf < min_confidence:
                    continue
                snippet = text[start:stop]
                if not snippet.strip():
                    continue
                spans.append(PiiSpan(start, stop, snippet, kind, "kotag", round(conf, 4)))
        return spans


def _merge_spans(spans: list[PiiSpan]) -> list[PiiSpan]:
    """Resolve overlapping spans with priority: denylist > regex > kotag, then longer span."""
    if not spans:
        return []
    ordered = sorted(
        spans,
        key=lambda s: (
            -SOURCE_PRIORITY.get(s.source, 0),
            -(s.end - s.start),
            -s.confidence,
            s.start,
        ),
    )
    accepted: list[PiiSpan] = []
    for cand in ordered:
        overlap = next((a for a in accepted if not (cand.end <= a.start or a.end <= cand.start)), None)
        if overlap is None:
            accepted.append(cand)
            continue
        if (
            overlap.source == "regex"
            and overlap.entity_type == "ACCOUNT"
            and cand.source == "kotag"
            and cand.entity_type == "ACCOUNT"
            and cand.start <= overlap.start
            and cand.end >= overlap.end
        ):
            accepted.remove(overlap)
            accepted.append(PiiSpan(cand.start, cand.end, cand.text, "ACCOUNT", "regex", max(overlap.confidence, cand.confidence)))
    accepted.sort(key=lambda s: (s.start, s.end))
    return accepted


class HybridPiiDetector:
    """Combines Layer 1 deterministic rules and Layer 2 kotag-0.8B."""

    def __init__(
        self,
        regex_detector: RegexDetector | None = None,
        kotag_detector: KotagDetector | None = None,
    ) -> None:
        self.regex_detector = regex_detector or RegexDetector()
        self.kotag_detector = kotag_detector

    def detect(self, text: str, policy: PolicyConfig) -> tuple[list[PiiSpan], float]:
        t0 = time.perf_counter()
        if not text:
            return [], 0.0
        enabled = set(policy.active_types())
        allow_exact = {a.strip().lower() for a in policy.allowlist if a and a.strip()}
        candidates: list[PiiSpan] = []

        if policy.use_regex:
            candidates.extend(self.regex_detector.detect(text, enabled, denylist=policy.denylist))
        if policy.use_kotag and self.kotag_detector is not None:
            candidates.extend(
                self.kotag_detector.detect(
                    text,
                    enabled,
                    min_confidence=policy.min_confidence,
                    context_mode=policy.context_mode,
                )
            )

        if allow_exact:
            candidates = [s for s in candidates if s.text.strip().lower() not in allow_exact]

        merged = _merge_spans(candidates)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return merged, round(elapsed_ms, 2)
