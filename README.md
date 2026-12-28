# 🛡️ KoTag Guard

> **Language:** English | [한국어 (README_ko.md)](README_ko.md)

Intercepts prompts locally *before* they reach OpenAI, Claude, or internal LLMs — distinguishing **historical/public figures & landmarks** from **private individuals (customers, employees)** so only private PII is pseudonymized (`⟦NAME_1⟧`, `⟦ACCOUNT_1⟧`) and **streaming responses are restored in real time**.

- **Preserves LLM answer quality by intelligently distinguishing public/historical figures from private customer names.**
- **Tuned to output per-character probabilities only (zero text generation), eliminating token/formatting errors for rock-solid system stability.**

**2-Layer Hybrid Engine**: deterministic **Regex + Checksums + Secret Scanner** (`< 1 ms`) + public **[`gogamza/kotag-guard-0.8b`](https://huggingface.co/gogamza/kotag-guard-0.8b) (`v1.0.1`, vision-stripped `1.5 GB`, LRU prefix cache)** tagger model (GPU `18 ms`).

---

## How It Works

```mermaid
sequenceDiagram
    autonumber
    participant U as User / App
    participant G as KoTag Guard (Local)
    participant L as External LLM API

    rect rgba(34, 197, 94, 0.12)
        Note over U,L: Case 1 · Historical / Public Figure Query (Answer Quality Preserved)
        U->>G: "이순신 장군의 명량해전 전략을 요약해줘"
        Note over G: Assistant context mode -> recognizes historical figure, passes through
        G->>L: "이순신 장군의 명량해전 전략을 요약해줘"
        L-->>G: "At the Battle of Myeongnyang, Admiral Yi Sun-sin used the tidal current..."
        G-->>U: Full accurate answer returned with zero degradation
    end

    rect rgba(91, 140, 255, 0.12)
        Note over U,L: Case 2 · Same-Name Customer PII (Contextual Pseudonymization + Live Restore)
        U->>G: "이순신 고객님(010-2345-6789), 신한은행 110-234-567890 환불 안내해줘"
        Note over G: Layer 1 Regex (<1ms): PHONE, ACCOUNT
        Note over G: Layer 2 kotag-guard-0.8B (18ms GPU): customer NAME -> Local Session Vault
        G->>L: "⟦NAME_1⟧ 고객님(⟦PHONE_1⟧), ⟦ACCOUNT_1⟧ 환불 안내해줘"
        L-->>G: SSE stream: "⟦NAME_1⟧님, ⟦ACCOUNT_1⟧ 환불 후 ⟦PHONE_1⟧로 안내드립니다."
        Note over G: Real-time SSE rehydration (safe across split chunks)
        G-->>U: "이순신님, 신한은행 110-234-567890 환불 후 010-2345-6789로 안내드립니다."
    end
```

### Policy Matrix (`X-PII-Mode` · `X-PII-Context-Mode`)

| Policy Setup | User Input | Sent to External LLM | Returned to User |
|---|---|---|---|
| **`assistant` + `pseudonymize`** *(default)* | `이순신 장군의 명량해전 전략을 요약해줘` | `이순신 장군의 명량해전 전략을 요약해줘` *(passed through)* | **Accurate answer** with full public-figure context |
| **`assistant` + `pseudonymize`** *(same-name customer)* | `이순신 고객님(010-2345-6789) 신한은행 110-234-567890 환불` | `⟦NAME_1⟧ 고객님(⟦PHONE_1⟧) ⟦ACCOUNT_1⟧ 환불` | `이순신님, 신한은행 110-234-567890 환불 후 010-2345-6789...` *(restored live)* |
| **`strict` / `redact`** | `서울시 강남구 테헤란로 123, 이순신, minjun@example.com` | `[ADDRESS], [NAME], [EMAIL]` *(strictly masked)* | `[ADDRESS], [NAME], [EMAIL]` *(permanently anonymized)* |
| **`block`** | `운영 키 sk-proj-abc1234567890... 장애 로그 분석해줘` | **Not sent (0 bytes)** | `HTTP 422` (`blocked_types: ["API_KEY"]`, `secret_providers`, `revoke_urls`) |
| **`secret_policy=block`** *(default, even in `pseudonymize`)* | `에러 로그: sk-ant-api03-... / AIzaSy...` | **Not sent (0 bytes)** | `HTTP 422` (never stored or rehydrated in `SessionVault`) |
| **`secret_policy=redact`** *(with `pseudonymize`)* | `김민준 010-1234-5678, 키 sk-ant-api03-...` | `⟦NAME_1⟧ ⟦PHONE_1⟧, 키 [REDACTED:ANTHROPIC]` | PII restored live; secret permanently `[REDACTED:ANTHROPIC]` |

### Inside the Pipeline (Layer 1 · Layer 2 · Session Vault · Live SSE Restore)

Instead of generating JSON or rewritten text token by token, KoTag Guard combines **Layer 1** (deterministic Regex & Checksums) with **Layer 2** (`kotag-guard-0.8B` single-pass per-character probabilities), stores reversible mappings in a local `SessionVault`, and rehydrates SSE chunks in real time.

![KoTag Guard 2-Layer Korean PII Guardrail Pipeline](assets/guard_pipeline.png)

*Worked example (`gogamza/kotag-guard-0.8b@v1.0`, `assistant` mode): `"이순신 장군 책 주문한 이순신 고객(010-2345-6789) 신한은행 110-234-567890 환불"` (`52.7 ms` E2E).*

**Isolated Sentence Probabilities** — because the full sentence precedes the echoed characters, the exact same 3 characters `"이순신"` produce opposite probabilities depending on downstream context (`"장군의 명량해전"` vs. `"고객님 환불 요청"`):

- **Sentence A**: `"이순신 장군의 명량해전"` (*Admiral Yi Sun-sin's Battle of Myeongnyang*) → **0 spans (passed through untouched)**

| Char | `이` | `순` | `신` | `장` | `군` | `의` | `명` | `량` | `해` | `전` |
|---|---|---|---|---|---|---|---|---|---|---|
| `P(O)` *(non-PII)* | **0.986** | **0.977** | **0.984** | 0.998 | 0.999 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| `P(NAME)` *(private)* | 0.014 | 0.023 | 0.015 | 0.002 | 0.002 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| **Label** | `O` | `O` | `O` | `O` | `O` | `O` | `O` | `O` | `O` | `O` |

- **Sentence B**: `"이순신 고객님 환불 요청"` (*Customer Yi Sun-sin refund request*) → **`[('이순신', 'NAME')]` (`⟦NAME_1⟧ 고객님 환불 요청`)**

| Char | `이` | `순` | `신` | `고` | `객` | `님` | `환` | `불` | `요` | `청` |
|---|---|---|---|---|---|---|---|---|---|---|
| `P(O)` *(non-PII)* | 0.001 | 0.000 | 0.001 | 0.997 | 0.997 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| `P(NAME)` *(private)* | **0.999** | **0.999** | **0.999** | 0.003 | 0.003 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| **Label** | **`NAME`** | **`NAME`** | **`NAME`** | `O` | `O` | `O` | `O` | `O` | `O` | `O` |

> Because the model only outputs a fixed probability matrix over `{O, NAME, PHONE, ...}` with zero text generation, it completes in ~18 ms on GPU and structurally prevents JSON formatting errors or prompt-rewriting hallucinations.

---

## Key Features

- **2-Layer Context-Aware Korean PII & Secret Leak Defense (Core 7 + Regex + Secret Types)**
  - **Layer 1 (`< 1 ms`, deterministic)**: Resident Registration Number (`RRN`, date validation), Credit Card (`CARD`, Luhn checksum), Business Registration Number (`BIZ_REG`, KR checksum), Phone (`PHONE`), Email (`EMAIL`), Bank Account (`ACCOUNT`), **API Keys & Secrets** (Claude `sk-ant-*`, Gemini `AIza*` / `ya29.*`, OpenAI/Codex `sk-proj-*` / `sk-svcacct-*` / JWT, OpenRouter, xAI, Groq, Perplexity, Hugging Face, GitHub `ghp_*` / `github_pat_*`, AWS `AKIA`/`ASIA`, Slack, Stripe, npm, PyPI, DB URI passwords, auth headers, contextual `.env`/JSON/YAML assignments), **PEM private keys** (`PRIVATE_KEY`), and custom `denylist`.
  - **Irreversible Secret Policy (`KOTAG_SECRET_POLICY=block`)**: Secrets are **blocked even in `pseudonymize` mode** (HTTP `422` with `secret_providers` & `revoke_urls`) and never stored or rehydrated in `SessionVault` unless explicitly set to `follow_mode`.
  - **Layer 2 (`kotag-guard-0.8B v1.0.1`, auto-downloaded from HF Hub)**: Vision-stripped `1.5 GB` text-only checkpoint (`qwen3_5_text`, lossless full `248,077` vocab, LRU multi-task prefix cache, cross-chunk `Context:` propagation). Distinguishes historical/public figures & landmarks from private customer names (`NAME`), private residential addresses (`ADDRESS`), and bank-context accounts (`ACCOUNT`) (`assistant` default / `strict` toggle).
- **Multi-Protocol Drop-in Proxy (OpenAI · Anthropic · Codex Responses · Google Gemini)**
  - OpenAI Chat Completions: `POST /v1/chat/completions`, `GET /v1/models` (deep-scans `tool_calls[].function.arguments` and `function_call.arguments`)
  - Anthropic Messages (Claude Code): `POST /v1/messages` (non-stream + SSE `content_block_delta` rehydration)
  - OpenAI Responses (Codex CLI): `POST /v1/responses` (non-stream + SSE `response.output_text.delta` rehydration)
  - Google Gemini: `POST /v1beta/models/{model}:generateContent` & `:streamGenerateContent` (non-stream + SSE rehydration)
  - Session-consistent mapping (`X-PII-Session-Id`) with TTL & LRU eviction.
  - Lossless **SSE streaming rehydration** even when LLM tokens split inside placeholders (`"⟦NA"` + `"ME_1⟧"`).
  - Three policy modes: `pseudonymize`, `redact` (`[TYPE]`), and `block` (HTTP `422` for high-risk secrets/IDs).
- **Coding-Agent Hooks & Git Secret Scanner (`v0.2.0`)**
  - `kotag-guard hook <claude|gemini|codex|generic>` (exits `2` on block; blocks sensitive paths like `.env`, `~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.gemini/oauth_creds.json`, `~/.aws/credentials`, SSH/PEM keys, and env-dump commands)
  - `kotag-guard hook-config <claude|gemini>` (copy-pasteable settings JSON)
  - `kotag-guard scan-git` (pre-commit staged diff / file scanner; exits `1` on findings)
- **Microsoft Presidio REST API Drop-in (`/analyze`, `/anonymize`)**
  - Plug directly into **LiteLLM**, **Dify**, or LangChain pipelines as a Korean-native replacement for English-centric Presidio containers.
- **Zero-PII Compliance Audit Log (`/api/audit`) & Web Playground (`GET /`)**
  - Logs counts, detection latency, and salted/SHA-256 fingerprints — never retains raw PII strings.

---

## Benchmarks & Performance

### 1. Contextual Public-vs-Private Evaluation (`gogamza/kotag-guard-0.8b@v1.0`, 310 entity-disjoint unseen samples)

| Benchmark Subset | Metric | `kotag-guard-0.8B` (`v1.0`) | General `kotag-0.8B` (`v1.6`) |
|---|---|---|---|
| **Unseen public figures** (80 rows) | Pass-through rate *(0 false marks)* | **100.0%** (`0/80` false marks) | 8.8% (`73/80` false marks) |
| **Unseen public landmarks** (40 rows) | Pass-through rate *(0 false marks)* | **100.0%** (`0/40` false marks) | 75.0% (`10/40` false marks) |
| **Homonym private PII w/ identifiers** (40 rows) | Entity F1 / Clean rows | **0.996** / **97.5%** | 0.937 / 85.0% |
| **Homonym private names w/o identifiers** (50 rows) | Entity F1 / Clean rows | **1.000** / **100.0%** | 0.952 / 98.0% |
| **Unseen private addresses** (40 rows) | Entity F1 / Clean rows | **1.000** / **100.0%** | 0.741 / 75.0% |
| **Contextual `choose` classification** (60 items) | Accuracy (`Public` vs `Private`) | **100.0%** (`60/60`) | 53.3% |

### 2. Standard Strict-Mode PII Evaluation (`decoded(1.0)`)

| Benchmark | Full-row Mask | Char Recall | Span F1 | False-Mark Rows (FPR) |
|---|---|---|---|---|
| **KDPII dialogues** (Core 7 types, 4,873 rows) | **92.6%** | **98.4%** | **0.754** | **6.0%** |
| **Unusual synthetic formats** (196 rows) | **89.8%** | **98.7%** | **0.923** | — |
| **KLUE-NER person sentences** (154 rows) | 68.8% | 76.2% | **0.819** | **6.5%** *(negative unseen)* |

> Layer 1 (`Regex + Checksums`) runs deterministically ahead of the model for `RRN`, Luhn-checked `CARD`, `BIZ_REG`, `PHONE`, `EMAIL`, and `API_KEY`. Use `allowlist` and `min_confidence` to tune false positives for your domain.

### 3. Latency (Single Sentence)

| Configuration | Device | Latency | Notes |
|---|---|---|---|
| **Layer 1 only** (`--model none`) | CPU | **< 1 ms** | Deterministic regex + checksums only |
| **Layer 1 + `kotag-guard-0.8B v1.0`** | GPU (NVIDIA GB10) | **~18 ms** | Single forward pass, 0 generated tokens (33× faster than generative `Qwen/Qwen3.5-0.8B` at 586 ms) |
| **Layer 1 + `kotag-guard-0.8B v1.0`** | CPU (ARM64 Docker) | **~500 ms** | Measured via `/api/inspect` on `python:3.12-slim` |

---

## 30-Second Quickstart

### 1. Install with `pip`

```bash
git clone https://github.com/haven-jeon/kotag-guard.git && cd kotag-guard

# Full install with kotag-guard-0.8B ML backend (auto-downloads gogamza/kotag-guard-0.8b@v1.0)
pip install -e ".[ml]"

# Lightweight Regex-only install (zero GPU/PyTorch dependencies)
pip install -e .
```

### 2. Start the Proxy & Web Playground

```bash
# Built-in Mock LLM demo + Interactive Web UI on http://127.0.0.1:8090
kotag-guard serve

# Connect to OpenAI (or any OpenAI-compatible vLLM/LiteLLM endpoint)
export OPENAI_API_KEY="sk-..."
kotag-guard serve \
  --upstream https://api.openai.com/v1 \
  --upstream-key "$OPENAI_API_KEY" \
  --host 0.0.0.0 --port 8090

# Quick CLI inspection (append `--model none` for Regex-only)
kotag-guard inspect "김민준 고객님(010-2345-6789), 신한은행 110-234-567890 환불 요청"

# Coding-agent hook config (Claude Code / Gemini CLI) & pre-commit secret scan
kotag-guard hook-config claude
kotag-guard scan-git --staged
```

### 3. Docker Compose (Standalone or + Open WebUI)

```bash
# Standalone KoTag Guard
docker compose up -d

# KoTag Guard + Open WebUI (browse http://127.0.0.1:3000)
KOTAG_UPSTREAM=https://api.openai.com/v1 KOTAG_UPSTREAM_KEY=sk-... \
  docker compose --profile openwebui up -d
```

---

## Integrations

### OpenAI Python SDK (1-Line Swap)

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8090/v1",
    api_key="sk-your-openai-key",
    default_headers={"X-PII-Session-Id": "cs-room-101", "X-PII-Mode": "pseudonymize"},
)

stream = client.chat.completions.create(
    model="gpt-4o-mini",
    stream=True,
    messages=[{"role": "user", "content": "김민준 고객(010-2345-6789) 환불 계좌 신한은행 110-234-567890 안내 정리해줘"}],
)
```

### LiteLLM Guardrail (Presidio Drop-in)

Point LiteLLM's built-in `presidio` guardrail at KoTag Guard (`examples/litellm_config.yaml`):

```bash
export PRESIDIO_ANALYZER_API_BASE="http://127.0.0.1:8090"
export PRESIDIO_ANONYMIZER_API_BASE="http://127.0.0.1:8090"
litellm --config examples/litellm_config.yaml --port 4000
```

### Coding-Agent Secret Leak Defense (Claude Code · Gemini CLI · Codex CLI · Git)

#### Claude Code (`POST /v1/messages` + Hooks)

```bash
# 1. Start the Anthropic-compatible proxy
kotag-guard serve --upstream https://api.anthropic.com --port 8090

# 2. Point Claude Code at KoTag Guard
export ANTHROPIC_BASE_URL="http://127.0.0.1:8090"

# 3. Print hook config JSON and merge into ~/.claude/settings.json
kotag-guard hook-config claude
```

The generated hooks run `kotag-guard hook claude` on `PreToolUse`, `UserPromptSubmit`, and `PostToolUse`, blocking access to `.env`, `~/.claude/.credentials.json`, `~/.aws/credentials`, SSH/PEM keys, and env-dump commands (exit code `2`; safe templates like `.env.example` and `*.pub` are allowed).

#### Gemini CLI (`POST /v1beta/models/...` + Hooks)

```bash
# 1. Start the Gemini-compatible proxy (forwards x-goog-api-key or ?key= without logging raw keys)
kotag-guard serve --upstream https://generativelanguage.googleapis.com --port 8090
# Proxies POST /v1beta/models/{model}:generateContent and :streamGenerateContent

# 2. Print hook config JSON and merge into ~/.gemini/settings.json
kotag-guard hook-config gemini
```

#### Codex CLI (`POST /v1/responses`)

```bash
# 1. Start the OpenAI Responses-compatible proxy
kotag-guard serve --upstream https://api.openai.com/v1 --port 8090

# 2. Point Codex CLI / OpenAI SDK at KoTag Guard (SSE response.output_text.delta rehydration)
export OPENAI_BASE_URL="http://127.0.0.1:8090/v1"
```

#### Git `pre-commit` Hook

Save as `.git/hooks/pre-commit` and run `chmod +x .git/hooks/pre-commit`:

```bash
#!/usr/bin/env bash
set -euo pipefail
kotag-guard scan-git --staged
```

Exits with code `1` whenever staged diffs or files contain detected secrets or sensitive paths (without echoing raw secret values).

See [examples/presidio_curl.sh](examples/presidio_curl.sh) and [examples/openai_sdk_stream.py](examples/openai_sdk_stream.py) for more examples.

---

## Model Lineage & Extensibility

`kotag-guard-0.8B` evolves from the Korean word-spacing model **[PyKoSpacing](https://github.com/haven-jeon/PyKoSpacing)** into a privacy-focused single-pass sequence tagger. Just as `kotag-guard-0.8B` was tuned from `kotag-0.8B` for contextual PII masking, teams can **further fine-tune the Apache-2.0 open weights to strengthen domain-specific coverage** across medical, government, education, legal, and internal enterprise workflows.

```mermaid
flowchart LR
    A["PyKoSpacing v1 (Korean Word Spacing)"] -->|"Spacing upgrade & multi-task tagging"| B["kotag-0.8B (General Korean Tagger)"]
    B -->|"Contextual PII & public-vs-private tuning"| C["kotag-guard-0.8B (Base Privacy Guardrail)"]

    subgraph Domains["Extensible via Domain Fine-Tuning"]
        D1["Medical (Patient & Clinical Records)"]
        D2["Government / Public (Citizen & Admin)"]
        D3["Education (Student & Academic)"]
        D4["Legal / Internal Secrets (Case IDs & Codenames)"]
    end

    C -.-> D1
    C -.-> D2
    C -.-> D3
    C -.-> D4
```

- Add organization-specific terms immediately via `denylist` / `allowlist`, or fine-tune the Apache-2.0 weights ([`gogamza/kotag-guard-0.8b`](https://huggingface.co/gogamza/kotag-guard-0.8b)) on domain data and swap them in directly with `--model /path/to/finetuned`.
- Lineage: [PyKoSpacing](https://github.com/haven-jeon/PyKoSpacing) → [`gogamza/kotag-0.8b`](https://huggingface.co/gogamza/kotag-0.8b) → [`gogamza/kotag-guard-0.8b`](https://huggingface.co/gogamza/kotag-guard-0.8b)

---

## Environment Variables (`kotag-guard serve`)

| Variable | Default | Description |
|---|---|---|
| `KOTAG_MODEL` | `gogamza/kotag-guard-0.8b` | HF Hub repo ID, local directory, or `none` |
| `KOTAG_REVISION` | `v1.0.1` | HF Hub tag/revision |
| `KOTAG_CONTEXT_MODE` | `assistant` | `assistant` (preserve public figures) or `strict` (mask all names) |
| `KOTAG_SECRET_POLICY` | `block` | `block` (default, blocks even in `pseudonymize`), `redact`, or `follow_mode` |
| `KOTAG_DEVICE` | `auto` | `auto`, `cuda`, `mps`, or `cpu` |
| `KOTAG_UPSTREAM` | `mock` | `mock` or OpenAI-compatible base URL |
| `KOTAG_UPSTREAM_KEY` | — | Fallback Bearer key for upstream |
| `KOTAG_MODE` | `pseudonymize` | `pseudonymize`, `redact`, or `block` |
| `KOTAG_HOST` / `KOTAG_PORT` | `127.0.0.1` / `8090` | Server bind address |
| `KOTAG_AUDIT_FILE` | — | Optional path for zero-PII JSONL audit log |

---

## License

Licensed under the [Apache License 2.0](LICENSE). Model weights (`gogamza/kotag-guard-0.8b`) are separately distributed on Hugging Face under Apache-2.0.
