# 🛡️ KoTag Guard

> **언어:** [English (README.md)](README.md) | 한국어

**오픈소스 한국어 개인정보(PII) 마스킹 프록시 · Microsoft Presidio 한국어 대안** — **LiteLLM · Dify · Open WebUI** 드롭인 가드레일 및 **Claude Code · Gemini CLI · Codex CLI** API 키 유출 방어 도구.

OpenAI·Claude·Gemini·사내 LLM으로 프롬프트가 전달되기 전 로컬에서 **역사적 인물·공인·공개 지명**과 **고객·임직원 등 보호 대상 개인정보**를 문맥으로 구분해 고객 정보만 세션 일관 가명(`⟦NAME_1⟧`, `⟦ACCOUNT_1⟧`)으로 치환하고, **스트리밍 응답을 실시간으로 원래 값으로 복원**합니다.

- **응답 품질을 해치지 않기 위해 위인명과 인명(고객 등)을 구분해서 지능적으로 마스킹합니다.**
- **모델이 확률값만 출력하도록 튜닝했으며, 이 덕분에 내부적으로 토큰 출력 오류가 없어 시스템에 안정적입니다.**

**2-Layer 하이브리드 탐지 엔진**: 결정적 **정규식·체크섬·시크릿 스캐너**(`< 1 ms`) + 공개 **[`gogamza/kotag-guard-0.8b`](https://huggingface.co/gogamza/kotag-guard-0.8b) (`v1.0.1`, 비전 타워 제거 `1.5 GB`, LRU 프리픽스 캐시)** 태거 모델(GPU `18 ms`).

---

## 비교: KoTag Guard vs Microsoft Presidio vs LLM Guard

| 기능 | **KoTag Guard (`v0.2.0`)** | **Microsoft Presidio** | **LLM Guard** |
|---|---|---|---|
| **한국어 인명·비정형 상세 주소 탐지** | 기본 내장 (`kotag-guard-0.8B`, Core 7종) | 기본 파이프라인 미흡 (영어/spaCy 중심) | 영어 중심 기본 스캐너 |
| **위인·공인 vs 고객 동명이인 구분** | **지원** (`assistant` 모드: `이순신 장군` 통과, `이순신 고객님` 마스킹) | 미지원 (`PERSON` 일괄 마스킹) | 미지원 |
| **한국형 식별자 검증 (`주민번호` · `사업자` · `계좌`)** | 기본 내장 (`< 1 ms`, 날짜·체크섬) | 별도 커스텀 Recognizer 구현 필요 | 별도 커스텀 정규식 필요 |
| **실시간 SSE 스트리밍 복원** | **지원** (청크 분할 경계 무손실 원복) | 직접 구현 필요 | 배치/볼트 기반 (멀티 프로토콜 SSE 프록시 미제공) |
| **멀티 프로토콜 LLM 프록시** | OpenAI · Anthropic `/v1/messages` · Responses `/v1/responses` · Gemini `/v1beta/models/...` | REST API만 제공 (`/analyze`, `/anonymize`) | 라이브러리 / API 서버 |
| **Presidio REST API 드롭인 호환** | **지원** (`/analyze`, `/anonymize`) | 네이티브 | 미지원 |
| **코딩 에이전트 훅 & Git 시크릿 스캐너** | **지원** (`hook claude/gemini/codex`, `scan-git`) | 미지원 | 미지원 |
| **라이선스** | **Apache-2.0** (코드·가중치) | MIT | MIT |

> 한국어 외 다양한 글로벌 언어 커스텀 Recognizer 생태계가 필요하다면 **Microsoft Presidio**가 적합합니다. 반대로 **한국어 문맥 마스킹, 위인·공개지명 보존, SSE 스트리밍 실시간 복원, 코딩 에이전트 API 키 유출 방어**가 모두 필요한 **Presidio 한국어 대안**을 찾는다면 **KoTag Guard**가 바로 교체 가능한 선택지입니다.

---

## 동작 방식 (한눈에 보기)

```mermaid
sequenceDiagram
    autonumber
    participant U as 사용자 / 앱
    participant G as KoTag Guard (로컬)
    participant L as 외부 LLM API

    rect rgba(34, 197, 94, 0.12)
        Note over U,L: 사례 1 · 위인 / 공인 지식 질의 (응답 품질 보존)
        U->>G: "이순신 장군의 명량해전 전략을 요약해줘"
        Note over G: Assistant 모드 문맥 판별 -> 역사적 인물로 판단해 통과
        G->>L: "이순신 장군의 명량해전 전략을 요약해줘"
        L-->>G: "명량해전에서 이순신 장군은 울돌목의 조류를 활용해..."
        G-->>U: 원문 그대로 정확한 LLM 답변 전달
    end

    rect rgba(91, 140, 255, 0.12)
        Note over U,L: 사례 2 · 동명이인 고객 개인정보 (지능적 가명화 + 실시간 복원)
        U->>G: "이순신 고객님(010-2345-6789), 신한은행 110-234-567890 환불 안내해줘"
        Note over G: Layer 1 정규식 (<1ms): PHONE, ACCOUNT 탐지
        Note over G: Layer 2 kotag-guard-0.8B (GPU 18ms): 고객 인명 탐지 -> 로컬 볼트 보관
        G->>L: "⟦NAME_1⟧ 고객님(⟦PHONE_1⟧), ⟦ACCOUNT_1⟧ 환불 안내해줘"
        L-->>G: SSE 스트림: "⟦NAME_1⟧님, ⟦ACCOUNT_1⟧ 환불 후 ⟦PHONE_1⟧로 안내드립니다."
        Note over G: 청크 경계 분할까지 안전하게 실시간 원문 복원
        G-->>U: "이순신님, 신한은행 110-234-567890 환불 후 010-2345-6789로 안내드립니다."
    end
```

### 정책 모드별 동작 비교 (`X-PII-Mode` · `X-PII-Context-Mode`)

| 설정 조합 | 사용자 입력 | 외부 LLM에 실제 전송되는 내용 | 사용자가 받는 최종 결과 |
|---|---|---|---|
| **`assistant` + `pseudonymize`** *(기본)* | `이순신 장군의 명량해전 전략을 요약해줘` | `이순신 장군의 명량해전 전략을 요약해줘` *(원문 통과)* | 위인/지명 맥락 손실 없는 **정확한 LLM 답변** |
| **`assistant` + `pseudonymize`** *(동명이인 고객)* | `이순신 고객님(010-2345-6789) 신한은행 110-234-567890 환불` | `⟦NAME_1⟧ 고객님(⟦PHONE_1⟧) ⟦ACCOUNT_1⟧ 환불` | `이순신님, 신한은행 110-234-567890 환불 후 010-2345-6789...` *(실시간 원복)* |
| **`strict` / `redact`** | `서울시 강남구 테헤란로 123, 이순신, minjun@example.com` | `[ADDRESS], [NAME], [EMAIL]` *(공인 포함 엄격 마스킹)* | `[ADDRESS], [NAME], [EMAIL]` *(영구 비식별화)* |
| **`block`** | `운영 키 sk-proj-abc1234567890... 장애 로그 분석해줘` | **전송 차단 (0 bytes)** | `HTTP 422` (`blocked_types: ["API_KEY"]`, `secret_providers`, `revoke_urls`) |
| **`secret_policy=block`** *(기본, `pseudonymize` 모드여도 차단)* | `에러 로그: sk-ant-api03-... / AIzaSy...` | **전송 차단 (0 bytes)** | `HTTP 422` (`SessionVault` 미저장·미원복) |
| **`secret_policy=redact`** *(`pseudonymize` 병행)* | `김민준 010-1234-5678, 키 sk-ant-api03-...` | `⟦NAME_1⟧ ⟦PHONE_1⟧, 키 [REDACTED:ANTHROPIC]` | 일반 PII는 실시간 원복, 시크릿은 영구 `[REDACTED:ANTHROPIC]` |

### 모델 내부 동작 원리 (Layer 1 · Layer 2 · 볼트 · SSE 원복 파이프라인)

생성형 LLM처럼 JSON이나 마스킹된 문장을 한 토큰씩 새로 쓰지 않습니다. Layer 1(정규식·체크섬)과 Layer 2(`kotag-guard-0.8B` 단일 순전파 글자별 확률 출력)가 결합해 문맥을 판별한 뒤, 로컬 세션 볼트에 매핑을 보관하고 스트리밍 응답을 실시간으로 복원합니다.

![KoTag Guard 2-Layer 한국어 PII 가드레일 파이프라인](assets/guard_pipeline_ko.png)

*실측 예시(`gogamza/kotag-guard-0.8b@v1.0`, `assistant` 모드): `"이순신 장군 책 주문한 이순신 고객(010-2345-6789) 신한은행 110-234-567890 환불"` (`52.7 ms` E2E).*

**단독 문장 글자별 실측 비교** — 같은 `"이순신"` 3글자라도 원문 전체 문맥(`"장군의 명량해전"` vs `"고객님 환불 요청"`)을 먼저 읽고 판별하기 때문에 확률이 완전히 갈립니다.

- **문장 A**: `"이순신 장군의 명량해전"` → **탐지 0건 (원문 그대로 통과)**

| 글자 | `이` | `순` | `신` | `장` | `군` | `의` | `명` | `량` | `해` | `전` |
|---|---|---|---|---|---|---|---|---|---|---|
| `P(O)` *(비-PII)* | **0.986** | **0.977** | **0.984** | 0.998 | 0.999 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| `P(NAME)` *(고객명)* | 0.014 | 0.023 | 0.015 | 0.002 | 0.002 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| **판정** | `O` | `O` | `O` | `O` | `O` | `O` | `O` | `O` | `O` | `O` |

- **문장 B**: `"이순신 고객님 환불 요청"` → **`[('이순신', 'NAME')]` (`⟦NAME_1⟧ 고객님 환불 요청`)**

| 글자 | `이` | `순` | `신` | `고` | `객` | `님` | `환` | `불` | `요` | `청` |
|---|---|---|---|---|---|---|---|---|---|---|
| `P(O)` *(비-PII)* | 0.001 | 0.000 | 0.001 | 0.997 | 0.997 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| `P(NAME)` *(고객명)* | **0.999** | **0.999** | **0.999** | 0.003 | 0.003 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| **판정** | **`NAME`** | **`NAME`** | **`NAME`** | `O` | `O` | `O` | `O` | `O` | `O` | `O` |

> 원문 전체가 앞부분에 먼저 입력되기 때문에 `"이"` 글자를 판별할 때도 뒤쪽 문맥(`"장군"` vs `"고객님"`)을 모두 참조할 수 있고, 출력은 고정 크기 확률 행렬뿐이라 토큰 생성 오류나 포맷 깨짐이 구조적으로 발생하지 않습니다.

---

## 주요 기능

- **2-Layer 문맥 인식 한국어 PII 및 API 키·시크릿 유출 방어 (Core 7종 + 확정형 + 시크릿)**
  - **Layer 1 (`< 1 ms`, 결정적 탐지)**: 주민등록번호(`RRN`, 날짜 검증), 카드번호(`CARD`, Luhn 체크섬), 사업자등록번호(`BIZ_REG`, 검증번호), 전화번호(`PHONE`), 이메일(`EMAIL`), 계좌번호(`ACCOUNT`), **API 키·시크릿**(Claude `sk-ant-*`, Gemini `AIza*`·`ya29.*`, OpenAI/Codex `sk-proj-*`·`sk-svcacct-*`·JWT, OpenRouter, xAI, Groq, Perplexity, Hugging Face, GitHub `ghp_*`·`github_pat_*`, AWS `AKIA`/`ASIA`, Slack, Stripe, npm, PyPI, DB URI 비밀번호, Auth 헤더, `.env`/JSON/YAML 문맥 할당), **PEM 개인키**(`PRIVATE_KEY`), 사용자 `denylist`
  - **비가역 시크릿 정책 (`KOTAG_SECRET_POLICY=block`)**: `pseudonymize` 모드여도 시크릿·개인키는 즉시 차단(`HTTP 422`, `secret_providers`·`revoke_urls` 제공)하며, `follow_mode`를 명시하지 않는 한 `SessionVault`에 저장·원복하지 않음
  - **Layer 2 (`kotag-guard-0.8B v1.0.1`, HF Hub 자동 다운로드)**: 비전 타워를 제거한 `1.5 GB` 텍스트 전용 모델(`qwen3_5_text`, 전체 `248,077` vocab 무손실 유지, LRU 멀티태스크 프리픽스 캐시, 멀티 청크 `Context:` 문맥 전파). 위인·공인·공개 랜드마크는 통과시키고 고객 인명(`NAME`), 개인 상세 주소(`ADDRESS`), 은행 결합 계좌(`ACCOUNT`)만 선별 탐지 (`assistant` 기본 / `strict` 전환 지원)
- **멀티 프로토콜 드롭인 프록시 (OpenAI · Anthropic · Codex Responses · Google Gemini)**
  - OpenAI Chat Completions: `POST /v1/chat/completions`, `GET /v1/models` (`tool_calls[].function.arguments`, `function_call.arguments` 딥 스캔 포함)
  - Anthropic Messages (Claude Code): `POST /v1/messages` (비스트림 + SSE `content_block_delta` 실시간 원복)
  - OpenAI Responses (Codex CLI): `POST /v1/responses` (비스트림 + SSE `response.output_text.delta` 실시간 원복)
  - Google Gemini: `POST /v1beta/models/{model}:generateContent` 및 `:streamGenerateContent` (비스트림 + SSE 실시간 원복)
  - TTL 및 최대 세션 LRU 정리 기능이 내장된 세션별 가명 볼트 (`X-PII-Session-Id`)
  - 청크 경계에 걸친 가명 토큰(`"⟦NA"` + `"ME_1⟧"`)까지 무손실 **SSE 스트리밍 실시간 원복**
  - 3가지 정책 모드: `pseudonymize` (가명화→원복), `redact` (`[TYPE]` 영구 삭제), `block` (`422` 전송 차단)
- **코딩 에이전트 훅 & Git 시크릿 스캐너 (`v0.2.0`)**
  - `kotag-guard hook <claude|gemini|codex|generic>` (차단 시 종료 코드 `2`; `.env`, `~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.gemini/oauth_creds.json`, `~/.aws/credentials`, SSH/PEM 키 및 환경변수 덤프 명령 차단)
  - `kotag-guard hook-config <claude|gemini>` (설정 파일용 훅 JSON 출력)
  - `kotag-guard scan-git` (pre-commit staged diff / 파일 스캔, 탐지 시 종료 코드 `1`)
- **Microsoft Presidio REST API 완벽 호환 (`/analyze`, `/anonymize`)**
  - 기존 **LiteLLM**, **Dify**, LangChain 스택에서 영어 중심 Presidio 컨테이너 대신 URL만 바꿔 즉시 교체 가능
- **제로 PII 감사 로그 (`/api/audit`) & 웹 플레이그라운드 (`GET /`)**
  - 원문 개인정보는 저장하지 않고 유형 건수, 탐지 시간, SHA-256 지문만 기록

---

## 성능 평가 및 속도

### 1. 위인·공인 vs 사적 개인정보 문맥 구분 평가 (`gogamza/kotag-guard-0.8b@v1.0`, 미학습 개체 분리 310건)

| 평가 항목 | 지표 | `kotag-guard-0.8B` (`v1.0`) | 범용 `kotag-0.8B` (`v1.6`) |
|---|---|---|---|
| **미학습 위인·공인** (80건) | 정상 통과율 *(오탐 없음)* | **100.0%** (`0/80` 오탐) | 8.8% (`73/80` 오탐) |
| **미학습 공개 지명·랜드마크** (40건) | 정상 통과율 *(오탐 없음)* | **100.0%** (`0/40` 오탐) | 75.0% (`10/40` 오탐) |
| **동명이인 사적 PII (식별자 동반)** (40건) | Entity F1 / 문장 전체 정확도 | **0.996** / **97.5%** | 0.937 / 85.0% |
| **동명이인 사적 인명 (식별자 없음)** (50건) | Entity F1 / 문장 전체 정확도 | **1.000** / **100.0%** | 0.952 / 98.0% |
| **미학습 개인 상세 주소** (40건) | Entity F1 / 문장 전체 정확도 | **1.000** / **100.0%** | 0.741 / 75.0% |
| **문맥 분류 (`choose`, Public vs Private)** (60건) | 분류 정확도 | **100.0%** (`60/60`) | 53.3% |

### 2. 엄격 모드(`strict`) 한국어 PII 표준 평가 (`decoded(1.0)`)

| 벤치마크 | 문장 전체 마스킹 | 문자 재현율 | Span F1 | 정상 문장 오탐률 (FPR) |
|---|---|---|---|---|
| **KDPII 대화체** (Core 7종, 4,873건) | **92.6%** | **98.4%** | **0.754** | **6.0%** |
| **비정형 신규 표현** (196건) | **89.8%** | **98.7%** | **0.923** | — |
| **KLUE-NER 인명 문장** (154건) | 68.8% | 76.2% | **0.819** | **6.5%** *(음성 미학습셋)* |

> 실제 프록시에서는 Layer 1(`정규식 + 체크섬`)이 주민번호·Luhn 카드번호·사업자번호·전화번호·이메일·API 키를 먼저 결정적으로 처리하며, 도메인 특화 오탐은 `allowlist`와 `min_confidence`로 조정할 수 있습니다.

### 3. 지연 시간 (단일 문장 기준)

| 실행 구성 | 디바이스 | 지연 시간 | 비고 |
|---|---|---|---|
| **Layer 1 단독** (`--model none`) | CPU | **< 1 ms** | 정규식 + 체크섬 검증만 수행 |
| **Layer 1 + `kotag-guard-0.8B v1.0`** | GPU (NVIDIA GB10) | **~18 ms** | 단일 순전파, 토큰 생성 0회 (생성형 `Qwen/Qwen3.5-0.8B` 586 ms 대비 33× 빠름) |
| **Layer 1 + `kotag-guard-0.8B v1.0`** | CPU (ARM64 Docker) | **~500 ms** | `python:3.12-slim` 컨테이너 `/api/inspect` 실측 |

---

## 30초 빠른 시작

### 1. 설치 (`pip`)

```bash
git clone https://github.com/haven-jeon/kotag-guard.git && cd kotag-guard

# 전체 설치 (kotag-guard-0.8B v1.0 자동 다운로드 포함)
pip install -e ".[ml]"

# 초경량 Regex-only 설치 (PyTorch/GPU 불필요)
pip install -e .
```

### 2. 서버 및 웹 플레이그라운드 실행

```bash
# 내장 Mock LLM + 웹 플레이그라운드 즉시 실행 (http://127.0.0.1:8090)
kotag-guard serve

# 실제 OpenAI API 연결
export OPENAI_API_KEY="sk-..."
kotag-guard serve \
  --upstream https://api.openai.com/v1 \
  --upstream-key "$OPENAI_API_KEY" \
  --host 0.0.0.0 --port 8090

# 터미널 단건 점검 (`--model none` 지정 시 Regex-only)
kotag-guard inspect "김민준 고객님(010-2345-6789), 신한은행 110-234-567890 환불 요청"

# 코딩 에이전트 훅 설정 출력 및 Git staged 시크릿 점검
kotag-guard hook-config claude
kotag-guard scan-git --staged
```

### 3. Docker Compose (단독 또는 Open WebUI 연동)

```bash
# KoTag Guard 단독 실행
docker compose up -d

# KoTag Guard + Open WebUI 동시 실행 (http://127.0.0.1:3000)
KOTAG_UPSTREAM=https://api.openai.com/v1 KOTAG_UPSTREAM_KEY=sk-... \
  docker compose --profile openwebui up -d
```

---

## 연동 가이드

### OpenAI Python SDK (1줄 교체)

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

### LiteLLM 가드레일 연동 (Presidio 어댑터)

[examples/litellm_config.yaml](examples/litellm_config.yaml) 설정과 함께 환경변수만 지정하면 LiteLLM이 KoTag Guard를 한국어 Presidio 백엔드로 사용합니다:

```bash
export PRESIDIO_ANALYZER_API_BASE="http://127.0.0.1:8090"
export PRESIDIO_ANONYMIZER_API_BASE="http://127.0.0.1:8090"
litellm --config examples/litellm_config.yaml --port 4000
```

### 코딩 에이전트 시크릿 유출 방어 (Claude Code · Gemini CLI · Codex CLI · Git)

#### Claude Code (`POST /v1/messages` + 훅)

```bash
# 1. Anthropic 호환 프록시 실행
kotag-guard serve --upstream https://api.anthropic.com --port 8090

# 2. Claude Code 트래픽을 KoTag Guard로 라우팅
export ANTHROPIC_BASE_URL="http://127.0.0.1:8090"

# 3. 훅 설정 JSON 출력 후 ~/.claude/settings.json 에 병합
kotag-guard hook-config claude
```

생성된 훅은 `PreToolUse`, `UserPromptSubmit`, `PostToolUse`에서 `kotag-guard hook claude`를 실행해 `.env`, `~/.claude/.credentials.json`, `~/.aws/credentials`, SSH/PEM 키 접근 및 환경변수 덤프 명령을 차단합니다(종료 코드 `2`, `.env.example`·`*.pub`는 허용).

#### Gemini CLI (`POST /v1beta/models/...` + 훅)

```bash
# 1. Gemini 호환 프록시 실행 (x-goog-api-key / ?key= 원문 미로깅 전달)
kotag-guard serve --upstream https://generativelanguage.googleapis.com --port 8090
# POST /v1beta/models/{model}:generateContent 및 :streamGenerateContent 프록시

# 2. 훅 설정 JSON 출력 후 ~/.gemini/settings.json 에 병합
kotag-guard hook-config gemini
```

#### Codex CLI (`POST /v1/responses`)

```bash
# 1. OpenAI Responses 호환 프록시 실행
kotag-guard serve --upstream https://api.openai.com/v1 --port 8090

# 2. Codex CLI / OpenAI SDK 연결 (SSE response.output_text.delta 실시간 원복)
export OPENAI_BASE_URL="http://127.0.0.1:8090/v1"
```

#### Git `pre-commit` 훅

`.git/hooks/pre-commit`으로 저장하고 `chmod +x .git/hooks/pre-commit`을 실행합니다:

```bash
#!/usr/bin/env bash
set -euo pipefail
kotag-guard scan-git --staged
```

staged diff나 파일에서 시크릿·민감 경로가 탐지되면 원문 노출 없이 종료 코드 `1`로 커밋을 차단합니다.

단계별 실전 연동 레시피:
- [LiteLLM에서 Presidio 대신 KoTag Guard 붙여 한국어 마스킹하기](docs/recipes/litellm-presidio-korean.md)
- [Open WebUI에 한국어 PII 마스킹 및 SSE 실시간 복원 적용하기](docs/recipes/open-webui-korean-pii.md)
- [Dify 워크플로우·챗봇에 한국어 PII 가드레일 붙이기](docs/recipes/dify-korean-pii.md)
- [examples/presidio_curl.sh](examples/presidio_curl.sh) · [examples/openai_sdk_stream.py](examples/openai_sdk_stream.py)

---

## 모델 계보 및 확장성

`kotag-guard-0.8B`는 한국어 띄어쓰기 모델 **[PyKoSpacing](https://github.com/haven-jeon/PyKoSpacing)**에서 발전한 단일 순전파 태거 계열의 개인정보 보호 특화 모델입니다. `kotag-0.8B`를 PII 문맥 구분에 맞게 튜닝해 `kotag-guard-0.8B`를 만들었듯, Apache-2.0 오픈웨이트를 기반으로 **추가 튜닝을 통해 의료·정부·학교·법률 등 도메인별 민감정보 탐지를 보강**할 수 있습니다.

```mermaid
flowchart LR
    A["PyKoSpacing v1 (한국어 띄어쓰기)"] -->|"띄어쓰기 강화 · 다중 태깅"| B["kotag-0.8B (범용 한국어 태거)"]
    B -->|"PII · 위인/고객 구분 튜닝"| C["kotag-guard-0.8B (기본 가드레일)"]

    subgraph Domains["추가 튜닝으로 도메인별 보강 가능"]
        D1["의료 (환자·진료기록)"]
        D2["정부 / 공공 (민원·행정)"]
        D3["학교 / 교육 (학생·학사)"]
        D4["법률 / 사내 기밀 (사건번호·코드명)"]
    end

    C -.-> D1
    C -.-> D2
    C -.-> D3
    C -.-> D4
```

- 즉시 적용이 필요한 사내 용어·고유명사는 `denylist` / `allowlist`로 바로 반영할 수 있으며, 도메인 특화 탐지가 필요할 때는 Apache-2.0 오픈웨이트([`gogamza/kotag-guard-0.8b`](https://huggingface.co/gogamza/kotag-guard-0.8b))를 자체 파인튜닝한 뒤 `--model /path/to/finetuned`로 교체해 사용할 수 있습니다.
- 계보: [PyKoSpacing](https://github.com/haven-jeon/PyKoSpacing) → [`gogamza/kotag-0.8b`](https://huggingface.co/gogamza/kotag-0.8b) → [`gogamza/kotag-guard-0.8b`](https://huggingface.co/gogamza/kotag-guard-0.8b)

---

## 자주 묻는 질문 (FAQ)

### ChatGPT·Claude·Gemini를 쓸 때 한국어 이름·주소·계좌번호를 자동으로 가릴 수 있나요?
로컬에 `kotag-guard serve`를 띄우고 클라이언트의 엔드포인트만 KoTag Guard(`/v1/chat/completions`, `/v1/messages`, `/v1/responses`, `/v1beta/models/{model}:generateContent`)로 연결하면 됩니다. 외부 LLM에는 세션 일관 가명(`⟦NAME_1⟧`, `⟦PHONE_1⟧`, `⟦ACCOUNT_1⟧`)만 전송하고, 스트리밍 응답에서는 원래 값으로 실시간 복원합니다.

### LiteLLM이나 Dify에서 Microsoft Presidio 한국어 인식률이 낮을 때 코드 수정 없이 교체할 수 있나요?
가능합니다. KoTag Guard는 Presidio 호환 `POST /analyze` 및 `POST /anonymize` 엔드포인트를 제공합니다. LiteLLM에서는 `PRESIDIO_ANALYZER_API_BASE`와 `PRESIDIO_ANONYMIZER_API_BASE`만 `http://127.0.0.1:8090`으로 바꾸면 되며([LiteLLM 레시피](docs/recipes/litellm-presidio-korean.md)), Dify에서는 OpenAI 호환 모델 URL 연결 또는 HTTP Request 노드로 바로 붙일 수 있습니다([Dify 레시피](docs/recipes/dify-korean-pii.md)).

### "이순신 장군"이나 "강남역"처럼 일반 지식 질의에 나온 이름·지명까지 가려지지 않나요?
기본 `assistant` 문맥 모드에서는 `kotag-guard-0.8B`(`v1.0.1`)가 문맥을 보고 역사적 인물·공인·공개 랜드마크는 통과시킵니다(미학습 개체 310건 평가 기준 위인·공개 지명 통과율 `100.0%`). 모든 인명·주소를 엄격하게 가려야 한다면 `KOTAG_CONTEXT_MODE=strict` 또는 `X-PII-Context-Mode: strict` 헤더로 전환할 수 있습니다.

### Claude Code · Gemini CLI · Codex CLI에서 `.env`나 API 키 유출도 막을 수 있나요?
네. 기본값 `KOTAG_SECRET_POLICY=block`에서는 **`pseudonymize` 모드여도** API 키(`sk-ant-...`, `AIzaSy...`, `ya29....`, `sk-proj-...`, `sk-svcacct-...`, GitHub, AWS, JWT, DB URI, `.env` 할당)와 PEM 개인키를 즉시 `HTTP 422`로 차단하며 `SessionVault`에 저장하지 않습니다. 또한 `kotag-guard hook-config claude`/`gemini`로 도구 실행 전 민감 파일·명령어를 차단하고, `kotag-guard scan-git --staged`를 `.git/hooks/pre-commit`에 넣어 커밋 유출을 막을 수 있습니다.

### GPU가 없는 CPU 환경에서도 실행할 수 있나요?
가능합니다. PyTorch 없이 정규식·체크섬·API 키 차단만 필요하다면 `--model none` 옵션으로 `< 1 ms`에 동작합니다. `kotag-guard-0.8B` 전체 모델을 켜면 단일 문장 기준 **GPU(NVIDIA GB10) `~18 ms`**, **CPU(ARM64 Docker) `~500 ms`** 수준으로 실행됩니다.

---

## 환경 변수 (`kotag-guard serve`)

| 변수 | 기본값 | 설명 |
|---|---|---|
| `KOTAG_MODEL` | `gogamza/kotag-guard-0.8b` | HF Hub 모델 ID, 로컬 디렉토리 또는 `none` |
| `KOTAG_REVISION` | `v1.0.1` | HF Hub 태그/리비전 |
| `KOTAG_CONTEXT_MODE` | `assistant` | `assistant` (위인·공인 보존) 또는 `strict` (전체 마스킹) |
| `KOTAG_SECRET_POLICY` | `block` | `block` (기본, 가명화 모드여도 차단), `redact`, `follow_mode` |
| `KOTAG_DEVICE` | `auto` | `auto`, `cuda`, `mps`, `cpu` |
| `KOTAG_UPSTREAM` | `mock` | `mock` 또는 OpenAI 호환 엔드포인트 URL |
| `KOTAG_MODE` | `pseudonymize` | `pseudonymize`, `redact`, `block` |

---

## 라이선스

[Apache License 2.0](LICENSE)으로 배포됩니다. 모델 가중치(`gogamza/kotag-guard-0.8b`) 역시 Hugging Face에서 Apache-2.0으로 공개되어 있습니다.
