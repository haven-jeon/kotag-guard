# Replace Microsoft Presidio in LiteLLM with KoTag Guard (Korean PII Masking)

> **Summary (한국어):** LiteLLM에서 영어 중심의 Microsoft Presidio 컨테이너 대신 **KoTag Guard**를 Presidio 호환 백엔드(`/analyze`, `/anonymize`)로 연결해 한국어 인명·상세 주소·계좌번호·주민등록번호·API 키·개인키를 문맥 기반으로 마스킹/차단하는 실전 레시피입니다.

LiteLLM natively supports a built-in `presidio` guardrail backed by `PRESIDIO_ANALYZER_API_BASE` and `PRESIDIO_ANONYMIZER_API_BASE`. Because KoTag Guard exposes Presidio-compatible REST endpoints (`POST /analyze` and `POST /anonymize`), you can swap out the default English-centric Presidio container with **zero application code changes**.

---

## Why Replace Default Presidio for Korean Workloads?

- **Korean names & unstructured addresses:** Default Presidio relies on English/spaCy pipelines that miss Korean customer names (`김민준`, `이서연`) and Korean street/apartment addresses (`서울시 강남구 테헤란로 123`).
- **Korean checksum validators:** Layer 1 validates Korean Resident Registration Numbers (`KR_RRN`), Korean Business Registration Numbers (`KR_BIZ_REG`), Luhn-checked cards (`CREDIT_CARD`), and Korean bank accounts (`KR_BANK_ACCOUNT`).
- **Public vs private disambiguation:** `kotag-guard-0.8B` (`v1.0.1`) runs in `assistant` context mode by default, keeping historical/public figures (`이순신 장군`) and public landmarks (`강남역`) intact while masking private customer PII (`이순신 고객님`).
- **API key & private key blocking:** Detects Claude, Gemini, OpenAI/Codex, GitHub, AWS, JWT, DB URI passwords, `.env` assignments (`API_KEY`), and PEM private keys (`PRIVATE_KEY`) in `< 1 ms`.

---

## 1. Start KoTag Guard

```bash
# With GPU/CPU ML backend (auto-downloads gogamza/kotag-guard-0.8b@v1.0.1)
kotag-guard serve --host 0.0.0.0 --port 8090

# Or lightweight Regex/Checksum/Secret-only mode (no PyTorch required, < 1 ms)
kotag-guard serve --model none --host 0.0.0.0 --port 8090
```

Verify health:

```bash
curl -s http://127.0.0.1:8090/health | python3 -m json.tool
```

---

## 2. Configure LiteLLM (`examples/litellm_config.yaml`)

```yaml
model_list:
  - model_name: gpt-4o-mini
    litellm_params:
      model: openai/gpt-4o-mini
      api_key: os.environ/OPENAI_API_KEY

litellm_settings:
  guardrails:
    - guardrail_name: "kotag-korean-pii"
      litellm_params:
        guardrail: presidio
        mode: "pre_call"
        presidio_language: "ko"
        pii_entities_config:
          PERSON: "MASK"
          PHONE_NUMBER: "MASK"
          EMAIL_ADDRESS: "MASK"
          KR_RRN: "BLOCK"
          CREDIT_CARD: "BLOCK"
          KR_BANK_ACCOUNT: "MASK"
          LOCATION: "MASK"
          API_KEY: "BLOCK"
          PRIVATE_KEY: "BLOCK"
```

---

## 3. Launch LiteLLM Pointing at KoTag Guard

```bash
export OPENAI_API_KEY="sk-your-openai-key"
export PRESIDIO_ANALYZER_API_BASE="http://127.0.0.1:8090"
export PRESIDIO_ANONYMIZER_API_BASE="http://127.0.0.1:8090"

litellm --config examples/litellm_config.yaml --port 4000
```

> **Note:** In Docker Compose, use `http://kotag-guard:8090` as the base URL on the shared Docker network.

---

## 4. Entity Mapping Reference (KoTag Guard ↔ Presidio)

| KoTag Guard Type | Presidio `entity_type` | Detection Layer |
|---|---|---|
| `NAME` | `PERSON` | Layer 2 (`kotag-guard-0.8B`) |
| `PHONE` | `PHONE_NUMBER` | Layer 1 (Regex) |
| `EMAIL` | `EMAIL_ADDRESS` | Layer 1 (Regex) |
| `RRN` | `KR_RRN` | Layer 1 (Regex + Date check) |
| `CARD` | `CREDIT_CARD` | Layer 1 (Regex + Luhn) |
| `ACCOUNT` | `KR_BANK_ACCOUNT` | Layer 1 + Layer 2 |
| `ADDRESS` | `LOCATION` | Layer 2 (`kotag-guard-0.8B`) |
| `BIZ_REG` | `KR_BIZ_REG` | Layer 1 (Regex + KR checksum) |
| `API_KEY` | `API_KEY` | Layer 1 (Provider patterns + Entropy) |
| `PRIVATE_KEY` | `PRIVATE_KEY` | Layer 1 (PEM block) |
| `CUSTOM` | `CUSTOM` | Denylist |

---

## 5. Verify with `curl`

```bash
# Test /analyze with decision process details
curl -sS -X POST http://127.0.0.1:8090/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "text": "김민준 고객님(010-2345-6789) 신한은행 110-234-567890 환불 안내",
    "language": "ko",
    "return_decision_process": true
  }' | python3 -m json.tool

# Test /anonymize
curl -sS -X POST http://127.0.0.1:8090/anonymize \
  -H "Content-Type: application/json" \
  -d '{
    "text": "김민준 고객님(010-2345-6789) 신한은행 110-234-567890 환불 안내",
    "anonymizers": {
      "DEFAULT": {"type": "replace"},
      "PHONE_NUMBER": {"type": "mask", "masking_char": "*", "chars_to_mask": 4, "from_end": true}
    }
  }' | python3 -m json.tool
```

See also: [README.md](../../README.md) · [README_ko.md](../../README_ko.md) · [examples/presidio_curl.sh](../../examples/presidio_curl.sh)
