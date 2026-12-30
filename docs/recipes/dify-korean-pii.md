# Dify + KoTag Guard: Korean PII Guardrails for Workflows & Chatbots

> **Summary (한국어):** Dify에서 **KoTag Guard**를 연동해 한국어 개인정보(고객명·전화번호·주소·계좌·주민번호)를 안전하게 마스킹/복원하고 API 키 유출을 차단하는 두 가지 방법(OpenAI 호환 모델 프록시 연결, Workflow HTTP Request 노드로 `/analyze`·`/anonymize` 호출)을 정리한 레시피입니다.

You can integrate KoTag Guard into **Dify** in two ways depending on whether you want transparent end-to-end pseudonymization or explicit workflow-level PII checks.

---

## Start KoTag Guard First

```bash
# Default: gogamza/kotag-guard-0.8b@v1.0.1, assistant context mode, secret_policy=block
kotag-guard serve \
  --upstream https://api.openai.com/v1 \
  --upstream-key "$OPENAI_API_KEY" \
  --host 0.0.0.0 --port 8090
```

> If Dify runs in Docker on the same machine, reach KoTag Guard via `http://host.docker.internal:8090` (or the shared Docker network service name `http://kotag-guard:8090`).

---

## Pattern 1: Transparent Proxy via OpenAI-API-Compatible Model Provider

Best when you want **automatic Korean PII pseudonymization + live SSE restoration** across Dify Chatbots and Agents without adding extra workflow nodes.

1. Go to **Dify → Settings → Model Providers → OpenAI-API-compatible → Add Model**.
2. Fill in:
   - **Model Type:** `LLM`
   - **Model Name:** `gpt-4o-mini` (or any model served by your upstream)
   - **API endpoint URL:** `http://<kotag-guard-host>:8090/v1`
   - **API Key:** Your upstream key (or a placeholder when `--upstream-key` is set on KoTag Guard)
3. Select this model in your Dify Chatbot/Agent app.
   - Public figures (`이순신 장군`, `세종대왕`) pass through in `assistant` mode so answer quality stays intact.
   - Private customer PII (`김민준`, `010-2345-6789`, `신한은행 110-234-567890`) is pseudonymized before leaving your network and restored live in Dify's streaming response.
   - Detected API keys (`sk-ant-api03-...`, `AIzaSy...`, `sk-proj-...`) and PEM private keys are blocked immediately with HTTP `422` (`secret_policy=block`).

---

## Pattern 2: Explicit Workflow Node via Presidio REST API (`/analyze` & `/anonymize`)

Best when you want to **branch, inspect, or permanently redact** Korean PII before storing text in a Dify Knowledge Base (RAG), CRM, or external webhook.

Add an **HTTP Request** node in your Dify Workflow:

- **Method:** `POST`
- **URL:** `http://<kotag-guard-host>:8090/anonymize`
- **Headers:** `Content-Type: application/json`
- **Body (JSON):**

```json
{
  "text": "{{#sys.query#}}",
  "entities": [
    "PERSON",
    "PHONE_NUMBER",
    "EMAIL_ADDRESS",
    "KR_RRN",
    "CREDIT_CARD",
    "KR_BANK_ACCOUNT",
    "LOCATION",
    "KR_BIZ_REG",
    "API_KEY",
    "PRIVATE_KEY"
  ],
  "anonymizers": {
    "DEFAULT": {"type": "replace"},
    "PHONE_NUMBER": {"type": "mask", "masking_char": "*", "chars_to_mask": 4, "from_end": true}
  }
}
```

Response format (Microsoft Presidio compatible):

```json
{
  "text": "<PERSON> 고객님(010-2345-****) <KR_BANK_ACCOUNT> 환불 안내",
  "items": [
    {"operator": "replace", "entity_type": "PERSON", "start": 0, "end": 8, "text": "<PERSON>"},
    {"operator": "mask", "entity_type": "PHONE_NUMBER", "start": 13, "end": 26, "text": "010-2345-****"},
    {"operator": "replace", "entity_type": "KR_BANK_ACCOUNT", "start": 28, "end": 45, "text": "<KR_BANK_ACCOUNT>"}
  ]
}
```

For conditional branching (e.g., reject uploads containing `KR_RRN` or `API_KEY`), call `POST http://<kotag-guard-host>:8090/analyze` first and inspect the returned `entity_type` array with an **IF/ELSE** node.

---

## Audit & Compliance

Query `GET http://<kotag-guard-host>:8090/api/audit` for zero-PII metrics (`by_type`, `by_source`, `avg_detect_ms`, and SHA-256 fingerprints + masked secret hints — never raw PII strings).

See also: [README.md](../../README.md) · [README_ko.md](../../README_ko.md) · [LiteLLM Recipe](litellm-presidio-korean.md) · [Open WebUI Recipe](open-webui-korean-pii.md)
