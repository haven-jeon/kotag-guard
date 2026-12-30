# Open WebUI + KoTag Guard: Korean PII Masking with Live SSE Restore

> **Summary (한국어):** Open WebUI 앞단에 **KoTag Guard**를 OpenAI 호환 프록시로 연결해, 채팅 중 입력한 한국어 이름·연락처·계좌·주소를 자동 가명화(`⟦NAME_1⟧`)하고 스트리밍 응답을 실시간 복원하는 설정 가이드입니다. API 키·개인키는 `pseudonymize` 모드에서도 즉시 차단됩니다.

Because KoTag Guard exposes OpenAI-compatible `/v1/chat/completions` and `/v1/models` endpoints, Open WebUI treats it as a standard OpenAI backend while all Korean PII protection and secret leak blocking run locally before any data leaves your network.

---

## Option A: One-Command Docker Compose (Recommended)

From the root of the `kotag-guard` repository:

```bash
KOTAG_UPSTREAM=https://api.openai.com/v1 \
KOTAG_UPSTREAM_KEY="sk-your-openai-key" \
KOTAG_MODE=pseudonymize \
KOTAG_CONTEXT_MODE=assistant \
KOTAG_SECRET_POLICY=block \
docker compose --profile openwebui up -d
```

- Open WebUI UI: `http://127.0.0.1:3000`
- KoTag Guard Playground & Audit Log: `http://127.0.0.1:8090`

`docker-compose.yml` automatically configures Open WebUI with:

```yaml
OPENAI_API_BASE_URL: http://kotag-guard:8090/v1
OPENAI_API_KEY: ${KOTAG_UPSTREAM_KEY:-sk-demo-key}
```

> **Try without an OpenAI key:** Leave `KOTAG_UPSTREAM=mock` (default) to preview pseudonymization and live SSE rehydration locally with the built-in mock LLM.

---

## Option B: Connect an Existing Open WebUI Instance

1. Run KoTag Guard pointing at your upstream LLM (OpenAI, vLLM, LiteLLM, or Ollama OpenAI endpoint):

```bash
kotag-guard serve \
  --upstream https://api.openai.com/v1 \
  --upstream-key "$OPENAI_API_KEY" \
  --mode pseudonymize \
  --context-mode assistant \
  --secret-policy block \
  --host 0.0.0.0 --port 8090
```

2. In **Open WebUI → Admin Panel → Settings → Connections → OpenAI API**:
   - **URL:** `http://<kotag-guard-host>:8090/v1`
   - **API Key:** Your upstream key (or any placeholder string if `--upstream-key` is configured on KoTag Guard).

3. Verify the connection by sending two prompts:
   - `"이순신 장군의 명량해전 전략을 요약해줘"` → passes through untouched (public figure preserved).
   - `"이순신 고객님(010-2345-6789), 신한은행 110-234-567890 환불 안내 초안 써줘"` → masked to `⟦NAME_1⟧`, `⟦PHONE_1⟧`, `⟦ACCOUNT_1⟧` upstream and restored seamlessly in the Open WebUI streaming reply.

---

## Policy Tuning for Teams

| Env Var / Header | Default | Options | Purpose |
|---|---|---|---|
| `KOTAG_MODE` / `X-PII-Mode` | `pseudonymize` | `pseudonymize`, `redact`, `block` | Choose reversible masking, permanent redaction, or HTTP 422 blocking |
| `KOTAG_CONTEXT_MODE` / `X-PII-Context-Mode` | `assistant` | `assistant`, `strict` | Preserve public/historical figures (`assistant`) or mask all names (`strict`) |
| `KOTAG_SECRET_POLICY` / `X-PII-Secret-Policy` | `block` | `block`, `redact`, `follow_mode` | Block Claude/Gemini/Codex/AWS/GitHub keys & PEMs even in `pseudonymize` mode |
| `KOTAG_AUDIT_FILE` | — | File path | Zero-PII JSONL audit log (SHA-256 fingerprints & safe hints only) |

See also: [README.md](../../README.md) · [README_ko.md](../../README_ko.md) · [LiteLLM Recipe](litellm-presidio-korean.md) · [Dify Recipe](dify-korean-pii.md)
