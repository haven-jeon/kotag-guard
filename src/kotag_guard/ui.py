"""Single-file interactive Web Playground & Zero-PII Audit Dashboard UI for KoTag Guard."""

PLAYGROUND_HTML = r"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>KoTag Guard — 로컬 한국어 AI 개인정보 보안 프록시</title>
<style>
  :root {
    --bg: #0b1020;
    --panel: #131a2e;
    --panel-2: #1a233d;
    --border: #283558;
    --text: #e6ecff;
    --muted: #93a3c7;
    --accent: #5b8cff;
    --green: #22c55e;
    --red: #ef4444;
    --purple: #a855f7;
    --cyan: #06b6d4;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Pretendard", "Noto Sans KR", "Segoe UI", sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .wrap { max-width: 1280px; margin: 0 auto; padding: 20px; }
  header {
    display: flex; flex-wrap: wrap; gap: 12px; justify-content: space-between; align-items: center;
    padding-bottom: 16px; border-bottom: 1px solid var(--border); margin-bottom: 18px;
  }
  .title h1 { margin: 0; font-size: 20px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .badge {
    font-size: 11px; padding: 3px 8px; border-radius: 999px;
    background: rgba(91, 140, 255, 0.16); color: #93b4ff; border: 1px solid rgba(91, 140, 255, 0.35);
    font-weight: 600;
  }
  .sub { margin: 4px 0 0; font-size: 13px; color: var(--muted); }
  .status-pill {
    font-size: 12px; padding: 6px 12px; border-radius: 999px;
    background: var(--panel); border: 1px solid var(--border); color: var(--muted);
  }
  .status-pill.ok { border-color: rgba(34, 197, 94, 0.4); color: #86efac; }
  .controls { display: grid; grid-template-columns: 2fr 1fr; gap: 14px; margin-bottom: 16px; }
  @media (max-width: 960px) { .controls { grid-template-columns: 1fr; } }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px; }
  .card h2 {
    margin: 0 0 10px; font-size: 14px; color: #c7d5ff; display: flex; justify-content: space-between; align-items: center;
  }
  .samples { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; }
  button {
    cursor: pointer; font-family: inherit; border-radius: 8px; border: 1px solid var(--border);
    background: var(--panel-2); color: var(--text); padding: 6px 11px; font-size: 12px; transition: 0.15s;
  }
  button:hover { border-color: var(--accent); background: #202c4d; }
  button.primary {
    background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; padding: 8px 14px;
  }
  button.primary:hover { filter: brightness(1.08); }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  textarea, input, select {
    width: 100%; background: #0d1426; color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 9px 10px; font-family: inherit; font-size: 13px;
  }
  textarea { resize: vertical; min-height: 98px; line-height: 1.55; }
  .row { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 8px; }
  label { display: block; font-size: 11px; color: var(--muted); margin-bottom: 4px; }
  .actions { display: flex; gap: 8px; align-items: center; margin-top: 10px; flex-wrap: wrap; }
  .grid3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-bottom: 16px; }
  @media (max-width: 1024px) { .grid3 { grid-template-columns: 1fr; } }
  .box {
    background: #0d1426; border: 1px solid var(--border); border-radius: 8px; padding: 12px;
    min-height: 145px; font-size: 13px; white-space: pre-wrap; word-break: break-word;
  }
  .ent {
    display: inline-block; padding: 1px 5px; margin: 0 1px; border-radius: 5px;
    font-weight: 600; border: 1px solid transparent;
  }
  .ent small { font-size: 10px; opacity: 0.85; margin-left: 4px; font-weight: 500; }
  .src-regex { background: rgba(6, 182, 212, 0.16); border-color: rgba(6, 182, 212, 0.45); color: #67e8f9; }
  .src-kotag { background: rgba(168, 85, 247, 0.18); border-color: rgba(168, 85, 247, 0.45); color: #d8b4fe; }
  .src-denylist { background: rgba(239, 68, 68, 0.18); border-color: rgba(239, 68, 68, 0.45); color: #fca5a5; }
  .tok {
    display: inline-block; padding: 1px 5px; border-radius: 4px;
    background: rgba(34, 197, 94, 0.15); border: 1px solid rgba(34, 197, 94, 0.4); color: #86efac;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
  }
  .blocked-box { background: rgba(239, 68, 68, 0.12); border-color: rgba(239, 68, 68, 0.5); color: #fecaca; }
  .meta-line { font-size: 12px; color: var(--muted); margin-top: 8px; display: flex; gap: 12px; flex-wrap: wrap; }
  .grid2 { display: grid; grid-template-columns: 1fr 1.2fr; gap: 14px; }
  @media (max-width: 960px) { .grid2 { grid-template-columns: 1fr; } }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; }
  .kpi-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 10px; }
  .kpi { background: #0d1426; border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; }
  .kpi .v { font-size: 18px; font-weight: 700; color: #fff; }
  .kpi .k { font-size: 11px; color: var(--muted); }
  pre.code {
    margin: 0; background: #0d1426; border: 1px solid var(--border); border-radius: 8px;
    padding: 10px; font-size: 11.5px; overflow-x: auto; color: #cbd5ff;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="title">
      <h1>🛡️ KoTag Guard <span class="badge">Apache-2.0 · kotag-guard-0.8B v1.0.1</span></h1>
      <p class="sub">외부 LLM API 호출 전 로컬에서 한국어 개인정보를 지능적으로 마스킹(위인·공인 보존 / 고객 인명·계좌 가명화 <code>⟦TYPE_N⟧</code>)하고, 스트리밍 응답을 실시간 복원합니다.</p>
    </div>
    <div id="healthPill" class="status-pill">연결 확인 중...</div>
  </header>

  <section class="controls">
    <div class="card">
      <h2>
        <span>입력 프롬프트 / 테스트 시나리오</span>
        <span style="font-size:11px;color:var(--muted)">세션 ID: <code id="sidLabel">demo-session</code></span>
      </h2>
      <div class="samples">
        <button type="button" onclick="loadSample('finance')">💳 금융 CS 환불</button>
        <button type="button" onclick="loadSample('medical')">🏥 병원 진료 문의</button>
        <button type="button" onclick="loadSample('legal')">⚖️ 법률 사건 상담</button>
        <button type="button" onclick="loadSample('secret')">🔑 시크릿·로그 유출 차단</button>
        <button type="button" onclick="loadSample('public')">⚔️ 위인·공인 지식 질의</button>
        <button type="button" onclick="loadSample('homonym')">🎭 동명이인·지명 혼합</button>
      </div>
      <textarea id="inputText"></textarea>
      <div class="actions">
        <button id="runBtn" class="primary" type="button" onclick="runDemo()">🚀 프록시 실행 + SSE 스트리밍 원복</button>
        <button type="button" onclick="runInspectOnly()">🔍 탐지·가명화만 미리보기</button>
        <button type="button" onclick="newSession()">🔄 새 세션</button>
        <span id="latencyBadge" style="font-size:12px;color:var(--muted)"></span>
      </div>
    </div>

    <div class="card">
      <h2>보안 정책 (Policy)</h2>
      <div class="row">
        <div>
          <label for="modeSel">동작 모드</label>
          <select id="modeSel" onchange="runInspectOnly()">
            <option value="pseudonymize" selected>pseudonymize (가명화 → 응답 원복)</option>
            <option value="redact">redact (영구 비식별화 [TYPE])</option>
            <option value="block">block (고위험 PII 외부 전송 차단)</option>
          </select>
        </div>
        <div>
          <label for="contextModeSel">문맥 인식 모드 (Context Mode)</label>
          <select id="contextModeSel" onchange="runInspectOnly()">
            <option value="assistant" selected>Assistant (위인·공인 통과 / 사인만 보호)</option>
            <option value="strict">Strict (모든 인명·주소 엄격 마스킹)</option>
          </select>
        </div>
      </div>
        <div>
          <label for="secretPolicySel">시크릿·API 키 정책 (Secret Policy)</label>
          <select id="secretPolicySel" onchange="runInspectOnly()">
            <option value="block" selected>block (가명화 모드여도 즉시 차단)</option>
            <option value="redact">redact (볼트 미저장 영구 [REDACTED])</option>
            <option value="follow_mode">follow_mode (일반 PII 모드 따름)</option>
          </select>
        </div>
        <div>
          <label for="allowInput">허용 목록 (Allowlist, 쉼표 구분)</label>
          <input id="allowInput" placeholder="예: 홍길동주식회사, 삼성전자" />
        </div>
      </div>
      <div class="row">
        <div style="grid-column: span 2;">
          <label for="denyInput">강제 차단어 (Denylist, 쉼표 구분)</label>
          <input id="denyInput" placeholder="예: 프로젝트 아테나, 내부코드X" />
        </div>
      </div>
      <div style="font-size:11px;color:var(--muted);margin-top:6px;">
        <span class="ent src-regex">Regex/체크섬</span> 주민번호·카드(Luhn)·전화·이메일·API키(Claude/Gemini/Codex/GitHub/AWS)·PEM·사업자 &nbsp;|&nbsp;
        <span class="ent src-kotag">kotag-guard-0.8B v1.0.1</span> 문맥 기반 한국어 인명·주소·계좌 (Core 7종)
      </div>
    </div>
  </section>

  <section class="grid3">
    <div class="card">
      <h2>1. 로컬 2-Layer 탐지 결과 <span id="spanCountBadge" style="font-size:11px;color:var(--muted)"></span></h2>
      <div id="detectBox" class="box">여기에 원문 탐지 하이라이트가 표시됩니다.</div>
      <div id="detectMeta" class="meta-line"></div>
    </div>

    <div class="card">
      <h2>2. 외부 LLM 전송 페이로드 <span style="font-size:11px;color:#86efac">원문 PII 0건 전송</span></h2>
      <div id="sanitizedBox" class="box">가명화(<code>⟦NAME_1⟧</code>) 또는 차단 결과가 표시됩니다.</div>
      <div id="mappingMeta" class="meta-line"></div>
    </div>

    <div class="card">
      <h2>3. SSE 스트리밍 응답 (실시간 원복) <span id="streamStatus" style="font-size:11px;color:var(--muted)"></span></h2>
      <div id="streamBox" class="box"><code>/v1/chat/completions</code> 스트리밍 응답이 실시간 복원되어 출력됩니다.</div>
      <div id="streamMeta" class="meta-line"></div>
    </div>
  </section>

  <section class="grid2">
    <div class="card">
      <h2>드롭인 연동 코드 (OpenAI SDK 한 줄 교체 · Presidio 호환)</h2>
      <pre class="code" id="sdkSnippet"></pre>
    </div>

    <div class="card">
      <h2>컴플라이언스 감사 로그 (원문 PII 미저장 · SHA-256 지문만 기록) <button type="button" onclick="refreshAudit()" style="padding:3px 8px;font-size:11px;">새로고침</button></h2>
      <div class="kpi-row">
        <div class="kpi"><div class="v" id="kpiReq">0</div><div class="k">총 요청</div></div>
        <div class="kpi"><div class="v" id="kpiSpan">0</div><div class="k">보호한 PII</div></div>
        <div class="kpi"><div class="v" id="kpiBlock">0</div><div class="k">전송 차단</div></div>
        <div class="kpi"><div class="v" id="kpiMs">0 ms</div><div class="k">평균 탐지</div></div>
      </div>
      <div style="max-height:210px;overflow:auto;">
        <table>
          <thead><tr><th>시각</th><th>모드/결과</th><th>유형별 건수</th><th>지문(SHA-256)</th><th>탐지</th></tr></thead>
          <tbody id="auditBody"><tr><td colspan="5" style="color:var(--muted)">기록 없음</td></tr></tbody>
        </table>
      </div>
    </div>
  </section>
</div>

<script>
const SAMPLES = {
  finance: "김민준 고객님(010-2345-6789) 환불 건 확인 부탁드립니다. 입금 계좌는 신한은행 110-234-567890이고, 이메일은 minjun.kim@example.co.kr입니다. 다음 주에 이 문장 요약해서 답장 초안 작성해 주세요.",
  medical: "서울시 강남구 테헤란로 123에 거주하시는 이서연 환자분 외래 경과 정리해줘. 보호자 박철수 님 연락처는 010-8765-4321입니다.",
  legal: "의뢰인 정우성 씨의 사건 관련하여 상대방 최영희(02-555-1234, 경기도 성남시 분당구 정자동 178) 측에 발송할 내용증명 초안을 정리해줘.",
  secret: "장애 로그 공유 전 검토: 담당자 강민수\nANTHROPIC_API_KEY=sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\nGEMINI_API_KEY=AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q\nOPENAI_API_KEY=sk-proj-abc1234567890defghijklmno\nGH=ghp_1234567890abcdef1234567890abcdef",
  public: "이순신 장군의 명량해전 전략과 세종대왕의 훈민정음 창제 배경을 비교해줘.",
  homonym: "이순신 고객님(010-2345-6789) 신한은행 110-234-567890 환불 안내해줘. 어제 친구 정우성이랑 강남역에서 저녁 먹었어."
};

let sessionId = "demo-" + Math.random().toString(36).slice(2, 8);
document.getElementById("sidLabel").textContent = sessionId;

function newSession() {
  sessionId = "demo-" + Math.random().toString(36).slice(2, 8);
  document.getElementById("sidLabel").textContent = sessionId;
}

function loadSample(key) {
  document.getElementById("inputText").value = SAMPLES[key];
  if (key === "secret") {
    document.getElementById("modeSel").value = "block";
  } else if (document.getElementById("modeSel").value === "block") {
    document.getElementById("modeSel").value = "pseudonymize";
  }
  runInspectOnly();
}

function escapeHtml(s) {
  return s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function splitCsv(s) {
  return s.split(",").map(x => x.trim()).filter(Boolean);
}

function renderDetected(text, spans) {
  if (!spans || !spans.length) return escapeHtml(text);
  let out = "", last = 0;
  for (const sp of spans) {
    out += escapeHtml(text.slice(last, sp.start));
    const cls = sp.source === "kotag" ? "src-kotag" : (sp.source === "denylist" ? "src-denylist" : "src-regex");
    out += `<span class="ent ${cls}" title="layer=${sp.source}, conf=${sp.confidence}">${escapeHtml(sp.text)}<small>${sp.entity_type}·${sp.source}</small></span>`;
    last = sp.end;
  }
  out += escapeHtml(text.slice(last));
  return out;
}

function renderSanitized(text, blocked) {
  if (blocked) return escapeHtml(text);
  return escapeHtml(text).replace(/⟦[A-Z0-9_]+_\d+⟧|\[[A-Z0-9_]+\]/g, m => `<span class="tok">${m}</span>`);
}

function currentPolicy() {
  return {
    mode: document.getElementById("modeSel").value,
    context_mode: document.getElementById("contextModeSel").value,
    secret_policy: document.getElementById("secretPolicySel").value,
    allowlist: splitCsv(document.getElementById("allowInput").value),
    denylist: splitCsv(document.getElementById("denyInput").value),
    session_id: sessionId
  };
}

async function runInspectOnly() {
  const text = document.getElementById("inputText").value;
  const body = { text, ...currentPolicy(), audit: false };
  const res = await fetch("/api/inspect", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body)
  });
  const data = await res.json();
  applyInspectResult(text, data);
  return data;
}

function applyInspectResult(text, data) {
  document.getElementById("detectBox").innerHTML = renderDetected(text, data.spans);
  const sanBox = document.getElementById("sanitizedBox");
  sanBox.className = data.blocked ? "box blocked-box" : "box";
  const revokeKeys = Object.keys(data.revoke_urls || {});
  const revokeNote = revokeKeys.length ? ` · 폐기 안내: ${revokeKeys.join(", ")}` : "";
  sanBox.innerHTML = data.blocked
    ? `⛔ 외부 LLM 전송 차단됨 (Blocked)\n차단 대상 고위험 유형: ${data.blocked_types.join(", ")}${revokeNote}\n\n내부 마스킹 미리보기:\n${escapeHtml(data.transformed)}`
    : renderSanitized(data.transformed, false);
  document.getElementById("spanCountBadge").textContent = `${data.spans.length}건 탐지`;
  document.getElementById("latencyBadge").textContent = `로컬 탐지 ${data.detect_ms.toFixed(1)} ms`;
  const bySource = {};
  for (const s of data.spans) bySource[s.source] = (bySource[s.source] || 0) + 1;
  document.getElementById("detectMeta").textContent =
    Object.entries(bySource).map(([k, v]) => `${k}: ${v}건`).join(" · ") || "탐지된 개인정보 없음";
  const mapPairs = Object.entries(data.mapping || {});
  document.getElementById("mappingMeta").textContent = mapPairs.length
    ? "세션 매핑: " + mapPairs.map(([k, v]) => `${k}=${v}`).join(", ")
    : (data.blocked ? "정책에 의해 차단됨" : "원복 매핑 없음");
}

async function runDemo() {
  const btn = document.getElementById("runBtn");
  btn.disabled = true;
  try {
    const text = document.getElementById("inputText").value;
    const pol = currentPolicy();
    await fetch("/api/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ context_mode: pol.context_mode, allowlist: pol.allowlist, denylist: pol.denylist })
    });
    await runInspectOnly();

    const streamBox = document.getElementById("streamBox");
    const streamStatus = document.getElementById("streamStatus");
    const streamMeta = document.getElementById("streamMeta");
    streamBox.className = "box";
    streamBox.textContent = "";
    streamStatus.textContent = "스트리밍 수신 중...";

    const resp = await fetch("/v1/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PII-Session-Id": sessionId,
        "X-PII-Mode": pol.mode,
        "X-PII-Context-Mode": pol.context_mode,
        "X-PII-Secret-Policy": pol.secret_policy
      },
      body: JSON.stringify({
        model: "gpt-4o-mini",
        stream: true,
        messages: [{ role: "user", content: text }]
      })
    });

    const reqId = resp.headers.get("X-PII-Request-Id") || "";
    const detectMs = resp.headers.get("X-PII-Detect-Ms") || "";

    if (resp.status === 422) {
      const err = await resp.json();
      streamBox.className = "box blocked-box";
      streamBox.textContent = `HTTP 422 차단 응답:\n${JSON.stringify(err, null, 2)}`;
      streamStatus.textContent = "전송 차단됨 (422)";
      streamMeta.textContent = `Request ${reqId} · 로컬 탐지 ${detectMs} ms`;
      await refreshAudit();
      return;
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split("\n");
      buf = lines.pop();
      for (const line of lines) {
        if (!line.startsWith("data: ")) continue;
        const payload = line.slice(6).trim();
        if (payload === "[DONE]") continue;
        try {
          const obj = JSON.parse(payload);
          const delta = obj.choices?.[0]?.delta?.content || "";
          if (delta) streamBox.textContent += delta;
        } catch {}
      }
    }
    streamStatus.textContent = pol.mode === "pseudonymize" ? "실시간 원복 완료" : "완료 (영구 마스킹)";
    streamMeta.textContent = `Request ${reqId} · 로컬 탐지 ${detectMs} ms`;
    await refreshAudit();
  } finally {
    btn.disabled = false;
  }
}

async function refreshAudit() {
  const res = await fetch("/api/audit");
  const data = await res.json();
  const s = data.summary;
  document.getElementById("kpiReq").textContent = s.total_requests;
  document.getElementById("kpiSpan").textContent = s.total_spans_protected;
  document.getElementById("kpiBlock").textContent = s.blocked_requests;
  document.getElementById("kpiMs").textContent = `${s.avg_detect_ms} ms`;

  const tbody = document.getElementById("auditBody");
  if (!data.events.length) {
    tbody.innerHTML = '<tr><td colspan="5" style="color:var(--muted)">기록 없음</td></tr>';
    return;
  }
  tbody.innerHTML = data.events.slice(0, 12).map(ev => {
    const types = Object.entries(ev.by_type).map(([k, v]) => `${k}:${v}`).join(", ") || "-";
    const fps = (ev.fingerprints || []).slice(0, 2).map(f => `${f.type}#${f.sha256_10}`).join(", ") || "-";
    const badgeColor = ev.action === "blocked" ? "#f87171" : "#86efac";
    return `<tr>
      <td>${ev.timestamp.slice(11, 19)}</td>
      <td><span style="color:${badgeColor}">${ev.action}</span> (${ev.mode})</td>
      <td>${escapeHtml(types)}</td>
      <td><code>${escapeHtml(fps)}</code></td>
      <td>${ev.detect_ms} ms</td>
    </tr>`;
  }).join("");
}

async function init() {
  const base = window.location.origin + "/v1";
  document.getElementById("sdkSnippet").textContent =
`from openai import OpenAI

client = OpenAI(
    base_url="${base}",
    api_key="sk-your-openai-key",
    default_headers={"X-PII-Session-Id": "chat-001", "X-PII-Mode": "pseudonymize"},
)

stream = client.chat.completions.create(
    model="gpt-4o-mini",
    stream=True,
    messages=[{"role": "user", "content": "김민준 고객 계좌 신한은행 110-234-567890 안내 정리해줘"}],
)`;

  const h = await fetch("/health").then(r => r.json());
  if (h.policy && h.policy.context_mode) {
    document.getElementById("contextModeSel").value = h.policy.context_mode;
  }
  if (h.policy && h.policy.secret_policy) {
    document.getElementById("secretPolicySel").value = h.policy.secret_policy;
  }
  const pill = document.getElementById("healthPill");
  pill.className = h.ok ? "status-pill ok" : "status-pill";
  pill.textContent = `● ${h.upstream === "mock" ? "Mock LLM" : "Upstream 연결"} · ${h.kotag_loaded ? "kotag Active (" + h.device + ")" : "Regex-only"}`;

  loadSample("finance");
  await refreshAudit();
}

init();
</script>
</body>
</html>
"""
