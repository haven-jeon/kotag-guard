"""Unit, OpenAI proxy, Presidio API, CLI, and optional live HF hub tests for kotag-guard."""

from __future__ import annotations

import json
import os
import time
import unittest

from fastapi.testclient import TestClient

from kotag_guard.audit import AuditLogger
from kotag_guard.detectors import HybridPiiDetector, KotagDetector, PolicyConfig, RegexDetector
from kotag_guard.pseudonymizer import PiiProcessor, SessionVault, StreamingRehydrator, rehydrate_text
from kotag_guard.server import create_app


class RegexDetectorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.det = RegexDetector()
        self.all_types = set(PolicyConfig().active_types())

    def test_valid_and_invalid_luhn_cards(self) -> None:
        text = "정상카드 4532-0151-1283-0366, 일반숫자 1234-5678-9012-3456"
        spans = self.det.detect(text, self.all_types)
        self.assertEqual([s.text for s in spans if s.entity_type == "CARD"], ["4532-0151-1283-0366"])

    def test_valid_and_invalid_rrn(self) -> None:
        text = "유효 900101-1234567, 월일오류 901345-1234567"
        spans = self.det.detect(text, self.all_types)
        self.assertEqual([s.text for s in spans if s.entity_type == "RRN"], ["900101-1234567"])

    def test_valid_and_invalid_biz_reg(self) -> None:
        text = "사업자 220-81-62517 / 오타 220-81-62518"
        spans = self.det.detect(text, self.all_types)
        self.assertEqual([s.text for s in spans if s.entity_type == "BIZ_REG"], ["220-81-62517"])

    def test_phone_email_account_api_key_and_denylist(self) -> None:
        text = (
            "연락처 010-2345-6789, minjun@example.co.kr, "
            "신한은행 110-234-567890, 키 sk-proj-abc1234567890defghijklmno, 프로젝트 아테나"
        )
        spans = self.det.detect(text, self.all_types, denylist=["프로젝트 아테나"])
        by_type = {s.entity_type: s.text for s in spans}
        self.assertEqual(by_type["PHONE"], "010-2345-6789")
        self.assertEqual(by_type["EMAIL"], "minjun@example.co.kr")
        self.assertEqual(by_type["ACCOUNT"], "신한은행 110-234-567890")
        self.assertEqual(by_type["API_KEY"], "sk-proj-abc1234567890defghijklmno")
        self.assertEqual(by_type["CUSTOM"], "프로젝트 아테나")


class SessionVaultAndStreamingTest(unittest.TestCase):
    def test_session_consistency_and_lru_ttl(self) -> None:
        vault = SessionVault(ttl_seconds=60, max_sessions=2)
        t1 = vault.assign("s1", "PHONE", "010-1111-2222")
        t2 = vault.assign("s2", "PHONE", "010-3333-4444")
        self.assertEqual(vault.session_count(), 2)
        # Touch s1 so s2 becomes oldest, then adding s3 evicts s2
        self.assertEqual(vault.assign("s1", "PHONE", "010-1111-2222"), t1)
        t3 = vault.assign("s3", "PHONE", "010-5555-6666")
        self.assertEqual(vault.session_count(), 2)
        self.assertEqual(vault.get_mapping("s2"), {})
        self.assertIn(t1, vault.get_mapping("s1"))
        self.assertIn(t3, vault.get_mapping("s3"))
        self.assertNotEqual(t2, "")

        # TTL expiration
        short_vault = SessionVault(ttl_seconds=1, max_sessions=10)
        short_vault.assign("exp", "NAME", "홍길동")
        time.sleep(1.05)
        self.assertEqual(short_vault.session_count(), 0)

    def test_pseudonymizer_and_streaming_rehydrator(self) -> None:
        det = HybridPiiDetector(RegexDetector(), None)
        proc = PiiProcessor(det, SessionVault())
        pol = PolicyConfig(mode="pseudonymize", denylist=["김민준"])
        r1 = proc.process_text("김민준 연락처 010-1111-2222", pol, session_id="s1")
        r2 = proc.process_text("다시 확인: 010-1111-2222 (김민준)", pol, session_id="s1")
        self.assertIn("⟦CUSTOM_1⟧", r1.transformed)
        self.assertIn("⟦PHONE_1⟧", r1.transformed)
        self.assertEqual(rehydrate_text(r2.transformed, r2.mapping), "다시 확인: 010-1111-2222 (김민준)")

        mapping = {"⟦NAME_1⟧": "김민준", "⟦PHONE_1⟧": "010-2345-6789"}
        sample = "안녕하세요 ⟦NAME_1⟧님(⟦PHONE_1⟧), 기호 ⟦일반텍스트⟧ 및 미등록 ⟦UNKNOWN_1⟧ 확인 ⟦NAM"
        reh = StreamingRehydrator(mapping)
        out = "".join(reh.feed(ch) for ch in sample) + reh.flush()
        self.assertEqual(out, "안녕하세요 김민준님(010-2345-6789), 기호 ⟦일반텍스트⟧ 및 미등록 ⟦UNKNOWN_1⟧ 확인 ⟦NAM")


class FastApiProxyAndPresidioTest(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = AuditLogger()
        self.detector = HybridPiiDetector(RegexDetector(), None)
        self.policy = PolicyConfig(mode="pseudonymize", denylist=["김민준"], allowlist=["삼성전자"])
        self.app = create_app(self.detector, default_policy=self.policy, audit_logger=self.auditor, upstream_url="mock")
        self.client = TestClient(self.app)

    def test_health_and_chat_completions_non_stream_and_stream(self) -> None:
        h = self.client.get("/health").json()
        self.assertTrue(h["ok"])
        self.assertEqual(h["version"], "0.1.0")
        self.assertNotIn("edition", h)

        r = self.client.post(
            "/v1/chat/completions",
            headers={"X-PII-Session-Id": "sess-a", "X-PII-Mock-Delay": "0"},
            json={
                "model": "gpt-4o-mini",
                "stream": False,
                "messages": [{"role": "user", "content": "삼성전자 김민준 010-2345-6789 환불 안내"}],
            },
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["X-PII-Action"], "pseudonymize")
        content = r.json()["choices"][0]["message"]["content"]
        self.assertIn("김민준", content)
        self.assertIn("010-2345-6789", content)
        self.assertIn("삼성전자", content)
        self.assertNotIn("⟦", content)

        with self.client.stream(
            "POST",
            "/v1/chat/completions",
            headers={"X-PII-Session-Id": "sess-a", "X-PII-Mock-Delay": "0"},
            json={
                "model": "gpt-4o-mini",
                "stream": True,
                "messages": [{"role": "user", "content": "김민준(010-2345-6789) 재확인"}],
            },
        ) as sr:
            self.assertEqual(sr.status_code, 200)
            pieces = []
            for line in sr.iter_lines():
                if not line.startswith("data: "):
                    continue
                payload = line[6:].strip()
                if payload == "[DONE]":
                    break
                obj = json.loads(payload)
                delta = obj["choices"][0]["delta"].get("content", "")
                if delta:
                    pieces.append(delta)
            streamed = "".join(pieces)
            self.assertIn("김민준", streamed)
            self.assertIn("010-2345-6789", streamed)
            self.assertNotIn("⟦", streamed)

        audit = self.client.get("/api/audit").json()
        raw_json = json.dumps(audit, ensure_ascii=False)
        self.assertEqual(audit["summary"]["total_requests"], 2)
        self.assertNotIn("010-2345-6789", raw_json)
        self.assertNotIn("김민준", raw_json)

    def test_redact_and_block_modes(self) -> None:
        r_red = self.client.post(
            "/v1/chat/completions",
            headers={"X-PII-Mode": "redact", "X-PII-Mock-Delay": "0"},
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "010-9999-8888 연락바람"}]},
        )
        self.assertEqual(r_red.status_code, 200)
        red_txt = r_red.json()["choices"][0]["message"]["content"]
        self.assertIn("[PHONE]", red_txt)
        self.assertNotIn("010-9999-8888", red_txt)

        r_blk = self.client.post(
            "/v1/chat/completions",
            headers={"X-PII-Mode": "block"},
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "주민번호 900101-1234567 포함"}]},
        )
        self.assertEqual(r_blk.status_code, 422)
        self.assertIn("RRN", r_blk.json()["error"]["blocked_types"])

    def test_presidio_analyze_and_anonymize(self) -> None:
        text = "연락처 010-2345-6789, 이메일 user@example.co.kr, 계좌 신한은행 110-234-567890"
        analyzed = self.client.post(
            "/analyze",
            json={"text": text, "language": "ko", "entities": ["PHONE_NUMBER", "EMAIL_ADDRESS", "KR_BANK_ACCOUNT"]},
        )
        self.assertEqual(analyzed.status_code, 200)
        results = analyzed.json()
        self.assertEqual({r["entity_type"] for r in results}, {"PHONE_NUMBER", "EMAIL_ADDRESS", "KR_BANK_ACCOUNT"})

        anon = self.client.post(
            "/anonymize",
            json={
                "text": text,
                "analyzer_results": results,
                "anonymizers": {
                    "DEFAULT": {"type": "replace"},
                    "PHONE_NUMBER": {"type": "mask", "masking_char": "*", "chars_to_mask": 4, "from_end": True},
                },
            },
        )
        self.assertEqual(anon.status_code, 200)
        out = anon.json()
        self.assertIn("010-2345-****", out["text"])
        self.assertIn("<EMAIL_ADDRESS>", out["text"])
        self.assertIn("<KR_BANK_ACCOUNT>", out["text"])
        self.assertEqual(len(out["items"]), 3)


    def test_context_mode_propagation(self) -> None:
        h = self.client.get("/health").json()
        self.assertEqual(h["policy"]["context_mode"], "assistant")

        r_pol = self.client.post("/api/policy", json={"context_mode": "strict"}).json()
        self.assertEqual(r_pol["context_mode"], "strict")

        r_insp = self.client.post("/api/inspect", json={"text": "김민준 010-1234-5678", "context_mode": "assistant"}).json()
        self.assertEqual(r_insp["context_mode"], "assistant")

        r_chat = self.client.post(
            "/v1/chat/completions",
            headers={"X-PII-Context-Mode": "assistant", "X-PII-Mock-Delay": "0"},
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "김민준 문의"}]},
        )
        self.assertEqual(r_chat.status_code, 200)
        self.assertEqual(r_chat.headers["X-PII-Context-Mode"], "assistant")


class LiveKotagHubProxyTest(unittest.TestCase):
    """End-to-end integration test loading public gogamza/kotag-guard-0.8b (v1.0) from Hugging Face Hub."""

    @classmethod
    def setUpClass(cls) -> None:
        if os.environ.get("KOTAG_GUARD_SKIP_LIVE") == "1":
            raise unittest.SkipTest("KOTAG_GUARD_SKIP_LIVE=1")
        try:
            kotag_det = KotagDetector(model_id="gogamza/kotag-guard-0.8b", revision="v1.0", device="auto", lazy=False)
        except Exception as exc:
            raise unittest.SkipTest(f"Live kotag-guard-0.8b load skipped: {exc}") from exc
        cls.app = create_app(HybridPiiDetector(RegexDetector(), kotag_det), upstream_url="mock")
        cls.client = TestClient(cls.app)

    def test_live_public_vs_private_and_presidio(self) -> None:
        # 1. Public/historical figure in assistant mode -> 0 spans (preserved)
        pub = self.client.post(
            "/api/inspect",
            json={"text": "이순신 장군의 명량해전 전략을 요약해줘.", "context_mode": "assistant"},
        )
        self.assertEqual(pub.status_code, 200)
        self.assertEqual(pub.json()["spans"], [])

        # 2. Same-name customer with identifiers in assistant mode -> NAME, PHONE, ACCOUNT detected
        cust = self.client.post(
            "/api/inspect",
            json={
                "text": "이순신 고객님(010-2345-6789) 신한은행 110-234-567890 환불 요청",
                "context_mode": "assistant",
                "session_id": "live-1",
                "audit": True,
            },
        )
        self.assertEqual(cust.status_code, 200)
        cdata = cust.json()
        found_types = {s["entity_type"] for s in cdata["spans"]}
        self.assertTrue({"NAME", "PHONE", "ACCOUNT"}.issubset(found_types), found_types)
        self.assertIn("이순신", [s["text"] for s in cdata["spans"] if s["entity_type"] == "NAME"])
        self.assertNotIn("이순신", cdata["transformed"])
        self.assertNotIn("010-2345-6789", cdata["transformed"])
        self.assertNotIn("110-234-567890", cdata["transformed"])

        # 3. Strict mode on the historical figure query -> masks NAME
        strict_pub = self.client.post(
            "/api/inspect",
            json={"text": "이순신 장군의 명량해전 전략을 요약해줘.", "context_mode": "strict"},
        )
        self.assertEqual(strict_pub.status_code, 200)
        strict_names = [s["text"] for s in strict_pub.json()["spans"] if s["entity_type"] == "NAME"]
        self.assertIn("이순신", strict_names)

        # 4. Presidio /anonymize
        presidio_anon = self.client.post("/anonymize", json={"text": "김민준 고객님 계좌 110-234-567890"}).json()
        self.assertIn("<PERSON>", presidio_anon["text"])
        self.assertIn("<KR_BANK_ACCOUNT>", presidio_anon["text"])


if __name__ == "__main__":
    unittest.main()
