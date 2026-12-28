"""Unit, OpenAI proxy, Presidio API, CLI, and optional live HF hub tests for kotag-guard."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from kotag_guard.audit import AuditLogger
from kotag_guard.detectors import HybridPiiDetector, KotagDetector, PolicyConfig, RegexDetector
from kotag_guard.hooks import evaluate_hook_payload, render_hook_config, scan_git_staged, scan_text_lines
from kotag_guard.pseudonymizer import PiiProcessor, SessionVault, StreamingRehydrator, rehydrate_text
from kotag_guard.secrets import check_sensitive_command, check_sensitive_path, detect_secrets, mask_secret_hint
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
        self.assertEqual(h["version"], "0.2.0")
        self.assertEqual(h["policy"]["secret_policy"], "block")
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


class SecretDetectorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.enabled = {"API_KEY", "PRIVATE_KEY"}

    def test_provider_keys_detected_with_details(self) -> None:
        ant_key = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
        ant_oat = "sk-ant-oat01-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
        gem_key = "AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
        goog_oauth = "ya29.a0AfH6SMC9x7kL2mN4pQ6rS8tU0vW2xY4z"
        oai_svc = "sk-svcacct-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
        or_key = "sk-or-v1-" + "a1b2c3d4" * 5
        gh_pat = "github_pat_11ABCDEFG0123456789abcdef_XYZ"
        aws_asia = "ASIAIOSFODNN7EXAMPLE"
        xai_key = "xai-AbCdEfGhIjKlMnOpQrStUvWxYz0123"
        groq_key = "gsk_AbCdEfGhIjKlMnOpQrStUvWxYz0123"
        pplx_key = "pplx-AbCdEfGhIjKlMnOpQrStUvWxYz0123"
        slack_key = "xoxb-123456789012-1234567890123-abcdef"
        stripe_key = "sk_" + "live_" + "51H7xAbCdEfGhIjKlMnOpQrStUv"
        npm_key = "npm_AbCdEfGhIjKlMnOpQrStUvWxYz0123"
        pypi_key = "pypi-AgEIcHlwaS5vcmcCJGYzZjI2YzA2LTE"
        pem_key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF\n-----END RSA PRIVATE KEY-----"
        db_uri = "postgres://admin:S3cr3tP@ssw0rd!@db.internal:5432/prod"
        jwt_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkNvZGV4In0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

        samples = [
            (ant_key, "API_KEY", "anthropic"),
            (ant_oat, "API_KEY", "anthropic"),
            (gem_key, "API_KEY", "google_gemini"),
            (goog_oauth, "API_KEY", "google_oauth"),
            (oai_svc, "API_KEY", "openai_codex"),
            (or_key, "API_KEY", "openrouter"),
            (gh_pat, "API_KEY", "github"),
            (aws_asia, "API_KEY", "aws"),
            (xai_key, "API_KEY", "xai"),
            (groq_key, "API_KEY", "groq"),
            (pplx_key, "API_KEY", "perplexity"),
            (slack_key, "API_KEY", "slack"),
            (stripe_key, "API_KEY", "stripe"),
            (npm_key, "API_KEY", "npm"),
            (pypi_key, "API_KEY", "pypi"),
            (pem_key, "PRIVATE_KEY", "private_key"),
            (db_uri, "API_KEY", "db_uri"),
            (jwt_tok, "API_KEY", "jwt"),
        ]
        for text, exp_type, exp_detail in samples:
            with self.subTest(detail=exp_detail):
                spans = detect_secrets(text, self.enabled)
                self.assertEqual(len(spans), 1, f"Expected 1 span for {text!r}, got {spans}")
                self.assertEqual(spans[0].entity_type, exp_type)
                self.assertEqual(spans[0].detail, exp_detail)

    def test_contextual_env_and_placeholder_filtering(self) -> None:
        env_real = "CODEX_API_KEY=z9K2mP7qR4tV8wX1yB5nC3dF6gH0"
        spans = detect_secrets(env_real, self.enabled)
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0].detail, "openai_codex")

        placeholders = [
            "ANTHROPIC_API_KEY=YOUR_API_KEY_HERE",
            "GEMINI_API_KEY=changeme_placeholder_12345",
            "OPENAI_API_KEY=${OPENAI_API_KEY}",
            "API_TOKEN=xxxxxxxxxxxx",
        ]
        for line in placeholders:
            with self.subTest(line=line):
                self.assertEqual(detect_secrets(line, self.enabled), [])

        auth_hdr = "Authorization: Bearer 9a8b7c6d5e4f3g2h1i0jKLMNOPQRSTUVW"
        auth_spans = detect_secrets(auth_hdr, self.enabled)
        self.assertEqual(len(auth_spans), 1)
        self.assertEqual(auth_spans[0].detail, "auth_header")

    def test_mask_secret_hint_safety(self) -> None:
        short = "abc12345"
        self.assertEqual(mask_secret_hint(short), "***")
        medium = "123456789012"
        hint = mask_secret_hint(medium)
        self.assertTrue(hint.endswith("***"))
        prefix = hint[:-3]
        self.assertLessEqual(len(prefix), 6)
        self.assertLessEqual(len(prefix), len(medium) // 4)

    def test_sensitive_path_and_command_checks(self) -> None:
        for p in (
            ".env",
            "/app/.env.production",
            "~/.claude/.credentials.json",
            "~/.codex/auth.json",
            "~/.gemini/oauth_creds.json",
            "~/.aws/credentials",
            "~/.ssh/id_ed25519",
            "keys/prod.pem",
        ):
            self.assertTrue(check_sensitive_path(p)[0], p)

        for safe in (".env.example", ".env.sample", ".env.template", ".env.dist", "~/.ssh/id_ed25519.pub", "src/app.py"):
            self.assertFalse(check_sensitive_path(safe)[0], safe)

        for cmd in ("printenv", "env | grep KEY", "cat .env", "cat ~/.aws/credentials", "echo $ANTHROPIC_API_KEY"):
            self.assertTrue(check_sensitive_command(cmd)[0], cmd)

        for safe_cmd in ("#!/usr/bin/env python3", "env python3 run.py", "cat .env.example", "pytest -q"):
            self.assertFalse(check_sensitive_command(safe_cmd)[0], safe_cmd)


class SecretPolicyAndDeepScanTest(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = AuditLogger()
        self.detector = HybridPiiDetector(RegexDetector(), None)
        self.app = create_app(self.detector, default_policy=PolicyConfig(mode="pseudonymize"), audit_logger=self.auditor)
        self.client = TestClient(self.app)
        self.ant_key = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
        self.gem_key = "AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"

    def test_secret_blocked_even_in_pseudonymize_mode_without_vault_or_leak(self) -> None:
        r = self.client.post(
            "/v1/chat/completions",
            headers={"X-PII-Mode": "pseudonymize", "X-PII-Session-Id": "sec-1"},
            json={
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": f"키 확인: {self.ant_key}"}],
            },
        )
        self.assertEqual(r.status_code, 422)
        self.assertEqual(r.headers["X-PII-Secret-Policy"], "block")
        body = r.json()["error"]
        self.assertIn("API_KEY", body["blocked_types"])
        self.assertIn("anthropic", body["secret_providers"])
        self.assertIn("anthropic", body["revoke_urls"])
        self.assertNotIn(self.ant_key, json.dumps(body))

        audit = self.client.get("/api/audit").json()
        audit_raw = json.dumps(audit, ensure_ascii=False)
        self.assertNotIn(self.ant_key, audit_raw)
        fp = audit["events"][0]["fingerprints"][0]
        self.assertEqual(fp["detail"], "anthropic")
        self.assertTrue(fp["hint"].endswith("***"))

    def test_secret_redact_and_follow_mode(self) -> None:
        proc = PiiProcessor(self.detector, SessionVault())
        pol_red = PolicyConfig(mode="pseudonymize", secret_policy="redact")
        res = proc.process_text(f"전화 010-1234-5678 키 {self.ant_key}", pol_red, session_id="s-red")
        self.assertFalse(res.blocked)
        self.assertIn("⟦PHONE_1⟧", res.transformed)
        self.assertIn("[REDACTED:ANTHROPIC]", res.transformed)
        self.assertNotIn(self.ant_key, res.transformed)
        self.assertNotIn(self.ant_key, json.dumps(res.mapping))

        pol_follow = PolicyConfig(mode="pseudonymize", secret_policy="follow_mode")
        res_f = proc.process_text(f"키 {self.ant_key}", pol_follow, session_id="s-follow")
        self.assertFalse(res_f.blocked)
        self.assertIn("⟦API_KEY_1⟧", res_f.transformed)
        self.assertIn(self.ant_key, res_f.mapping.values())

    def test_deep_scan_tool_calls_and_presidio_detail(self) -> None:
        r = self.client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o-mini",
                "messages": [
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {"name": "deploy", "arguments": json.dumps({"token": self.gem_key})},
                            }
                        ],
                    }
                ],
            },
        )
        self.assertEqual(r.status_code, 422)
        self.assertIn("google_gemini", r.json()["error"]["secret_providers"])

        r_fc = self.client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o-mini",
                "messages": [
                    {
                        "role": "assistant",
                        "content": None,
                        "function_call": {"name": "deploy", "arguments": json.dumps({"key": self.ant_key})},
                    }
                ],
            },
        )
        self.assertEqual(r_fc.status_code, 422)
        self.assertIn("anthropic", r_fc.json()["error"]["secret_providers"])

        analyzed = self.client.post(
            "/analyze",
            json={"text": self.gem_key, "return_decision_process": True},
        ).json()
        self.assertEqual(analyzed[0]["entity_type"], "API_KEY")
        self.assertEqual(analyzed[0]["analysis_explanation"]["detail"], "google_gemini")


class MultiProtocolProxyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = HybridPiiDetector(RegexDetector(), None)
        self.policy = PolicyConfig(mode="pseudonymize", denylist=["김민준"])
        self.app = create_app(self.detector, default_policy=self.policy, upstream_url="mock")
        self.client = TestClient(self.app)
        self.ant_key = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

    def test_anthropic_messages_non_stream_stream_and_block(self) -> None:
        r = self.client.post(
            "/v1/messages",
            headers={"X-PII-Session-Id": "ant-1", "X-PII-Mock-Delay": "0"},
            json={"model": "claude-sonnet-4-20250514", "messages": [{"role": "user", "content": "김민준 010-2222-3333"}]},
        )
        self.assertEqual(r.status_code, 200)
        txt = r.json()["content"][0]["text"]
        self.assertIn("김민준", txt)
        self.assertIn("010-2222-3333", txt)
        self.assertNotIn("⟦", txt)

        with self.client.stream(
            "POST",
            "/v1/messages",
            headers={"X-PII-Session-Id": "ant-1", "X-PII-Mock-Delay": "0"},
            json={
                "model": "claude-sonnet-4-20250514",
                "stream": True,
                "messages": [{"role": "user", "content": "김민준 재요청 010-2222-3333"}],
            },
        ) as sr:
            self.assertEqual(sr.status_code, 200)
            pieces = []
            for line in sr.iter_lines():
                if not line.startswith("data: "):
                    continue
                ev = json.loads(line[6:])
                if ev.get("type") == "content_block_delta":
                    pieces.append(ev["delta"].get("text", ""))
            joined = "".join(pieces)
            self.assertIn("김민준", joined)
            self.assertNotIn("⟦", joined)

        rb = self.client.post(
            "/v1/messages",
            json={
                "model": "claude-sonnet-4-20250514",
                "messages": [{"role": "user", "content": [{"type": "tool_use", "input": {"k": self.ant_key}}]}],
            },
        )
        self.assertEqual(rb.status_code, 422)
        self.assertIn("anthropic", rb.json()["error"]["secret_providers"])

    def test_openai_responses_non_stream_stream_and_block(self) -> None:
        r = self.client.post(
            "/v1/responses",
            headers={"X-PII-Session-Id": "cod-1", "X-PII-Mock-Delay": "0"},
            json={"model": "gpt-5-codex", "input": "김민준 010-4444-5555 점검"},
        )
        self.assertEqual(r.status_code, 200)
        self.assertIn("김민준", r.json()["output_text"])
        self.assertNotIn("⟦", r.json()["output_text"])

        with self.client.stream(
            "POST",
            "/v1/responses",
            headers={"X-PII-Session-Id": "cod-1", "X-PII-Mock-Delay": "0"},
            json={"model": "gpt-5-codex", "stream": True, "input": "김민준 010-4444-5555"},
        ) as sr:
            self.assertEqual(sr.status_code, 200)
            pieces = []
            for line in sr.iter_lines():
                if not line.startswith("data: "):
                    continue
                ev = json.loads(line[6:])
                if ev.get("type") == "response.output_text.delta":
                    pieces.append(ev["delta"])
            self.assertIn("010-4444-5555", "".join(pieces))
            self.assertNotIn("⟦", "".join(pieces))

        rb = self.client.post(
            "/v1/responses",
            json={"model": "gpt-5-codex", "input": f"secret={self.ant_key}"},
        )
        self.assertEqual(rb.status_code, 422)

    def test_gemini_generate_and_stream_and_block(self) -> None:
        r = self.client.post(
            "/v1beta/models/gemini-2.5-pro:generateContent",
            headers={"X-PII-Session-Id": "gem-1", "X-PII-Mock-Delay": "0"},
            json={"contents": [{"parts": [{"text": "김민준 010-6666-7777 문의"}]}]},
        )
        self.assertEqual(r.status_code, 200)
        txt = r.json()["candidates"][0]["content"]["parts"][0]["text"]
        self.assertIn("김민준", txt)
        self.assertNotIn("⟦", txt)

        with self.client.stream(
            "POST",
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
            headers={"X-PII-Session-Id": "gem-1", "X-PII-Mock-Delay": "0"},
            json={"contents": [{"parts": [{"text": "김민준 010-6666-7777"}]}]},
        ) as sr:
            self.assertEqual(sr.status_code, 200)
            pieces = []
            for line in sr.iter_lines():
                if not line.startswith("data: "):
                    continue
                obj = json.loads(line[6:])
                for p in obj["candidates"][0]["content"]["parts"]:
                    if "text" in p:
                        pieces.append(p["text"])
            self.assertIn("010-6666-7777", "".join(pieces))
            self.assertNotIn("⟦", "".join(pieces))

        rb = self.client.post(
            "/v1beta/models/gemini-2.5-pro:generateContent",
            json={"contents": [{"parts": [{"text": f"GEMINI_API_KEY=AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"}]}]},
        )
        self.assertEqual(rb.status_code, 422)
        self.assertIn("google_gemini", rb.json()["error"]["secret_providers"])

        r404 = self.client.post("/v1beta/models/gemini-2.5-pro:unknownAction", json={})
        self.assertEqual(r404.status_code, 404)


class HookAndGitScanTest(unittest.TestCase):
    def test_claude_and_gemini_hooks(self) -> None:
        blk, res = evaluate_hook_payload(
            {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": ".env"}},
            agent="claude",
        )
        self.assertTrue(blk)
        self.assertEqual(res["hookSpecificOutput"]["permissionDecision"], "deny")

        blk_ok, _ = evaluate_hook_payload(
            {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": ".env.example"}},
            agent="claude",
        )
        self.assertFalse(blk_ok)

        gem_key = "AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
        blk_g, res_g = evaluate_hook_payload(
            {"hook_event_name": "BeforeTool", "tool_name": "Write", "tool_input": {"content": gem_key}},
            agent="gemini",
        )
        self.assertTrue(blk_g)
        self.assertEqual(res_g["decision"], "deny")
        self.assertNotIn(gem_key, json.dumps(res_g))

        self.assertIn("hooks", render_hook_config("claude"))
        self.assertIn("hooks", render_hook_config("gemini"))

    def test_scan_text_lines_and_git_staged(self) -> None:
        gem_key = "AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
        hits = scan_text_lines(f"line1\nGEMINI_API_KEY={gem_key}\n", source="app.py")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["line"], 2)
        self.assertEqual(hits[0]["detail"], "google_gemini")
        self.assertNotIn(gem_key, json.dumps(hits))

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            cfg = repo / "config.py"
            cfg.write_text(f"API_KEY = '{gem_key}'\n", encoding="utf-8")
            path_hits = scan_git_staged(paths=[str(cfg)])
            self.assertEqual(len(path_hits), 1)
            self.assertEqual(path_hits[0]["detail"], "google_gemini")

            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "add", "config.py"], check=True)
            staged_hits = scan_git_staged(repo=repo)
            self.assertTrue(any(h.get("detail") == "google_gemini" for h in staged_hits))
            self.assertNotIn(gem_key, json.dumps(staged_hits))


class LiveKotagHubProxyTest(unittest.TestCase):
    """End-to-end integration test loading public gogamza/kotag-guard-0.8b (v1.0.1) from Hugging Face Hub."""

    @classmethod
    def setUpClass(cls) -> None:
        if os.environ.get("KOTAG_GUARD_SKIP_LIVE") == "1":
            raise unittest.SkipTest("KOTAG_GUARD_SKIP_LIVE=1")
        try:
            kotag_det = KotagDetector(model_id="gogamza/kotag-guard-0.8b", revision="v1.0.1", device="auto", lazy=False)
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

    def test_cross_chunk_context_disambiguation(self) -> None:
        pad = " ".join(["당시 현장에서는 여러 일정과 보고 사항이 차례대로 공유되었으며 실무 절차에 따라 세부 내용을 검토했습니다."] * 7)
        pub_doc = f"오늘 역사 특강 주제는 이순신 장군의 명량해전 전략과 조선 수군 운영입니다. {pad} 결국 이순신은 전세를 뒤집었습니다."
        priv_doc = f"상담 접수: 이순신 고객님(010-2345-6789) 환불 및 계좌 문의 건입니다. {pad} 확인 결과 이순신은 추가 서류가 필요합니다."
        self.assertGreater(len(pub_doc), 360)
        self.assertGreater(len(priv_doc), 360)

        pub_res = self.client.post("/api/inspect", json={"text": pub_doc, "context_mode": "assistant"})
        self.assertEqual(pub_res.status_code, 200)
        self.assertEqual(pub_res.json()["spans"], [])

        priv_res = self.client.post("/api/inspect", json={"text": priv_doc, "context_mode": "assistant"})
        self.assertEqual(priv_res.status_code, 200)
        name_spans = [s["text"] for s in priv_res.json()["spans"] if s["entity_type"] == "NAME"]
        self.assertEqual(name_spans, ["이순신", "이순신"])


if __name__ == "__main__":
    unittest.main()
