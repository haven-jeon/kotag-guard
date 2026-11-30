#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${1:-http://127.0.0.1:8090}"

echo "=== 1. /analyze (Presidio-compatible Korean NER + Regex) ==="
curl -sS -X POST "${BASE_URL}/analyze" \
  -H "Content-Type: application/json" \
  -d '{
    "text": "김민준 고객(010-2345-6789) 환불 계좌 신한은행 110-234-567890, 이메일 minjun@example.co.kr",
    "language": "ko"
  }' | python3 -m json.tool

echo
echo "=== 2. /anonymize (one-shot analyze + replace/mask) ==="
curl -sS -X POST "${BASE_URL}/anonymize" \
  -H "Content-Type: application/json" \
  -d '{
    "text": "김민준 고객(010-2345-6789) 환불 계좌 신한은행 110-234-567890",
    "anonymizers": {
      "DEFAULT": {"type": "replace"},
      "PHONE_NUMBER": {"type": "mask", "masking_char": "*", "chars_to_mask": 4, "from_end": true}
    }
  }' | python3 -m json.tool
