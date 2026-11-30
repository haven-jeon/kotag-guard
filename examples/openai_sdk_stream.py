"""Drop-in OpenAI Python SDK streaming example through KoTag Guard."""

from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8090/v1",
    api_key="sk-your-openai-key",  # or omit if server --upstream-key is set
    default_headers={
        "X-PII-Session-Id": "cs-room-101",
        "X-PII-Mode": "pseudonymize",
    },
)

stream = client.chat.completions.create(
    model="gpt-4o-mini",
    stream=True,
    messages=[
        {
            "role": "user",
            "content": "김민준 고객(010-2345-6789) 환불 계좌 신한은행 110-234-567890 안내 답장 초안 작성해줘.",
        }
    ],
)

for chunk in stream:
    delta = chunk.choices[0].delta.content
    if delta:
        print(delta, end="", flush=True)
print()
