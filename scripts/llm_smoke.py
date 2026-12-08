"""Real-API smoke test. Prints no secrets.

Usage (repo root):  python scripts/llm_smoke.py [L1|L2|L3]
If you get ModuleNotFoundError: PYTHONPATH=src python scripts/llm_smoke.py
"""
import sys
import time

from verdict.common.llm_client import LLMClient, LLMError

layer = sys.argv[1] if len(sys.argv) > 1 else "L1"
try:
    client = LLMClient(layer=layer)
except LLMError as e:
    print("CONFIG ERROR:", e)
    sys.exit(1)

print(client)
started = time.time()
try:
    out = client.chat_json(
        'You answer with json only, like {"ok": true, "echo": "..."}.',
        'Set ok to true and echo the word "verdict".',
    )
except LLMError as e:
    print("FAIL", type(e).__name__, "-", e)
    sys.exit(2)
print("OK", out)
print(f"latency={time.time() - started:.2f}s usage={client.last_usage}")
