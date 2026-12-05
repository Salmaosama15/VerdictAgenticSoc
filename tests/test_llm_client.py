from verdict.common.llm_client import LLMClient


def test_parse_plain_json():
    assert LLMClient._parse('{"ok": true}') == {"ok": True}


def test_parse_code_fence_and_think():
    text = '<think>hmm</think>\n```json\n{"ok": true}\n```'
    assert LLMClient._parse(text) == {"ok": True}
