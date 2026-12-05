from verdict.common.scrub import scrub


def test_password_redacted():
    assert "abc123" not in scrub("net use /user:x password=abc123")


def test_api_key_redacted():
    assert "sk-1234567890abcdefghij" not in scrub("key sk-1234567890abcdefghij")


def test_email_redacted():
    assert "bob@corp.com" not in scrub("user bob@corp.com logged in")
