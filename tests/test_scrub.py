import pytest

from verdict.common.scrub import scrub, scrub_obj

# Fake secrets are assembled at runtime so secret scanners do not flag this file.
FAKE_SK = "sk-" + "a1B2c3D4e5F6g7H8i9J0"
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7"
FAKE_JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3" + "." + "SflKxwRJSMeKKF2QT4fw"
FAKE_NTLM = "a" * 32 + ":" + "b" * 32


def test_password_redacted():
    assert "abc123" not in scrub("net use /user:x password=abc123")


def test_api_key_redacted():
    assert FAKE_SK not in scrub(f"key {FAKE_SK}")


def test_email_person_hidden_domain_kept():
    out = scrub("user bob@corp.com logged in")
    assert "bob" not in out and "@corp.com" in out


def test_email_pseudonyms_are_stable_and_distinct():
    a1, a2, b = scrub("alice@corp.local"), scrub("ALICE@corp.local"), scrub("bob@corp.local")
    assert a1 == a2 != b  # same person -> same token; different people stay different


@pytest.mark.parametrize(
    "text,secret",
    [
        ('password="hunter two words"', "hunter"),
        ("api_key: abc123XYZ", "abc123XYZ"),
        ("access_token=zzz999", "zzz999"),
        ("client-secret=s3cr3t!", "s3cr3t"),
        ("tool.exe -password hunter2", "hunter2"),
        ("tool.exe --pass=hunter2", "hunter2"),
        ("Authorization: Bearer abc.def.ghi", "abc.def.ghi"),
        ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        (f"aws {FAKE_AWS}", FAKE_AWS),
        (f"gh {FAKE_GH}", FAKE_GH),
        (f"jwt {FAKE_JWT}", FAKE_JWT),
        (f"pth {FAKE_NTLM}", FAKE_NTLM),
        ("PsExec.exe \\\\dc01 -u CORP\\admin -p Summer2026! cmd", "Summer2026"),
        ("schtasks /create /s dc01 /u admin /p Summer2026! /tn x", "Summer2026"),
        ("net user backdoor Summer2026! /add", "Summer2026"),
        ("sekurlsa::pth /user:admin /domain:corp /ntlm:" + "c" * 32, "c" * 32),
        ("Rubeus.exe ptt /ticket:doIFmjCCBZagAwIBBaEDAgEW", "doIFmjCC"),
        ("wmiexec.py -hashes :" + "d" * 32 + " corp/admin@10.0.0.5", "d" * 32),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIBOg\n-----END RSA PRIVATE KEY-----", "MIIBOg"),
    ],
)
def test_secrets_removed(text, secret):
    assert secret not in scrub(text)


@pytest.mark.parametrize(
    "text",
    [
        "mimikatz.exe token::elevate",  # attack tooling is evidence, not a secret
        "mimikatz sekurlsa::logonpasswords",
        "net user bob /domain",
        "net user administrator /active:yes",
        "nmap -p 80 10.0.0.0/24",
        "procdump.exe -ma lsass.exe",
        "powershell.exe -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=",
        "md5 " + "d41d8cd98f00b204e9800998ecf8427e",  # a lone file hash is an IoC
        "src_ip=10.0.0.5 host=WIN-01 user=alice",
    ],
)
def test_attack_evidence_survives(text):
    cleaned = scrub(text)
    assert cleaned == text


def test_user_at_ip_keeps_target():
    out = scrub("secretsdump.py corp/admin@10.0.0.5")
    assert out.startswith("secretsdump.py corp/user-") and out.endswith("@10.0.0.5")


def test_idempotent():
    once = scrub(f"password=hunter2 Bearer abc.def {FAKE_SK} bob@corp.com")
    assert scrub(once) == once


def test_scrub_obj_walks_json():
    out = scrub_obj({"a": ["password=hunter2", {"b": f"k {FAKE_SK}"}], "n": 5})
    assert "hunter2" not in str(out) and FAKE_SK not in str(out) and out["n"] == 5
