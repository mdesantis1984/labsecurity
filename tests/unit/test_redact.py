from labsec.redact import redact


def test_known_secret_values_are_replaced():
    out = redact("login with hunter2-abc now", secrets=["hunter2-abc"])
    assert "hunter2-abc" not in out
    assert "***" in out


def test_short_or_empty_secrets_do_not_mangle_text():
    assert redact("a b c", secrets=["", "a"]) == "a b c"


def test_token_shapes_are_redacted_without_knowing_them():
    text = (
        "Authorization: Token 0123456789abcdef0123456789abcdef01234567\n"
        "sonar squ_0123456789abcdef0123456789abcdef01234567 and sqa_deadbeefdeadbeefdeadbeef\n"
        "ghp_" + "A1b2C3d4E5" * 3 + "ABCDEF\n"
        "url http://x/?token=abc123def&password=letmein&ok=1\n"
        "SONAR_TOKEN=secretvalue DD_ADMIN_PASSWORD: s3cr3t\n"
    )
    out = redact(text)
    for leaked in ("0123456789abcdef0123456789abcdef01234567", "squ_", "sqa_", "ghp_", "abc123def", "letmein", "secretvalue", "s3cr3t"):
        assert leaked not in out, leaked
    assert "ok=1" in out


def test_plain_text_is_untouched():
    assert redact("analysis finished: 3 findings") == "analysis finished: 3 findings"


# Token-shaped values are assembled at run time, so no secret-shaped literal ever lands in the repository (secret scanners read it too).
SLACK = "xox" + "b-123456789012-abcdefABCDEF"
STRIPE = "sk_" + "live_abcdefghijklmnopqrstuvwx"
OPENAI = "sk-" + "proj-abcdefghijklmnopqrstuvwx"


def test_more_token_shapes_are_masked():
    cases = {
        "curl -H 'Bearer abcDEF123456789xyz' now": "abcDEF123456789xyz",
        f"slack {SLACK} and xoxp-1-2-3-abc": SLACK[:17],
        f"key {OPENAI} used": OPENAI[8:],
        f"stripe {STRIPE} used": STRIPE[8:],
        "clone https://user:hunter2pass@example.com/repo.git": "hunter2pass",
        "Authorization: Bearer abc.def-ghi_jkl": "abc.def-ghi_jkl",
    }
    for text, secret in cases.items():
        out = redact(text)
        assert secret not in out and "***" in out, (text, out)
    assert "xoxp-1-2-3-abc" not in redact(f"slack {SLACK} and xoxp-1-2-3-abc")
    assert redact("clone https://user:hunter2pass@example.com/repo.git") == "clone https://user:***@example.com/repo.git"
    assert redact("ssh://git:p%40ss@host:2222/x") == "ssh://git:***@host:2222/x"


def test_ordinary_words_are_not_masked():
    for text in ("sk-learn is a library", "run task-runner now", "https://docs.python.org/3/", "the sk-short-key stays", "ask-me-anything-about-it",
                 "https://user@example.com/x", "Bearer of bad news", "Bearer authentication scheme", "see https://example.com:8443/a:b@c", "xox-notatoken and xoxz-123456", "disk-usage-report-for-the-host"):
        assert redact(text) == text, text
