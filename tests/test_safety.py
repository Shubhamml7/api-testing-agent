import pytest

from scanner.http import Reply
from scanner.redact import redact
from scanner.safety import (VERIFY_PATH, TargetNotAllowed, check_target, new_code,
                            scans_left, verify_ownership)


@pytest.mark.parametrize("url", [
    "https://127.0.0.1:8000", "https://10.0.0.5", "https://192.168.1.10",
    "https://169.254.169.254/latest/meta-data", "https://[::1]/", "https://100.64.0.1",
    "https://0.0.0.0", "https://[::ffff:127.0.0.1]/",
])
def test_hosted_mode_blocks_private_and_internal_addresses(url):
    with pytest.raises(TargetNotAllowed):
        check_target(url, allow_private=False)


def test_hosted_mode_needs_https():
    with pytest.raises(TargetNotAllowed):
        check_target("http://8.8.8.8", allow_private=False)


def test_hosted_mode_allows_public_https():
    check_target("https://8.8.8.8", allow_private=False)


def test_local_mode_allows_localhost():
    check_target("http://127.0.0.1:8000", allow_private=True)


@pytest.mark.parametrize("url", ["ftp://example.com", "example.com", "http://user:pw@example.com", "http://"])
def test_bad_addresses_are_always_refused(url):
    with pytest.raises(TargetNotAllowed):
        check_target(url, allow_private=True)


class FakeSender:
    def __init__(self, reply):
        self.reply, self.asked = reply, []

    def send(self, method, path, **kwargs):
        self.asked.append((method, path))
        return self.reply


def test_ownership_check_needs_the_exact_code():
    code = new_code()
    assert code.startswith("apitest-") and code != new_code()
    assert verify_ownership(FakeSender(Reply(200, code)), code) is True
    assert verify_ownership(FakeSender(Reply(200, "something else")), code) is False
    assert verify_ownership(FakeSender(Reply(404, code)), code) is False
    sender = FakeSender(Reply(200, code))
    verify_ownership(sender, code)
    assert sender.asked == [("GET", VERIFY_PATH)]


def test_scan_limit_window():
    left, recent = scans_left([0, 100, 5000], now=5100, limit=3, window=3600)
    assert recent == [5000] and left == 2
    left, _ = scans_left([4000, 4100, 4200], now=4300, limit=3, window=3600)
    assert left == 0


def test_redact_hides_secrets():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.abcdefghijklmnop"
    assert "eyJ" not in redact(f"token is {jwt}")
    assert "abc123xyz" not in redact('{"access_token": "abc123xyz"}')
    assert "hunter2" not in redact('{"password": "hunter2"}')
    assert "Bearer [hidden]" in redact("Authorization: Bearer abcdefghijklmnop")
    assert "me@example.com" not in redact("user me@example.com signed up")
    assert redact(None) == ""
    assert redact('{"name": "sample", "price": 5}') == '{"name": "sample", "price": 5}'