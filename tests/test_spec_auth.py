import pytest

from scanner.auth import get_tokens
from scanner.http import BudgetReached, Recorder, Reply
from scanner.pipeline import run_scan
from scanner.spec import parse_endpoints

SPEC = {
    "paths": {
        "/token": {"post": {"requestBody": {"content": {"application/x-www-form-urlencoded": {
            "schema": {"$ref": "#/components/schemas/Login"}}}}}},
        "/files": {"post": {"security": [{"Bearer": []}], "requestBody": {"content": {"multipart/form-data": {
            "schema": {"type": "object", "properties": {"file": {"type": "string", "format": "binary"}}}}}}}},
        "/old": {"get": {"parameters": [{"name": "authorization", "in": "header", "schema": {"type": "string"}}]}},
        "/open": {"get": {"security": []}},
    },
    "security": [{"Bearer": []}],
    "components": {"schemas": {"Login": {"type": "object", "required": ["username"], "properties": {
        "username": {"type": "string"}, "age": {"anyOf": [{"type": "integer"}, {"type": "null"}]}}}}},
}


def test_spec_parsing():
    eps = {(e["method"], e["path"]): e for e in parse_endpoints(SPEC)}
    login = eps[("POST", "/token")]
    assert login["body"]["style"] == "form"
    assert login["body"]["fields"]["username"] == {"type": "string", "required": True}
    assert login["body"]["fields"]["age"]["type"] == "integer"
    assert eps[("POST", "/files")]["body"]["fields"]["file"]["type"] == "file"
    assert eps[("GET", "/old")]["needs_auth"] is True       # header parameter named authorization
    assert eps[("GET", "/open")]["needs_auth"] is False     # empty security list means public
    assert login["needs_auth"] is True                      # global security applies


class LoginSender:
    def __init__(self, reply):
        self.reply, self.sent = reply, []

    def send(self, method, path, **kwargs):
        self.sent.append((method, path, kwargs))
        return self.reply


LOGIN = {"mode": "login", "path": "/login", "style": "form", "user_field": "username",
         "pass_field": "password", "token_field": "", "user_a": "alice", "pass_a": "pw"}


def test_login_finds_common_token_names_and_sends_a_form():
    sender = LoginSender(Reply(200, '{"token": "abc"}'))
    assert get_tokens(sender, LOGIN) == {"a": "abc"}
    assert sender.sent[0][2]["data"] == {"username": "alice", "password": "pw"}


def test_login_failure_and_missing_token_are_clear_errors():
    with pytest.raises(ValueError, match="status 401"):
        get_tokens(LoginSender(Reply(401, "{}")), LOGIN)
    with pytest.raises(ValueError, match="no token"):
        get_tokens(LoginSender(Reply(200, '{"hello": 1}')), LOGIN)
    with pytest.raises(ValueError, match="Could not reach"):
        get_tokens(LoginSender(Reply(0, "", error="refused")), LOGIN)


def test_pasted_tokens_and_no_login():
    assert get_tokens(None, {"mode": "tokens", "token_a": " x ", "token_b": ""}) == {"a": "x"}
    assert get_tokens(None, {"mode": "none"}) == {}


def test_request_budget_stops_the_scan():
    recorder = Recorder(LoginSender(Reply(200, "{}")), delay=0, max_requests=2)
    recorder.send("GET", "/a")
    recorder.send("GET", "/b")
    with pytest.raises(BudgetReached):
        recorder.send("GET", "/c")


def test_scan_without_endpoints_is_a_clear_error():
    with pytest.raises(ValueError, match="no endpoints"):
        run_scan({"_spec": {"paths": {}}, "_sender": LoginSender(Reply(200, "{}")), "base_url": "http://x"})