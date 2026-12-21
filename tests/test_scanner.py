"""Tests the scanner against a small in-memory fake API that has known bugs."""
import uuid

from scanner.http import Reply
from scanner.pipeline import run_scan

SPEC = {
    "info": {"title": "Fake Items API"},
    "paths": {
        "/login": {"post": {"summary": "Login", "requestBody": {"content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/Creds"}}}}}},
        "/items": {
            "get": {"summary": "List my items", "security": [{"Bearer": []}]},
            "post": {"summary": "Create item", "security": [{"Bearer": []}], "requestBody": {"content": {
                "application/json": {"schema": {"$ref": "#/components/schemas/ItemIn"}}}}},
        },
        "/items/{item_id}": {
            "get": {"summary": "Get item", "security": [{"Bearer": []}],
                    "parameters": [{"name": "item_id", "in": "path", "required": True, "schema": {"type": "string"}}]},
            "delete": {"summary": "Delete item", "security": [{"Bearer": []}],
                       "parameters": [{"name": "item_id", "in": "path", "required": True, "schema": {"type": "string"}}]},
        },
    },
    "components": {"schemas": {
        "Creds": {"type": "object", "required": ["username", "password"],
                  "properties": {"username": {"type": "string"}, "password": {"type": "string"}}},
        "ItemIn": {"type": "object", "required": ["price"],
                   "properties": {"name": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                                  "price": {"type": "number"}}},
    }},
}


class FakeApi:
    """Behaves like a small API with three planted bugs: crash on null name,
    negative price accepted, and no ownership check."""

    def __init__(self):
        self.users = {"alice": "pw1", "bob": "pw2"}
        self.tokens = {}
        self.items = {}

    def _user(self, headers):
        auth = (headers or {}).get("Authorization", "")
        return self.tokens.get(auth.replace("Bearer ", "")) if auth.startswith("Bearer ") else None

    def send(self, method, path, headers=None, json=None, data=None, files=None, params=None):
        if path == "/login":
            body = json or {}
            if body.get("username") in self.users and self.users[body["username"]] == body.get("password"):
                token = uuid.uuid4().hex
                self.tokens[token] = json["username"]
                return Reply(200, '{"access_token": "%s"}' % token)
            return Reply(401, "{}")
        user = self._user(headers)
        if user is None:
            return Reply(401, "{}")
        if path == "/items" and method == "GET":
            mine = [i for i in self.items.values() if i["owner"] == user]
            import json as j
            return Reply(200, j.dumps(mine))
        if path == "/items" and method == "POST":
            if json is None or "price" not in json:
                return Reply(422, "{}")
            if json.get("name") is None and "name" in json:
                return Reply(500, 'Traceback (most recent call last): AttributeError')  # BUG
            if not isinstance(json["price"], (int, float)):
                return Reply(422, "{}")
            item_id = uuid.uuid4().hex
            self.items[item_id] = {"id": item_id, "owner": user}
            return Reply(201, '{"id": "%s"}' % item_id)  # accepts negative price (BUG)
        if path.startswith("/items/"):
            item_id = path.split("/")[-1]
            if item_id not in self.items:
                return Reply(404, "{}")
            if method == "DELETE":
                del self.items[item_id]  # no ownership check (BUG)
                return Reply(200, "{}")
            return Reply(200, '{"id": "%s"}' % item_id)  # no ownership check (BUG)
        return Reply(404, "{}")


def make_config(api, safe_mode, seed=True):
    return {
        "seed_path": "/items" if seed else "", "seed_body": {"name": "sample", "price": 5},
        "_spec": SPEC, "_sender": api, "base_url": "http://fake", "spec_url": "",
        "safe_mode": safe_mode, "delay": 0, "max_requests": 500, "use_ai": False,
        "auth": {"mode": "login", "path": "/login", "style": "json",
                 "user_field": "username", "pass_field": "password", "token_field": "",
                 "user_a": "alice", "pass_a": "pw1", "user_b": "bob", "pass_b": "pw2"},
    }


def titles(result):
    return [f["title"] for f in result["findings"]]


def test_full_scan_finds_the_planted_bugs():
    api = FakeApi()
    result = run_scan(make_config(api, safe_mode=False))
    found = titles(result)
    assert any("Another user can reach" in t for t in found)
    assert any("Server crashes" in t and "'name' is null" in t for t in found)
    assert any("negative value for 'price'" in t for t in found)
    assert any("leaks internal" in t for t in found)
    assert result["risk"] == "high"


def test_safe_mode_does_not_change_data():
    api = FakeApi()
    result = run_scan(make_config(api, safe_mode=True))
    assert len(api.items) == 0               # nothing was created or deleted
    assert result["safe_mode"] is True
    assert not any("negative value" in t for t in titles(result))  # POST checks were skipped