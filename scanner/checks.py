"""checks.py - The rule-based checks. They need no LLM and always give the same answer."""
import json
from dataclasses import dataclass, field

from scanner.http import BudgetReached  # noqa: F401  (re-exported for the pipeline)
from scanner.redact import redact
from scanner.spec import sample_value

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

FIX_HINTS = {
    "auth_required": "Add an authentication dependency to this route (for example Depends(get_current_user)) and return 401 when the token is missing.",
    "invalid_token": "Verify the token signature and expiry on every request and return 401 for an invalid token.",
    "access_control": "Check that the logged-in user owns the item before returning or changing it, and return 403 or 404 otherwise.",
    "server_error": "Validate the input and return a 4xx error instead of letting the code crash. Wrap risky code in error handling.",
    "validation": "Mark the field as required in the request model and reject requests that leave it out with status 422.",
    "bad_number": "Add limits to the field (for example Field(ge=0)) so negative values are rejected.",
    "info_leak": "Turn off debug mode and return a generic error message. Log the details on the server only.",
    "slow": "Look for slow database queries or slow outside calls on this route, and add caching or timeouts.",
}

WHO_TEXT = {"none": "no token", "bad": "an invalid token", "a": "user A", "b": "user B"}
WRONG_TYPE = {"string": 12345, "integer": "abc", "number": "abc", "boolean": "maybe",
              "array": "not-a-list", "object": "not-an-object"}
NUMBER_HINTS = ("price", "amount", "quantity", "qty", "age", "count", "limit", "size", "total", "cost", "weight")


@dataclass
class Finding:
    check: str
    severity: str
    endpoint: str
    title: str
    detail: str
    evidence: dict
    fix: str = ""
    ai_why: str = ""
    ai_fix: str = ""


@dataclass
class Outcome:
    status: str  # pass, fail, skip, review
    finding: Finding = None
    note: str = ""


@dataclass
class Context:
    sender: object
    tokens: dict = field(default_factory=dict)
    safe_mode: bool = True
    header_name: str = "Authorization"
    prefix: str = "Bearer "
    manual_ids: dict = field(default_factory=dict)
    discovered: dict = field(default_factory=dict)

    def headers(self, who: str) -> dict:
        if who == "none":
            return {}
        token = "invalid.token.value" if who == "bad" else self.tokens.get(who)
        return {self.header_name: self.prefix + token} if token else {}

    def ids_for(self, ep: dict) -> dict:
        path_params = [p for p in ep["params"] if p["in"] == "path"]
        found = {}
        for p in path_params:
            if p["name"] in self.manual_ids:
                found[p["name"]] = self.manual_ids[p["name"]]
            elif len(path_params) == 1 and ep["path"].endswith("{" + p["name"] + "}"):
                prefix = ep["path"].rsplit("/{", 1)[0]
                ids = self.discovered.get(prefix)
                if ids:
                    found[p["name"]] = ids[0]
        return found


# ---------- helpers ----------

def _label(ep):
    return f"{ep['method']} {ep['path']}"


def _is_safe(ctx, ep):
    return (not ctx.safe_mode) or ep["method"] == "GET"


def _who(ctx, ep):
    """Which user to send as: nobody for public routes, user A for protected ones."""
    if not ep["needs_auth"]:
        return "none"
    return "a" if ctx.tokens.get("a") else None


def base_request(ep, ids=None, path_override=None):
    ids = dict(ids or {})
    ids.update(path_override or {})
    path = ep["path"]
    for p in ep["params"]:
        if p["in"] == "path":
            value = ids.get(p["name"], "1" if p["type"] == "integer" else "test")
            path = path.replace("{" + p["name"] + "}", str(value))
    kwargs = {"path": path}
    query = {p["name"]: sample_value(p["type"]) for p in ep["params"]
             if p["in"] == "query" and p["required"]}
    if query:
        kwargs["params"] = query
    body = ep["body"]
    if body:
        plain = {n: sample_value(f["type"]) for n, f in body["fields"].items() if f["type"] != "file"}
        if body["style"] == "json":
            kwargs["json"] = plain
        else:
            kwargs["data"] = plain
            files = {n: ("test.txt", b"hello", "text/plain")
                     for n, f in body["fields"].items() if f["type"] == "file"}
            if files:
                kwargs["files"] = files
    return kwargs


def with_field(base, name, value, remove=False):
    kwargs = dict(base)
    body = dict(kwargs.get("json") or {})
    if remove:
        body.pop(name, None)
    else:
        body[name] = value
    kwargs["json"] = body
    return kwargs


def fire(ctx, ep, who, kwargs):
    return ctx.sender.send(ep["method"], headers=ctx.headers(who), **kwargs)


def _evidence(kwargs, ep, who, reply, extra=""):
    body = kwargs.get("json") if kwargs.get("json") is not None else kwargs.get("data")
    sent = redact(json.dumps(body, default=str))[:300] if body is not None else ""
    return {
        "request": f"{ep['method']} {kwargs['path']}",
        "sent_as": WHO_TEXT.get(who, who),
        "body": sent,
        "note": extra,
        "status": reply.status,
        "response": redact(reply.text or reply.error)[:300],
    }


def _finding(check, severity, ep, title, detail, kwargs, who, reply, extra=""):
    return Finding(check, severity, _label(ep), title, detail,
                   _evidence(kwargs, ep, who, reply, extra), FIX_HINTS[check])


def _fail(*args, **kwargs):
    return Outcome("fail", _finding(*args, **kwargs))


# ---------- the checks ----------

def check_auth_required(ctx, ep):
    if not ep["needs_auth"]:
        return [Outcome("skip", note="public route")]
    if not _is_safe(ctx, ep):
        return [Outcome("skip", note="safe mode tests GET routes only")]
    kwargs = base_request(ep, ctx.ids_for(ep))
    reply = fire(ctx, ep, "none", kwargs)
    if reply.status in (401, 403):
        return [Outcome("pass")]
    if 200 <= reply.status < 300:
        return [_fail("auth_required", "high", ep, "Protected route works without logging in",
                      "A request with no token was accepted.", kwargs, "none", reply)]
    return [Outcome("review", note=f"no-token request gave status {reply.status}")]


def check_invalid_token(ctx, ep):
    if not ep["needs_auth"]:
        return []
    if not _is_safe(ctx, ep):
        return [Outcome("skip", note="safe mode tests GET routes only")]
    kwargs = base_request(ep, ctx.ids_for(ep))
    reply = fire(ctx, ep, "bad", kwargs)
    if reply.status in (401, 403):
        return [Outcome("pass")]
    if 200 <= reply.status < 300:
        return [_fail("invalid_token", "high", ep, "A fake token is accepted",
                      "A request with an invalid token was accepted.", kwargs, "bad", reply)]
    return [Outcome("review", note=f"fake-token request gave status {reply.status}")]


def check_access_control(ctx, ep):
    path_params = [p for p in ep["params"] if p["in"] == "path"]
    if not path_params or not ep["needs_auth"]:
        return []
    if ep["method"] not in ("GET", "PUT", "PATCH", "DELETE"):
        return []
    if not _is_safe(ctx, ep):
        return [Outcome("skip", note="safe mode tests GET routes only")]
    if not (ctx.tokens.get("a") and ctx.tokens.get("b")):
        return [Outcome("skip", note="needs two test users to check access control")]
    ids = ctx.ids_for(ep)
    if len(ids) < len(path_params):
        return [Outcome("skip", note="no item id found that belongs to user A")]
    kwargs = base_request(ep, ids)
    if ep["method"] == "GET":
        owner = fire(ctx, ep, "a", kwargs)
        if not 200 <= owner.status < 300:
            return [Outcome("skip", note="user A could not read the item")]
    reply = fire(ctx, ep, "b", kwargs)
    if 200 <= reply.status < 300:
        return [_fail("access_control", "high", ep,
                      "Another user can reach this user's data",
                      "User B got a success answer for an item that belongs to user A.",
                      kwargs, "b", reply)]
    if reply.status in (401, 403, 404):
        return [Outcome("pass")]
    return [Outcome("review", note=f"user B request gave status {reply.status}")]


def check_required_fields(ctx, ep):
    body = ep["body"]
    if not body or body["style"] != "json":
        return []
    required = [n for n, f in body["fields"].items() if f["required"] and f["type"] != "file"]
    if not required:
        return []
    if not _is_safe(ctx, ep):
        return [Outcome("skip", note="safe mode tests GET routes only")]
    who = _who(ctx, ep)
    if who is None:
        return [Outcome("skip", note="needs a login to test this route")]
    base = base_request(ep, ctx.ids_for(ep))
    outcomes = []
    for name in required:
        kwargs = with_field(base, name, None, remove=True)
        reply = fire(ctx, ep, who, kwargs)
        if reply.status >= 500:
            outcomes.append(_fail("server_error", "high", ep,
                                  f"Server crashes when '{name}' is left out",
                                  f"Status {reply.status} instead of a clean 4xx error.",
                                  kwargs, who, reply))
        elif 200 <= reply.status < 300:
            outcomes.append(_fail("validation", "medium", ep,
                                  f"Accepts a request without the required field '{name}'",
                                  "The route should reject it with a 4xx error.",
                                  kwargs, who, reply))
        else:
            outcomes.append(Outcome("pass"))
    return outcomes


def check_numbers(ctx, ep):
    body = ep["body"]
    if not body or body["style"] != "json":
        return []
    names = [n for n, f in body["fields"].items()
             if f["type"] in ("integer", "number") and any(h in n.lower() for h in NUMBER_HINTS)]
    if not names:
        return []
    if not _is_safe(ctx, ep):
        return [Outcome("skip", note="safe mode tests GET routes only")]
    who = _who(ctx, ep)
    if who is None:
        return [Outcome("skip", note="needs a login to test this route")]
    base = base_request(ep, ctx.ids_for(ep))
    outcomes = []
    for name in names:
        kwargs = with_field(base, name, -1)
        reply = fire(ctx, ep, who, kwargs)
        if 200 <= reply.status < 300:
            outcomes.append(_fail("bad_number", "medium", ep,
                                  f"Accepts a negative value for '{name}'",
                                  "A negative number was accepted. Confirm that this is intended.",
                                  kwargs, who, reply))
        else:
            outcomes.append(Outcome("pass"))
    return outcomes


def _fuzz_variants(ep, ids):
    base = base_request(ep, ids)
    variants = []
    body = ep["body"]
    if body and body["style"] == "json":
        variants.append(("an empty JSON body", dict(base, json={})))
        for name, f in body["fields"].items():
            if f["type"] == "file":
                continue
            variants.append((f"'{name}' is null", with_field(base, name, None)))
            variants.append((f"'{name}' has the wrong type", with_field(base, name, WRONG_TYPE.get(f["type"], 12345))))
            if f["type"] == "string":
                variants.append((f"'{name}' is very long text", with_field(base, name, "A" * 10000)))
            if f["type"] in ("integer", "number"):
                variants.append((f"'{name}' is a huge number", with_field(base, name, 10 ** 30)))
    for p in ep["params"]:
        if p["in"] != "path":
            continue
        for text, value in (("a negative id", "-1"), ("a very long id", "9" * 40),
                            ("SQL-like text", "' OR '1'='1")):
            variants.append((f"path '{p['name']}' is {text}", base_request(ep, ids, {p["name"]: value})))
    return variants[:14]


def check_crashes(ctx, ep):
    if not _is_safe(ctx, ep):
        return [Outcome("skip", note="safe mode tests GET routes only")]
    who = _who(ctx, ep)
    if who is None:
        return [Outcome("skip", note="needs a login to test this route")]
    variants = _fuzz_variants(ep, ctx.ids_for(ep))
    if not variants:
        return [Outcome("skip", note="nothing to vary on this route")]
    outcomes = []
    for text, kwargs in variants:
        reply = fire(ctx, ep, who, kwargs)
        if reply.status >= 500:
            outcomes.append(_fail("server_error", "high", ep, f"Server crashes when {text}",
                                  f"Status {reply.status} instead of a clean 4xx error.",
                                  kwargs, who, reply))
        elif reply.status == 0 and "timed out" in reply.error.lower():
            outcomes.append(_fail("server_error", "medium", ep, f"Request hangs when {text}",
                                  "The server did not answer in time.", kwargs, who, reply))
        else:
            outcomes.append(Outcome("pass"))
    return outcomes


CHECKS = [
    ("Login required", check_auth_required),
    ("Fake token rejected", check_invalid_token),
    ("Access control", check_access_control),
    ("Required fields", check_required_fields),
    ("Number limits", check_numbers),
    ("Crash resistance", check_crashes),
]


def run_endpoint(ctx, ep):
    results = []
    for name, check in CHECKS:
        for outcome in check(ctx, ep):
            results.append((name, outcome))
    return results


def discover_ids(ctx, endpoints, limit=15):
    """Read list routes as user A to find real item ids for the access control check."""
    done = 0
    for ep in endpoints:
        if ep["method"] != "GET" or any(p["in"] == "path" for p in ep["params"]):
            continue
        if done >= limit:
            break
        who = _who(ctx, ep)
        if who is None:
            continue
        reply = fire(ctx, ep, who, base_request(ep))
        done += 1
        data = reply.json()
        items = None
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            for value in data.values():
                if isinstance(value, list) and value and isinstance(value[0], dict):
                    items = value
                    break
        if items:
            ids = [str(i["id"]) for i in items[:3] if isinstance(i, dict) and "id" in i]
            if ids:
                ctx.discovered[ep["path"]] = ids