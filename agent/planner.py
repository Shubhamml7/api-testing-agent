"""
planner.py - Decides which test cases to write for each endpoint.

Two sources of test cases are combined:
1. The LLM plans tests from the endpoint summaries.
2. Fixed safety checks are added in code, because an LLM can skip them on some runs.
"""
import json
import os
import re

from dotenv import load_dotenv
from langchain_groq import ChatGroq

load_dotenv()

# If Groq says this model no longer exists, set GROQ_MODEL in .env
MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")

SYSTEM_PROMPT = """You are a senior QA engineer. You receive a list of API endpoints
(from an OpenAPI spec) and must design test cases.

Rules:
- Base each expected_status ONLY on the endpoint summary and normal HTTP conventions.
  Never guess hidden behaviour.
- For each endpoint write 4 to 8 test cases covering: a valid request, a missing
  required field, a wrong data type, an invalid value (for example a negative price),
  a missing login token, and access to another user's data.
  Skip cases that do not make sense for that endpoint.
- IMPORTANT: the schema can be wrong or incomplete, but the endpoint summary is the
  documented behaviour. If the summary says a field is required, add one test that
  OMITS that field and another that sends it as null, even when the schema marks the
  field as optional. For endpoints with a request body, also add one test that omits
  each other field of the body.
- Reply with ONLY a JSON list. No explanation and no markdown fences.

Each test case must have exactly these keys:
  "id": short unique string like "login_wrong_password"
  "method": "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
  "path": the path exactly as given, for example "/items/{item_id}"
  "title": one short sentence
  "auth": "none" | "valid" | "other_user"
      none = no token sent
      valid = token of the user who owns the data
      other_user = token of a different user
  "resource": for paths with a path parameter use "own_item", "other_users_item"
      or "nonexistent". Use null if the path has no parameter.
  "body": a JSON object to send, or null
  "expected_status": integer HTTP status code
  "reason": why that status is expected, quoting the endpoint summary if possible
"""


def _clean_json(text: str) -> str:
    """Remove markdown fences if the model added them."""
    text = text.strip()
    text = re.sub(r"^```(?:json)?", "", text).strip()
    text = re.sub(r"```$", "", text).strip()
    return text


def _slim(endpoints: list) -> list:
    """Send only what the LLM needs, to save tokens."""
    slim = []
    for ep in endpoints:
        slim.append({
            "method": ep["method"],
            "path": ep["path"],
            "summary": ep["summary"],
            "needs_auth": ep["needs_auth"],
            "body_schema": ep["body_schema"],
            "response_codes": ep["response_codes"],
        })
    return slim


def baseline_cases(endpoints: list, plan: list) -> list:
    """
    Fixed checks added in code: for every GET or DELETE endpoint that needs login and
    has a path parameter, a different user must not be able to reach someone else's item.
    A case is added only if the LLM did not already plan the same check.
    """
    already = {
        (c.get("method"), c.get("path"))
        for c in plan
        if c.get("auth") == "other_user"
        and c.get("resource") in ("own_item", "other_users_item")
    }
    extra = []
    for ep in endpoints:
        if ep["method"] not in ("GET", "DELETE"):
            continue
        if "{" not in ep["path"] or not ep["needs_auth"]:
            continue
        if (ep["method"], ep["path"]) in already:
            continue
        extra.append({
            "id": f"auto_other_user_{ep['method'].lower()}",
            "method": ep["method"],
            "path": ep["path"],
            "title": f"{ep['method']} another user's item must be refused",
            "auth": "other_user",
            "resource": "own_item",
            "body": None,
            "expected_status": 403,
            "reason": "A user must not access or change data owned by another user.",
        })
    return extra


def plan_tests(endpoints: list) -> list:
    """Return a list of planned test cases."""
    llm = ChatGroq(model=MODEL, temperature=0, max_tokens=5000)
    messages = [
        ("system", SYSTEM_PROMPT),
        ("human", "Endpoints:\n" + json.dumps(_slim(endpoints), indent=2)),
    ]

    last_error = None
    for _ in range(2):  # try twice if the JSON is broken
        reply = llm.invoke(messages)
        try:
            plan = json.loads(_clean_json(reply.content))
            if isinstance(plan, list):
                return plan + baseline_cases(endpoints, plan)
            last_error = "Reply was not a list"
        except json.JSONDecodeError as e:
            last_error = str(e)
        messages.append(("assistant", reply.content))
        messages.append(("human", "That was not valid JSON. Reply with ONLY the JSON list."))

    raise ValueError(f"Planner could not produce valid JSON: {last_error}")