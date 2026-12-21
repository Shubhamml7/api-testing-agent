"""
analyst.py - For every failed test, decides if it is a REAL BUG in the API
or a FALSE ALARM caused by a wrong expectation in the generated test.
"""
import json
import os
import re

BATCH_SIZE = 12

SYSTEM_PROMPT = """You are a senior QA engineer reviewing failed API tests.
For each failed test you get the endpoint summary (this is the documented behaviour),
the status code the test expected, and the status code the API really returned.

Decide the verdict:
- "real_bug": the API behaves wrongly. Examples: it returns another user's data,
  lets one user change or delete another user's data, accepts clearly invalid input
  (such as a negative price), or answers success when it should refuse (for example
  a wrong password answered with 200).
- "false_alarm": the test expectation was wrong or not supported by the documented
  behaviour, and the API response is reasonable. Example: a plain text path parameter
  has no format rule, so an unknown value correctly gives 404, not 422.

Rules:
- Security and data-ownership problems are always "real_bug".
- Judge only from the endpoint summary and normal HTTP conventions. Never guess.
- severity: "high" (security or data loss), "medium" (wrong validation), "low" (minor).
- Reply with ONLY a JSON list. No explanation outside it and no markdown fences.

Each item must have exactly these keys:
  "id": the same id you were given
  "verdict": "real_bug" or "false_alarm"
  "severity": "high" or "medium" or "low"
  "explanation": one or two plain sentences
  "suggested_fix": one short sentence (empty string for a false alarm)
"""


def parse_actual_status(message: str):
    """Read the status code the API really returned from a pytest failure message."""
    match = re.search(r"but got (\d{3})", message or "")
    return int(match.group(1)) if match else None


def _clean_json(text: str) -> str:
    text = text.strip()
    text = re.sub(r"^```(?:json)?", "", text).strip()
    text = re.sub(r"```$", "", text).strip()
    return text


def _ask_llm(items: list) -> list:
    from dotenv import load_dotenv
    from langchain_groq import ChatGroq

    load_dotenv()
    model = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
    llm = ChatGroq(model=model, temperature=0, max_tokens=4000)
    messages = [
        ("system", SYSTEM_PROMPT),
        ("human", "Failed tests:\n" + json.dumps(items, indent=2)),
    ]
    for _ in range(2):
        reply = llm.invoke(messages)
        try:
            data = json.loads(_clean_json(reply.content))
            if isinstance(data, list):
                return data
        except json.JSONDecodeError:
            pass
        messages.append(("assistant", reply.content))
        messages.append(("human", "That was not valid JSON. Reply with ONLY the JSON list."))
    return []


def analyze_failures(failures: list, cases_by_id: dict, endpoints: list) -> dict:
    """Return {test_id: verdict_dict} for every failed test given."""
    summaries = {(e["method"], e["path"]): e for e in endpoints}
    verdicts = {}
    to_ask = []

    for f in failures:
        case = cases_by_id.get(f["id"], {})
        actual = parse_actual_status(f["message"])

        if (
            actual is not None
            and 200 <= actual < 300
            and case.get("auth") == "other_user"
            and case.get("resource") in ("own_item", "other_users_item")
            and case.get("expected_status") in (401, 403, 404)
        ):
            verdicts[f["id"]] = {
                "verdict": "real_bug",
                "severity": "high",
                "explanation": "A different user got a success response for someone else's data. The API does not check who owns the item.",
                "suggested_fix": "Check that the logged-in user owns the item and return 403 if not.",
                "actual_status": actual,
            }
        elif actual is not None and actual >= 500:
            verdicts[f["id"]] = {
                "verdict": "real_bug",
                "severity": "high",
                "explanation": f"The server crashed with status {actual}. A server error is never a correct answer to a client request.",
                "suggested_fix": "Validate the input and return a 4xx error instead of crashing.",
                "actual_status": actual,
            }
        elif actual is None:
            verdicts[f["id"]] = {
                "verdict": "test_error",
                "severity": "low",
                "explanation": "The generated test could not run properly: " + (f["message"] or "")[:200],
                "suggested_fix": "Check the generated test code.",
                "actual_status": None,
            }
        else:
            endpoint = summaries.get((case.get("method"), case.get("path")), {})
            to_ask.append({
                "id": f["id"],
                "method": case.get("method"),
                "path": case.get("path"),
                "endpoint_summary": endpoint.get("summary", ""),
                "documented_response_codes": endpoint.get("response_codes", []),
                "test_title": case.get("title"),
                "who_calls": case.get("auth"),
                "expected_status": case.get("expected_status"),
                "actual_status": actual,
            })

    for start in range(0, len(to_ask), BATCH_SIZE):
        chunk = to_ask[start:start + BATCH_SIZE]
        try:
            answers = {a.get("id"): a for a in _ask_llm(chunk) if isinstance(a, dict)}
            error = ""
        except Exception as e:  # rate limit, network problem, and so on
            answers, error = {}, str(e)[:200]

        for item in chunk:
            a = answers.get(item["id"])
            if a and a.get("verdict") in ("real_bug", "false_alarm"):
                verdicts[item["id"]] = {
                    "verdict": a["verdict"],
                    "severity": a.get("severity", "medium"),
                    "explanation": a.get("explanation", ""),
                    "suggested_fix": a.get("suggested_fix", ""),
                    "actual_status": item["actual_status"],
                }
            else:
                verdicts[item["id"]] = {
                    "verdict": "needs_review",
                    "severity": "medium",
                    "explanation": "The analyst gave no clear answer. " + error,
                    "suggested_fix": "",
                    "actual_status": item["actual_status"],
                }
    return verdicts