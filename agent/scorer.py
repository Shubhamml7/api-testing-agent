"""
scorer.py - Measures how many of the planted bugs in target_api the agent found.
Only meaningful for the demo API in target_api/app.py.
"""
from agent.analyst import parse_actual_status

PLANTED_BUGS = [
    {"id": "B1", "name": "Login accepts a wrong password and answers 200",
     "method": "POST", "path": "/login", "actual": 200, "expected_in": {400, 401, 403}},
    {"id": "B2", "name": "Creating an item without a name crashes with 500",
     "method": "POST", "path": "/items", "actual": 500, "expected_in": None},
    {"id": "B3", "name": "A negative price is accepted",
     "method": "POST", "path": "/items", "actual": 201, "expected_in": {400, 422}},
    {"id": "B4", "name": "Any user can read another user's item",
     "method": "GET", "path": "/items/{item_id}", "actual": 200, "expected_in": {403, 404}},
    {"id": "B5", "name": "Any user can delete another user's item",
     "method": "DELETE", "path": "/items/{item_id}", "actual": 200, "expected_in": {403, 404}},
]


def _matches(bug: dict, result: dict, cases_by_id: dict) -> bool:
    case = cases_by_id.get(result["id"], {})
    if case.get("method") != bug["method"] or case.get("path") != bug["path"]:
        return False
    if parse_actual_status(result["message"]) != bug["actual"]:
        return False
    if bug["expected_in"] and case.get("expected_status") not in bug["expected_in"]:
        return False
    return True


def score_run(results: list, cases_by_id: dict, verdicts: dict) -> dict:
    """Compare the agent's real-bug findings with the planted bugs."""
    real = [
        r for r in results
        if r["status"] != "passed" and verdicts.get(r["id"], {}).get("verdict") == "real_bug"
    ]

    found, matched = {}, set()
    for bug in PLANTED_BUGS:
        hits = [r["id"] for r in real if _matches(bug, r, cases_by_id)]
        if hits:
            found[bug["id"]] = hits[0]
            matched.update(hits)

    missed = [b for b in PLANTED_BUGS if b["id"] not in found]
    false_positives = [r["id"] for r in real if r["id"] not in matched]

    return {
        "total_bugs": len(PLANTED_BUGS),
        "found": found,
        "missed": missed,
        "recall": len(found) / len(PLANTED_BUGS),
        "flagged_as_bug": len(real),
        "false_positives": false_positives,
        "precision": (len(matched) / len(real)) if real else None,
    }