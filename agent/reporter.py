"""
reporter.py - Builds the summary and the Markdown bug report.
"""
from pathlib import Path

AUTH_TEXT = {
    "none": "no login token",
    "valid": "the token of the user who owns the data",
    "other_user": "the token of a different user",
}


def summarize(state: dict) -> dict:
    results = state.get("results", [])
    verdicts = state.get("verdicts", {})
    discarded = state.get("discarded", [])
    cases = {c["id"]: c for c in discarded}
    cases.update({c["id"]: c for c in state.get("plan", [])})

    real, review = [], []
    for r in results:
        if r["status"] == "passed":
            continue
        item = {
            "id": r["id"],
            "case": cases.get(r["id"], {}),
            "verdict": verdicts.get(r["id"], {}),
            "message": r["message"],
        }
        if item["verdict"].get("verdict") == "real_bug":
            real.append(item)
        else:
            review.append(item)

    return {
        "total_planned": len(results) + len(discarded),
        "total_run": len(results),
        "passed": sum(1 for r in results if r["status"] == "passed"),
        "real_bugs": real,
        "needs_review": review,
        "discarded": discarded,
        "cases": cases,
    }


def build_report(state: dict, score: dict = None) -> str:
    s = summarize(state)
    lines = ["# API Test Report", ""]
    lines += [
        f"- Tests planned by the LLM: {s['total_planned']}",
        f"- False alarms removed by the analyst: {len(s['discarded'])}",
        f"- Tests in the final run: {s['total_run']} (passed: {s['passed']})",
        f"- Real bugs found: {len(s['real_bugs'])}",
        f"- Needs human review: {len(s['needs_review'])}",
        "",
        "## Real bugs",
        "",
    ]
    if not s["real_bugs"]:
        lines += ["No real bugs found.", ""]
    for item in s["real_bugs"]:
        c, v = item["case"], item["verdict"]
        lines += [
            f"### {c.get('method', '')} {c.get('path', '')} - {c.get('title', item['id'])}",
            f"- Severity: {v.get('severity', '')}",
            f"- Expected status: {c.get('expected_status')}  |  Actual status: {v.get('actual_status')}",
            f"- Why this is a bug: {v.get('explanation', '')}",
            f"- Suggested fix: {v.get('suggested_fix', '')}",
            f"- How to reproduce: send `{c.get('method', '')} {c.get('path', '')}` using "
            f"{AUTH_TEXT.get(c.get('auth'), 'the given login')}, body: `{c.get('body')}`",
            "",
        ]

    if s["needs_review"]:
        lines += ["## Needs human review", ""]
        for item in s["needs_review"]:
            c, v = item["case"], item["verdict"]
            lines += [f"- {c.get('method', '')} {c.get('path', '')} - {c.get('title', item['id'])}: {v.get('explanation', '')}"]
        lines.append("")

    if s["discarded"]:
        lines += ["## False alarms (tests removed because the expectation was wrong)", ""]
        for c in s["discarded"]:
            lines += [f"- {c.get('method', '')} {c.get('path', '')} - {c.get('title', c['id'])}: "
                      f"{c.get('verdict', {}).get('explanation', '')}"]
        lines.append("")

    if score:
        lines += [
            "## Score against the planted bugs (demo API only)",
            "",
            f"- Bugs found: {len(score['found'])} of {score['total_bugs']}",
            f"- Wrongly reported as bugs: {len(score['false_positives'])}",
        ]
        for b in score["missed"]:
            lines.append(f"- Missed: {b['id']} - {b['name']}")
        lines.append("")
    return "\n".join(lines)


def save_report(state: dict, score: dict, reports_dir: Path) -> Path:
    reports_dir.mkdir(exist_ok=True)
    path = reports_dir / "report.md"
    path.write_text(build_report(state, score), encoding="utf-8")
    return path