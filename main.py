import json
from pathlib import Path

from agent.graph import stream_pipeline
from agent.reporter import save_report, summarize
from agent.scorer import score_run

BASE_URL = "http://127.0.0.1:8000"
REPORTS = Path(__file__).parent / "reports"

LABELS = {
    "step_read": "Read the API",
    "step_plan": "Planned tests with the LLM",
    "step_write": "Wrote the pytest file",
    "step_run": "Ran the tests",
    "step_analyze": "Analyst sorted real bugs from false alarms",
    "step_revise": "Removed false alarms, re-running to confirm",
}

if __name__ == "__main__":
    state = {}
    for step, state in stream_pipeline(BASE_URL):
        print(f"- {LABELS.get(step, step)}")

    summary = summarize(state)
    score = score_run(state["results"], summary["cases"], state["verdicts"])

    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "plan.json").write_text(json.dumps(state["plan"], indent=2), encoding="utf-8")
    (REPORTS / "results.json").write_text(json.dumps(state["results"], indent=2), encoding="utf-8")
    path = save_report(state, score, REPORTS)

    print(f"\nTests planned: {summary['total_planned']}   False alarms removed: {len(summary['discarded'])}")
    print(f"Final run: {summary['total_run']} tests, {summary['passed']} passed")
    print(f"Real bugs found: {len(summary['real_bugs'])}\n")
    for item in summary["real_bugs"]:
        c, v = item["case"], item["verdict"]
        print(f"BUG [{v.get('severity')}] {c.get('method')} {c.get('path')} - {c.get('title')}")
        print(f"     {v.get('explanation')}")

    print(f"\nPlanted bugs found: {len(score['found'])} of {score['total_bugs']}")
    for b in score["missed"]:
        print(f"  Missed: {b['id']} - {b['name']}")
    print(f"Wrongly reported as bugs: {len(score['false_positives'])}")
    print(f"\nFull report: {path}")