"""
graph.py - The LangGraph workflow that connects all the agents.

Flow:
  read -> plan -> write -> run -> analyze
  If the analyst finds false alarms: revise -> write -> run -> analyze (once)
  Otherwise the workflow ends.
"""
from pathlib import Path

from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from agent.analyst import analyze_failures
from agent.planner import plan_tests
from agent.reader import read_api
from agent.runner import run_tests
from agent.writer import write_tests

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
TESTS = ROOT / "generated_tests"
MAX_REVISIONS = 1


class AgentState(TypedDict, total=False):
    base_url: str
    endpoints: list
    plan: list
    test_file: str
    results: list
    verdicts: dict
    discarded: list
    attempt: int


def _cases_by_id(state: AgentState) -> dict:
    cases = {c["id"]: c for c in state.get("discarded", [])}
    cases.update({c["id"]: c for c in state.get("plan", [])})
    return cases


def _false_alarm_ids(state: AgentState) -> list:
    verdicts = state.get("verdicts", {})
    return [
        r["id"] for r in state.get("results", [])
        if r["status"] != "passed" and verdicts.get(r["id"], {}).get("verdict") == "false_alarm"
    ]


def step_read(state: AgentState) -> dict:
    return {"endpoints": read_api(state["base_url"])}


def step_plan(state: AgentState) -> dict:
    plan = plan_tests(state["endpoints"])
    seen = {}
    for case in plan:  # make every test id unique
        base = str(case.get("id", "case"))
        count = seen.get(base, 0)
        seen[base] = count + 1
        case["id"] = base if count == 0 else f"{base}_{count + 1}"
    REPORTS.mkdir(exist_ok=True)
    return {"plan": plan}


def step_write(state: AgentState) -> dict:
    path = write_tests(state["plan"], state["base_url"], TESTS)
    return {"test_file": str(path)}


def step_run(state: AgentState) -> dict:
    return {"results": run_tests(Path(state["test_file"]), REPORTS, ROOT)}


def step_analyze(state: AgentState) -> dict:
    verdicts = dict(state.get("verdicts", {}))
    failures = [
        r for r in state.get("results", [])
        if r["status"] != "passed" and r["id"] not in verdicts
    ]
    if failures:
        verdicts.update(analyze_failures(failures, _cases_by_id(state), state["endpoints"]))
    return {"verdicts": verdicts}


def step_revise(state: AgentState) -> dict:
    """Remove tests whose expectation was wrong, so the next run confirms the real bugs."""
    bad = set(_false_alarm_ids(state))
    kept = [c for c in state["plan"] if c["id"] not in bad]
    dropped = [dict(c, verdict=state["verdicts"][c["id"]]) for c in state["plan"] if c["id"] in bad]
    return {
        "plan": kept,
        "discarded": state.get("discarded", []) + dropped,
        "attempt": state.get("attempt", 0) + 1,
    }


def after_analyze(state: AgentState) -> str:
    if _false_alarm_ids(state) and state.get("attempt", 0) < MAX_REVISIONS:
        return "revise"
    return "finish"


def build_graph():
    graph = StateGraph(AgentState)
    graph.add_node("step_read", step_read)
    graph.add_node("step_plan", step_plan)
    graph.add_node("step_write", step_write)
    graph.add_node("step_run", step_run)
    graph.add_node("step_analyze", step_analyze)
    graph.add_node("step_revise", step_revise)

    graph.add_edge(START, "step_read")
    graph.add_edge("step_read", "step_plan")
    graph.add_edge("step_plan", "step_write")
    graph.add_edge("step_write", "step_run")
    graph.add_edge("step_run", "step_analyze")
    graph.add_conditional_edges(
        "step_analyze", after_analyze, {"revise": "step_revise", "finish": END}
    )
    graph.add_edge("step_revise", "step_write")
    return graph.compile()


def stream_pipeline(base_url: str):
    """Run the workflow and yield (step_name, state_so_far) after every step."""
    state = {"base_url": base_url, "verdicts": {}, "discarded": [], "attempt": 0}
    for update in build_graph().stream(state, stream_mode="updates"):
        for node, changes in update.items():
            if changes:
                state.update(changes)
            yield node, dict(state)


def run_pipeline(base_url: str) -> dict:
    final = {}
    for _, final in stream_pipeline(base_url):
        pass
    return final