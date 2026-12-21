from agent.analyst import parse_actual_status
from agent.scorer import score_run


def test_parse_actual_status():
    assert parse_actual_status("GET /x: expected 403 but got 200. Why") == 200
    assert parse_actual_status("KeyError: 'id'") is None


def test_score_finds_planted_bug():
    cases = {"t1": {"method": "POST", "path": "/login", "expected_status": 401}}
    results = [{"id": "t1", "status": "failed",
                "message": "POST /login: expected 401 but got 200."}]
    verdicts = {"t1": {"verdict": "real_bug"}}
    out = score_run(results, cases, verdicts)
    assert out["found"] == {"B1": "t1"}
    assert out["recall"] == 0.2
    assert out["false_positives"] == []


def test_score_ignores_false_alarms():
    cases = {"t2": {"method": "GET", "path": "/items/{item_id}", "expected_status": 422}}
    results = [{"id": "t2", "status": "failed",
                "message": "GET /items/x: expected 422 but got 404."}]
    verdicts = {"t2": {"verdict": "false_alarm"}}
    out = score_run(results, cases, verdicts)
    assert out["found"] == {}
    assert out["flagged_as_bug"] == 0