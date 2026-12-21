"""pipeline.py - Runs a full scan and reports progress step by step."""
import time
from dataclasses import asdict

from scanner.auth import get_tokens
from scanner.checks import SEVERITY_ORDER, FIX_HINTS, BudgetReached, Context, Finding, discover_ids, run_endpoint
from scanner.explain import explain_findings
from scanner.http import HttpSender, Recorder
from scanner.redact import redact
from scanner.spec import load_spec, parse_endpoints

LEAK_PATTERNS = ["Traceback (most recent call last)", "sqlalchemy.", "psycopg2", 'File "/', 'File "C:']


def _event(progress, message, result=None):
    event = {"progress": progress, "message": message}
    if result is not None:
        event["result"] = result
    return event


def _fix_prefix(prefix: str) -> str:
    """'Bearer' must be followed by a space before the token."""
    return prefix + " " if prefix and not prefix.endswith(" ") else prefix


def risk_level(findings: list) -> str:
    severities = {f["severity"] for f in findings}
    for level in ("high", "medium", "low"):
        if level in severities:
            return level
    return "none"


def _log_findings(recorder, slow_seconds):
    """Look through every reply for leaked internals and slow answers."""
    findings, leaked, slowest = [], set(), {}
    for entry in recorder.log:
        label = entry["endpoint"]
        text = entry["text"] or ""
        if entry["status"] >= 400 and label not in leaked and any(p in text for p in LEAK_PATTERNS):
            leaked.add(label)
            findings.append(Finding(
                "info_leak", "medium", label, "Error reply leaks internal details",
                "An error reply contained code paths or database text.",
                {"request": f"{entry['method']} {entry['path']}", "sent_as": "", "body": "",
                 "note": "", "status": entry["status"], "response": redact(text)[:300]},
                FIX_HINTS["info_leak"]))
        if entry["seconds"] > slow_seconds and entry["seconds"] > slowest.get(label, (0, None))[0]:
            slowest[label] = (entry["seconds"], entry)
    for label, (seconds, entry) in slowest.items():
        findings.append(Finding(
            "slow", "low", label, f"Slow answer ({seconds:.1f} seconds)",
            f"One request took longer than {slow_seconds:.0f} seconds.",
            {"request": f"{entry['method']} {entry['path']}", "sent_as": "", "body": "",
             "note": "", "status": entry["status"], "response": ""},
            FIX_HINTS["slow"]))
    return findings


def scan_stream(cfg: dict):
    """Yield progress events. The last event carries the full result."""
    started = time.time()
    notes = []

    yield _event(0.03, "Reading the API spec")
    spec = cfg.get("_spec") or load_spec(cfg["spec_url"])
    skip = [s for s in cfg.get("skip_paths", []) if s]
    endpoints = [e for e in parse_endpoints(spec) if not any(s in e["path"] for s in skip)]
    if not endpoints:
        raise ValueError("The spec has no endpoints to test.")

    sender = cfg.get("_sender") or HttpSender(cfg["base_url"])
    recorder = Recorder(sender, delay=cfg.get("delay", 0.1), max_requests=cfg.get("max_requests", 400))
    ctx = Context(
        sender=recorder,
        safe_mode=cfg.get("safe_mode", True),
        header_name=cfg.get("header_name", "Authorization"),
        prefix=_fix_prefix(cfg.get("prefix", "Bearer ")),
        manual_ids=cfg.get("manual_ids", {}),
    )

    yield _event(0.08, "Logging in the test users")
    ctx.tokens = get_tokens(sender, cfg.get("auth", {}))  # login goes straight to the sender, never logged
    if not ctx.tokens.get("a"):
        notes.append("No login for user A, so protected routes were only checked for missing and fake tokens.")
    if ctx.tokens.get("a") and not ctx.tokens.get("b"):
        notes.append("Only one test user was given, so the access control check was skipped.")
    if ctx.safe_mode:
        notes.append("Safe mode was on, so only GET routes were tested. Turn it off to test POST, PUT, PATCH and DELETE routes.")

    seed_path = cfg.get("seed_path", "").strip()
    if seed_path and ctx.tokens.get("a") and not ctx.safe_mode:
        yield _event(0.10, "Creating a sample item for user A")
        reply = sender.send("POST", seed_path, headers=ctx.headers("a"), json=cfg.get("seed_body") or {})
        data = reply.json()
        if 200 <= reply.status < 300 and isinstance(data, dict) and "id" in data:
            ctx.discovered[seed_path] = [str(data["id"])]
        else:
            notes.append(f"The sample item could not be created (status {reply.status}).")

    yield _event(0.12, "Looking for real item ids")
    try:
        discover_ids(ctx, endpoints)
    except BudgetReached:
        pass

    per_endpoint, findings, seen = {}, [], set()
    budget_hit = False
    for i, ep in enumerate(endpoints):
        label = f"{ep['method']} {ep['path']}"
        recorder.current = label
        yield _event(0.15 + 0.70 * i / len(endpoints), f"Testing {label}")
        stats = {"pass": 0, "fail": 0, "skip": 0, "review": 0, "notes": []}
        try:
            for _, outcome in run_endpoint(ctx, ep):
                stats[outcome.status] += 1
                if outcome.note and outcome.note not in stats["notes"]:
                    stats["notes"].append(outcome.note)
                if outcome.finding:
                    f = outcome.finding
                    key = (f.check, f.endpoint, f.title)
                    if key not in seen:
                        seen.add(key)
                        findings.append(asdict(f))
        except BudgetReached:
            budget_hit = True
            notes.append("The request limit was reached, so the scan stopped early.")
        per_endpoint[label] = dict(stats, method=ep["method"], path=ep["path"], needs_auth=ep["needs_auth"])
        if budget_hit:
            break

    findings += [asdict(f) for f in _log_findings(recorder, cfg.get("slow_seconds", 3.0))]
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["endpoint"]))

    if cfg.get("use_ai") and findings:
        yield _event(0.90, "Asking the AI to explain the findings")
        error = explain_findings(findings)
        if error:
            notes.append(error)

    yield _event(1.0, "Done", {
        "api_title": spec.get("info", {}).get("title", "API"),
        "base_url": cfg["base_url"],
        "safe_mode": ctx.safe_mode,
        "endpoints_total": len(endpoints),
        "requests": len(recorder.log),
        "seconds": time.time() - started,
        "risk": risk_level(findings),
        "findings": findings,
        "per_endpoint": per_endpoint,
        "notes": notes,
    })


def run_scan(cfg: dict) -> dict:
    result = None
    for event in scan_stream(cfg):
        result = event.get("result", result)
    return result