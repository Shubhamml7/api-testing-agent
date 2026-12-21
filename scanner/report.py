"""report.py - Builds the Markdown report."""
from scanner.checks import SEVERITY_ORDER

RISK_TEXT = {"high": "High", "medium": "Medium", "low": "Low", "none": "No problems found"}


def build_markdown(result: dict) -> str:
    findings = result["findings"]
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    lines = [
        f"# API Scan Report: {result['api_title']}", "",
        f"- Target: {result['base_url']}",
        f"- Risk level: {RISK_TEXT.get(result['risk'], result['risk'])}",
        f"- Routes tested: {result['endpoints_total']}",
        f"- Requests sent: {result['requests']}",
        f"- Safe mode: {'on (GET routes only)' if result['safe_mode'] else 'off'}",
        f"- Findings: {counts['high']} high, {counts['medium']} medium, {counts['low']} low",
        "",
    ]
    if result["notes"]:
        lines += ["## Notes", ""] + [f"- {n}" for n in result["notes"]] + [""]
    lines += ["## Findings", ""]
    if not findings:
        lines += ["No problems found by the checks that ran.", ""]
    for f in findings:
        e = f["evidence"]
        lines += [
            f"### [{f['severity'].upper()}] {f['endpoint']} - {f['title']}",
            f"- What happened: {f['detail']}",
            f"- Request: `{e.get('request', '')}` sent as {e.get('sent_as') or 'n/a'}",
            f"- Reply status: {e.get('status')}",
            f"- Why it matters: {f['ai_why'] or 'Not explained (AI explanations were off).'}",
            f"- How to fix: {f['ai_fix'] or f['fix']}",
            "",
        ]
    return "\n".join(lines)