import html
import json
import time
from pathlib import Path

import streamlit as st
from dotenv import load_dotenv

load_dotenv()

from scanner.http import HttpSender  # noqa: E402
from scanner.pipeline import scan_stream  # noqa: E402
from scanner.report import build_markdown  # noqa: E402
from scanner.safety import (  # noqa: E402
    VERIFY_PATH, TargetNotAllowed, app_mode, check_target, max_scans_per_hour,
    new_code, scans_left, verify_ownership)

MODE = app_mode()

REPORTS = Path(__file__).parent / "reports"

st.set_page_config(page_title="API Testing Agent", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.block-container {padding-top: 1.6rem; max-width: 1180px;}
.hero {padding: 1.5rem 1.7rem; border-radius: 18px; margin-bottom: 1.1rem; color: #fff;
       background: linear-gradient(135deg, #4f46e5 0%, #7c3aed 55%, #db2777 100%);}
.hero h1 {margin: 0; font-size: 1.9rem; color: #fff; padding: 0;}
.hero p {margin: .45rem 0 0 0; opacity: .93; font-size: 1.02rem;}
.card {border: 1px solid rgba(128,128,128,.28); border-radius: 14px; padding: 1rem 1.1rem;
       background: rgba(128,128,128,.07); height: 100%;}
.card .label {font-size: .74rem; opacity: .7; text-transform: uppercase; letter-spacing: .06em;}
.card .value {font-size: 1.85rem; font-weight: 700; line-height: 1.25;}
.card .sub {font-size: .82rem; opacity: .7;}
.step {border: 1px solid rgba(128,128,128,.28); border-radius: 14px; padding: 1rem 1.1rem;
       background: rgba(128,128,128,.07); height: 100%;}
.step b {font-size: 1.02rem;}
.step p {margin: .35rem 0 0 0; opacity: .8; font-size: .92rem;}
.risk {border-radius: 14px; padding: 1rem 1.2rem; margin-bottom: 1rem;
       border: 1px solid rgba(128,128,128,.28); background: rgba(128,128,128,.07);}
.risk .t {font-size: 1.35rem; font-weight: 800;}
.risk .d {opacity: .8; margin-top: .15rem;}
.badge {display: inline-block; padding: .12rem .6rem; border-radius: 999px; font-size: .7rem;
        font-weight: 700; color: #fff; letter-spacing: .04em;}
.sev-high {background: #dc2626;} .sev-medium {background: #d97706;}
.sev-low {background: #2563eb;} .sev-info {background: #64748b;}
.bar-row {display: flex; align-items: center; gap: .7rem; margin: .45rem 0;}
.bar-row .name {width: 4.5rem; font-size: .85rem; opacity: .8;}
.bar-row .track {flex: 1; height: 12px; border-radius: 999px; background: rgba(128,128,128,.2); overflow: hidden;}
.bar-row .fill {height: 100%; border-radius: 999px;}
.bar-row .num {width: 2rem; text-align: right; font-weight: 700;}
.tbl {width: 100%; border-collapse: collapse; font-size: .9rem;}
.tbl th {text-align: left; padding: .55rem .6rem; font-size: .74rem; text-transform: uppercase;
         letter-spacing: .05em; opacity: .65; border-bottom: 1px solid rgba(128,128,128,.3);}
.tbl td {padding: .55rem .6rem; border-bottom: 1px solid rgba(128,128,128,.15); vertical-align: top;}
.m {display: inline-block; min-width: 3.6rem; text-align: center; padding: .1rem .4rem; border-radius: 6px;
    font-size: .72rem; font-weight: 700; color: #fff;}
.m-GET {background: #2563eb;} .m-POST {background: #16a34a;} .m-PUT {background: #d97706;}
.m-PATCH {background: #d97706;} .m-DELETE {background: #dc2626;}
.ok {color: #16a34a; font-weight: 700;} .bad {color: #dc2626; font-weight: 700;} .dim {opacity: .6;}
</style>
""", unsafe_allow_html=True)


def esc(value):
    return html.escape(str(value))


def card(label, value, sub=""):
    return (f'<div class="card"><div class="label">{esc(label)}</div>'
            f'<div class="value">{esc(value)}</div><div class="sub">{esc(sub)}</div></div>')


def badge(severity):
    return f'<span class="badge sev-{esc(severity)}">{esc(severity.upper())}</span>'


RISK = {
    "high": ("High risk", "#dc2626", "Serious problems were found. Fix the high findings first."),
    "medium": ("Medium risk", "#d97706", "No critical problems, but some checks failed."),
    "low": ("Low risk", "#2563eb", "Only minor problems were found."),
    "none": ("No problems found", "#16a34a",
             "The checks that ran found nothing. Skipped checks (safe mode, no login) can hide problems."),
}

CHECK_INFO = [
    ("Login required", "Protected routes must refuse requests that carry no token."),
    ("Fake token rejected", "A made-up token must never be accepted."),
    ("Access control", "User B must not read or change user A's items."),
    ("Required fields", "Leaving out a required field must give a clean 4xx error."),
    ("Number limits", "Fields such as price or quantity should reject negative values."),
    ("Crash resistance", "Null, wrong-type, huge and odd inputs must never cause a server error (5xx)."),
    ("Error leaks", "Error replies must not show code paths or database text."),
    ("Speed", "Slow answers are flagged."),
]

# ------------------------------------------------------------------ sidebar

with st.sidebar:
    st.markdown("### Target API")
    base_url = st.text_input("API address", "http://127.0.0.1:8000",
                             help="Only scan APIs you own or have written permission to test.")
    safe_mode = st.toggle("Safe mode (GET routes only)", value=True,
                          help="On: no data is created, changed or deleted. Off: POST, PUT, PATCH and DELETE routes are tested too.")

    if MODE == "local":
        st.caption("Local mode: private addresses such as localhost are allowed.")
    else:
        st.caption("Hosted mode: only public https addresses can be scanned, and you must prove you control them.")
    consent = st.checkbox("I own this API or have written permission to test it.")
    if "verify_code" not in st.session_state:
        st.session_state["verify_code"] = new_code()
    if MODE == "hosted":
        with st.expander("Prove you control this API", expanded=True):
            st.markdown("Make this route return the code below as plain text, then run the scan:")
            st.code(f"GET {base_url.strip().rstrip('/')}{VERIFY_PATH}", language=None)
            st.code(st.session_state["verify_code"], language=None)

    st.markdown("### Login")
    st.caption("Use test accounts only. Never use a real admin account.")
    mode_label = st.radio("How should the scanner log in?",
                          ["No login", "Paste tokens", "Username and password"])
    auth = {"mode": "none"}
    if mode_label == "Paste tokens":
        auth = {
            "mode": "tokens",
            "token_a": st.text_input("Token of test user A", type="password"),
            "token_b": st.text_input("Token of test user B (optional)", type="password"),
        }
    elif mode_label == "Username and password":
        auth = {
            "mode": "login",
            "path": st.text_input("Login route", "/login"),
            "style": "form" if st.selectbox("Login is sent as", ["JSON", "Form"]) == "Form" else "json",
            "user_field": st.text_input("Username field name", "username"),
            "pass_field": st.text_input("Password field name", "password"),
            "token_field": st.text_input("Token field in the reply", "access_token",
                                         help="Common names such as access_token and token are tried automatically."),
            "register_path": st.text_input("Register route (optional)", "",
                                           help="If set, the test users are registered first. Leave empty if sign-up sends emails."),
            "user_a": st.text_input("Test user A: username"),
            "pass_a": st.text_input("Test user A: password", type="password"),
            "user_b": st.text_input("Test user B: username (optional)"),
            "pass_b": st.text_input("Test user B: password", type="password"),
        }
        st.caption("Passwords are only used for the login request. They are never saved or put in the report.")

    with st.expander("Advanced"):
        spec_url = st.text_input("Spec address (optional)", "",
                                 help="Default: the API address plus /openapi.json")
        header_name = st.text_input("Token header name", "Authorization")
        prefix = st.text_input("Token prefix", "Bearer ")
        skip_text = st.text_input("Skip routes containing", "",
                                  help="Comma separated, for example: chat, forgot, upload")
        ids_text = st.text_input("Known item ids", "",
                                 help="Format: item_id=abc123, doc_id=42 (items that belong to user A)")
        seed_path = st.text_input("Create a sample item for user A at", "",
                                  help="Used when safe mode is off, for APIs with no list route. Example: /items")
        seed_body = st.text_area("Sample item JSON", '{"name": "sample", "price": 5}', height=70)
        slow = st.number_input("Slow answer limit (seconds)", 1.0, 60.0, 3.0)
        max_requests = st.number_input("Maximum requests", 20, 2000, 400, step=20)
        use_ai = st.toggle("AI explanations", value=True,
                           help="Sends only finding titles to Groq (no tokens, passwords or response bodies).")

# ------------------------------------------------------------------ header

st.markdown("""
<div class="hero">
  <h1>API Testing Agent</h1>
  <p>Point it at any REST API. It finds missing logins, broken access control, crashes and
  other common backend problems, and explains how to fix each one.</p>
</div>
""", unsafe_allow_html=True)

run = st.button("Run scan", type="primary")

if run:
    try:
        if not base_url.strip():
            raise ValueError("Enter the API address in the sidebar.")
        if not consent:
            raise ValueError("Tick the box in the sidebar to confirm you own this API or have permission to test it.")
        local = MODE == "local"
        check_target(base_url.strip(), allow_private=local)
        if spec_url.strip():
            check_target(spec_url.strip(), allow_private=local)
        if not local:
            now = time.time()
            left, recent = scans_left(st.session_state.get("scan_times", []), now, max_scans_per_hour())
            if left <= 0:
                raise ValueError(f"Scan limit reached ({max_scans_per_hour()} per hour). Try again later.")
            checker = HttpSender(base_url.strip().rstrip("/"))
            try:
                proven = verify_ownership(checker, st.session_state["verify_code"])
            finally:
                checker.close()
            if not proven:
                raise ValueError(f"Ownership check failed. {base_url.strip().rstrip('/')}{VERIFY_PATH} "
                                 "must return the code shown in the sidebar.")
            st.session_state["scan_times"] = recent + [now]
        ids = {}
        for part in ids_text.split(","):
            if "=" in part:
                key, value = part.split("=", 1)
                ids[key.strip()] = value.strip()
        try:
            seed_json = json.loads(seed_body) if seed_body.strip() else {}
        except json.JSONDecodeError:
            raise ValueError("The sample item JSON in Advanced is not valid JSON.")

        root = base_url.strip().rstrip("/")
        cfg = {
            "base_url": root,
            "spec_url": spec_url.strip() or root + "/openapi.json",
            "safe_mode": safe_mode,
            "auth": auth,
            "header_name": header_name.strip() or "Authorization",
            "prefix": prefix,
            "skip_paths": [s.strip() for s in skip_text.split(",")],
            "manual_ids": ids,
            "seed_path": seed_path.strip(),
            "seed_body": seed_json,
            "slow_seconds": float(slow),
            "max_requests": int(max_requests),
            "use_ai": use_ai,
        }
        bar = st.progress(0.0, text="Starting")
        result = None
        for event in scan_stream(cfg):
            bar.progress(min(max(event["progress"], 0.0), 1.0), text=event["message"])
            result = event.get("result", result)
        bar.empty()
        REPORTS.mkdir(exist_ok=True)
        (REPORTS / "scan_report.md").write_text(build_markdown(result), encoding="utf-8")
        st.session_state["scan"] = result
    except Exception as e:
        st.error(f"The scan stopped: {e}")

tab_overview, tab_findings, tab_routes, tab_bench = st.tabs(
    ["Overview", "Findings", "Routes", "Benchmark"])

scan = st.session_state.get("scan")

# ------------------------------------------------------------------ overview

with tab_overview:
    if not scan:
        c1, c2, c3 = st.columns(3)
        c1.markdown('<div class="step"><b>1. Read</b><p>Loads the OpenAPI spec and learns every route, '
                    'its inputs and whether it needs a login.</p></div>', unsafe_allow_html=True)
        c2.markdown('<div class="step"><b>2. Test</b><p>Sends real requests: no token, fake token, '
                    'another user, broken and extreme inputs.</p></div>', unsafe_allow_html=True)
        c3.markdown('<div class="step"><b>3. Explain</b><p>Reports each problem with proof, why it matters '
                    'and a concrete fix.</p></div>', unsafe_allow_html=True)
        st.markdown("&nbsp;")
        st.markdown("**What is checked**")
        rows = "".join(f"<tr><td><b>{esc(n)}</b></td><td>{esc(d)}</td></tr>" for n, d in CHECK_INFO)
        st.markdown(f'<table class="tbl"><tr><th>Check</th><th>What it proves</th></tr>{rows}</table>',
                    unsafe_allow_html=True)
        st.caption("Fill in the sidebar and click Run scan. Only test APIs you own or have permission to test.")
    else:
        title, color, text = RISK[scan["risk"]]
        st.markdown(
            f'<div class="risk" style="border-left: 6px solid {color};">'
            f'<div class="t" style="color: {color};">{esc(title)}</div>'
            f'<div class="d">{esc(text)}</div></div>', unsafe_allow_html=True)

        findings = scan["findings"]
        counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("high", "medium", "low")}
        k1, k2, k3, k4 = st.columns(4)
        k1.markdown(card("Routes tested", scan["endpoints_total"], scan["api_title"]), unsafe_allow_html=True)
        k2.markdown(card("Requests sent", scan["requests"],
                         "safe mode" if scan["safe_mode"] else "all methods"), unsafe_allow_html=True)
        k3.markdown(card("Findings", len(findings), f"{counts['high']} high"), unsafe_allow_html=True)
        k4.markdown(card("Time", f"{scan['seconds']:.0f}s", scan["base_url"]), unsafe_allow_html=True)

        st.markdown("&nbsp;")
        total = max(len(findings), 1)
        colors = {"high": "#dc2626", "medium": "#d97706", "low": "#2563eb"}
        bars = ""
        for sev in ("high", "medium", "low"):
            width = counts[sev] / total * 100
            bars += (f'<div class="bar-row"><div class="name">{sev.title()}</div>'
                     f'<div class="track"><div class="fill" style="width:{width}%; background:{colors[sev]};"></div></div>'
                     f'<div class="num">{counts[sev]}</div></div>')
        st.markdown("**Findings by severity**")
        st.markdown(bars, unsafe_allow_html=True)

        if scan["notes"]:
            st.markdown("**Notes**")
            st.info("\n".join(f"- {n}" for n in scan["notes"]))

        d1, d2 = st.columns(2)
        d1.download_button("Download report (Markdown)", build_markdown(scan), file_name="api_scan_report.md")
        d2.download_button("Download findings (JSON)", json.dumps(findings, indent=2), file_name="findings.json")

# ------------------------------------------------------------------ findings

with tab_findings:
    if not scan:
        st.info("Run a scan to see findings here.")
    else:
        findings = scan["findings"]
        if not findings:
            st.success("No problems found by the checks that ran.")
        else:
            f1, f2 = st.columns([2, 3])
            present = [s for s in ("high", "medium", "low") if any(f["severity"] == s for f in findings)]
            chosen = f1.multiselect("Severity", present, default=present)
            query = f2.text_input("Search", "", placeholder="route or words from the title")
            shown = [f for f in findings if f["severity"] in chosen
                     and query.lower() in (f["endpoint"] + " " + f["title"]).lower()]
            st.caption(f"Showing {len(shown)} of {len(findings)} findings")
            for f in shown:
                with st.expander(f"{f['severity'].upper()}   |   {f['endpoint']}   |   {f['title']}"):
                    st.markdown(badge(f["severity"]) + f"&nbsp; {esc(f['detail'])}", unsafe_allow_html=True)
                    if f["ai_why"]:
                        st.markdown(f"**Why it matters:** {f['ai_why']}")
                    st.markdown(f"**How to fix:** {f['ai_fix'] or f['fix']}")
                    e = f["evidence"]
                    proof = (f"Request:   {e.get('request', '')}\n"
                             f"Sent as:   {e.get('sent_as') or 'n/a'}\n"
                             f"Body:      {e.get('body') or 'none'}\n"
                             f"Status:    {e.get('status')}\n"
                             f"Reply:     {e.get('response') or 'empty'}")
                    st.code(proof, language=None)

# ------------------------------------------------------------------ routes

with tab_routes:
    if not scan:
        st.info("Run a scan to see the routes here.")
    else:
        rows = ""
        for label, s in scan["per_endpoint"].items():
            login = "yes" if s["needs_auth"] else "no"
            failed = f'<span class="bad">{s["fail"]}</span>' if s["fail"] else '<span class="dim">0</span>'
            passed = f'<span class="ok">{s["pass"]}</span>' if s["pass"] else '<span class="dim">0</span>'
            notes = esc("; ".join(s["notes"])) if s["notes"] else ""
            rows += (f'<tr><td><span class="m m-{esc(s["method"])}">{esc(s["method"])}</span></td>'
                     f'<td>{esc(s["path"])}</td><td>{login}</td><td>{passed}</td><td>{failed}</td>'
                     f'<td>{s["skip"] + s["review"]}</td><td class="dim">{notes}</td></tr>')
        st.markdown(
            '<table class="tbl"><tr><th>Method</th><th>Route</th><th>Login</th><th>Passed</th>'
            f'<th>Failed</th><th>Skipped</th><th>Notes</th></tr>{rows}</table>', unsafe_allow_html=True)

# ------------------------------------------------------------------ benchmark

with tab_bench:
    st.markdown("Runs the original multi-agent pipeline (LLM test planner, analyst, LangGraph loop) "
                "on the built-in demo API, which has **5 planted bugs**, and scores how many it finds.")
    bench_url = st.text_input("Demo API address", "http://127.0.0.1:8000", key="bench_url")
    if MODE != "local":
        st.info("The benchmark runs only in local mode, because it needs the demo API on your own machine.")
    elif st.button("Run benchmark"):
        try:
            from agent.graph import stream_pipeline
            from agent.reporter import summarize
            from agent.scorer import score_run

            state = {}
            with st.spinner("Running the benchmark..."):
                for _, state in stream_pipeline(bench_url.strip()):
                    pass
            summary = summarize(state)
            st.session_state["bench"] = (
                summary, score_run(state["results"], summary["cases"], state["verdicts"]))
        except Exception as e:
            st.error(f"The benchmark stopped: {e}")

    if "bench" in st.session_state:
        summary, score = st.session_state["bench"]
        b1, b2, b3, b4 = st.columns(4)
        b1.markdown(card("Tests planned", summary["total_planned"]), unsafe_allow_html=True)
        b2.markdown(card("Real bugs", len(summary["real_bugs"])), unsafe_allow_html=True)
        b3.markdown(card("False alarms removed", len(summary["discarded"])), unsafe_allow_html=True)
        b4.markdown(card("Planted bugs found", f"{len(score['found'])} of {score['total_bugs']}",
                         f"{score['recall'] * 100:.0f}% recall"), unsafe_allow_html=True)
        for b in score["missed"]:
            st.warning(f"Missed {b['id']}: {b['name']}")
        for item in summary["real_bugs"]:
            c, v = item["case"], item["verdict"]
            with st.expander(f"{v.get('severity', '').upper()}   |   {c.get('method')} {c.get('path')}   |   {c.get('title')}"):
                st.write(v.get("explanation"))
                st.write("Suggested fix:", v.get("suggested_fix"))