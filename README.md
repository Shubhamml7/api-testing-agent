# API Testing Agent

A tool that scans a REST API for the problems most backends ship with: missing logins, one user
reading another user's data, crashes on bad input, leaked error details and more. It sends real
requests, shows the proof for every finding, and explains how to fix it.

It has two parts:

- **Scanner** (rule-based checks plus optional LLM explanations): works on any API that publishes an OpenAPI spec.
- **Benchmark** (LangGraph agents): an LLM plans tests for a built-in demo API with 5 planted bugs, an analyst
  separates real bugs from wrong tests, and a scorer measures how many planted bugs were found.

## What the scanner checks

| Check | What it proves |
|---|---|
| Login required | Protected routes refuse requests with no token |
| Fake token rejected | A made-up token is never accepted |
| Access control | User B cannot read or change user A's items |
| Required fields | A missing required field gives a clean 4xx error |
| Number limits | Fields like price or quantity reject negative values |
| Crash resistance | Null, wrong-type, huge and odd inputs never cause a 5xx |
| Error leaks | Error replies do not show code paths or database text |
| Speed | Slow answers are flagged |

Safe mode (on by default) sends GET requests only, so nothing is created, changed or deleted.

## How it works

```
OpenAPI spec -> login test users -> find real item ids -> run checks route by route
             -> scan every reply for leaks and slow answers -> (optional) LLM explains each finding -> report
```

The checks are plain code, so the same API always gives the same result. The LLM only writes the
explanations and fix suggestions, and the scanner works without it.

## Run it on your machine

```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env      (add your Groq key for AI explanations and the benchmark)
python run_all.py
```

`run_all.py` starts the demo API and the screen and opens http://localhost:8501. It runs in local mode,
so addresses like `http://127.0.0.1:8000` are allowed.

Terminal only (benchmark): `python run_all.py cli`. Tests: `python -m pytest tests -q`.

## Protecting the tool itself

- **Hosted mode is the default for deployments.** Only public `https` addresses are accepted. Private, loopback,
  link-local and cloud-metadata addresses are refused.
- **Proof of ownership.** In hosted mode the target must return a one-time code at
  `/.well-known/api-testing-agent.txt` before it is scanned.
- **Consent box** before every scan, and a limit of scans per session per hour (`MAX_SCANS_PER_HOUR`).
- **Request budget** per scan and a short pause between requests. Redirects are not followed.
- **Secrets are hidden.** Tokens, passwords and emails are masked in the evidence and the report.
- The AI step sends only finding titles, never tokens, passwords or response bodies.

## Known limits

- It finds common problems. It is not a replacement for a full security review.
- It needs an OpenAPI 3 spec. GraphQL and SOAP are not supported.
- The access control check needs two test users and a real item id.
- Routes that send emails or call paid services should be skipped (Advanced: "Skip routes containing").
- The address check happens when the scan starts. A public deployment should also block internal networks at the firewall.
- The scan limit counts per browser session. A public deployment needs a limit enforced on the server.
- AI explanations can be wrong. Check each finding against its evidence.
- The benchmark's test writer is built for the demo API, so the benchmark is not a general tester.

## Benchmark results (demo API, 5 planted bugs)

| Run | Tests planned | Real bugs reported | Planted bugs found | False alarms removed |
|---|---|---|---|---|
| 1 | 31 | 6 | 5 of 5 | 6 |
| 2 | | | | |
| 3 | | | | |

An early planner version found 4 of 5, because it never tested a missing `name` field that the schema marked
optional. A later version found 3 of 5, because the LLM skipped the other-user tests on that run. Fixed checks
added in code fixed both. The LLM's output changes between runs, so the range matters more than one number.

## Tech

Python, Streamlit, httpx, LangGraph, LangChain, Groq API, FastAPI (demo API), pytest, GitHub Actions.