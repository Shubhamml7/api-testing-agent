"""explain.py - Optional: asks the LLM to explain each finding in plain words."""
import json
import os
import re

SYSTEM_PROMPT = """You are a senior API security engineer. You get a list of findings from an
automatic API scan. For each finding write:
- "why": two plain sentences on why it matters for a real product
- "fix": one concrete fix for a Python FastAPI backend (one or two sentences)
Reply with ONLY a JSON list. Each item has exactly the keys "id", "why", "fix".
No markdown fences and no text outside the list."""


def _clean_json(text: str) -> str:
    text = text.strip()
    text = re.sub(r"^```(?:json)?", "", text).strip()
    text = re.sub(r"```$", "", text).strip()
    return text


def explain_findings(findings: list) -> str:
    """Fill ai_why and ai_fix in the finding dicts. Returns an error text, or '' if fine."""
    unique, items = {}, []
    for f in findings:
        key = (f["check"], f["title"])
        if key not in unique:
            unique[key] = len(items)
            items.append({"id": len(items), "check": f["check"], "severity": f["severity"],
                          "endpoint": f["endpoint"], "title": f["title"],
                          "status": f["evidence"].get("status")})
    items = items[:25]
    if not items:
        return ""

    try:
        from dotenv import load_dotenv
        from langchain_groq import ChatGroq

        load_dotenv()
        llm = ChatGroq(model=os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
                       temperature=0, max_tokens=4000)
        messages = [("system", SYSTEM_PROMPT),
                    ("human", "Findings:\n" + json.dumps(items, indent=2))]
        answers = None
        for _ in range(2):
            reply = llm.invoke(messages)
            try:
                data = json.loads(_clean_json(reply.content))
                if isinstance(data, list):
                    answers = {a.get("id"): a for a in data if isinstance(a, dict)}
                    break
            except json.JSONDecodeError:
                pass
            messages.append(("assistant", reply.content))
            messages.append(("human", "That was not valid JSON. Reply with ONLY the JSON list."))
        if answers is None:
            return "The AI reply could not be read."
    except Exception as e:
        return f"The AI explanation step failed: {str(e)[:150]}"

    for f in findings:
        a = answers.get(unique.get((f["check"], f["title"])))
        if a:
            f["ai_why"] = str(a.get("why", ""))
            f["ai_fix"] = str(a.get("fix", ""))
    return ""