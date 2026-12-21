"""redact.py - Hides tokens, passwords and emails before anything is shown or saved."""
import re

_PATTERNS = [
    (re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), "[token hidden]"),
    (re.compile(r"(?i)Bearer\s+[A-Za-z0-9._\-]{10,}"), "Bearer [hidden]"),
    (re.compile(r"(?i)(\"?(?:access_token|refresh_token|id_token|token|api[_-]?key|secret|password|passwd)\"?\s*[:=]\s*)\"?[^\s\",}&]+\"?"),
     r'\1"[hidden]"'),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[email hidden]"),
]


def redact(text) -> str:
    text = "" if text is None else str(text)
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text