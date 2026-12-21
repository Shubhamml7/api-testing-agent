"""http.py - Sends requests and remembers every one of them."""
import json as _json
import time
from dataclasses import dataclass, field


@dataclass
class Reply:
    status: int
    text: str = ""
    headers: dict = field(default_factory=dict)
    seconds: float = 0.0
    error: str = ""

    def json(self):
        try:
            return _json.loads(self.text)
        except Exception:
            return None


class HttpSender:
    """Sends real HTTP requests with httpx. Never raises: a failure becomes status 0."""

    def __init__(self, base_url: str, timeout: float = 20.0):
        import httpx

        self.client = httpx.Client(base_url=base_url.rstrip("/"), timeout=timeout)

    def send(self, method, path, headers=None, json=None, data=None, files=None, params=None):
        start = time.time()
        try:
            r = self.client.request(
                method, path, headers=headers, json=json, data=data, files=files, params=params
            )
            return Reply(r.status_code, r.text[:3000], dict(r.headers), time.time() - start)
        except Exception as e:
            return Reply(0, "", {}, time.time() - start, str(e)[:200])

    def close(self):
        self.client.close()


class BudgetReached(Exception):
    """Raised when the scan has used up its request limit."""


class Recorder:
    """Wraps a sender: counts requests, keeps a log, waits a little between requests."""

    def __init__(self, inner, delay: float = 0.1, max_requests: int = 400):
        self.inner = inner
        self.delay = delay
        self.max_requests = max_requests
        self.log = []
        self.current = ""

    def send(self, method, path, headers=None, json=None, data=None, files=None, params=None):
        if len(self.log) >= self.max_requests:
            raise BudgetReached()
        reply = self.inner.send(
            method, path, headers=headers, json=json, data=data, files=files, params=params
        )
        self.log.append({
            "endpoint": self.current, "method": method, "path": path,
            "status": reply.status, "seconds": reply.seconds, "text": reply.text,
        })
        if self.delay:
            time.sleep(self.delay)
        return reply