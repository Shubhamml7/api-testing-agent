"""safety.py - Protects the tool itself: where it may connect and how often it may run."""
import ipaddress
import os
import secrets
import socket
from urllib.parse import urlparse

VERIFY_PATH = "/.well-known/api-testing-agent.txt"


class TargetNotAllowed(ValueError):
    """The address is not allowed to be scanned."""


def app_mode() -> str:
    """'local' only when APP_MODE=local is set. Anything else is the strict hosted mode."""
    return "local" if os.getenv("APP_MODE", "").strip().lower() == "local" else "hosted"


def max_scans_per_hour() -> int:
    try:
        return max(1, int(os.getenv("MAX_SCANS_PER_HOUR", "10")))
    except ValueError:
        return 10


def _is_blocked(ip) -> bool:
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return (not ip.is_global) or ip.is_multicast


def _addresses(hostname: str, port: int) -> list:
    try:
        return [ipaddress.ip_address(hostname)]  # an IP written directly needs no DNS lookup
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise TargetNotAllowed(f"Could not find the host '{hostname}'.")
    return [ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos]


def check_target(url: str, allow_private: bool) -> None:
    """Raise TargetNotAllowed unless this address may be scanned."""
    try:
        parts = urlparse(url)
        port = parts.port
    except ValueError:
        raise TargetNotAllowed("That address is not valid.")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise TargetNotAllowed("The address must start with http:// or https://")
    if parts.username or parts.password:
        raise TargetNotAllowed("Do not put a username or password inside the address.")
    if allow_private:
        return
    if parts.scheme != "https":
        raise TargetNotAllowed("Hosted mode scans https addresses only, so logins are never sent in clear text.")
    for ip in _addresses(parts.hostname, port or 443):
        if _is_blocked(ip):
            raise TargetNotAllowed("That address points to a private or internal network. "
                                   "Hosted mode only scans public addresses.")


def new_code() -> str:
    return "apitest-" + secrets.token_hex(8)


def verify_ownership(sender, code: str) -> bool:
    """True if the target serves our one-time code at the well-known route."""
    reply = sender.send("GET", VERIFY_PATH)
    return reply.status == 200 and code in (reply.text or "")


def scans_left(times: list, now: float, limit: int, window: float = 3600.0):
    """Return (scans still allowed, the timestamps that still count)."""
    recent = [t for t in times if now - t < window]
    return max(0, limit - len(recent)), recent