from __future__ import annotations

import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


class ScopeError(Exception):
    pass


@dataclass
class Attempt:
    seq: int
    status: int
    elapsed_ms: int
    error: Optional[str] = None


def _host_allowed(url: str, allowed_hosts: List[str]) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    return any(host == h.lower() or host.endswith("." + h.lower()) for h in allowed_hosts)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def load_config(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise ScopeError(f"Cannot read config {path}: {exc}") from exc
    for key in ("url", "allowed_hosts", "body_template", "username_field", "failing_value"):
        if key not in cfg:
            raise ScopeError(f"Config is missing required field '{key}'.")
    if not isinstance(cfg["allowed_hosts"], list) or not cfg["allowed_hosts"]:
        raise ScopeError("'allowed_hosts' must be a non-empty list.")
    if not _host_allowed(cfg["url"], cfg["allowed_hosts"]):
        raise ScopeError("url's host is not inside allowed_hosts. Refusing to continue.")
    attempts = cfg.get("attempts", 8)
    if not (1 <= attempts <= 30):
        raise ScopeError("'attempts' must be between 1 and 30 (this tool is not a brute-forcer).")
    return cfg


def _send(url: str, method: str, body: Dict[str, Any], content_type: str,
          headers: Optional[Dict[str, str]], timeout: float) -> Attempt:
    data = (json.dumps(body) if content_type == "json" else urllib.parse.urlencode(body)).encode()
    hdrs = {"Content-Type": "application/json" if content_type == "json"
           else "application/x-www-form-urlencoded"}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method.upper())
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        exc.read()
        status = exc.code
    except (urllib.error.URLError, OSError) as exc:
        return Attempt(0, 0, 0, error=str(exc))
    return Attempt(0, status, int((time.monotonic() - start) * 1000))


def run(cfg: Dict[str, Any], delay_seconds: float = 0.5) -> Dict[str, Any]:
    """Sends `attempts` requests using the configured FAILING credential only (never a real
    guessed password), and reports whether the server ever pushed back (429/403/locked-style
    response) before the attempt budget ran out."""
    attempts_n = cfg.get("attempts", 8)
    body = dict(cfg["body_template"])
    body[cfg["username_field"]] = cfg.get("username", body.get(cfg["username_field"], ""))
    body[cfg.get("password_field", "password")] = cfg["failing_value"]

    log: List[Attempt] = []
    throttled_at: Optional[int] = None
    for i in range(1, attempts_n + 1):
        time.sleep(delay_seconds)
        a = _send(cfg["url"], cfg.get("method", "POST"), body, cfg.get("content_type", "json"),
                  cfg.get("headers"), cfg.get("timeout", 15.0))
        a.seq = i
        log.append(a)
        if a.status in (429,) or (throttled_at is None and a.status == 403 and i > 1):
            throttled_at = i

    verdict = ("throttled" if throttled_at else
              "not_throttled" if all(x.error is None for x in log) else "inconclusive")
    return {
        "url": cfg["url"], "attempts_sent": len(log), "throttled_at_attempt": throttled_at,
        "verdict": verdict, "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "log": [asdict(a) for a in log],
        "recommendation": (
            "Server never returned HTTP 429 or a lockout response within the attempt budget. "
            "Add rate limiting / account lockout / CAPTCHA after a small number of failed "
            "attempts, and monitor for credential-stuffing patterns." if verdict == "not_throttled"
            else "Server pushed back during the test, which is the expected, safer behaviour."
            if verdict == "throttled" else
            "Network errors occurred; re-run with a longer timeout or smaller attempt budget."),
    }
