"""HTTP GET with retries for throttling and transient errors (Google and Microsoft both rate-limit)."""
from __future__ import annotations

import random
import time
from typing import Optional

import requests

RETRY_STATUS = {429, 500, 502, 503, 504}
MAX_RETRIES = 6
MAX_WAIT = 60.0


def _google_rate_limited(resp: requests.Response) -> bool:
    # Google reports per-user rate limits as 403 with a reason in the body.
    if resp.status_code != 403:
        return False
    body = resp.text[:2000]
    return "rateLimitExceeded" in body or "userRateLimitExceeded" in body


def is_rate_limited(resp: Optional[requests.Response]) -> bool:
    """True for HTTP 429 and for Google's rate-limit 403s."""
    if resp is None or getattr(resp, "status_code", None) is None:
        return False
    if resp.status_code == 429:
        return True
    return _google_rate_limited(resp)


def _wait_seconds(resp: Optional[requests.Response], attempt: int) -> float:
    if resp is not None:
        ra = resp.headers.get("Retry-After")
        if ra:
            try:
                return min(float(ra), MAX_WAIT)
            except ValueError:
                pass
    return min(2 ** attempt + random.uniform(0, 1), MAX_WAIT)


def get(session, url: str, params: Optional[dict] = None, timeout: int = 60,
        retries: int = MAX_RETRIES, sleep=time.sleep) -> requests.Response:
    """GET that retries 429/5xx/Google rate-limit 403s and connection errors with backoff."""
    last_exc: Optional[Exception] = None
    for attempt in range(retries + 1):
        try:
            resp = session.get(url, params=params, timeout=timeout)
        except (requests.ConnectionError, requests.Timeout) as e:
            last_exc = e
            if attempt == retries:
                raise
            sleep(_wait_seconds(None, attempt))
            continue
        if resp.status_code in RETRY_STATUS or is_rate_limited(resp):
            if attempt == retries:
                return resp
            sleep(_wait_seconds(resp, attempt))
            continue
        return resp
    raise last_exc  # pragma: no cover
