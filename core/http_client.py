"""Bounded retries for idempotent vulnerability-provider requests."""

import time
import math
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse

import requests

from core.rate_limit import reserve

RETRY_STATUSES = {429, 500, 502, 503, 504}


def _retry_delay(response, attempt):
    retry_after = response.headers.get("Retry-After")
    if retry_after:
        try:
            delay = float(retry_after)
        except ValueError:
            try:
                date = parsedate_to_datetime(retry_after)
                delay = (date - datetime.now(timezone.utc)).total_seconds()
            except (TypeError, ValueError, OverflowError):
                return None
        if not math.isfinite(delay) or delay > 2:
            return None
        return max(0, delay)
    return 0.25 * (2 ** attempt)


def request(method, url, **kwargs):
    """Retry transient failures twice, without waiting indefinitely for a provider."""
    if method.lower() not in ("get", "post"):
        raise ValueError("Only read-only provider requests are supported.")
    kwargs.setdefault("timeout", (5, 20))
    for attempt in range(3):
        try:
            hostname = urlparse(url).hostname
            if hostname == "services.nvd.nist.gov":
                reserve("nvd")
            elif hostname in ("api.snyk.io", "security.snyk.io"):
                reserve("snyk")
            response = getattr(requests, method.lower())(url, **kwargs)
        except (requests.Timeout, requests.ConnectionError):
            if attempt == 2:
                raise
            time.sleep(0.25 * (2 ** attempt))
            continue
        if response.status_code not in RETRY_STATUSES or attempt == 2:
            return response
        delay = _retry_delay(response, attempt)
        if delay is None:
            return response
        response.close()
        time.sleep(delay)
    raise RuntimeError("HTTP retry loop exited unexpectedly.")
