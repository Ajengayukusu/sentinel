"""One bounded retry for transient HTTP failures, nothing more.

A model call that dies on a timeout, a connection reset, or a 5xx/429
from the MODEL provider is a temporary condition, not a verdict. The
reviewer may try exactly once more, after a short pause, and the retry is
written to the trace like any other event.

What is never retried here:
  * GitHub calls. A GitHub 403/429 is a rate limit, and the standing
    behaviour is to fail loudly, never to hammer the API.
  * Policy refusals and kill-switch stops. Those are decisions, not
    network weather.
  * Model 4xx errors other than 429 (bad request, auth): retrying them
    would fail identically and waste the run's budget.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Callable

MAX_ATTEMPTS = 2  # the original call plus exactly one retry
RETRY_DELAY_S = 2.0
TRANSIENT_STATUSES = frozenset({429, 500, 502, 503, 504})


class TransientHTTPError(Exception):
    """A failure worth exactly one retry: timeout, reset, 5xx, model 429."""


def is_transient_http_error(exc: BaseException) -> bool:
    """True only for temporary network/model conditions."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in TRANSIENT_STATUSES
    if isinstance(exc, urllib.error.URLError):
        return True  # timeout, DNS hiccup, connection reset
    return isinstance(exc, (TimeoutError, ConnectionError))


def post_json_with_retry(
    url: str,
    payload: dict,
    headers: dict[str, str],
    timeout_s: float,
    on_retry: Callable[[BaseException, int], None] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict:
    """POST JSON and parse a JSON response, with at most one retry.

    `on_retry(exc, next_attempt)` fires before the retry pause so the
    caller can record the attempt in the trace. A second failure, or any
    non-transient failure, raises immediately.
    """
    body = json.dumps(payload).encode()
    attempt = 1
    while True:
        req = urllib.request.Request(url, data=body, method="POST")
        for key, value in headers.items():
            req.add_header(key, value)
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            if attempt >= MAX_ATTEMPTS or not is_transient_http_error(exc):
                raise
            attempt += 1
            if on_retry is not None:
                on_retry(exc, attempt)
            sleep_fn(RETRY_DELAY_S)
