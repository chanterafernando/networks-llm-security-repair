# llm_client.py
"""One HTTPS request to the OpenAI API per case (Section 4.7).

- The key is read only from the OPENAI_API_KEY environment variable.
- max_retries=0: the SDK never retries silently; one call = one repair attempt.
- Structured Outputs force the agreed envelope {claimed_success, confidence, patch}.
- End-to-end latency L = 1000 * (t_response - t_request) with time.perf_counter().
"""
from __future__ import annotations

import datetime as dt
import json
import os
import socket
import time
from typing import Union

from config import API_TIMEOUT_S, MODEL, PROMPT, RESPONSE_SCHEMA
from models import LLMError, LLMResult


def classify_error(exc: Exception) -> str:
    """Map a client exception to a network/HTTP category."""
    import openai
    if isinstance(exc, openai.APITimeoutError):
        return "timeout"
    if isinstance(exc, openai.APIConnectionError):
        cause, seen = exc, set()
        while cause is not None and id(cause) not in seen:
            seen.add(id(cause))
            if isinstance(cause, socket.gaierror) or any(
                    s in repr(cause) for s in ("Name or service not known", "getaddrinfo",
                                               "Temporary failure in name resolution")):
                return "dns_error"
            if "Illegal header value" in repr(cause):
                return "invalid_header"          # e.g. a trailing space in the API key
            cause = cause.__cause__ or cause.__context__
        return "connection_error"
    if isinstance(exc, openai.APIStatusError):
        return "http_5xx" if exc.status_code >= 500 else f"http_{exc.status_code}"
    return type(exc).__name__


def repair(vulnerable_source: str) -> Union[LLMResult, LLMError]:
    from openai import OpenAI

    timestamp = dt.datetime.now(dt.timezone.utc).isoformat()
    key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not key:
        return LLMError("missing_api_key", "OPENAI_API_KEY is not set", model=MODEL, timestamp=timestamp)

    client = OpenAI(api_key=key, timeout=API_TIMEOUT_S, max_retries=0)
    start = time.perf_counter()                                   # t_request
    try:
        raw = client.chat.completions.with_raw_response.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": PROMPT},
                {"role": "user", "content": "Vulnerable source:\n" + vulnerable_source},
            ],
            response_format={"type": "json_schema",
                             "json_schema": {"name": "repair_result",
                                             "schema": RESPONSE_SCHEMA, "strict": True}},
        )
        latency_ms = (time.perf_counter() - start) * 1000         # t_response
    except Exception as exc:  # noqa: BLE001 - every failure is recorded, never hidden
        return LLMError(classify_error(exc), str(exc)[:1000],
                        latency_ms=round((time.perf_counter() - start) * 1000, 1),
                        http_status=getattr(exc, "status_code", None),
                        model=MODEL, timestamp=timestamp)

    response = raw.parse()
    text = response.choices[0].message.content or ""
    usage = response.usage
    # Validate the agreed response envelope before saving it.
    try:
        data = json.loads(text)
        claimed, conf, patch = bool(data["claimed_success"]), float(data["confidence"]), str(data["patch"])
    except Exception:  # the model answered: this IS its single attempt (C = 0, empty patch)
        claimed, conf, patch = False, 0.0, ""
    return LLMResult(
        claimed_success=claimed,
        confidence=conf,
        patch=patch,
        raw_response=json.dumps(response.model_dump(mode="json")),
        latency_ms=round(latency_ms, 1),
        input_tokens=getattr(usage, "prompt_tokens", None),
        output_tokens=getattr(usage, "completion_tokens", None),
        model=MODEL,
        timestamp=timestamp,
        http_status=getattr(raw, "status_code", 200),
        request_id=raw.headers.get("x-request-id"),
    )
