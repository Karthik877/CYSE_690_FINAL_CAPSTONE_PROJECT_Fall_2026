"""OpenAI-compatible connector for LLM triage.

Works with any server that implements the OpenAI chat completions API: OpenAI,
Azure OpenAI, company LLM gateways, and local model servers such as Ollama
(TRIAGE_BASE_URL=http://localhost:11434/v1) or vLLM. A local server keeps the
findings on the internal network entirely.

Uses only the standard library, so it adds no dependency. Asks for output
matching the JSON schema; servers that don't support schemas get plain JSON
mode instead, and the answer is checked by sensor/triage.py either way.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request

from sensor.triage import TriageConfig, TriageError

MAX_TOKENS = 16000

# Overloaded or rate-limited models often recover within seconds; the Anthropic
# SDK retries these itself, so this connector does the same.
RETRY_STATUSES = {429, 500, 502, 503, 504}
RETRY_DELAYS = (2.0, 5.0)
MAX_RETRY_AFTER = 10.0


class _HTTPFailure(Exception):
    """An HTTP error with its body already read, since a response body can only be read once."""

    def __init__(self, code: int, detail: str) -> None:
        super().__init__(f"HTTP {code}: {detail}")
        self.code = code
        self.detail = detail


def _error_detail(raw: str, fallback: str) -> str:
    """The provider's own error message. Gemini wraps it in a list: [{"error": {...}}]."""
    try:
        data = json.loads(raw)
    except ValueError:
        return (raw.strip() or fallback)[:300]
    if isinstance(data, list) and data:
        data = data[0]
    error = data.get("error", data) if isinstance(data, dict) else data
    message = error.get("message", error) if isinstance(error, dict) else error
    return str(message)[:300] or fallback


def _post(config: TriageConfig, body: dict, deadline: float) -> dict:
    url = config.base_url.rstrip("/") + "/chat/completions"
    headers = {"Content-Type": "application/json"}
    if config.api_key:
        headers["Authorization"] = f"Bearer {config.api_key}"
    data = json.dumps(body).encode()
    for attempt in range(len(RETRY_DELAYS) + 1):
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        try:
            with urllib.request.urlopen(request, timeout=remaining) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            failure = _HTTPFailure(exc.code, _error_detail(exc.read().decode("utf-8", errors="replace"), exc.reason or ""))
            if exc.code not in RETRY_STATUSES or attempt == len(RETRY_DELAYS):
                raise failure from None
            try:
                wait = min(float(exc.headers.get("Retry-After") or RETRY_DELAYS[attempt]), MAX_RETRY_AFTER)
            except (TypeError, ValueError):
                wait = RETRY_DELAYS[attempt]
            # Only retry if there's time left to wait and still get an answer.
            if time.monotonic() + wait + 5 > deadline:
                raise failure from None
            time.sleep(wait)
    raise AssertionError("unreachable")


def complete(config: TriageConfig, system: str, user: str, schema: dict) -> dict:
    """Send one triage request and return the parsed JSON answer."""
    body = {
        "model": config.model,
        "max_tokens": MAX_TOKENS,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "triage_report", "strict": True, "schema": schema},
        },
    }
    deadline = time.monotonic() + config.timeout
    try:
        try:
            data = _post(config, body, deadline)
        except _HTTPFailure as exc:
            if exc.code != 400:
                raise
            # Some servers don't support schema-constrained output; plain JSON mode is widely supported.
            body["response_format"] = {"type": "json_object"}
            body["messages"][0]["content"] = (
                system + "\n\nRespond with one JSON object matching this schema:\n" + json.dumps(schema)
            )
            data = _post(config, body, deadline)
    except _HTTPFailure as exc:
        if exc.code in (401, 403):
            raise TriageError(f"The LLM provider rejected the API key; check the key ({exc.detail})") from None
        if exc.code == 404:
            raise TriageError(f"Model {config.model!r} or the endpoint was not found; check the model name and endpoint ({exc.detail})") from None
        if exc.code == 429:
            raise TriageError(f"The LLM provider's rate limit or quota was reached: {exc.detail}") from None
        if exc.code == 503:
            raise TriageError(
                f"{config.model} is unavailable right now, even after retrying ({exc.detail}). "
                "Try again in a few minutes, or switch to another model"
            ) from None
        raise TriageError(f"The LLM provider returned HTTP {exc.code}: {exc.detail}") from None
    except TimeoutError:
        raise TriageError(f"No answer from the LLM endpoint within {config.timeout:.0f} seconds") from None
    except urllib.error.URLError as exc:
        raise TriageError(f"Could not reach the LLM endpoint at {config.base_url} ({exc.reason})") from None
    except json.JSONDecodeError:
        raise TriageError("The LLM endpoint's response was not JSON") from None

    try:
        choice = data["choices"][0]
        content = choice["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise TriageError("The LLM endpoint's response had no answer") from None
    if choice.get("finish_reason") == "length":
        raise TriageError("The triage answer was cut off before it finished")
    if not content:
        raise TriageError("The model returned an empty answer")

    # Some local models wrap JSON in a markdown code fence despite JSON mode.
    fenced = re.search(r"```(?:json)?\s*(\{.*\})\s*```", content, re.DOTALL)
    try:
        return json.loads(fenced.group(1) if fenced else content)
    except json.JSONDecodeError:
        raise TriageError("The model's answer was not valid JSON") from None
