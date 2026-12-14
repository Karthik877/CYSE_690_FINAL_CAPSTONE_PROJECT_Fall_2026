"""Claude connector for LLM triage, using Anthropic's official Python SDK.

The API key comes from TRIAGE_API_KEY, or the SDK's own lookup
(ANTHROPIC_API_KEY, or an `ant auth login` profile) when that's unset.
TRIAGE_BASE_URL can point at a company gateway that forwards to Anthropic.
"""

from __future__ import annotations

import json

from sensor.triage import TriageConfig, TriageError

MAX_TOKENS = 16000
EFFORT = "medium"

# Models that accept server-side refusal fallbacks in their simplest form. If a
# safety classifier declines the request (security topics can trigger the cyber
# classifier), the API retries it on another model inside the same call.
FALLBACK_MODELS = {"claude-opus-5-5", "claude-opus-5", "claude-fable-5-1", "claude-sonnet-5-5"}
FALLBACK_BETA = "server-side-fallback-2026-07-01"


def complete(config: TriageConfig, system: str, user: str, schema: dict) -> dict:
    """Send one triage request to Claude and return the parsed JSON answer."""
    try:
        import anthropic
    except ImportError:
        raise TriageError("The anthropic package is not installed; run pip install -r requirements.txt") from None

    client = anthropic.Anthropic(
        api_key=config.api_key,  # None lets the SDK find ANTHROPIC_API_KEY or a login profile
        base_url=config.base_url,
        timeout=config.timeout,
        max_retries=1,  # a page is waiting; one retry for rate limits and transient errors
    )
    request = {
        "model": config.model,
        "max_tokens": MAX_TOKENS,
        "system": system,
        "messages": [{"role": "user", "content": user}],
        "output_config": {"effort": EFFORT, "format": {"type": "json_schema", "schema": schema}},
    }
    # Fallbacks are a first-party API feature; a gateway may not pass them through.
    if config.model in FALLBACK_MODELS and not config.base_url:
        request["betas"] = [FALLBACK_BETA]
        request["fallbacks"] = "default"

    try:
        response = client.beta.messages.create(**request)
    except anthropic.AuthenticationError:
        raise TriageError("The Anthropic API key was rejected; check TRIAGE_API_KEY") from None
    except anthropic.PermissionDeniedError:
        raise TriageError("The Anthropic API key isn't allowed to use this model") from None
    except anthropic.NotFoundError:
        raise TriageError(f"Model {config.model!r} was not found; check TRIAGE_MODEL") from None
    except anthropic.RateLimitError:
        raise TriageError("Anthropic rate limit reached; try again in a minute") from None
    except anthropic.BadRequestError as exc:
        raise TriageError(f"Anthropic rejected the request: {exc.message}") from None
    except anthropic.APIStatusError as exc:
        raise TriageError(f"Anthropic returned an error (HTTP {exc.status_code}); try again later") from None
    except anthropic.APITimeoutError:
        raise TriageError(f"No answer from Anthropic within {config.timeout:.0f} seconds") from None
    except anthropic.APIConnectionError:
        raise TriageError("Could not reach the Anthropic API; check the network or TRIAGE_BASE_URL") from None

    if response.stop_reason == "refusal":
        category = response.stop_details.category if response.stop_details else None
        raise TriageError(f"The model declined to triage these findings (category: {category or 'unspecified'})")
    if response.stop_reason == "max_tokens":
        raise TriageError("The triage answer was cut off before it finished")

    text = next((block.text for block in response.content if block.type == "text"), None)
    if text is None:
        raise TriageError("The model returned no answer")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise TriageError("The model's answer was not valid JSON") from None
