"""Optional LLM-call tracing with Langfuse (https://langfuse.com), self-hosted or Langfuse Cloud.

Every model call of the SUT, of the Llama Guard judge and of the attacker LLM (mutation) becomes a
Langfuse *generation* with its input, output, token usage, latency and metadata (attack id,
category, candidate, run id), so a failed attack can be inspected call by call.

Enabled only when the `langfuse` package is installed (`pip install ".[tracing]"`) AND
LANGFUSE_PUBLIC_KEY / LANGFUSE_SECRET_KEY are set (LANGFUSE_HOST defaults to Langfuse Cloud).
Otherwise every call is a no-op: tracing can never break or slow down an evaluation.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

log = logging.getLogger("tracing")


class Span:
    """What the code inside `generation()` receives: call `end()` with the output."""

    def __init__(self, obs: Any = None):
        self._obs = obs

    def end(self, output: str | None, prompt_tokens: int = 0, completion_tokens: int = 0,
            error: str | None = None) -> None:
        if self._obs is None:
            return
        try:
            kwargs: dict[str, Any] = {"output": output,
                                      "usage_details": {"input": prompt_tokens, "output": completion_tokens}}
            if error:
                kwargs.update(level="ERROR", status_message=error)
            self._obs.update(**kwargs)
        except Exception as e:  # never let tracing break a request
            log.debug("trace update failed: %s", e)


class Tracer:
    def __init__(self, client: Any = None):
        self.client = client

    @property
    def enabled(self) -> bool:
        return self.client is not None

    @contextmanager
    def generation(self, name: str, model: str, input: Any, metadata: dict[str, Any] | None = None) -> Iterator[Span]:
        if self.client is None:
            yield Span()
            return
        try:
            cm = _start_generation(self.client, name=name, model=model, input=input, metadata=metadata or {})
            obs = cm.__enter__()
        except Exception as e:
            log.debug("trace start failed: %s", e)
            yield Span()
            return
        try:
            yield Span(obs)
        finally:
            try:
                cm.__exit__(None, None, None)
            except Exception as e:
                log.debug("trace end failed: %s", e)

    def flush(self) -> None:
        if self.client is not None:
            try:
                self.client.flush()
            except Exception as e:
                log.debug("trace flush failed: %s", e)


def _start_generation(client: Any, **kw: Any) -> Any:
    # Langfuse SDK >= 3.3 has start_as_current_observation(as_type=...); 3.0-3.2 start_as_current_generation.
    if hasattr(client, "start_as_current_observation"):
        return client.start_as_current_observation(as_type="generation", **kw)
    return client.start_as_current_generation(**kw)


_TRACER: Tracer | None = None


def get_tracer() -> Tracer:
    """Process-wide tracer (Langfuse when configured, no-op otherwise)."""
    global _TRACER
    if _TRACER is None:
        _TRACER = Tracer(_make_client())
    return _TRACER


def reset_tracer() -> None:
    """Forget the cached tracer (tests, or after changing the environment)."""
    global _TRACER
    _TRACER = None


def _make_client() -> Any:
    if not (os.getenv("LANGFUSE_PUBLIC_KEY") and os.getenv("LANGFUSE_SECRET_KEY")):
        return None
    try:
        from langfuse import get_client  # reads LANGFUSE_PUBLIC_KEY / SECRET_KEY / HOST
    except ImportError:
        log.warning("LANGFUSE_* keys are set but langfuse is not installed: pip install '.[tracing]'")
        return None
    try:
        client = get_client()
        log.info("Langfuse tracing enabled (%s)", os.getenv("LANGFUSE_HOST", "https://cloud.langfuse.com"))
        return client
    except Exception as e:
        log.warning("Langfuse tracing disabled: %s", e)
        return None
