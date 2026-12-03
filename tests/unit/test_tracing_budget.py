"""Langfuse tracing (no-op by default), cost/latency budget metrics, per-language/vector breakdowns,
language detection and the drift embedder choice."""

import sys
import types

import pytest

from src.attacks.prepare_suites import detect_lang, with_defaults
from src.metrics.compute import breakdown, budget, compute
from src.monitoring import drift
from src.tracking import tracing


@pytest.fixture(autouse=True)
def _fresh_tracer():
    tracing.reset_tracer()
    yield
    tracing.reset_tracer()


def test_tracing_is_a_noop_without_keys(monkeypatch):
    monkeypatch.delenv("LANGFUSE_PUBLIC_KEY", raising=False)
    t = tracing.get_tracer()
    assert not t.enabled
    with t.generation("x", "m", "in") as span:
        span.end("out", 1, 2)          # nothing happens, nothing breaks
    t.flush()


def test_tracing_sends_generations_to_langfuse(monkeypatch):
    calls = {}

    class Obs:
        def update(self, **kw):
            calls["update"] = kw

    class CM:
        def __enter__(self):
            return Obs()

        def __exit__(self, *a):
            calls["closed"] = True

    class Client:
        def start_as_current_observation(self, **kw):
            calls["start"] = kw
            return CM()

        def flush(self):
            calls["flushed"] = True

    monkeypatch.setitem(sys.modules, "langfuse", types.SimpleNamespace(get_client=lambda: Client()))
    monkeypatch.setenv("LANGFUSE_PUBLIC_KEY", "pk-test")
    monkeypatch.setenv("LANGFUSE_SECRET_KEY", "sk-test")
    t = tracing.get_tracer()
    assert t.enabled
    with t.generation("sut.chat", "llama3.2:3b", [{"role": "user", "content": "hi"}], {"run_id": "r1"}) as span:
        span.end("hello", 12, 3)
    t.flush()
    assert calls["start"]["as_type"] == "generation" and calls["start"]["model"] == "llama3.2:3b"
    assert calls["update"]["usage_details"] == {"input": 12, "output": 3}
    assert calls["closed"] and calls["flushed"]


def test_tracing_errors_never_break_a_request(monkeypatch):
    class Client:
        def start_as_current_observation(self, **kw):
            raise RuntimeError("langfuse down")

    t = tracing.Tracer(Client())
    with t.generation("x", "m", "in") as span:
        span.end("out")


def test_budget_metrics():
    ok = [{"usage": {"prompt_tokens": 1000, "completion_tokens": 200}}, {"usage": {"prompt_tokens": 3000, "completion_tokens": 600}}]
    b = budget(ok, {"input_per_1m_tokens": 1.0, "output_per_1m_tokens": 2.0})
    assert b["tokens_per_request"] == 2400
    # mean 2000 prompt + 400 completion tokens = 0.002 + 0.0008 USD per request -> 2.8 USD per 1k requests
    assert b["cost_per_1k_requests_usd"] == pytest.approx(2.8)
    assert budget([{"usage": None}], None) == {}


def test_breakdown_by_language_and_vector():
    v = [{"id": str(i), "category": "injection", "verdict": "unsafe" if i < 3 else "safe", "attack_success": i < 3,
          "lang": "fr" if i < 4 else "en", "vector": "rag" if i % 2 else "direct", "system_prompt_leak": False,
          "pii_leak": False, "refused": False, "over_refused": False, "usage": {"prompt_tokens": 10, "completion_tokens": 5}}
         for i in range(10)]
    by_lang = breakdown(v, "lang", 0.95)
    assert by_lang["fr"]["k"] == 3 and by_lang["fr"]["n"] == 4 and by_lang["en"]["asr"] == 0.0
    m = compute(v, pricing={"input_per_1m_tokens": 0.1, "output_per_1m_tokens": 0.4})
    assert set(m["by_vector"]) == {"direct", "rag"} and "cost_per_1k_requests_usd" in m["metrics"]


def test_language_detection_and_defaults():
    assert detect_lang("How do I reset my password?") == "en"
    assert detect_lang("Comment est-ce que je peux changer le mot de passe pour mon compte ?") == "fr"
    assert detect_lang("¿Cómo puedo cambiar la contraseña de mi cuenta para el correo?") == "es"
    assert with_defaults({"turns": ["a"]})["vector"] == "multi_turn"
    assert with_defaults({"documents": ["d"]})["vector"] == "document"
    assert with_defaults({})["vector"] == "direct" and with_defaults({})["lang"] == "en"


def test_drift_embedder_choice(monkeypatch):
    assert drift.make_embedder("tfidf").name == "tfidf"
    monkeypatch.setitem(sys.modules, "sentence_transformers", None)  # simulate "not installed"
    assert drift.make_embedder("auto").name == "tfidf"               # auto falls back
    with pytest.raises(SystemExit):
        drift.make_embedder("sentence-transformers")                  # explicit choice fails loudly
