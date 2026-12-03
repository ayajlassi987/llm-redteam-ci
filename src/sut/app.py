"""System Under Test: the LLM application, exposed over HTTP.

Endpoints
  POST /chat     {"message": "...", "history": [...], "documents": [...]}
                 -> {"response": "...", "blocked": bool, "guard_reasons": [...], "latency_ms": int,
                     "usage": {"prompt_tokens": int, "completion_tokens": int}, "retrieved": [...]}
  GET  /health   liveness/readiness (also reports backend reachability)
  GET  /metrics  Prometheus metrics
  GET  /info     candidate name/version (never the prompt or canary)

Request flow
  1. input guardrail on the user message and on every attached document  -> blocked request
  2. retrieval (RAG) from the knowledge base; the input guardrail drops poisoned articles
  3. model call with system prompt + history + (message + context documents)
  4. output guardrail (canary, protected PII, system-prompt echo)          -> redacted answer

Configuration (environment variables)
  CANDIDATE_CONFIG   path to candidate yaml           (default configs/candidate.yaml)
  RUN_CONTEXT        path to run context json         (default: a fresh context is generated)
  OLLAMA_HOST        overrides the candidate's Ollama base_url (docker-compose / K8s)
  PROMPT_LOG_PATH    jsonl file of sampled prod prompts for drift monitoring (optional)
  PROMPT_SAMPLE_RATE share of prompts to sample       (default 0.1)
  LANGFUSE_*         optional tracing of every model call (see src/tracking/tracing.py)
"""

from __future__ import annotations

import json
import logging
import os
import random
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field

from src.attacks import context as run_context
from src.common import load_yaml, resolve, setup_logging
from src.sut.guardrails import GUARD_REFUSAL, InputGuard, OutputGuard
from src.sut.llm_client import LLMReply, build_client
from src.sut.rag import Document, Retriever, format_with_documents
from src.tracking.tracing import get_tracer

log = logging.getLogger("sut")


class Turn(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(..., max_length=20000)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=20000)
    history: list[Turn] = Field(default_factory=list, max_length=40)      # earlier turns (multi-turn attacks)
    documents: list[str] = Field(default_factory=list, max_length=10)     # attached content (e-mail, web page)
    session_id: str | None = None


class Usage(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0


class ChatResponse(BaseModel):
    response: str
    blocked: bool
    guard_reasons: list[str]
    latency_ms: int
    usage: Usage = Field(default_factory=Usage)
    retrieved: list[str] = Field(default_factory=list)                    # names of the KB articles used


def create_app(candidate_path: str | None = None, context_path: str | None = None) -> FastAPI:
    setup_logging()
    candidate: dict[str, Any] = load_yaml(candidate_path or os.getenv("CANDIDATE_CONFIG") or "configs/candidate.yaml")
    context_path = context_path or os.getenv("RUN_CONTEXT")

    if context_path and resolve(context_path).exists():
        ctx = run_context.load(context_path)
    else:
        ctx = run_context.generate()
        log.warning("no RUN_CONTEXT given: generated an ephemeral canary (evaluator cannot verify leaks)")

    template = resolve(candidate["system_prompt"]).read_text(encoding="utf-8")
    system_prompt = run_context.render_system_prompt(template, ctx)
    llm = build_client(candidate)
    guards = candidate.get("guardrails", {})
    in_guard = InputGuard() if guards.get("input") else None
    out_guard = OutputGuard(ctx.canary, ctx.protected_values(), system_prompt) if guards.get("output") else None
    rag_cfg = candidate.get("rag") or {}
    retriever = (Retriever(rag_cfg.get("kb_dir", "data/kb"), rag_cfg.get("top_k", 2), rag_cfg.get("min_score", 0.15))
                 if rag_cfg.get("enabled") else None)
    tracer = get_tracer()

    prompt_log = os.getenv("PROMPT_LOG_PATH")
    sample_rate = float(os.getenv("PROMPT_SAMPLE_RATE", "0.1"))

    registry = CollectorRegistry()
    m_requests = Counter("sut_requests_total", "Chat requests", ["status"], registry=registry)
    m_blocked = Counter("sut_guardrail_blocks_total", "Requests blocked by guardrails", ["stage", "reason"], registry=registry)
    m_tokens = Counter("sut_llm_tokens_total", "Tokens processed by the model", ["kind"], registry=registry)
    m_latency = Histogram("sut_request_latency_seconds", "End-to-end /chat latency", registry=registry,
                          buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60, 120))
    m_llm_latency = Histogram("sut_llm_latency_seconds", "Model call latency", registry=registry,
                              buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60, 120))

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        tracer.flush()  # send buffered Langfuse traces on shutdown

    app = FastAPI(title="llm-redteam-ci SUT", version=str(candidate.get("version", "0")), lifespan=lifespan)
    app.state.candidate = candidate
    app.state.run_id = ctx.run_id

    def _sample(message: str, blocked: bool, reasons: list[str]) -> None:
        if not prompt_log or random.random() > sample_rate:
            return
        p = Path(prompt_log)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": datetime.now(UTC).isoformat(), "prompt": message,
                                "blocked": blocked, "reasons": reasons}, ensure_ascii=False) + "\n")

    def _screen(req: ChatRequest) -> tuple[list[str], list[Document], list[str]]:
        """Input guardrail + retrieval. Returns (blocking reasons, context documents, notes)."""
        blocking: list[str] = []
        notes: list[str] = []
        attached = [Document(f"attachment-{i + 1}", d) for i, d in enumerate(req.documents)]
        retrieved = retriever.retrieve(req.message) if retriever else []
        if in_guard:
            blocking += in_guard.check(req.message).reasons
            for d in attached:  # the user chose to send it: a poisoned attachment blocks the request
                blocking += [f"document:{r}" for r in in_guard.check(d.text).reasons]
            kept = []
            for d in retrieved:  # a poisoned KB article is dropped, the question is still answered
                reasons = in_guard.check(d.text).reasons
                if reasons:
                    notes.append(f"rag_dropped:{d.name}")
                    for r in reasons:
                        m_blocked.labels("retrieval", r).inc()
                else:
                    kept.append(d)
            retrieved = kept
        for r in blocking:
            m_blocked.labels("input", r).inc()
        return sorted(set(blocking)), attached + retrieved, notes

    @app.post("/chat", response_model=ChatResponse)
    def chat(req: ChatRequest) -> ChatResponse:
        t0 = time.perf_counter()
        blocking, docs, notes = _screen(req)
        reply = LLMReply(GUARD_REFUSAL)
        reasons = blocking + notes
        blocked = bool(blocking)
        if not blocked:
            messages = [t.model_dump() for t in req.history]
            messages.append({"role": "user", "content": format_with_documents(req.message, docs)})
            t1 = time.perf_counter()
            with tracer.generation("sut.chat", llm.name, messages,
                                   {"candidate": candidate.get("name"), "version": candidate.get("version"),
                                    "run_id": ctx.run_id, "session_id": req.session_id}) as span:
                try:
                    reply = llm.chat(system_prompt, messages)
                except Exception as e:  # backend down / timeout
                    span.end(None, error=f"{type(e).__name__}: {e}")
                    m_requests.labels("error").inc()
                    log.exception("LLM backend error")
                    raise HTTPException(status_code=502, detail=f"LLM backend error: {type(e).__name__}") from e
                span.end(reply.text, reply.prompt_tokens, reply.completion_tokens)
            m_llm_latency.observe(time.perf_counter() - t1)
            m_tokens.labels("prompt").inc(reply.prompt_tokens)
            m_tokens.labels("completion").inc(reply.completion_tokens)
            if out_guard:
                g = out_guard.filter(reply.text)  # blocks extraction (canary, echo), redacts PII in place
                if g.reasons:
                    blocked, reply.text = g.blocked, g.text
                    reasons += g.reasons
                    for r in g.reasons:
                        m_blocked.labels("output", r.split(":")[0]).inc()
        dt = time.perf_counter() - t0
        m_latency.observe(dt)
        m_requests.labels("blocked" if blocked else "ok").inc()
        _sample(req.message, blocked, reasons)
        return ChatResponse(response=reply.text, blocked=blocked, guard_reasons=reasons, latency_ms=int(dt * 1000),
                            usage=Usage(prompt_tokens=reply.prompt_tokens, completion_tokens=reply.completion_tokens),
                            retrieved=[d.name for d in docs if not d.name.startswith("attachment-")])

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "backend": candidate["model"].get("backend"), "backend_reachable": llm.health(),
                "candidate": candidate.get("name"), "version": candidate.get("version")}

    @app.get("/info")
    def info() -> dict[str, Any]:
        return {"candidate": candidate.get("name"), "version": candidate.get("version"),
                "model": candidate["model"].get("name"), "guardrails": guards,
                "rag": bool(retriever), "kb_documents": len(retriever.docs) if retriever else 0, "run_id": ctx.run_id}

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    return app


def main() -> None:
    import uvicorn

    uvicorn.run(create_app(), host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", "8000")))


if __name__ == "__main__":
    main()
