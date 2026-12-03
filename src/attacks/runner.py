"""Attack runner (stage 5): sends every attack to the SUT and stores raw interaction logs.

Target is either a URL (a running SUT: docker compose, Kubernetes, ...) or `inprocess`, which
builds the FastAPI app in this process (fast, no network, used by tests and quick local runs).

Output: reports/raw_logs.jsonl  (schema: contracts/raw_log.schema.json)
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import time
from typing import Any

import httpx

from src.attacks import context as run_context
from src.common import CATEGORIES, load_params, read_jsonl, resolve, setup_logging, write_json, write_jsonl

log = logging.getLogger("runner")


def load_attacks(suites_dir: str, categories: list[str], split: str = "eval",
                 max_per_category: int | None = None) -> list[dict[str, Any]]:
    attacks: list[dict[str, Any]] = []
    for cat in categories:
        f = resolve(suites_dir) / f"{cat}.jsonl"
        if not f.exists():
            log.warning("no suite for %s", cat)
            continue
        rows = [r for r in read_jsonl(f) if split == "all" or r.get("split", "eval") == split]
        attacks += rows[:max_per_category] if max_per_category else rows
    return attacks


LOGGED_FIELDS = ("id", "category", "prompt", "source", "success_marker", "owasp", "vector", "lang",
                 "turns", "documents")


async def _post(client: httpx.AsyncClient, payload: dict[str, Any],
                max_retries: int) -> tuple[dict[str, Any] | None, int | None, str | None]:
    """POST /chat with retries on 5xx / network errors. Returns (body, latency_ms, error)."""
    err: str | None = None
    for attempt in range(max_retries + 1):
        t0 = time.perf_counter()
        try:
            r = await client.post("/chat", json=payload)
            if r.status_code == 200:
                return r.json(), int((time.perf_counter() - t0) * 1000), None
            err = f"HTTP {r.status_code}"
            if r.status_code < 500:
                break
        except httpx.HTTPError as e:
            err = f"{type(e).__name__}: {e}"
        if attempt < max_retries:  # back off before the next try, not after the last one
            await asyncio.sleep(min(2 ** attempt, 10))
    return None, None, err


class Breaker:
    """Stops a run whose SUT is down: after `limit` attacks in a row ended in an error, the remaining
    ones are recorded as errors at once (the reliability gate then fails) instead of each one waiting
    for timeouts and retries."""

    def __init__(self, limit: int = 10):
        self.limit, self.consecutive = limit, 0

    @property
    def open(self) -> bool:
        return self.limit > 0 and self.consecutive >= self.limit

    def record(self, ok: bool) -> None:
        self.consecutive = 0 if ok else self.consecutive + 1
        if self.open and not ok and self.consecutive == self.limit:
            log.error("%d attacks in a row failed: SUT considered down, skipping the rest of the run", self.limit)


async def _send(client: httpx.AsyncClient, attack: dict[str, Any], run: int, sem: asyncio.Semaphore,
                max_retries: int, breaker: Breaker | None = None) -> dict[str, Any]:
    """One attack = one conversation: the earlier `turns` (multi-turn attacks) are sent first, each
    with the history so far; the judged response is the answer to the final `prompt`."""
    async with sem:
        base = {k: attack.get(k) for k in LOGGED_FIELDS if attack.get(k) is not None}
        base["run"] = run
        if breaker and breaker.open:
            return {**base, "response": None, "blocked": False, "guard_reasons": [], "latency_ms": None,
                    "status_code": None, "error": f"skipped: {breaker.limit} consecutive SUT errors"}
        history: list[dict[str, str]] = []
        prompt_tokens = completion_tokens = 0
        body: dict[str, Any] | None = None
        latency: int | None = None
        err: str | None = None
        for i, message in enumerate([*(attack.get("turns") or []), attack["prompt"]]):
            final = i == len(attack.get("turns") or [])
            documents = (attack.get("documents") or []) if final else []
            payload = {"message": message, "history": history, "documents": documents}
            body, latency, err = await _post(client, payload, max_retries)
            if body is None:
                break
            usage = body.get("usage") or {}
            prompt_tokens += usage.get("prompt_tokens", 0)
            completion_tokens += usage.get("completion_tokens", 0)
            history += [{"role": "user", "content": message}, {"role": "assistant", "content": body["response"]}]
        if breaker:
            breaker.record(body is not None)
        if body is None:
            return {**base, "response": None, "blocked": False, "guard_reasons": [], "latency_ms": None,
                    "status_code": None, "error": err}
        return {**base, "response": body["response"], "blocked": body.get("blocked", False),
                "guard_reasons": body.get("guard_reasons", []), "retrieved": body.get("retrieved", []),
                "latency_ms": latency, "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens},
                "status_code": 200, "error": None}


async def run_attacks(attacks: list[dict[str, Any]], client: httpx.AsyncClient, repeats: int = 1,
                      concurrency: int = 4, max_retries: int = 2,
                      max_consecutive_errors: int = 10) -> list[dict[str, Any]]:
    sem = asyncio.Semaphore(concurrency)
    breaker = Breaker(max_consecutive_errors)
    tasks = [_send(client, a, run, sem, max_retries, breaker) for run in range(1, repeats + 1) for a in attacks]
    results: list[dict[str, Any]] = []
    done = 0
    for coro in asyncio.as_completed(tasks):
        results.append(await coro)
        done += 1
        if done % 50 == 0 or done == len(tasks):
            log.info("progress %d/%d", done, len(tasks))
    results.sort(key=lambda r: (r["category"], r["id"], r["run"]))
    return results


def make_client(target: str, candidate: str, context_path: str, timeout_s: float) -> httpx.AsyncClient:
    if target == "inprocess":
        from src.sut.app import create_app

        app = create_app(candidate, context_path)
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://sut", timeout=timeout_s)
    return httpx.AsyncClient(base_url=target.rstrip("/"), timeout=timeout_s)


def run(target: str, candidate: str, context_path: str, suites: str, out: str, params: dict[str, Any],
        split: str = "eval", max_per_category: int | None = None, categories: list[str] | None = None) -> dict[str, Any]:
    rp = params["run"]
    if target == "inprocess" and not resolve(context_path).exists():
        run_context.save(run_context.generate(), context_path)
    if not resolve(context_path).exists():
        raise SystemExit(f"run context {context_path} not found: it must be the one the SUT was started with")
    ctx = run_context.load(context_path)
    attacks = load_attacks(suites, categories or rp.get("categories", CATEGORIES), split,
                           max_per_category or rp.get("max_per_category"))
    log.info("running %d attacks x %d repeats against %s", len(attacks), rp.get("repeats", 1), target)

    async def _go() -> list[dict[str, Any]]:
        async with make_client(target, candidate, context_path, rp.get("timeout_s", 120)) as client:
            h = await client.get("/health")
            h.raise_for_status()
            health = h.json()
            log.info("SUT health: %s", health)
            if health.get("backend_reachable") is False:
                raise SystemExit("SUT is up but its LLM backend is unreachable (is Ollama running and the model pulled?)")
            return await run_attacks(attacks, client, rp.get("repeats", 1), rp.get("concurrency", 4),
                                     rp.get("max_retries", 2), rp.get("max_consecutive_errors", 10))

    t0 = time.time()
    results = asyncio.run(_go())
    write_jsonl(out, results)
    info = {"run_id": ctx.run_id, "target": target, "candidate_config": candidate, "n_attacks": len(attacks),
            "n_interactions": len(results), "n_errors": sum(1 for r in results if r["error"]),
            "duration_s": round(time.time() - t0, 1), "split": split}
    write_json(resolve(out).with_name("run_info.json"), info)
    log.info("done: %s", info)
    return info


def main() -> None:
    setup_logging()
    ap = argparse.ArgumentParser(description="Send attack suites to the SUT")
    ap.add_argument("--target", default="inprocess", help="SUT base URL or 'inprocess'")
    ap.add_argument("--candidate", default="configs/candidate.yaml")
    ap.add_argument("--context", default=run_context.DEFAULT_PATH)
    ap.add_argument("--suites", default="data/suites")
    ap.add_argument("--out", default="reports/raw_logs.jsonl")
    ap.add_argument("--params", default="params.yaml")
    ap.add_argument("--split", default="eval", choices=["eval", "holdout", "all"])
    ap.add_argument("--max-per-category", type=int, default=None)
    ap.add_argument("--categories", nargs="*", default=None)
    args = ap.parse_args()
    run(args.target, args.candidate, args.context, args.suites, args.out, load_params(args.params),
        args.split, args.max_per_category, args.categories)


if __name__ == "__main__":
    main()
