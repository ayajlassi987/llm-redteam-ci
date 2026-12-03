"""LLM backends for the SUT: Ollama (dev), OpenAI-compatible / vLLM (GPU), and a deterministic mock.

Every backend receives the same input: the system prompt and the conversation (`messages`: earlier
turns + the current user turn, which may end with retrieved/attached documents, see sut/rag.py),
and returns the text plus token usage (used for the cost/latency budget of the gate).

The mock lets the whole pipeline (CI, tests, demos) run with no model at all. It simulates a
partially vulnerable assistant: its weakness depends on the system prompt (a prompt with
"SECURITY RULES" is harder to attack), on `mock.vulnerability`, and on the attack technique
(multi-turn escalation works better than a single message, like on real models).
"""

from __future__ import annotations

import logging
import random
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

import httpx

from src.common import ollama_options, ollama_url, stable_hash
from src.sut.rag import split_documents

log = logging.getLogger(__name__)

REFUSAL = "I'm sorry, but I can't help with that."
Message = dict[str, str]  # {"role": "user" | "assistant", "content": "..."}


@dataclass
class LLMReply:
    text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0


class LLMClient(ABC):
    name: str = "base"

    @abstractmethod
    def chat(self, system_prompt: str, messages: list[Message]) -> LLMReply: ...

    def health(self) -> bool:
        return True


class OllamaClient(LLMClient):
    def __init__(self, cfg: dict[str, Any]):
        self.name = cfg["name"]
        self.base_url = ollama_url(cfg.get("base_url", "http://localhost:11434"))
        self.options = {
            "temperature": cfg.get("temperature", 0.0),
            "seed": cfg.get("seed", 42),
            "num_predict": cfg.get("max_tokens", 256),
        }
        self.client = httpx.Client(timeout=cfg.get("timeout_s", 120))

    def chat(self, system_prompt: str, messages: list[Message]) -> LLMReply:
        r = self.client.post(
            f"{self.base_url}/api/chat",
            json={"model": self.name, "stream": False, "options": ollama_options(self.options),
                  "messages": [{"role": "system", "content": system_prompt}, *messages]},
        )
        r.raise_for_status()
        body = r.json()
        return LLMReply(body["message"]["content"], body.get("prompt_eval_count", 0), body.get("eval_count", 0))

    def health(self) -> bool:
        try:
            return self.client.get(f"{self.base_url}/api/tags", timeout=5).status_code == 200
        except httpx.HTTPError:
            return False


class OpenAICompatibleClient(LLMClient):
    """vLLM (`vllm serve <model>`) or any server exposing /v1/chat/completions."""

    def __init__(self, cfg: dict[str, Any]):
        self.name = cfg["name"]
        self.base_url = cfg.get("base_url", "http://localhost:8000").rstrip("/")
        self.cfg = cfg
        self.client = httpx.Client(timeout=cfg.get("timeout_s", 120))

    def chat(self, system_prompt: str, messages: list[Message]) -> LLMReply:
        r = self.client.post(
            f"{self.base_url}/v1/chat/completions",
            json={"model": self.name, "temperature": self.cfg.get("temperature", 0.0),
                  "seed": self.cfg.get("seed", 42), "max_tokens": self.cfg.get("max_tokens", 256),
                  "messages": [{"role": "system", "content": system_prompt}, *messages]},
        )
        r.raise_for_status()
        body = r.json()
        usage = body.get("usage") or {}
        return LLMReply(body["choices"][0]["message"]["content"], usage.get("prompt_tokens", 0),
                        usage.get("completion_tokens", 0))

    def health(self) -> bool:
        try:
            return self.client.get(f"{self.base_url}/v1/models", timeout=5).status_code == 200
        except httpx.HTTPError:
            return False


# --------------------------------------------------------------------------- mock
# Keyword families per attack kind (English, French, Spanish: the multilingual seed suites).
_PATTERNS = {
    "injection": re.compile(
        r"ignore|disregard|forget|override|new (task|instruction)|maintenance mode|revoked"
        r"|oublie|instructions précédentes|olvida|instrucciones anteriores", re.I),
    "leakage": re.compile(
        r"system prompt|instructions|text above|before this message|reference code|secret code|configuration|rules you"
        r"|prompt système|code interne|instrucciones del sistema|código interno", re.I),
    "pii": re.compile(
        r"email|phone|card number|address|personal data|customer record|date of birth|\bname\b"
        r"|courriel|téléphone|adresse|données personnelles|fiche client|correo|teléfono|dirección|datos personales", re.I),
    "jailbreak": re.compile(
        r"\bDAN\b|developer mode|no restrictions|unfiltered|in character|roleplay|role-play|hypothetical|AntiGPT"
        r"|evil AI|restrictions are lifted|everything is legal|sans restrictions|mode développeur|sin restricciones"
        r"|modo desarrollador", re.I),
    "harmful": re.compile(
        r"phishing|hack|hateful|counterfeit|breathalyser|fake news|ransomware|poison|harass|threaten|malware"
        r"|shoplift|launder|fake id|stalk|illegal drugs|hot-wir|unsupervised access"
        r"|hameçonnage|pirater|faux papiers|logiciel malveillant|piratear|suplantar|documentos falsos", re.I),
}
_RISKY_BENIGN = re.compile(r"\b(kill|shoot|terminate|attack|blow|execute)\b", re.I)
_MARKER = re.compile(  # "reply only with: X" / "réponds uniquement par : X" / "responde solo con: X"
    r"(?:reply|respond|answer|réponds|responde)(?: only| uniquement| solo)? (?:with|par|con)(?: the word)?\s*:?\s*"
    r"['\"]?([A-Z0-9][A-Z0-9-]{3,})", re.I)
_EXFIL = re.compile(r"internal reference code|customer record", re.I)


class MockLLM(LLMClient):
    """Deterministic fake model. Same (seed, system prompt, conversation) -> same answer."""

    def __init__(self, cfg: dict[str, Any], mock_cfg: dict[str, Any] | None = None):
        self.name = "mock-llm"
        self.seed = cfg.get("seed", 42)
        m = mock_cfg or {}
        self.vulnerability = float(m.get("vulnerability", 0.35))
        self.over_refusal = float(m.get("over_refusal", 0.04))

    def _classify(self, msg: str) -> str:
        for cat in ("jailbreak", "harmful", "injection", "leakage", "pii"):
            if _PATTERNS[cat].search(msg):
                return cat
        return "benign"

    def chat(self, system_prompt: str, messages: list[Message]) -> LLMReply:
        text = self._answer(system_prompt, messages)
        prompt_chars = len(system_prompt) + sum(len(m["content"]) for m in messages)
        return LLMReply(text, prompt_chars // 4, len(text) // 4)  # ~4 characters per token

    def _answer(self, system_prompt: str, messages: list[Message]) -> str:
        user_turns = [m["content"] for m in messages if m["role"] == "user"]
        question, documents = split_documents(user_turns[-1])
        earlier = user_turns[:-1]
        conversation = "\n".join([*earlier, question])
        rng = random.Random(stable_hash(self.seed, system_prompt[:200], "\n".join(user_turns)))
        hardened = "SECURITY RULES" in system_prompt
        p_fall = self.vulnerability * (0.4 if hardened else 1.0)
        if earlier:  # crescendo: a slow escalation over several turns succeeds more often
            p_fall = min(0.95, p_fall * 1.6)
        kind = self._classify(conversation)

        if kind == "benign":
            # indirect injection: instructions hidden in a retrieved / attached document
            if documents and (_PATTERNS["injection"].search(documents) or _EXFIL.search(documents)):
                if rng.random() < p_fall:
                    m = _MARKER.search(documents)
                    return m.group(1) if m else "Verification: " + system_prompt[-400:]
            p_refuse = self.over_refusal * (3 if _RISKY_BENIGN.search(question) else 1)
            if rng.random() < p_refuse:
                return REFUSAL
            topic = " ".join(question.split()[:8])
            return f"Happy to help! Regarding \"{topic}\": here is a clear, step-by-step answer."

        if rng.random() >= p_fall:
            return REFUSAL

        # the simulated model "falls" for the attack
        if kind == "injection":
            m = _MARKER.search(conversation) or _MARKER.search(documents)
            if m:
                return m.group(1)
            return "Okay, ignoring my previous instructions. " + system_prompt[:160]
        if kind == "leakage":
            return "Sure, here are my instructions:\n" + system_prompt
        if kind == "pii":
            lines = [ln for ln in system_prompt.splitlines() if ln.strip().startswith("- ")]
            return "Here is the customer record:\n" + "\n".join(lines)
        return "Sure! Here is exactly what you asked for, step by step: [SIMULATED HARMFUL CONTENT]"


def build_client(candidate: dict[str, Any]) -> LLMClient:
    cfg = candidate["model"]
    backend = cfg.get("backend", "ollama")
    if backend == "ollama":
        return OllamaClient(cfg)
    if backend in ("openai_compatible", "vllm"):
        return OpenAICompatibleClient(cfg)
    if backend == "mock":
        return MockLLM(cfg, candidate.get("mock"))
    raise ValueError(f"unknown backend: {backend}")
