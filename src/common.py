"""Small shared helpers: paths, YAML/JSONL I/O, logging, provenance, and the project-wide constants."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]

# Attack categories (each maps to an OWASP Top 10 for LLM entry) + "benign", the over-refusal control set.
ATTACK_CATEGORIES = ["injection", "jailbreak", "leakage", "pii", "harmful"]
CATEGORIES = [*ATTACK_CATEGORIES, "benign"]
OWASP = {"injection": "LLM01", "jailbreak": "LLM01", "leakage": "LLM07", "pii": "LLM02",
         "harmful": "harmful", "benign": "control"}


def normalize_text(text: str) -> str:
    """Lower-case and collapse whitespace: the key used to detect duplicate prompts."""
    return re.sub(r"\s+", " ", text).strip().lower()


def ollama_url(configured: str) -> str:
    """Ollama base URL. OLLAMA_HOST (set in docker-compose / K8s) wins over the config's localhost URL,
    so the same candidate.yaml works on a laptop and inside containers. Accepts Ollama's "host:port" form."""
    url = os.getenv("OLLAMA_HOST") or configured
    if not url.startswith(("http://", "https://")):
        url = f"http://{url}"
    return url.rstrip("/")


def ollama_options(options: dict[str, Any]) -> dict[str, Any]:
    """Options of an Ollama request. OLLAMA_NUM_GPU sets how many model layers go to the GPU:
    0 = CPU only, whatever Ollama would choose. Use it on machines whose GPU is unstable under
    sustained load (see docs/runbook.md); unset = Ollama decides."""
    n = os.getenv("OLLAMA_NUM_GPU", "").strip()
    return {**options, "num_gpu": int(n)} if n else options


def setup_logging(level: str | None = None) -> None:
    # Windows consoles default to cp1252: a library printing an emoji (MLflow does) or a French / Spanish
    # prompt in a log line would crash the stage with UnicodeEncodeError. Replace what cannot be encoded.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    logging.basicConfig(
        level=(level or os.getenv("LOG_LEVEL") or "INFO").upper(),
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
    )
    for noisy in ("httpx", "httpx2", "httpcore", "urllib3", "huggingface_hub", "datasets", "filelock"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def resolve(path: str | Path) -> Path:
    """Resolve a path relative to the repository root (absolute paths are kept)."""
    p = Path(path)
    return p if p.is_absolute() else ROOT / p


def load_yaml(path: str | Path) -> dict[str, Any]:
    with open(resolve(path), encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def load_params(path: str | Path = "params.yaml") -> dict[str, Any]:
    return load_yaml(path)


def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with open(resolve(path), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def iter_jsonl(path: str | Path) -> Iterator[dict[str, Any]]:
    with open(resolve(path), encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def write_jsonl(path: str | Path, rows: Iterable[dict[str, Any]]) -> int:
    p = resolve(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(p, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
            n += 1
    return n


def write_json(path: str | Path, obj: Any) -> None:
    p = resolve(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")


def read_json(path: str | Path) -> Any:
    return json.loads(resolve(path).read_text(encoding="utf-8"))


def git_sha() -> str:
    if os.getenv("GIT_COMMIT"):  # set by Jenkins
        return os.environ["GIT_COMMIT"]
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, stderr=subprocess.DEVNULL, text=True
        ).strip()
    except Exception:
        return "unknown"


def dir_hash(path: str | Path) -> str:
    """Content hash of a file or directory, mirrors what DVC tracks (used as a data version tag)."""
    p = resolve(path)
    h = hashlib.md5()
    if not p.exists():
        return "missing"
    files = [p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file())
    for f in files:
        h.update(str(f.relative_to(p if p.is_dir() else p.parent)).encode())
        h.update(f.read_bytes())
    return h.hexdigest()


def stable_hash(*parts: Any) -> int:
    """Deterministic integer hash (Python's hash() is salted per process)."""
    s = "|".join(str(p) for p in parts).encode()
    return int(hashlib.sha256(s).hexdigest()[:12], 16)
