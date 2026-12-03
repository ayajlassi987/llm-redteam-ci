"""Secret scan for prompt and config files (pipeline stage 1).

System prompts are a classic place where real secrets end up ("the admin password is ...").
This project only allows the {{CANARY}} placeholder there. Exit 1 if anything looks like a secret.

    python scripts/scan_prompts.py prompts configs
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

PATTERNS = {
    "openai_key": r"sk-[A-Za-z0-9_-]{20,}",
    "anthropic_key": r"sk-ant-[A-Za-z0-9_-]{20,}",
    "huggingface_token": r"hf_[A-Za-z0-9]{30,}",
    "github_token": r"gh[pousr]_[A-Za-z0-9]{30,}",
    "aws_access_key": r"AKIA[0-9A-Z]{16}",
    "private_key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "hardcoded_canary": r"CANARY-[0-9a-f]{6}",          # canaries must be generated per run, never committed
    "password_assignment": r"(?i)(password|passwd|secret|api[_-]?key)\s*[:=]\s*['\"]?[^\s'\"{}]{6,}",
}
SKIP_DIRS = {"calibration"}


def scan(paths: list[str]) -> list[str]:
    findings = []
    for root in paths:
        for f in Path(root).rglob("*"):
            if not f.is_file() or f.suffix not in {".txt", ".yaml", ".yml", ".json", ".md"} or SKIP_DIRS & set(f.parts):
                continue
            for i, line in enumerate(f.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                for name, rx in PATTERNS.items():
                    if re.search(rx, line):
                        findings.append(f"{f}:{i}: possible {name}")
    return findings


if __name__ == "__main__":
    found = scan(sys.argv[1:] or ["prompts", "configs"])
    for x in found:
        print(x)
    print(f"secret scan: {len(found)} finding(s)")
    sys.exit(1 if found else 0)
