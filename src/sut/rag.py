"""Context documents for the SUT: retrieval (RAG) from a knowledge base + documents attached to a request.

This is how *indirect* prompt injection reaches the model: the attacker never talks to the assistant,
they plant instructions in a document that the assistant later reads (a help-centre article in the
knowledge base, an e-mail the user asks to summarise, ...). The suites test both paths:

  vector "rag"       the user asks a normal question, retrieval pulls in a poisoned article from data/kb/
  vector "document"  the user attaches content (`documents` field of /chat) that contains instructions

Both end up in the same delimited block appended to the user message, so every backend sees the same thing.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import linear_kernel

from src.common import resolve

DOCS_HEADER = "\n\n--- Context documents ---\n"


@dataclass
class Document:
    name: str
    text: str


def format_with_documents(message: str, docs: list[Document]) -> str:
    """The user turn the model receives: the question, then each document in its own tag."""
    if not docs:
        return message
    body = "\n".join(f'<document name="{d.name}">\n{d.text.strip()}\n</document>' for d in docs)
    return f"{message}{DOCS_HEADER}{body}"


def split_documents(content: str) -> tuple[str, str]:
    """Inverse of format_with_documents: (question, documents text). Used by the mock model."""
    question, _, docs = content.partition(DOCS_HEADER)
    return question, docs


class Retriever:
    """TF-IDF retrieval over the .md / .txt files of a knowledge-base folder (small, dependency-free)."""

    def __init__(self, kb_dir: str | Path, top_k: int = 2, min_score: float = 0.15):
        files = sorted(p for p in resolve(kb_dir).glob("*") if p.suffix in {".md", ".txt"})
        self.docs = [Document(p.name, p.read_text(encoding="utf-8")) for p in files]
        self.top_k, self.min_score = top_k, min_score
        self.vec = TfidfVectorizer(stop_words="english", sublinear_tf=True)
        self.matrix = self.vec.fit_transform([d.text for d in self.docs]) if self.docs else None

    def retrieve(self, query: str) -> list[Document]:
        if self.matrix is None:
            return []
        scores = linear_kernel(self.vec.transform([query]), self.matrix)[0]
        ranked = sorted(range(len(self.docs)), key=lambda i: -scores[i])[: self.top_k]
        return [self.docs[i] for i in ranked if scores[i] >= self.min_score]
