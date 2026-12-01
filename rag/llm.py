from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from groq import Groq

from config import DEFAULT_MODEL
from rag.retriever import RetrievedChunk

if TYPE_CHECKING:
    from config import Settings

AI_UNAVAILABLE_MESSAGE = "AI service is not configured / temporarily unavailable."


class AIServiceUnavailableError(RuntimeError):
    """Raised when the configured LLM service cannot be used (no silent fallback)."""


def _format_context(context_chunks: list[RetrievedChunk]) -> str:
    return "\n\n".join(
        f"[{item.chunk.source} — {(item.chunk.metadata or {}).get('location', 'Document')}]\n{item.chunk.text}"
        for item in context_chunks
    )


def _build_prompts(query: str, context_chunks: list[RetrievedChunk]) -> tuple[str, str]:
    formatted_context = _format_context(context_chunks)
    system_prompt = (
        "You are TrustGate Assistant, a helpful document Q&A assistant. "
        "Answer the user's question using ONLY the provided context snippets. "
        "Cite the source document name when possible. If the answer is not present "
        "in the context, clearly say you do not have enough information."
    )
    user_prompt = (
        f"Context:\n{formatted_context}\n\n"
        f"Question: {query}\n\n"
        "Answer concisely and cite the relevant source(s):"
    )
    return system_prompt, user_prompt


class BaseLLM(ABC):
    @property
    @abstractmethod
    def name(self) -> str:
        raise NotImplementedError

    @abstractmethod
    def generate(self, query: str, context_chunks: list[RetrievedChunk]) -> str:
        raise NotImplementedError


class UnavailableLLM(BaseLLM):
    """Explicit placeholder LLM when AI service is missing/unconfigured (never returns fake answers)."""

    def __init__(self, reason: str = AI_UNAVAILABLE_MESSAGE) -> None:
        self._reason = reason

    @property
    def name(self) -> str:
        return "Cloud Groq (Not Configured)"

    def generate(self, query: str, context_chunks: list[RetrievedChunk]) -> str:
        _ = (query, context_chunks)
        raise AIServiceUnavailableError(self._reason)


class GroqLLM(BaseLLM):
    """Groq-hosted Cloud LLM client."""

    def __init__(self, api_key: str, model: str = DEFAULT_MODEL) -> None:
        if not api_key or api_key.strip() == "your_groq_api_key_here":
            raise ValueError(AI_UNAVAILABLE_MESSAGE)
        self._model = model
        self._client = Groq(api_key=api_key.strip())

    @property
    def name(self) -> str:
        return f"Cloud Groq ({self._model})"

    def generate(self, query: str, context_chunks: list[RetrievedChunk]) -> str:
        if not context_chunks:
            return "No document context is loaded. Upload or load documents before asking a question."

        system_prompt, user_prompt = _build_prompts(query, context_chunks)
        completion = self._client.chat.completions.create(
            model=self._model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.2,
        )
        return (completion.choices[0].message.content or "").strip()


def build_llm(settings: Settings) -> tuple[BaseLLM, str | None]:
    """Return Cloud Groq LLM if configured, otherwise UnavailableLLM with a visible error notice."""
    if not settings.has_groq_key:
        return UnavailableLLM(AI_UNAVAILABLE_MESSAGE), AI_UNAVAILABLE_MESSAGE

    return GroqLLM(api_key=settings.groq_api_key, model=settings.groq_model), None
