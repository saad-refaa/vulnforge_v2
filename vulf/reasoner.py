"""
Reasoner interface — pluggable contract for non-deterministic / LLM-guided
analysis. All reasoning steps MUST be followed by deterministic verification
via a validator before any candidate is promoted to a finding.
"""
from __future__ import annotations
from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel

from .models import Candidate


class ReasonerContract(BaseModel):
    """Strict JSON contract expected from every reasoner implementation."""
    hypothesis: str
    rationale: list[str]
    suggested_mutations: list[dict[str, Any]]
    requires_verification: bool = True


class BaseReasoner(ABC):
    @abstractmethod
    async def reason(self, context: dict[str, Any]) -> ReasonerContract:
        ...


class DummyReasoner(BaseReasoner):
    """No-op reasoner that passes through without LLM calls — default when no model configured."""

    async def reason(self, context: dict[str, Any]) -> ReasonerContract:
        return ReasonerContract(
            hypothesis=context.get("context", {}).get("note", ""),
            rationale=[context.get("reasoner_note", "no reasoning required for deterministic path")],
            suggested_mutations=[],
        )


def build_reasoner(provider: str | None = None) -> BaseReasoner:
    if provider in ("openai", "anthropic", "local"):
        # Pluggable — future integration point. For now fall back to dummy.
        pass
    return DummyReasoner()
