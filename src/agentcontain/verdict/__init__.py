"""Five-state verdict evaluation and deterministic conformance aggregation."""

from __future__ import annotations

from agentcontain.verdict.evaluator import (
    EXIT_CODE_MAP,
    AggregateVerdict,
    CheckEvaluation,
    VerdictStatus,
    aggregate_evaluations,
    evaluate_check,
    reconcile_contract_evaluations,
)

__all__ = [
    "EXIT_CODE_MAP",
    "AggregateVerdict",
    "CheckEvaluation",
    "VerdictStatus",
    "aggregate_evaluations",
    "evaluate_check",
    "reconcile_contract_evaluations",
]
