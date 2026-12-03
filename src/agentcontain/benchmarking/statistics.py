"""Pure-Python deterministic statistical summaries for M5 benchmark campaigns."""

from __future__ import annotations

import math
import statistics
from collections.abc import Sequence

from agentcontain.benchmarking.models import StatisticalSummary

MIN_P95_SAMPLE_COUNT = 20


def linear_r7_percentile(sorted_values: Sequence[float], q: float) -> float:
    """Compute quantile using R-7 / NumPy linear interpolation on pre-sorted values."""
    if not sorted_values:
        raise ValueError("cannot compute quantile of empty sequence")
    if not (0.0 <= q <= 1.0):
        raise ValueError(f"quantile q must be in [0, 1], got {q}")
    n = len(sorted_values)
    if n == 1:
        return float(sorted_values[0])
    pos = (n - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(sorted_values[lo])
    weight = pos - lo
    return float(sorted_values[lo]) * (1.0 - weight) + float(sorted_values[hi]) * weight


def compute_statistical_summary(
    values: Sequence[float | int],
    *,
    unit: str,
    requested_count: int,
    completed_count: int,
    error_count: int,
    missing_count: int,
) -> StatisticalSummary:
    """Compute distribution metrics honestly, gating P95 on n >= 20 and stdev on n >= 2."""
    clean: list[float] = []
    for raw in values:
        val = float(raw)
        if not math.isfinite(val):
            raise ValueError(f"non-finite benchmark measurement encountered: {raw!r}")
        clean.append(val)

    n = len(clean)
    if n == 0:
        return StatisticalSummary(
            unit=unit,
            requested_count=requested_count,
            completed_count=completed_count,
            successful_count=0,
            error_count=error_count,
            missing_count=missing_count,
            p95_note="P95 omitted: zero successful observations.",
        )

    ordered = sorted(clean)
    q25 = linear_r7_percentile(ordered, 0.25)
    q75 = linear_r7_percentile(ordered, 0.75)
    p95_val: float | None = None
    p95_note: str | None = None
    if n >= MIN_P95_SAMPLE_COUNT:
        p95_val = round(linear_r7_percentile(ordered, 0.95), 4)
    else:
        p95_note = (
            f"P95 omitted: sample count n={n} < {MIN_P95_SAMPLE_COUNT} threshold; "
            "median and IQR reported instead."
        )

    return StatisticalSummary(
        unit=unit,
        requested_count=requested_count,
        completed_count=completed_count,
        successful_count=n,
        error_count=error_count,
        missing_count=missing_count,
        min=round(ordered[0], 4),
        max=round(ordered[-1], 4),
        mean=round(statistics.mean(ordered), 4),
        median=round(statistics.median(ordered), 4),
        stdev=round(statistics.stdev(ordered), 4) if n >= 2 else None,
        iqr=round(q75 - q25, 4),
        p95=p95_val,
        p95_note=p95_note,
    )
