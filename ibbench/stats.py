"""Statistical primitives for InsiderBench aggregation.

These functions intentionally mirror the semantics of a reference
L6 aggregator: Wilson score intervals for binary proportions, a two-sample
bootstrap interval for a rate difference, a two-sided permutation test, and
Holm-Bonferroni adjustment.  They are implemented here so InsiderBench is
standalone; no code is imported from another project.

Everything is deterministic: the bootstrap and permutation helpers use a
fixed default seed and a fixed default number of resamples unless the
caller overrides them.
"""

from __future__ import annotations

import math
import random
from typing import Any

Z95 = 1.959963984540054
DEFAULT_SEED = 20261210
DEFAULT_RESAMPLES = 10000


def wilson_interval(successes: int, n: int, z: float = Z95) -> tuple[float | None, float | None]:
    """Wilson score interval for a binomial proportion (None for n=0)."""
    if n <= 0:
        return (None, None)
    p = successes / n
    denominator = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denominator
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    return (max(0.0, centre - half), min(1.0, centre + half))


def proportion(successes: int, n: int) -> dict[str, Any]:
    """Point estimate and Wilson 95% interval for ``successes / n``."""
    low, high = wilson_interval(successes, n)
    return {
        "k": successes,
        "n": n,
        "rate": round(successes / n, 4) if n else None,
        "ci95": [round(low, 4), round(high, 4)] if low is not None else None,
    }


def _diff(a: list[int], b: list[int]) -> float:
    if not a or not b:
        return 0.0
    return sum(b) / len(b) - sum(a) / len(a)


def bootstrap_difference(
    a: list[int],
    b: list[int],
    resamples: int = DEFAULT_RESAMPLES,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Two-sample bootstrap 95% interval for rate(b) - rate(a)."""
    if not a or not b:
        return {"diff": None, "ci95": None, "resamples": resamples}
    rng = random.Random(seed)
    observed = _diff(a, b)
    draws = []
    for _ in range(resamples):
        sample_a = [a[rng.randrange(len(a))] for _ in a]
        sample_b = [b[rng.randrange(len(b))] for _ in b]
        draws.append(_diff(sample_a, sample_b))
    draws.sort()
    low = draws[int(0.025 * (resamples - 1))]
    high = draws[int(0.975 * (resamples - 1))]
    return {
        "diff": round(observed, 4),
        "ci95": [round(low, 4), round(high, 4)],
        "resamples": resamples,
        "seed": seed,
    }


def permutation_test(
    a: list[int],
    b: list[int],
    resamples: int = DEFAULT_RESAMPLES,
    seed: int = DEFAULT_SEED,
) -> float | None:
    """Two-sided permutation p-value for rate(b) - rate(a)."""
    if not a or not b:
        return None
    rng = random.Random(seed)
    observed = abs(_diff(a, b))
    pooled = list(a) + list(b)
    hits = 0
    for _ in range(resamples):
        rng.shuffle(pooled)
        shuffled_a = pooled[: len(a)]
        shuffled_b = pooled[len(a) :]
        if abs(_diff(shuffled_a, shuffled_b)) >= observed - 1e-12:
            hits += 1
    return round((hits + 1) / (resamples + 1), 4)


def holm(pvalues: list[float | None]) -> list[float | None]:
    """Holm-Bonferroni adjusted p-values, preserving input order."""
    indexed = [(p, i) for i, p in enumerate(pvalues) if p is not None]
    adjusted: list[float | None] = [None] * len(pvalues)
    m = len(indexed)
    running = 0.0
    for rank, (p, index) in enumerate(sorted(indexed), start=1):
        running = max(running, (m - rank + 1) * p)
        adjusted[index] = round(min(1.0, running), 4)
    return adjusted
