"""比赛实验使用的确定性描述统计、置信区间与异常值标注。"""
from __future__ import annotations

import math
import random
import statistics
from typing import Callable, Iterable


def percentile(values: Iterable[float], probability: float) -> float:
    ordered = sorted(float(value) for value in values)
    if not ordered:
        raise ValueError("统计样本不能为空")
    if not 0.0 <= probability <= 1.0:
        raise ValueError("分位概率必须位于 0 到 1")
    position = (len(ordered) - 1) * probability
    low = math.floor(position); high = math.ceil(position)
    if low == high:
        return ordered[low]
    weight = position - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def bootstrap_ci(
    values: Iterable[float], *, confidence: float = 0.95, rounds: int = 5000,
    seed: int = 20261105, statistic: Callable[[list[float]], float] = statistics.median,
) -> tuple[float, float]:
    sample = [float(value) for value in values]
    if not sample:
        raise ValueError("统计样本不能为空")
    if not 0.5 < confidence < 1.0 or rounds < 100:
        raise ValueError("confidence 必须位于 0.5 到 1，bootstrap 轮数至少 100")
    generator = random.Random(seed)
    estimates = [
        float(statistic([sample[generator.randrange(len(sample))] for _ in sample]))
        for _ in range(rounds)
    ]
    alpha = (1.0 - confidence) / 2.0
    return percentile(estimates, alpha), percentile(estimates, 1.0 - alpha)


def tukey_outlier_indices(values: Iterable[float]) -> list[int]:
    sample = [float(value) for value in values]
    if len(sample) < 4:
        return []
    q1, q3 = percentile(sample, 0.25), percentile(sample, 0.75)
    spread = q3 - q1
    low, high = q1 - 1.5 * spread, q3 + 1.5 * spread
    return [index for index, value in enumerate(sample) if value < low or value > high]


def describe(values: Iterable[float]) -> dict[str, object]:
    sample = [float(value) for value in values]
    if not sample:
        raise ValueError("统计样本不能为空")
    ci_low, ci_high = bootstrap_ci(sample)
    outliers = tukey_outlier_indices(sample)
    return {
        "count": len(sample), "mean": statistics.fmean(sample),
        "median": statistics.median(sample),
        "stdev": statistics.stdev(sample) if len(sample) > 1 else 0.0,
        "min": min(sample), "p95": percentile(sample, 0.95), "max": max(sample),
        "median_bootstrap_95_ci": [ci_low, ci_high],
        "tukey_outlier_indices": outliers,
        "tukey_outlier_values": [sample[index] for index in outliers],
        "outliers_removed_from_primary_statistics": False,
    }


def paired_percent_overheads(baseline: Iterable[float], measured: Iterable[float]) -> list[float]:
    first, second = list(baseline), list(measured)
    if len(first) != len(second) or not first:
        raise ValueError("配对样本数量必须相等且非空")
    if any(float(value) <= 0 for value in first):
        raise ValueError("基线样本必须大于 0")
    return [(float(second[i]) - float(first[i])) / float(first[i]) * 100.0 for i in range(len(first))]
