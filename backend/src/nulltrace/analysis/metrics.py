"""Метрики дифференциального анализа (REQ-026, `REQUIREMENTS.md` §7, D-021).

Вычисления — точные (`fractions.Fraction`); в API значение передаётся числом с плавающей точкой,
округлённым до `PRECISION` знаков после запятой (банковское округление `round(Fraction, n)`:
половина — к чётному). Точное значение восстанавливается из целых счётчиков, которые передаются
вместе с метрикой: J = `common_count / union_count`, Δ = `(candidate_count - baseline_count) /
baseline_count`. NaN, бесконечность и деление на ноль исключены.

Особые случаи:
- J = 1, если оба множества пусты (совпадают);
- Δ = 0, если оба счётчика равны 0; Δ = null (не определено), если baseline = 0 и candidate > 0;
  Δ = -1, если baseline > 0 и candidate = 0 (следует из формулы).
"""

from __future__ import annotations

from collections.abc import Hashable, Iterable
from dataclasses import dataclass
from fractions import Fraction

PRECISION = 6


def to_float(value: Fraction) -> float:
    """Точное значение → число с `PRECISION` знаками (детерминированно, без NaN/inf)."""
    return float(round(value, PRECISION))


def jaccard(common: int, union: int) -> Fraction:
    if common < 0 or union < 0 or common > union:
        raise ValueError("jaccard counts")
    if union == 0:
        return Fraction(1)
    return Fraction(common, union)


def relative_change(baseline: int, candidate: int) -> Fraction | None:
    if baseline < 0 or candidate < 0:
        raise ValueError("relative change counts")
    if baseline == 0:
        return Fraction(0) if candidate == 0 else None
    return Fraction(candidate - baseline, baseline)


@dataclass(frozen=True, slots=True)
class SetMetrics:
    """Метрики двух множеств ключей: baseline B и candidate C."""

    baseline_count: int
    candidate_count: int
    baseline_only_count: int
    candidate_only_count: int
    common_count: int
    union_count: int
    jaccard_exact: Fraction
    relative_change_exact: Fraction | None

    @property
    def jaccard_similarity(self) -> float:
        return to_float(self.jaccard_exact)

    @property
    def relative_change(self) -> float | None:
        exact = self.relative_change_exact
        return None if exact is None else to_float(exact)


def set_metrics(baseline: Iterable[Hashable], candidate: Iterable[Hashable]) -> SetMetrics:
    b, c = set(baseline), set(candidate)
    common = len(b & c)
    union = len(b | c)
    return SetMetrics(
        baseline_count=len(b),
        candidate_count=len(c),
        baseline_only_count=len(b - c),
        candidate_only_count=len(c - b),
        common_count=common,
        union_count=union,
        jaccard_exact=jaccard(common, union),
        relative_change_exact=relative_change(len(b), len(c)),
    )
