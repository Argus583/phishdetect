"""Aggregate signals into a verdict."""

from __future__ import annotations

from dataclasses import dataclass

from .heuristics import Signal, check

RISK_THRESHOLDS = {"low": 1, "medium": 4, "high": 7}


@dataclass(frozen=True)
class Result:
    url: str
    signals: list[Signal]
    score: int
    risk: str   # "safe", "low", "medium", "high"

    @property
    def is_suspicious(self) -> bool:
        return self.risk != "safe"


def analyze(url: str) -> Result:
    signals = check(url)
    score = sum(s.score for s in signals)
    if score == 0:
        risk = "safe"
    elif score < RISK_THRESHOLDS["medium"]:
        risk = "low"
    elif score < RISK_THRESHOLDS["high"]:
        risk = "medium"
    else:
        risk = "high"
    return Result(url=url, signals=signals, score=score, risk=risk)
