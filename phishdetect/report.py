"""Format analysis results for the console and JSON."""

from __future__ import annotations

import json

from .scorer import Result

RISK_COLORS = {
    "safe":   "\033[92m",  # green
    "low":    "\033[93m",  # yellow
    "medium": "\033[33m",  # dark yellow
    "high":   "\033[91m",  # red
}
RESET = "\033[0m"
SCORE_ICONS = {1: ".", 2: "!", 3: "!"}


def to_console(result: Result, color: bool = True) -> str:
    c = RISK_COLORS.get(result.risk, "") if color else ""
    r = RESET if color else ""

    lines = [
        f"URL     : {result.url}",
        f"Risk    : {c}{result.risk.upper()}{r}  (score {result.score})",
        "",
    ]
    if result.signals:
        lines.append("Signals detected:")
        for s in result.signals:
            icon = SCORE_ICONS.get(s.score, "?")
            lines.append(f"  {icon} [{s.score}] {s.name}")
            lines.append(f"       {s.description}")
    else:
        lines.append("No suspicious signals found.")
    return "\n".join(lines)


def to_json(result: Result) -> str:
    return json.dumps(
        {
            "url": result.url,
            "risk": result.risk,
            "score": result.score,
            "signals": [
                {"name": s.name, "score": s.score, "description": s.description}
                for s in result.signals
            ],
        },
        indent=2,
        ensure_ascii=False,
    )
