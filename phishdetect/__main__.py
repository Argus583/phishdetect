"""CLI entry point: python -m phishdetect <url> [url …]"""

from __future__ import annotations

import argparse
import sys

from .report import to_console, to_json
from .scorer import analyze

RISK_EXIT = {"safe": 0, "low": 1, "medium": 2, "high": 3}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="phishdetect",
        description="Analyse URLs for phishing indicators",
    )
    parser.add_argument("urls", nargs="+", metavar="URL", help="URL(s) to analyse")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high"],
        metavar="LEVEL",
        help="Exit with code > 0 if any URL reaches this risk level",
    )
    args = parser.parse_args(argv)

    results = [analyze(url) for url in args.urls]
    max_risk = max(results, key=lambda r: RISK_EXIT[r.risk]).risk

    if args.json:
        if len(results) == 1:
            print(to_json(results[0]))
        else:
            import json
            print(json.dumps([
                {"url": r.url, "risk": r.risk, "score": r.score,
                 "signals": [{"name": s.name, "score": s.score, "description": s.description}
                              for s in r.signals]}
                for r in results
            ], indent=2))
    else:
        for i, result in enumerate(results):
            if i:
                print("-" * 60)
            print(to_console(result))

    if args.fail_on and RISK_EXIT[max_risk] >= RISK_EXIT[args.fail_on]:
        sys.exit(RISK_EXIT[max_risk])


if __name__ == "__main__":
    main()
