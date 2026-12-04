# PhishDetect

A lightweight command-line tool that analyses URLs for phishing indicators. No external APIs — pure heuristics, runs offline, zero dependencies.

Each finding is explained in plain English so analysts and developers can understand why a URL looks suspicious.

## Quick start

Requires Python 3.9+.

```bash
git clone https://github.com/Argus583/phishdetect.git
cd phishdetect
python -m phishdetect "http://paypal.secure-login.tk/verify?redirect=http://evil.com"
```

Output:

```
URL     : http://paypal.secure-login.tk/verify?redirect=http://evil.com
Risk    : HIGH  (score 7)

Signals detected:
  ! [2] Suspicious TLD
       TLD '.tk' is heavily abused for phishing
  ! [3] Brand name in subdomain
       'paypal' appears in the subdomain — classic spoofing pattern
  ! [2] Open redirect parameter
       URL contains a redirect parameter — may forward victim to phishing page
```

Analyse multiple URLs at once:

```bash
python -m phishdetect url1 url2 url3
```

JSON output (for SIEM integration):

```bash
python -m phishdetect --json "http://apple.id-verify.xyz/login"
```

Fail in CI if any URL is high-risk:

```bash
python -m phishdetect --fail-on high "$URL"
```

## Heuristics

| Signal | Score | Description |
| --- | --- | --- |
| IP address used as host | 3 | Legitimate sites use domain names, not raw IPs |
| Brand name in subdomain | 3 | `paypal.evil.com` — the brand is in the subdomain, not the domain |
| `@` character in URL | 3 | Browser ignores everything before `@`, used to hide the real host |
| Encoded characters in host | 3 | Percent-encoding in the hostname is an obfuscation technique |
| Suspicious TLD | 2 | `.tk`, `.ml`, `.xyz`, `.top`, `.click` and similar free/abused TLDs |
| Brand name embedded in domain | 2 | `paypal-secure.com` — typosquatting pattern |
| Excessive subdomains | 2 | 4+ dots in the hostname — common in phishing kits |
| Many hyphens in domain | 2 | 3+ hyphens used to mimic legitimate brand names |
| Open redirect parameter | 2 | `?redirect=`, `?url=` — may forward the victim to a phishing page |
| Double slash in path | 2 | Can confuse URL parsers into treating the path as a new host |
| Unusually long URL | 1 | URLs over 100 characters often hide the real destination |

**Risk scoring:**

| Score | Risk level |
| --- | --- |
| 0 | Safe |
| 1–3 | Low |
| 4–6 | Medium |
| 7+ | High |

## Options

| Option | Description |
| --- | --- |
| `--json` | Output results as JSON |
| `--fail-on low\|medium\|high` | Exit with code > 0 if any URL reaches this risk level |

## Project structure

```
phishdetect/
├── phishdetect/
│   ├── heuristics.py   # individual signal checks
│   ├── scorer.py       # aggregate signals into a verdict
│   ├── report.py       # console and JSON output
│   └── __main__.py     # CLI entry point
├── tests/
│   └── test_phishdetect.py
└── pyproject.toml
```

## Tests

```bash
pip install pytest
pytest
```

16 tests covering clean URLs (no false positives), every heuristic signal, and risk level thresholds.

## Limitations

- Heuristics catch common patterns but cannot detect every phishing URL.
- Does not make network requests (no WHOIS, no Safe Browsing API).
- Planned: HaveIBeenPwned domain lookup, homoglyph / IDN detection, bulk file input.

## License

MIT © 2026 Sultanbek Talantbekov
