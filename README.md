# web-vuln-scanner

Lightweight web app vulnerability scanner for your own lab targets.

**Language:** Python · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- Crawl a target in scope, find forms and params
- Checks: reflected XSS, SQLi error signatures, open redirect, missing headers, directory listing
- Report with evidence; lab targets only (DVWA/Juice Shop style)

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
