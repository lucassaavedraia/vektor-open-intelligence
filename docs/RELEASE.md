# VEKTOR 4.0.0rc4 — Public Preview candidate

RC4 adopts Apache-2.0 with license/notice packaging and metadata updates. It preserves RC3 functionality. RC3 remote core and browser CI passed; that does not automatically certify RC4.

## Historical evaluation evidence

- RC2: 72 Python tests, 74 browser checks, 15 MCP tools, wheel and sdist, local MMDB and dependency audit.
- Earlier evaluation: real OpenClaw tool invocation; synthetic backup and rollback; one-hour HTTP SSE soak.
- RC2: one-hour authenticated Chromium soak, 709/709 SSE events, two restart/re-auth checks, 718/718 indexed and visible records.
- Accessibility source candidate: 60 axe-core scans without automated violations and six inventory keyboard checks. Manual review remained open (60 contrast and 36 ARIA rule occurrences, not confirmed violations).
- Firefox on Windows: physical integrated GPU available and visible demo globe; no measured product FPS or complete cross-browser acceptance.
- Six synthetic direct GeoStore scenarios passed 300 ms on the preceding candidate, with exact parity. Dense partial-hour diagnostic at one million records reached 6.61 seconds. No universal latency promise or full HTTP SLA.

## Scope and limitations

Linux/WSL2 evaluation, observation-only. No raw records, credentials, private runtime configuration, MMDB files, or historical laboratory reports are distributed. Automated security checks are not a penetration test. Full WCAG conformance, independent UAT, universal platform compatibility, and comprehensive privacy/rights clearance are not claimed.

Original project code: Apache-2.0. Third-party terms remain separate. Public preview is not a GA release. Final public visibility requires owner review of the repository history, releases, metadata and remaining preview limitations.
