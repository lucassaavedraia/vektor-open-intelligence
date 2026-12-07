# Threat model — Alpha 2 (engineering review, not independent audit)

Assets: observed addresses and log-derived evidence, index and backups, credentials, source/target metadata, locally installed plugins. Trust boundaries: local filesystem/OS owner, configured read-only sources, loopback HTTP, authenticated browser, optional MCP client and external model provider. Untrusted input includes log bytes, request parameters, cursor tokens and HTTP headers. Locally installed Python extensions are trusted code, not sandboxed.

| Threat | Controls implemented | Remaining risk |
|---|---|---|
| Unauthenticated access / DNS rebinding | loopback bind, trusted Host headers, authenticated API | no remote deployment/TLS certified |
| Password compromise / token theft | PBKDF2 salted passwords; high-entropy per-client tokens, digest storage, expiry/revocation, cookie session | OS owner can read token files; local rate limiter not a full distributed control |
| Privilege escalation | server-side viewer/analyst/operator/admin checks, token scopes, session revision validation | no tenant isolation; browser role UX requires more QA |
| XSS / injection | CSP, sanitized text, no raw HTML from logs, parameterized SQL, signed cursors | path sanitization best effort; full penetration test pending |
| Malicious agent input | fixed read-only API paths and scopes, no shell or arbitrary URL, source data marked untrusted in skills | external LLM may misinterpret or disclose tool data |
| Source modification | read-only open, no symlinks at leaf, reject owned-file aliasing, foreground lock | same-OS-user processes and trusted extensions have their own permissions; no sandbox |
| Data loss / replay | durable checkpoint+row transaction, index-only backup, checksum+integrity validation, pre-restore snapshot and SSE generation rotation | full backups and rotation recovery across all cases pending |
| Resource exhaustion | bounded pages, client limits, configurable SSE replay backlog | source backlog and disk growth remain operational risks; no certified long-run soak or automatic event pruning |
| Compromised dependencies | pinned direct dependencies, package manifest, CI draft | full dependency lock, CVE scan, licensing and provenance pending |

No automatic response or firewall changes. No telemetry; local optional GeoIP only. Protect the data home (0700), run unprivileged and grant only necessary source-read permissions. Do not expose directly to the Internet. Audit records successful logins and credential changes, not every read. No independent security audit, no WCAG/enterprise/multi-tenant certification.
