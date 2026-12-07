# Local operations

Linux Python 3.13 is the tested runtime. WSL2 deployment was exercised in the evaluation environment. No root, Docker, external agent, or firewall modification is needed. All examples refer to an explicitly chosen new private data directory. Stop the foreground process using Ctrl+C in its owning terminal. A Linux flock prevents a second CLI server or offline restore on the same home. Direct imports of `create_app` are for testing, not a supported deployment path. No permanent service management or remote binding is certified.

## Identity and access

The local OS owner administers the application. An Alpha 1 password hash is imported as username `admin`, role `administrator`, on first launch. The legacy MCP hash, if any, is imported once as an investigate token expiring in 30 days. Revoking it in Alpha 2 persists across restart; do not downgrade against the same credential files. Browser sessions are process-local and expire after eight hours; disabling a user or changing its password/role invalidates existing sessions. Do not share a data home with untrusted same-OS-user software: that user can read private files and administer credentials.

```sh
vektor --home "$HOME/.vektor-v4-new" auth-user-set analyst1 --role analyst
vektor --home "$HOME/.vektor-v4-new" auth-users
vektor --home "$HOME/.vektor-v4-new" auth-user-disable analyst1
vektor --home "$HOME/.vektor-v4-new" auth-token --name client1 --scope investigate --days 30
vektor --home "$HOME/.vektor-v4-new" auth-tokens
vektor --home "$HOME/.vektor-v4-new" auth-token-revoke client1
vektor --home "$HOME/.vektor-v4-new" audit
```

Viewer: summary endpoints only (no raw events or IP list). Analyst: read-only investigation. Operator: also local diagnostic details. Administrator: also audit endpoint. Local OS owner, not the HTTP administrator role, manages users and credentials. `summary` tokens map to viewer; `investigate` to analyst. Tokens are randomly generated, stored as digests on the server and in a private client token file. Rotate by creating a new named credential, testing the client, then revoking the old name. Revocation and expiry are checked on every bearer request, without restarting. The bearer token cannot subscribe to browser SSE. Never publish tokens or audit identities. The audit records credential changes and login outcomes; it does not record every read.

## GeoIP

Install the `geo` extra and obtain your own licensed databases. Stop the instance before editing its config. Example:

```sh
vektor --home "$HOME/.vektor-v4-new" geoip-configure --city /path/GeoLite2-City.mmdb --country /path/GeoLite2-Country.mmdb --asn /path/GeoLite2-ASN.mmdb
vektor --home "$HOME/.vektor-v4-new" geoip-status
```

The configuration command validates files with the installed reader before atomic replacement. A restart of only this instance applies it. No automatic downloads or credentials are involved. Local MMDB execution was verified in evaluation builds. `--disable` clears configuration, not source files. Use only licensed databases and follow MaxMind terms.

## Index backup and restore

```sh
vektor --home "$HOME/.vektor-v4-new" backup "$HOME/vektor-index-backup.sqlite3"
```

Record the printed SHA-256. This is an **event-index-only** consistent SQLite snapshot; it does not include config, credentials, source logs or MMDB. Back up those separately according to your policies and permissions. The database contains sensitive observed data. Restore only a trusted backup from the same data home and source configuration. Stop the foreground server and run:

```sh
vektor --home "$HOME/.vektor-v4-new" restore "$HOME/vektor-index-backup.sqlite3" --sha256 REPLACE_WITH_RECORDED_HASH --yes
```

The restore validates the checksum, SQLite integrity and schema, saves a pre-restore index copy, atomically replaces the index and changes the SSE generation. Source logs are never changed. Checkpoints resume from the restored snapshot. Rows after the snapshot are recovered only if the original data remains readable. Retention is not automatically destructive: the event index retains history; `replay_max_events` bounds SSE catch-up, not database size. Monitor disk space. Full backup of configuration and credentials, automated data retention and service management remain pending.

## Isolated upgrade and rollback

Keep the old environment and its data home intact. Install the new wheel into a new virtual environment. To test migration, stop the old **evaluation** instance, make a private copy of its entire data home using SQLite-consistent backups, and start the new version on the copy with a different port. Review config paths before startup; do not copy production data into a public test. Reissue credentials as necessary. Never run both versions on one data home. Roll back by stopping the new instance and starting the old version using its untouched original home. Do not restore Alpha 2 credentials into Alpha 1. Automated in-place upgrade and uninstall are not shipped; remove only the new venv to uninstall software, retaining the data directory.

## Alpha 3 additions (local evaluation)

Stop a CLI-managed Linux instance using `vektor --home <home> stop`. The command checks Linux process start identity, pidfd and ownership of the actual flock before signaling. If the platform cannot verify these, use Ctrl+C; no fallback to unsafe PID killing. `service-unit` prints a candidate user service definition; it does not install or enable it. Review and test systemd in an evaluation host before deployment.

Preview explicit reference-time retention with `vektor --home <home> retention --before 2026-01-01T00:00:00Z`. Apply only after a backup and stop, with `--apply --yes`. The cutoff is monotonic and events older than it are ignored during subsequent ingestion. Source files are unchanged. Deletion updates SSE recovery floor and pagination generation. Orphan geographic cache rows are removed. There is no automatic retention scheduler; audit and backup retention policies remain manual. Reference time is legacy processing time or source timestamp according to connector.

Full LIVE-home backup: stop the evaluation instance, run `vektor --home <old> backup-home <new-backup-dir>`. Use `vektor --home <new-home> recover-home <backup-dir> --port 8896 --yes`. Never overwrite an existing home. This backup includes configuration, event index, users, credential digests and audit, but not source files, MMDB files or plaintext integration tokens. Tokens in recovered home are revoked and SSE generation changes. Protect the backup directory; hashes detect accidental corruption, not malicious replacement. The original source paths remain external; verify paths, port and permissions before starting the new instance. Full backup supports LIVE only with sources outside the application home. `scripts/stage-upgrade.sh` performs this workflow with the newly installed CLI. Old evaluation config/index remain intact; an audit record is written for the explicit backup operation. Restore/upgrade across arbitrary schema versions and automated service installation are not certified.

Verification: `scripts/certify-local.sh NEW_VENV NEW_EVIDENCE_DIRECTORY --geo-city PATH --geo-country PATH --geo-asn PATH` requires Internet and operator-provided licensed databases. Local checks can pass while release decision remains NO-GO. The separate `scripts/soak_sse.py --duration 3600 --interval 1` performs a measured one-hour HTTP-client synthetic soak; A prior evaluation passed one hour of HTTP SSE; RC2 passed a separate one-hour browser soak. No public transfers.
