# VEKTOR / Open Intelligence

**Your infrastructure. Your intelligence. Your control.**

4.0.0rc4 — Public Preview candidate (Apache-2.0).

VEKTOR is a local-first, self-hosted security observability and geographic intelligence dashboard. It ingests configured local sources, normalizes observations, builds an SQLite index, enriches IP addresses using optional local GeoIP databases, and presents operational intelligence through a bilingual 2D/3D command center. It is observation-only: detections are not proof of compromise and VEKTOR does not execute firewall actions.

## Quick start (Linux / WSL2, Python 3.13 evaluation)

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -c constraints-linux-py313-tested.txt '.[geo,mcp]'
vektor --home "$HOME/.vektor-demo-rc3" init --demo
vektor --home "$HOME/.vektor-demo-rc3" doctor
vektor --home "$HOME/.vektor-demo-rc3" start
```

Open http://127.0.0.1:8894 and log in as `admin` using your chosen password. Demo data are synthetic. Stop the foreground instance with Ctrl+C. No Docker, root, AI subscription or remote service is required. Use a new home for each evaluation.

## Live sources and integrations

Copy `examples/config.json` to a private location and configure your own source paths. Supported connectors and their limits are documented in [connectors](docs/connectors.md). Start a separate LIVE home with `vektor --home PATH init --config CONFIG`. GeoIP files must be obtained separately under their applicable terms. No production data or GeoIP databases are included.

[Operations](docs/operations.md) covers roles, backup, recovery and retention. [MCP integration](docs/integrations.md) describes read-only credentials, discovery and candidate harness configurations. [SDK](docs/SDK.md) documents trusted connector plugins. [Architecture](ARCHITECTURE.md) and [security model](docs/security/THREAT_MODEL.md) describe boundaries. API and event contracts are in `docs/contracts`.

## Evaluation status and limitations

See [release notes](docs/RELEASE.md), [security policy](SECURITY.md) and [third-party notices](THIRD_PARTY_NOTICES.md). Historical private laboratory evidence is not included. Full manual WCAG review, independent UAT and broader platform coverage remain open. Do not interpret a synthetic benchmark as a universal SLA. Original project code: [Apache License 2.0](LICENSE). Third-party components retain their own terms.

[Español](README.es.md)
