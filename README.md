# VEKTOR / Open Intelligence

**Local-first security observability, geographic intelligence and read-only MCP.**

[![Verification](https://github.com/lucassaavedraia/vektor-open-intelligence/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/lucassaavedraia/vektor-open-intelligence/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE) [![Public Preview](https://img.shields.io/github/v/release/lucassaavedraia/vektor-open-intelligence?include_prereleases&label=preview)](https://github.com/lucassaavedraia/vektor-open-intelligence/releases/tag/v4.0.0-rc.4)

[Español](README.es.md) · [Try RC4](#quick-start) · [MCP integration](docs/integrations.md) · [Report an issue](https://github.com/lucassaavedraia/vektor-open-intelligence/issues)

![VEKTOR RC4 geographic intelligence globe, captured from the actual application with synthetic demo data](media/globe.jpg)

VEKTOR turns configured local security logs into an indexed, searchable operational picture. Inspect observations, IPs, estimated geographic origins and detection categories from a self-hosted bilingual command center. Connect compatible AI clients through an experimental MCP interface without giving them firewall control.

**Your infrastructure. Your intelligence. Your control.**

## What you can do

| Capability | VEKTOR |
|---|---|
| Geographic intelligence | Interactive 3D globe and tactical 2D map; optional local GeoIP enrichment |
| Security observability | Event feed, historical IP inventory, trends and data quality indicators |
| Local sources | Legacy JSONL, normalized JSONL, Apache, Nginx, Suricata, Wazuh and SSH auth (documented subsets) |
| AI integration | 15 read-only MCP tools; local stdio transport and scoped credentials |
| Operations | SQLite index, HTTP/SSE, roles, backup, recovery and retention |
| Deployment | Self-hosted; no Docker, root or AI subscription required for the demo |

![Actual RC4 tactical map in synthetic demo mode](media/tactical-map.jpg)

## Quick start

**Evaluated environment: Linux / WSL2, Python 3.13.** Git and Python virtual environments must be available. Use a new data home. The first installation downloads Python dependencies; running the demo does not require a remote service.

```sh
git clone --branch v4.0.0-rc.4 https://github.com/lucassaavedraia/vektor-open-intelligence.git
cd vektor-open-intelligence
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install -c constraints-linux-py313-tested.txt '.[geo,mcp]'
DEMO_HOME="$HOME/.vektor-demo-rc4"
vektor --home "$DEMO_HOME" init --demo
vektor --home "$DEMO_HOME" doctor
vektor --home "$DEMO_HOME" start
```

Open **http://127.0.0.1:8894** and sign in as `admin` with the password chosen during initialization. Stop this foreground instance with Ctrl+C. If the default port is occupied, initialize a new demo home with `--port` and a free local port. [Download the verified RC4 release assets](https://github.com/lucassaavedraia/vektor-open-intelligence/releases/tag/v4.0.0-rc.4).

![VEKTOR command center with synthetic data](media/command-center.jpg)

## Connect an AI agent

MCP is experimental and observation-only. Example investigation: ask a compatible client to call `vektor_overview`, then inspect an IP with `vektor_ip_intelligence`. The tool response depends on your configured local data; no model is bundled.

The official MCP SDK protocol and 15 tools were exercised in acceptance tests. OpenClaw discovery and one model tool invocation were demonstrated on an earlier evaluation build. Other client configuration snippets are candidates, not validated integrations. Follow the [MCP setup guide](docs/integrations.md) for LIVE home initialization, scoped credentials, discovery, configuration and revocation. Sending tool results to an external model can expose sensitive data; use an appropriate trust boundary.

## Use your own sources

Copy `examples/config.json` to a private location and configure source paths. Initialize a separate LIVE home with `vektor --home PATH init --config CONFIG`. Inputs are read-only; local indexing writes to the VEKTOR home. GeoIP databases are optional and must be obtained separately under their own terms.

![Security event view with synthetic observations](media/events.jpg)

## Design and trust

```text
Configured local sources -> Normalization -> SQLite index
                                        -> HTTP/SSE dashboard
                                        -> Read-only MCP tools
```

VEKTOR does not execute firewall actions. A detection is not proof of compromise; IP locations are estimates and arcs are conceptual, not packet routes. External logs are untrusted evidence. See the [threat model](docs/security/THREAT_MODEL.md).

## Documentation

- [Connectors and format limits](docs/connectors.md) · [Connector extension interface (experimental)](docs/SDK.md)
- [Operations](docs/operations.md) · [Architecture](ARCHITECTURE.md) · [API and event contracts](docs/contracts)
- [MCP](docs/integrations.md) · [Security policy](SECURITY.md) · [Release notes](docs/RELEASE.md)

## Project status and contributions

RC4 is a **Public Preview**, not a GA release. Linux/WSL2 is the evaluated target. Full manual WCAG review, independent UAT, external security assessment and broader platform coverage remain open. Synthetic benchmarks are not a universal SLA. See [release notes](docs/RELEASE.md) and [third-party notices](THIRD_PARTY_NOTICES.md) for scope and limitations.

Try the demo, share reproducible feedback through [Issues](https://github.com/lucassaavedraia/vektor-open-intelligence/issues), or contribute via [CONTRIBUTING.md](CONTRIBUTING.md). Never include private logs, credentials or infrastructure details in public reports.

**If VEKTOR is useful to you, consider starring the repository to follow its progress.**

Original project code: [Apache License 2.0](LICENSE). Third-party components retain their own terms.

[Watch a short recording of the real synthetic globe](media/globe-demo.gif).
