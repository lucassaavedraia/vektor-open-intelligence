# VEKTOR / Open Intelligence

4.0.0rc4 — candidato Public Preview (Apache-2.0).

VEKTOR es un centro de observabilidad de seguridad e inteligencia geográfica local-first, autoalojado y de solo observación. Indexa fuentes configuradas en SQLite, ofrece GeoIP opcional, mapas 2D/3D y herramientas MCP de consulta. Las detecciones no prueban una intrusión. No ejecuta acciones de firewall.

## Inicio rápido (Linux / WSL2, Python 3.13 evaluado)

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -c constraints-linux-py313-tested.txt '.[geo,mcp]'
vektor --home "$HOME/.vektor-demo-rc3" init --demo
vektor --home "$HOME/.vektor-demo-rc3" doctor
vektor --home "$HOME/.vektor-demo-rc3" start
```

Abre http://127.0.0.1:8894 e inicia sesión como `admin`. La demo contiene datos sintéticos; Ctrl+C detiene esa instancia. No requiere Docker, root ni un proveedor de IA.

Consulta [conectores](docs/connectors.md), [operación](docs/operations.md), [MCP](docs/integrations.md), [notas de versión](docs/RELEASE.md) y [avisos de terceros](THIRD_PARTY_NOTICES.md). La revisión manual completa WCAG sigue pendiente. El código original se distribuye bajo [Apache 2.0](LICENSE); los componentes de terceros conservan sus propias condiciones.

[English](README.md)
