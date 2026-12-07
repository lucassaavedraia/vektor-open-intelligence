# VEKTOR / Open Intelligence

**Observabilidad de seguridad local-first, inteligencia geográfica y MCP de solo lectura.**

[![Verificación](https://github.com/lucassaavedraia/vektor-open-intelligence/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/lucassaavedraia/vektor-open-intelligence/actions/workflows/ci.yml) [![Licencia Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE) [![Public Preview](https://img.shields.io/github/v/release/lucassaavedraia/vektor-open-intelligence?include_prereleases&label=preview)](https://github.com/lucassaavedraia/vektor-open-intelligence/releases/tag/v4.0.0-rc.4)

[English](README.md) · [Probar RC4](#inicio-rápido) · [MCP](docs/integrations.md) · [Reportar un problema](https://github.com/lucassaavedraia/vektor-open-intelligence/issues)

![Globo geográfico real de VEKTOR RC4 en modo demo con datos sintéticos](media/globe.jpg)

VEKTOR transforma fuentes locales configuradas de seguridad en información indexada y consultable. Explora observaciones, IPs, orígenes geográficos estimados y categorías de detección desde un centro de comando bilingüe autoalojado. Conecta clientes de IA compatibles mediante MCP experimental sin concederles control del firewall.

**Tu infraestructura. Tu inteligencia. Tu control.**

## Capacidades

| Capacidad | VEKTOR |
|---|---|
| Inteligencia geográfica | Globo 3D, mapa táctico 2D y GeoIP local opcional |
| Observabilidad | Eventos, inventario histórico de IPs, tendencias y calidad de datos |
| Fuentes locales | JSONL legado y normalizado, Apache, Nginx, Suricata, Wazuh y auth SSH (subconjuntos documentados) |
| Integración IA | 15 herramientas MCP de solo lectura; stdio local y credenciales con alcance limitado |
| Operación | SQLite, HTTP/SSE, roles, respaldo, recuperación y retención |
| Despliegue | Demo autoalojada sin Docker, root ni suscripción de IA |

![Mapa táctico real de RC4 con datos sintéticos](media/tactical-map.jpg)

## Inicio rápido

**Entorno evaluado: Linux / WSL2, Python 3.13.** Requiere Git y entornos virtuales Python. La instalación inicial descarga dependencias; la demo no requiere un servicio remoto. Usa un directorio de datos nuevo.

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

Abre **http://127.0.0.1:8894** e inicia sesión como `admin` con la contraseña elegida durante la inicialización. Ctrl+C detiene esta instancia. Si el puerto está ocupado, inicializa otro directorio de demo con `--port` y un puerto local libre. [Descargar los paquetes verificados de RC4](https://github.com/lucassaavedraia/vektor-open-intelligence/releases/tag/v4.0.0-rc.4).

![Centro de comando con datos sintéticos](media/command-center.jpg)

## Integra un agente IA

MCP es experimental y de solo observación. Ejemplo: pide a un cliente compatible ejecutar `vektor_overview` y luego consultar una IP con `vektor_ip_intelligence`. Los resultados dependen de tus datos; no se incluye un modelo.

Se ejercitaron el protocolo del SDK oficial y las 15 herramientas. El descubrimiento y una invocación real de modelo en OpenClaw se demostraron en una evaluación anterior. Otras configuraciones de clientes son candidatas, no integraciones certificadas. Consulta la [guía MCP](docs/integrations.md) para inicializar LIVE, crear credenciales limitadas, descubrir herramientas y revocar accesos. Los resultados enviados a un modelo externo pueden contener información sensible.

## Usa tus propias fuentes

Copia `examples/config.json` a una ubicación privada, configura las rutas e inicializa un directorio LIVE independiente con `vektor --home PATH init --config CONFIG`. Las fuentes son de solo lectura; el índice se escribe en el directorio de VEKTOR. Las bases GeoIP son opcionales y se obtienen separadamente bajo sus propios términos.

![Vista de eventos de seguridad con observaciones sintéticas](media/events.jpg)

## Arquitectura y confianza

```text
Fuentes locales -> Normalización -> Índice SQLite
                               -> Dashboard HTTP/SSE
                               -> Herramientas MCP de consulta
```

VEKTOR no ejecuta acciones de firewall. Las detecciones no prueban una intrusión, las ubicaciones IP son estimadas y los arcos son conceptuales, no rutas de paquetes. Los logs externos son evidencia no confiable. Consulta el [modelo de amenazas](docs/security/THREAT_MODEL.md).

## Documentación y estado

[Conectores](docs/connectors.md) · [Operación](docs/operations.md) · [MCP](docs/integrations.md) · [SDK experimental](docs/SDK.md) · [Arquitectura](ARCHITECTURE.md) · [Contratos](docs/contracts) · [Seguridad](SECURITY.md) · [Notas de versión](docs/RELEASE.md).

RC4 es una **Public Preview**, no una versión GA. Linux/WSL2 es el entorno evaluado. Continúan abiertas la revisión manual WCAG completa, la UAT independiente, la auditoría externa de seguridad y la ampliación de plataformas. Los benchmarks sintéticos no constituyen un SLA universal.

Prueba la demo, comparte resultados reproducibles en [Issues](https://github.com/lucassaavedraia/vektor-open-intelligence/issues) o contribuye siguiendo [CONTRIBUTING.md](CONTRIBUTING.md). No publiques logs, credenciales ni datos de infraestructura privada.

**Si VEKTOR te resulta útil, considera darle una estrella para seguir su evolución.**

Código original bajo [Apache 2.0](LICENSE); los [componentes de terceros](THIRD_PARTY_NOTICES.md) conservan sus condiciones.

[Ver una grabación breve del globo sintético real](media/globe-demo.gif).
