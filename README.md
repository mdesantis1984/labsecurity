# LabSecurity

> **Analiza. Centraliza. Corrige. Vuelve a verificar.**

Laboratorio de seguridad de aplicaciones autoalojado y gratuito: una sola orden analiza cualquier repositorio con herramientas abiertas, centraliza los hallazgos en DefectDojo y deja que un agente de código los convierta en tareas verificables.

[Documentación](docs/README.md) · [Probarlo en minutos](#probarlo-en-minutos) · [Actualizar](#actualizar-una-instalación-existente) · [Arquitectura](docs/architecture.md) · [English](README.en.md)

[![CI](https://github.com/mdesantis1984/labsecurity/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mdesantis1984/labsecurity/actions/workflows/ci.yml) [![Licencia: Apache 2.0](https://img.shields.io/badge/licencia-Apache--2.0-blue)](LICENSE) ![Docker Compose](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white) ![Puertos](https://img.shields.io/badge/puertos-solo%20127.0.0.1-2e7d32)

![labsec 0.1.0](https://img.shields.io/badge/labsec-0.1.0-455a64) ![Opengrep 2.1.0](https://img.shields.io/badge/Opengrep-2.1.0-455a64) ![SonarQube 26.11 Community](https://img.shields.io/badge/SonarQube-26.11%20Community-455a64) ![DefectDojo 3.5.300](https://img.shields.io/badge/DefectDojo-3.5.300-455a64) ![12 herramientas](https://img.shields.io/badge/herramientas-12-6a1b9a) ![33 reglas propias bloqueantes](https://img.shields.io/badge/reglas%20propias-33%20bloqueantes-6a1b9a) ![ES/EN](https://img.shields.io/badge/idiomas-ES%20%7C%20EN-6a1b9a)

## Un laboratorio local, no otro servicio en la nube

LabSecurity reúne analizadores abiertos, una base central de hallazgos y las reglas de triaje en un único `docker compose`. Los proyectos se analizan en tu máquina y el repositorio analizado nunca se modifica. Con la configuración por defecto, **durante una vuelta y al marcar un falso positivo salen de tu máquina estos datos**:

- **TruffleHog** envía cada credencial candidata sólo al proveedor que la emitió, para probar si sigue activa.
- **OSV-Scanner** envía nombres y versiones de paquetes a `api.osv.dev`.
- **Trivy** descarga su base de datos de vulnerabilidades en cada ejecución.
- **`labsec mark-fp`** envía sólo identificadores públicos CVE/GHSA a CISA KEV, FIRST EPSS y OSV, más la URL de evidencia y las páginas `--source` que cites (se descargan para comprobar la cita); nunca código, rutas ni nombres de proyecto.

`LABSEC_OFFLINE=1` apaga el tráfico de TruffleHog, de OSV-Scanner y de las comprobaciones de `mark-fp` (entonces toda afirmación queda sólo propuesta). **No cubre Trivy**: sigue descargando su base de datos. Opengrep, ESLint, Gitleaks, zizmor, Hadolint y Syft no tienen red.

| Lo que aporta | Por qué importa |
| --- | --- |
| Una vuelta completa por proyecto | Doce herramientas se ejecutan con una orden (ver más abajo) y responden con resumen corto, JSON estable y código de salida. Se ejecutan todas o sólo las categorías que elijas. |
| Hallazgos centralizados | DefectDojo guarda un producto por repositorio, deduplica y cierra lo corregido; lo ya clasificado no se revisa dos veces. |
| Falsos positivos con evidencia | La afirmación de un agente se contrasta con datos públicos y, en Critical y High, siempre espera a una persona. |
| Pensado para agentes | La skill y la compuerta previa al PR dan comandos, códigos de salida y reglas de triaje que un agente puede seguir sin leer informes crudos. |
| Frontera local | Los puertos se publican sólo en `127.0.0.1` y los secretos viven fuera del repositorio con permisos 600. |

## Las doce herramientas y las categorías

| Categoría | Herramientas |
| --- | --- |
| `secrets` | Gitleaks, TruffleHog (sólo credenciales que el proveedor verificó) |
| `sast` | Opengrep, ESLint, analizadores .NET |
| `quality` | SonarQube |
| `sca` | Trivy, OSV-Scanner |
| `iac` | zizmor (GitHub Actions), Hadolint (Dockerfiles); Trivy también informa configuración |
| `container` | Hallazgos de configuración de Trivy |
| `dast` | ZAP, sólo contra una URL de bucle local declarada en `.appsec.yml` |
| `sbom` | Syft (un SBOM CycloneDX guardado en la carpeta de la ejecución) |

Una herramienta sin nada que mirar queda `skipped` con un motivo, nunca `failed`. Las versiones fijadas están en [docs/VERSIONS.md](docs/VERSIONS.md).

```bash
bin/scan ~/code/mi-proyecto                           # todas las categorías: la vuelta completa
bin/scan ~/code/mi-proyecto --category secrets,sast   # sólo esas categorías
bin/scan --list-categories                            # nombres, herramientas y qué cubre cada una
```

Una ejecución con `--category` es **parcial**: su código de salida 0 no es una aprobación, la salida dice `partial: true`
y sólo la vuelta completa de `labsec gate` responde PASS antes de un pull request.

## Falsos positivos con evidencia

Marcar un falso positivo es una afirmación, no un veredicto. `labsec mark-fp` exige una de ocho etiquetas de justificación
al estilo OpenVEX y un motivo `archivo:línea`, y contrasta la afirmación con datos públicos (CISA KEV, FIRST EPSS, OSV y el
propio DefectDojo). El resultado es *aceptado* (Medium, Low e Info con comprobaciones limpias; Critical y High con comprobaciones
limpias **y** al menos dos pares `--source`/`--quote` de grupos de organizaciones distintos de la lista de fuentes oficiales `config/fp-sources.toml` (revisada por pull request), por ejemplo la documentación de Python
y la de Docker, que LabSecurity descarga y en las que busca el texto citado, visible, sin negación y a menos de 500 caracteres de la cita, con un identificador del hallazgo: su CWE o CVE/GHSA, o `--topic` (con tres grupos si el hallazgo tiene CWE/CVE/GHSA que ninguna fuente nombra); hosts exactos, sin foros ni listas de correo; los espejos de un mismo registro cuentan como una sola fuente), o *rechazado* (salida 2, sin escribir nada y con el motivo exacto: faltan grupos de fuentes, la fuente no nombra el hallazgo, KEV, un EPSS alto, OSV la contradice; "evidence unavailable, retry later" si una fuente o un feed no responde). `mark-fp` siempre decide: no hay cola de propuestas (Medium, Low e Info también necesitan al menos una fuente oficial verificada). Si el hallazgo tiene un CWE/CVE/GHSA que ninguna fuente nombra, se puede usar `--topic`, pero entonces hacen falta tres grupos de fuentes. Un Critical o High aceptado automáticamente queda en DefectDojo con sus fuentes,
las citas y el actor, `labsec fp-review` lo lista para auditarlo y `labsec unmark-fp` lo revierte. Una afirmación rechazada deja el hallazgo abierto: hay que corregir el código. Si el mecanismo rechaza **solo por falta de evidencia** (pocos grupos de fuentes, sin anclaje, con una fuente verificada al menos), un arnés de agentes (un coordinador y dos agentes juez a ciegas) registra la decisión final con `mark-fp --judgment <archivo.json>`: queda en la nota de DefectDojo, `fp-review` la lista como `judgment_accepted` y nunca anula una comprobación (KEV, EPSS, OSV, secreto verificado). LabSecurity no puede demostrar que los jueces fueran agentes distintos: es un registro auditable, no una frontera de seguridad. Sin arnés decide una persona (`approve-fp`/`reject-fp`). `labsec approve-fp <id>` queda como anulación manual para una persona. Es una barrera contra la aprobación accidental o desde un script, no una frontera de seguridad: un
programa que abra su propia terminal puede pasarla; por eso la nota de aprobación registra la cuenta del sistema operativo.
De `mark-fp` sólo salen identificadores públicos (ver la lista de lo que sale de la máquina, arriba). Detalles en [docs/TRIAGE.md](docs/TRIAGE.md); las fuentes del diseño
están citadas en [docs/research/expert-sources.md](docs/research/expert-sources.md).

## Probarlo en minutos

Requisitos: Docker con el plugin compose (Docker Engine, Docker Desktop, OrbStack o Colima), `git`, `rsync` y [`uv`](https://docs.astral.sh/uv/). SonarQube y DefectDojo juntos necesitan varios GB de RAM.

```bash
git clone https://github.com/mdesantis1984/labsecurity.git && cd labsecurity
scripts/init.sh              # genera las credenciales (modo 600) sin mostrarlas
docker compose up -d --wait  # SonarQube en 127.0.0.1:19000, DefectDojo en 127.0.0.1:19080
bin/scan --bootstrap         # tokens de API y configuración inicial; se puede repetir
bin/scan --doctor            # todas las comprobaciones deben salir ok
```

La primera vez se descargan las imágenes y tarda unos minutos. Para analizar un repositorio:

```bash
bin/scan ~/code/mi-proyecto                  # una vuelta completa: resumen y código de salida (ver categorías arriba)
bin/labsec report mi-proyecto                # informe en markdown, guardado en la carpeta de datos
bin/labsec gate ~/code/mi-proyecto --json    # compuerta previa a un PR
```

Códigos de salida: `0` sin hallazgos bloqueantes, `1` uso incorrecto, `2` Critical o High abiertos, `3` fallo del laboratorio (cuenta como BLOQUEADO, nunca como aprobado).

Los informes se guardan fuera del repositorio analizado y de LabSecurity, bajo `reports/<repo>-<hash>/<marca de tiempo UTC>/`:

| Sistema | Carpeta de datos |
| --- | --- |
| Linux | `${XDG_DATA_HOME:-~/.local/share}/labsecurity` |
| macOS | `~/Library/Application Support/LabSecurity` |
| Windows (WSL2) | La ruta de Linux dentro de la distribución; desde Windows, `\\wsl$\<distro>\home\<usuario>\.local\share\labsecurity` |
| Cualquiera | `$LABSEC_HOME`, si lo defines |

Para usarlo desde un agente, instala la skill de `skill/labsecurity/` donde el agente lea sus skills y pega uno de los prompts siguientes.

```bash
mkdir -p ~/.claude/skills && ln -s "$PWD/skill/labsecurity" ~/.claude/skills/labsecurity   # Claude Code
mkdir -p ~/.codex/skills  && ln -s "$PWD/skill/labsecurity" ~/.codex/skills/labsecurity    # Codex CLI
mkdir -p ~/.agents/skills && ln -s "$PWD/skill/labsecurity" ~/.agents/skills/labsecurity   # herramientas que leen ~/.agents/skills
```

Con Gemini CLI u otro agente, copia `skill/labsecurity/SKILL.md` y `references/` a la carpeta de instrucciones o skills que use. Para ejecutar la compuerta antes de cada PR, pega además el fragmento de [docs/AGENT-INTEGRATION.md](docs/AGENT-INTEGRATION.md) en el archivo de instrucciones del agente.

**Prompt 1: instalar LabSecurity en esta máquina**

```text
Instala LabSecurity en esta máquina. Clona https://github.com/mdesantis1984/labsecurity.git en una carpeta que yo elija
(pregúntame dónde), comprueba que están instalados Docker con el plugin compose, git, rsync y uv, y ejecuta desde el
clon scripts/init.sh, `docker compose up -d --wait`, `bin/scan --bootstrap` y `bin/scan --doctor`. Instala la skill de
skill/labsecurity en tu propia carpeta de skills. No muestres credenciales y no cambies nada fuera del clon, de tu
carpeta de skills y de la carpeta de datos de LabSecurity. Informa el resultado de `bin/scan --doctor`.
```

**Prompt 2: analizar este repositorio y convertir los hallazgos en tareas**

```text
Analiza este repositorio con LabSecurity y convierte los hallazgos en tareas. Usa la skill labsecurity: ejecuta
`labsec gate` sobre este repositorio, clasifica cada hallazgo bloqueante contra el código real (verdadero positivo; falso positivo con una etiqueta
--justification y un motivo archivo:línea, decidiendo con `mark-fp` y fuentes oficiales: si lo rechaza, corrige el código; o "a confirmar" si hay dudas), nunca aceptes un riesgo y escribe las tareas
de los verdaderos positivos con `labsec tasks` en el archivo markdown que yo indique. Informa el veredicto, la cantidad
de hallazgos bloqueantes, los falsos positivos con sus motivos, los puntos a confirmar, las tareas creadas y dónde se
guardó el informe.
```

## Actualizar una instalación existente

¿Ya usas LabSecurity y tienes hallazgos que importan? Sigue [docs/UPGRADING.md](docs/UPGRADING.md) (en inglés). Conserva tus
datos de DefectDojo y SonarQube, tus marcas de falso positivo, tu carpeta de configuración y tus informes, y suma las
herramientas, categorías y comprobaciones de evidencia nuevas. Empieza con una copia de seguridad. O pega este prompt en
tu agente:

**Prompt 3: actualizar esta instalación de LabSecurity sin perder nada**

```text
Actualiza mi instalación existente de LabSecurity a la última versión sin perder nada. Encuentra el clon (pregúntame si
no puedes). Antes de ejecutar git pull, lee la guía de la versión nueva con `git fetch origin && git show
origin/main:docs/UPGRADING.md` (o en https://github.com/mdesantis1984/labsecurity/blob/main/docs/UPGRADING.md) y sigue
esa guía paso a paso, no la copia vieja del clon. Primero comprueba el espacio libre en disco, anota el commit actual,
lista todos los productos de DefectDojo y anota para cada uno la cantidad de hallazgos abiertos, bloqueantes y nuevos sin
clasificar, usando sólo los comandos que ya tiene la instalación actual (o la interfaz de DefectDojo). Ejecuta
scripts/backup.sh y confirma que imprimió la línea `ok: <carpeta>` y que esa carpeta existe. Sólo entonces ejecuta git pull, `docker compose --profile tools pull --ignore-buildable`,
`docker compose --profile tools build`, `docker compose up -d --wait`, los comandos REINDEX de PostgreSQL de esa guía y
`bin/scan --doctor`. Después ejecuta `labsec fp-review` y compara los conteos con los que anotaste. Actualiza tu copia de la skill y las instrucciones
de la compuerta desde docs/AGENT-INTEGRATION.md. No muestres credenciales, no toques la carpeta de configuración ni .env,
y nunca detengas el laboratorio, borres volúmenes, descartes cambios locales ni hagas push. Si un paso falla o la copia
de seguridad se omitió, detente y avísame. Informa el resultado del doctor, los conteos antes y después, y cualquier
diferencia.
```

## Qué está disponible hoy

| Superficie | Estado real |
| --- | --- |
| Linux con Docker Engine | Probado de extremo a extremo: laboratorio completo, vueltas, compuerta, triaje y copias de seguridad. |
| macOS (Docker Desktop, OrbStack, Colima) | Diseñado y documentado; todavía no se ha ejecutado. Las imágenes son arm64 nativas salvo el cliente del escáner de Sonar (amd64 emulado). |
| Windows con WSL2 | Diseñado y documentado; todavía no se ha ejecutado. No existe código nativo de Windows. |
| Análisis estático | Opengrep (1347 reglas comunitarias y 33 propias), ESLint y analizadores .NET, con SonarQube para calidad. |
| Secretos, dependencias y configuración | Gitleaks y TruffleHog (secretos verificados), Trivy y OSV-Scanner, zizmor y Hadolint, y un SBOM de Syft. TruffleHog, OSV-Scanner y Trivy usan la red; `LABSEC_OFFLINE=1` omite las dos primeras y no cubre Trivy. |
| ZAP (DAST) | Sólo contra una URL de bucle local declarada en `.appsec.yml`; los análisis autenticados no están implementados. |
| SonarQube Community | Sólo analiza la rama principal y no incluye análisis de taint; Opengrep aporta taint propio como compensación. |
| Imágenes publicadas | Ninguna: todo se construye en tu máquina, porque la imagen de Opengrep incluye paquetes de reglas con licencias restrictivas. |

## Diseñado para poder confiar

- Todos los puertos publicados se enlazan sólo a `127.0.0.1` y ZAP sólo analiza direcciones de bucle local.
- Se analiza una copia de trabajo: el repositorio original nunca se modifica y los informes se guardan fuera de él.
- Las credenciales se generan en local con permisos 600 y no se imprimen, registran ni incluyen en informes.
- Imágenes, binarios y paquetes de reglas se fijan por digest, commit o suma de verificación; ningún código de terceros se versiona aquí.
- Un agente nunca acepta un riesgo. Un falso positivo exige etiqueta de justificación, un motivo verificable `archivo:línea` y comprobaciones de evidencia superadas; Critical y High esperan a una persona.
- Un análisis por categorías nunca es una aprobación; la compuerta siempre ejecuta la vuelta completa.
- Si el laboratorio falla, la compuerta queda BLOQUEADA; nunca se omite en silencio.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "ui-sans-serif, system-ui, sans-serif", "lineColor": "#6e7781", "textColor": "#1f2328", "edgeLabelBackground": "#ffffff"}}}%%
flowchart LR
  A[Analizar] --> B[Centralizar en DefectDojo]
  B --> C[Informar]
  C --> D[Tareas del agente]
  D --> E[Corregir]
  E --> F[Volver a analizar]
  F -.->|cierra lo corregido| B

  classDef scan fill:#9ec5fe,stroke:#2f6fcb,color:#0b1f3a
  classDef store fill:#cbb8f5,stroke:#6f42c1,color:#24103f
  classDef report fill:#8fd6c4,stroke:#1a7f64,color:#06261f
  classDef task fill:#ffd88a,stroke:#b7791f,color:#3a2600
  classDef fix fill:#f4a99f,stroke:#c23b2b,color:#3a0d07
  class A,F scan
  class B store
  class C report
  class D task
  class E fix
```

## Recorrer el repositorio

| Ruta | Responsabilidad |
| --- | --- |
| `labsec/` | Paquete Python de la CLI: vuelta completa, compuerta, triaje, informes y tareas. |
| `bin/` | Lanzadores `scan` y `labsec`. |
| `compose.yaml` | Laboratorio completo: SonarQube, DefectDojo, sus bases de datos y los escáneres por perfil. |
| `docker/` | Recetas de las imágenes de Opengrep, ESLint, analizadores .NET y ZAP. |
| `rules/` | Reglas propias de Opengrep: bloqueantes y opcionales (`rules/optin/`). |
| `config/` | Reglas propias de Gitleaks, `hadolint.yaml` (configuración de Hadolint) y `osv-scanner.toml` (configuración de OSV-Scanner). |
| `skill/labsecurity/` | Skill portable para agentes. |
| `scripts/` | Inicialización, copias de seguridad y validación de políticas de PR. |
| `systemd/` | Temporizador opcional de copias de seguridad. |
| `tests/` | Pruebas unitarias, fixtures de reglas y pruebas de integración con el laboratorio activo. |
| `docs/` | Referencia de la CLI, guía de actualización, reglas, plataformas, copias de seguridad y arquitectura. |
| `.github/` | Issues, CI y gobierno del repositorio. |

La [guía de documentación](docs/README.md) indica dónde está cada tema. Antes de contribuir, consulta [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md) y la [arquitectura](docs/architecture.md).

## Agradecimientos

LabSecurity se construye sobre trabajo abierto que merece crédito explícito:

- [SonarQube Community Build](https://docs.sonarsource.com/sonarqube-community-build/) y [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) aportan el análisis de calidad y la centralización de hallazgos.
- [Opengrep](https://github.com/opengrep/opengrep) ejecuta el análisis SAST con taint; sus reglas comunitarias vienen de [opengrep-rules](https://github.com/opengrep/opengrep-rules), [GitLab sast-rules](https://gitlab.com/gitlab-org/security-products/sast-rules) y [Trail of Bits semgrep-rules](https://github.com/trailofbits/semgrep-rules).
- [Gitleaks](https://github.com/gitleaks/gitleaks), [TruffleHog](https://github.com/trufflesecurity/trufflehog), [Trivy](https://github.com/aquasecurity/trivy), [OSV-Scanner](https://github.com/google/osv-scanner), [zizmor](https://github.com/zizmorcore/zizmor), [Hadolint](https://github.com/hadolint/hadolint), [Syft](https://github.com/anchore/syft) y [OWASP ZAP](https://www.zaproxy.org) cubren secretos, dependencias, configuración, el SBOM y el análisis dinámico.
- [Security Code Scan](https://github.com/security-code-scan/security-code-scan), [Meziantou.Analyzer](https://github.com/meziantou/Meziantou.Analyzer) y [Roslynator](https://github.com/dotnet/roslynator) refuerzan el análisis de C#; [eslint-plugin-security](https://github.com/eslint-community/eslint-plugin-security), [eslint-plugin-no-unsanitized](https://github.com/mozilla/eslint-plugin-no-unsanitized), [typescript-eslint](https://typescript-eslint.io) y [angular-eslint](https://github.com/angular-eslint/angular-eslint) hacen lo propio con TypeScript y Angular.
- [OWASP](https://owasp.org) (Top 10, ASVS y Cheat Sheets) y [CWE](https://cwe.mitre.org) sustentan las reglas propias junto con la documentación pública de Microsoft y Cloudflare.
- Docker, Python, uv, PostgreSQL, Valkey y GitHub Actions hacen posible la cadena de desarrollo y entrega.

LabSecurity no está afiliado a ninguno de estos proyectos ni cuenta con su respaldo, y sus marcas pertenecen a sus titulares. Las licencias aplicables están en [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md); este agradecimiento no reemplaza sus textos legales.

## Participar

Las contribuciones son bienvenidas cuando preservan el uso local, la seguridad del repositorio analizado y la evidencia ejecutable. Comienza por un [issue](https://github.com/mdesantis1984/labsecurity/issues) y sigue el flujo de [`CONTRIBUTING.md`](CONTRIBUTING.md). LabSecurity se distribuye bajo la licencia [Apache 2.0](LICENSE).
