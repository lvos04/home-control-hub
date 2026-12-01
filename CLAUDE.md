# CLAUDE.md: home-control-hub (HCH)

Algemene regels: de CLAUDE.md van de werkmap (repo orchestrator).

## Wat dit is

Integratiedienst van het platform, niet de Hub (de Hub is `ai-server-manager`). Levert B10 (netwerk en privacy),
B11 (Node-RED-automatisering), B13 (Authentik/SSO, beheerherstel) en B14 (energie en resources). Heeft alleen een
statuspagina; de schermen zitten in de Hub. Bij Authentik levert versie 1 alleen voorstellen (`501 capability_unavailable`
voor uitvoering). Python 3.12, FastAPI, Alembic, PostgreSQL 16.

## Mappen

- `apps/api/src/integrations/`: `enrollment.py`, `events.py`, `connector.py`, `hubclient.py`, `hublink_store.py`
  (koppeling met de Hub); `security/` (`hubkeys.py`, `geheimbestand.py`, `vault.py`, `execreq.py`); `domains/` met
  `network`, `automation`, `sso`, `energy`. Migraties in `apps/api/alembic`.
- `tests/` (`e2e`, `interop`, `ui`; unit en integratie in `apps/api/tests`), `tools/` (`contract_kopie.py`,
  `peil_kopie.py`), `deploy/` (`allinone`, `manifest`, `truenas`), `docs/` (`openapi`, `platform-v2`, `b11`, `b13`, `adr`),
  `design/ontwerptaal/` (Peil-kopie).

## Commando's (zoals de CI, `.forgejo/workflows/ci.yml`)

- `make lint` (ruff check, format --check, mypy in `apps/api`; CI draait ook ruff op `tests/e2e`, `tests/interop`,
  `tests/ui`, `deploy/allinone`, `tools`).
- `make test` (`pytest -q` in `apps/api`), `make e2e` (`pytest -q tests/e2e -p no:cacheprovider`), `make test-ui` (Playwright),
  `make openapi` (daarna meecommitten), `make contract-drift`, `make peil-drift`, `make image`, `make smoke`.
- Strikte manifestvalidatie met `jl-manifest validate --strict`; migraties op en neer; `pip-audit` op `requirements.lock`.

## Zwaar (stackslot)

Alles met PostgreSQL (`make test`, `make e2e`, `.forgejo/scripts/testpostgres.sh`), `make test-ui` en `ontwerpreview`
(Chromium), `make e2e-alleen-lezen`, `make image` en `make smoke` (docker). Lint en mypy zijn licht.

## Interfaces (deel 2 van het projectoverzicht)

- **Hub:** enrollment en events (`POST /api/v1/services/enroll`, `/services/self`, `/events/inbox`); de Hub roept de dienst aan
  op `/connector/v1/*`, `/healthz`, `/readyz`. Het manifest reserveert `HUB_*` (contract 1.3 §9). Vereist leesrecht
  `werklast.lezen` uit contract 1.4.
- **my_house:** energie lezen via `/api/v1/pairing/identity`, `/api/v1/clients/self`, `/api/v1/homes`, `/api/v1/energy/limits`
  (`domains/energy/client.py`). Een wijziging in my_house raakt deze koppeling.
- **Node-RED:** flowbundels; Node-RED zelf wordt als Custom App beheerd door jelly-leon-platform.
- **Pins en kopieën:** `VALIDATOR_COMMIT` in `ci.yml` (validator uit appstore-en-fork), contractkopie 1.3
  (`docs/platform-v2/CONTRACT_HERKOMST.json`) en Peil-kopie (`design/ontwerptaal/HERKOMST.json`). Nooit lokaal aanpassen;
  bijwerken is een orchestratiestap (skill `contractkopie-pins`). De Hub-CI test tegen een gepinde commit van deze repo.

## Valkuilen

- Contractkopie is 1.3, terwijl `werklast.lezen` uit 1.4 komt: pindrift (X2 in het overzicht). Meld, los het niet zelf op.
- Ontkoppelen van de Hub en het bewaren van de hub-link (`connector.py`, `hublink_store.py`) kan koppeling kwijtraken.
- Geheimbestand-ACL (`security/geheimbestand.py`) is één van vijf uiteengelopen varianten; een herstel bereikt de andere niet.
- Manifest noemt nog `ghcr.io` terwijl releases naar het Forgejo-register gaan.
- Uitvoer naar Authentik blijft in versie 1 uit; niet "even" inschakelen.
- Niets op een echte NAS gevalideerd; alleen simulators.

## CI (Forgejo, `.forgejo/workflows/ci.yml`)

- **Snelle set** (elke push, ook `ccr-*` en taakbranches): job `python` (manifest, ruff, mypy, pytest, migraties, OpenAPI-,
  contract- en Peil-drift, dienst-E2E met simulators, pip-audit).
- **Zware set** (`statuspagina-ui` met Playwright, `image` met bouw en rooktest): alleen bij `pull_request`, push naar
  `main` of `hotfix-*`, tags en `workflow_dispatch`. `release.yml` (tags) is ongewijzigd.
- Padfilter: alleen `.lokaal/**`, `CLAUDE.md` en `docs/**/*.png` starten geen run. Andere docs niet uitsluiten: tests lezen
  `docs/**/*.md`, `README.md`, `CHANGELOG.md`, `deploy/truenas/*.md`, `docs/openapi`, `EVIDENCE.json` en beide workflowmappen.
- Concurrency: een nieuwe push of PR-update annuleert de oudere run; nooit op `main`, `hotfix-*`, tags of een handmatige run.
- **Afvinken:** definitief afvinken op ccr vereist een groene `workflow_dispatch`-run met de volledige set, of de groene PR:
  `.lokaal/forgejo/ci.sh start home-control-hub ccr-c133d7a0-kuz1cv ci.yml` en daarna
  `VOLLEDIG=1 .lokaal/forgejo/ci.sh wacht home-control-hub <getoonde tip-sha>`. Nooit `release.yml` dispatchen.
- **`[skip ci]`** alleen bij commits zonder code- of configwijziging (bijv. alleen `CLAUDE.md`); twijfel = niet gebruiken.
