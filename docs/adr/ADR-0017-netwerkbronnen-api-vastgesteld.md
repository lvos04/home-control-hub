# ADR-0017 — NetAlertX en AdGuard Home: API vastgesteld uit de documentatie van upstream

Status: aanvaard · Fase: P5 (S-P5-30) · Werkpakketten: B10-001 (onderzoek), I11-11-01, I12-12-01 (lokaal deel)

## Context
B10 koppelt twee bestaande apps: NetAlertX (apparaatdetectie) en AdGuard Home (DNS). ADR-0005 liet beide op
`te_verifieren`. Deze ADR legt vast wat de documentatie van upstream zegt, per route met bron. Wat niet in de bron
staat, staat hier niet. **NIET GEVALIDEERD (echte NAS):** er is niets tegen een draaiende app gemeten; de simulators
(`apps/api/tests/fakes/netwerk_sims.py`, `tests/e2e/sim_netalertx.py`, `tests/e2e/sim_adguard.py`) kunnen afwijken.

## Gekozen versies (tags op GitHub, vastgesteld met `git ls-remote --tags`)
- NetAlertX **v26.11.1** (nieuwste uitgave). Bron: `docs/API.md`, `API_DEVICES.md`, `API_DEVICE.md`, `API_EVENTS.md` op die tag.
- AdGuard Home **v1.0.2** (nieuwste stabiele uitgave). Bron: `openapi/openapi.yaml` op die tag (`servers.url: /control`).
- Er zijn nog geen manifesten (S-P5-82, S-P5-83): deze twee versies moeten daar dezelfde zijn (melding aan de regisseur).

## Besluit — algemeen
- **Alleen de HTTP-API** van de app, nooit directe toegang tot hun database of bestanden.
- De dienst **leest**. Alleen voor AdGuard Home is één schrijfroute gedocumenteerd die later uitsluitend als
  *voorstel* met goedkeuring wordt gebruikt; in deze stap roept niets haar aan.
- Aanmeldgegevens staan alleen als kluisverwijzing, nooit in code, testdata of logs.
- Time-outs en pogingen volgen contract §5 (5 s connect, 15 s read, max. 3 pogingen).
- Een fout (401/403, 5xx, time-out) of een afwijkende vorm wordt `onbekend`/foutstatus, **nooit** een lege lijst
  (die zou "geen apparaten" of "geen DNS-verkeer" suggereren; zie ADR-0005).

## NetAlertX v26.11.1
**Aanmelding:** `Authorization: Bearer <API_TOKEN>` (`API.md` "Authentication"). Ontbrekend of ongeldig token →
**HTTP 403** met `{"success": false, "message": "ERROR: Not authorized", "error": "Forbidden"}`. Let op: 403, niet 401.
Basis-URL `http://<server>:<GRAPHQL_PORT>/` (poortwaarde: niet uit de bron vastgesteld, uit de installatie I11).

**Leesroutes die de dienst gebruikt (alle GET):**

| Route | Antwoord volgens de bron | Gebruik |
|---|---|---|
| `/devices` | `{"success", "devices": [{devName, devMAC, devIP, devType, devFavorite, devStatus}]}` | apparatenlijst |
| `/devices/totals` | lijst `[alle, verbonden, favorieten, nieuw, down, gearchiveerd]` | tellingen |
| `/devices/by-status?status=` | lijst `{id, title, favorite}`; status ∈ online, offline, down, archived, favorites, new, my | nieuwe apparaten |
| `/devices/latest` | apparaat met o.a. devName, devMac, devLastIP, devFirstConnection | laatst gezien |
| `/device/<mac>` | detail: devMac, devName, devOwner, devType, devVendor, devStatus (`On-line`/`Off-line`/`Down`), devSessions, devEvents, … | detail |
| `/events` (`?mac=`), `/events/recent` | `{"success", "events": [{eveMac, eveIp, eveDateTime, eveEventType, eveAdditionalInfo}]}` | nieuwe-apparaatsignalen (`eveEventType` bv. `New Device`, `Device Down`) |

**Let op afwijkende veldnamen in de bron zelf:** `devMAC` (lijst) tegenover `devMac` (zoeken, laatste, detail);
`devStatus` is `online` in de lijst maar `On-line` in het detail. De ingest (S-P5-31) normaliseert dit en meldt
een ontbrekend verplicht veld als vormafwijking.

**Wat de bron ook kent maar de dienst NIET gebruikt:** alle schrijf- en verwijderroutes (`DELETE /devices`,
`POST /device/<mac>`, import, sessies aanmaken, enz.), `nettools` (nmap, traceroute: dat is een netwerkscan), GraphQL en
SSE. Geen leesbare gezondheidsroute vastgesteld → geen `probe_path`.

**Wat ontbreekt in de bron:** een alleen-lezen token (het ene `API_TOKEN` geeft ook schrijfrechten: de dienst
beperkt zichzelf, upstream niet); paginering en limieten van `/devices`; bewaartermijnen. De dienst bewaart daarom zelf
(zie Instellingen).

## AdGuard Home v1.0.2
**Aanmelding:** HTTP Basic (`securitySchemes.basicAuth`, globaal `security`), basis-pad `/control`. Het statusbericht bij
een foute aanmelding staat niet in de OpenAPI; de simulator gebruikt 401 met `WWW-Authenticate: Basic` (RFC 7617/9110)
— **te bevestigen op de echte app**.

**Leesroutes die de dienst gebruikt (GET):**

| Route | Velden volgens de bron | Gebruik |
|---|---|---|
| `/control/status` | dns_addresses, dns_port, http_port, protection_enabled, protection_disabled_duration, dhcp_available, running, version, language, start_time | resolverstatus |
| `/control/stats` (`?recent=` ms, veelvoud van 1 uur) | time_units, num_dns_queries, num_blocked_filtering, num_replaced_*, avg_processing_time, top_queried_domains, top_clients, top_blocked_domains | DNS-totalen (geaggregeerd) |
| `/control/filtering/status` | enabled, interval, filters[{id, enabled, name, url, rules_count, last_updated}], whitelist_filters, user_rules | actuele eigen regels (nodig vóór een voorstel) |

**Niet gebruikt:** `/control/querylog` (bestaat; bevat per regel client-IP en domein: privacygevoelig, dus de dienst
leest alleen de geaggregeerde `/stats`, en bewaart geen querylog); `/clients`, `/dhcp`, `/dns_info`, alle `enable`/`disable`-routes.

**Schrijfroute (alleen later, alleen als voorstel met goedkeuring, in deze stap niet aangeroepen):**
`POST /control/filtering/set_rules` met `{"rules": ["…"]}` ("Set user-defined filter rules"). Deze route
**vervangt de hele lijst eigen regels**; een regel toevoegen of verwijderen betekent dus eerst `filtering/status`
lezen, de lijst aanpassen en de volledige lijst terugsturen (en de vorige lijst bewaren voor terugdraaien). Een aparte
"regel toevoegen"-route voor eigen regels staat niet in de bron. `filtering/add_url` en `remove_url` beheren filterlijsten
(URL's), geen losse regels.

**Wat ontbreekt in de bron:** een alleen-lezen gebruiker (elke aanmelding mag ook schrijven); antwoordvorm bij 401/5xx.

## Instellingen (I11-11-01)
- `HCH_NETWORK_ALLOWED_SUBNETS`: komma-gescheiden CIDR-lijst; alleen apparaten in die subnetten worden getoond.
  **Standaard leeg = niets tonen**; geen standaardwaarde met een echt subnet; een ongeldig subnet stopt het opstarten.
- `HCH_NETWORK_HISTORY_RETENTION_DAYS`: bewaartermijn van MAC- en IP-historie, 1–365, standaard 30. Toegepast in S-P5-31
  (`housekeeping_step`): oude adreswaarnemingen en `ip_gewijzigd`-signalen verdwijnen, het apparaat zelf blijft.
- `HCH_NETWORK_SYNC_INTERVAL_S` (standaard 60, 0 = uit) en `HCH_NETWORK_OFFLINE_GRACE_S` (standaard 300): ophaalinterval en
  drempel voor het `offline`-signaal (S-P5-31).

## Catalogus
`api_verification` van `netalertx` en `adguard_home` is `geverifieerd_docs` (de waarde voor "uit documentatie
vastgesteld"), met in `api_verification_ref` deze ADR en `NIET GEVALIDEERD (echte NAS)`. Tailscale, Cloudflared en de
router blijven `te_verifieren`.

## Simulators
Standen: normaal, leeg, storing (500), time-out, andere versie (onbekend veld erbij, verplicht veld weg), en een
foute aanmelding (NetAlertX 403, AdGuard Home 401) in elke stand. Testgegevens zijn verzonnen (MAC `02:00:00:…`,
IP uit `192.0.2.0/24`, hosts op `.sim`).

## Gevolgen
- De simulators volgen de documentatie, niet het gedrag van de echte app (V-002); echte-appmeting hoort bij I11/I12 op de NAS.
- Open: poort en alleen-lezen-gedrag van NetAlertX, 401-gedrag van AdGuard Home, bevestiging van de versiekeuze in S-P5-82/83.
