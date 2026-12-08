# ADR-0021 — Connector-itemtypen van het netwerkdomein

Status: aanvaard · Fase: P5 (S-P5-37) · Werkpakketten: B10-001 t/m B10-006 (connectordeel)

## Context
Contract 1.3 §6 beschrijft `GET /connector/v1/items?type=` en de versheid (§6.2), maar legt geen lijst met itemtypen
vast; de bestaande typen (`sso.*`, `automation.*`, `energy.coverage`) zijn eigen typen van deze dienst. `network.device`
en `network.dns_summary` stonden als niet gebouwd (`501`). De regisseur heeft besloten ze op dezelfde manier te leveren,
zonder contractwijziging en zonder pinwijziging in andere repos.

## Besluit
1. **`network.device`** (rollen `admin`, `operator`, `viewer`, `service`). Witte lijst, niets anders:
   `id`, `classification`, `mac_masked`, `mac_is_randomized`, `first_seen`, `last_seen`, `source`, `observed_at`, `status`.
   `mac_masked` is voor **elke** rol gemaskeerd (`**:**:**:**:**:ab`); geen IP-adres, geen naam, geen fabrikant, geen
   volledig MAC-adres. De volledige gegevens blijven in `/network/devices` (alleen `admin` en `operator` zien daar het MAC).
2. **`network.dns_summary`** (zelfde rollen). Witte lijst: `window`, `total_queries`, `blocked_queries`, `blocked_pct`,
   `coverage`, `source`, `observed_at`, `status`. Geen domeinen, clients of categorieën. Zonder echte meting zijn de
   aantallen `null` en `coverage` `onbekend` (nooit nullen die op "niets geblokkeerd" lijken).
3. **`status`** is de toestand van de bron met de versheidsregel van §6.2 (`effective_probe`): een bron in storing, uit,
   niet ingesteld of zonder verse meting is `degraded`, `down` of `unknown`, nooit `healthy`. Bij `network.device` is `observed_at`
   `last_seen`. Bij `network.dns_summary` is `observed_at` het meetmoment van een echte meting en `null` bij een storing
   of zonder meting (zoals `/network/dns/summary`); het tijdstip van een mislukte poging wordt nooit gebruikt.
4. **Geen aparte itemtypen** voor VPN-peers, tunnels en bevindingen: die vallen buiten wat §6 toestaat en blijven via
   `GET /network/vpn/peers`, `/network/tunnels`, `/network/findings` en de events (`network.vpn.*`, `network.tunnel.*`,
   `network.security.*`) beschikbaar. Een eigen itemtype hiervoor is een contractpunt.
5. **Events:** de uitgezonden netwerk-events staan in de eventcatalogus (`domains/automation/eventcatalog.py`) en komen via
   `GET /connector/v1/events`. `GET /connector/v1/discover` noemt de gebouwde typen onder `item_types`; `network.router.read`
   blijft `niet_gebouwd`.
6. **Gezondheid:** de check `bronnen` (`health.py`) telt elke ingestelde netwerkbron mee; verouderd of in storing maakt
   de dienst `unknown`, `degraded` of `down`.

## Gevolgen
Geen contract- of pinwijziging. NIET GEVALIDEERD: de Hub op de NAS leest deze typen niet; alleen simulators.
