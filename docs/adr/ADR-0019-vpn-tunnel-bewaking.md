# ADR-0019 — VPN- en tunnelbewaking (Tailscale en Cloudflared)

Status: aanvaard · Fase: P5 (S-P5-34) · Werkpakketten: B10-005, I21-21-05 (lokaal deel), EX34 (simulatordeel)

## Context
B10-005 wil weten of de VPN en de tunnel werken, wanneer een sleutel of certificaat verloopt en of de tunnel een
beheerdoel publiek maakt. De dienst leest alleen. **NIET GEVALIDEERD:** alles is getest tegen simulators
(`tests/e2e/sim_tailscale.py`, `sim_cloudflared.py`); een echt Tailscale-account, een echte Cloudflare-tunnel en de
proef "beheerconsole niet bereikbaar zonder VPN" (I21-21-02) op het echte netwerk zijn niet gedaan.

## Besluit
1. **Bronnen, alleen lezen, zonder Docker-socket en zonder hostnetwerk** (één `GET`-helper met een vaste leeslijst; een
   andere route is een programmeerfout; geen redirects, proxy-variabelen genegeerd, 5 s connect / 15 s read, max. 1 MiB):

   | Bron | Route | Wat | Account-sleutel? |
   |---|---|---|---|
   | Tailscale | `GET /localapi/v0/status` (LocalAPI van `tailscaled`, bereikbaar als HTTP-adres in de bron) | `BackendState`, `Self` en `Peer` met `HostName`, `TailscaleIPs`, `Online`, `LastSeen`, `KeyExpiry`, `Expired` | nee |
   | Cloudflared | `GET /ready` (metrics-server van de connector) | `readyConnections`; 503 bij nul verbindingen | nee |
   | Cloudflared | `GET /config` (zelfde metrics-server) | `config.ingress` (hostnaam, pad, dienst); optioneel `certExpiresAt` | nee (een voorgeschakelde proxy mag een token eisen; dat staat dan in de kluis) |

   Er is dus geen account-sleutel of extra recht nodig. De LocalAPI van Tailscale luistert standaard op een unix-socket;
   wie die als HTTP-adres wil aanbieden moet zelf een alleen-lezen doorgifte kiezen (buiten deze dienst). Het
   certificaatverloop van Cloudflared heeft geen bekende leesroute bij upstream: het veld `certExpiresAt` is een
   aanname van de simulator; ontbreekt het, dan blijft `cert_expires_at` leeg en komt er geen melding (geen verzonnen waarde).
2. **Bron niet ingesteld of uit → `501 capability_unavailable`** met een Nederlandse reden, nooit een lege lijst.
   Is de bron ingesteld maar gestoord, dan is het antwoord 200 met de laatste stand, `source.status` `degraded`/`unknown`
   en elke `healthy` als `unknown` (V-051). Een verouderde meting (`meting_verouderd`) idem.
3. **Datamodel (migratie 0012, veilige terugmigratie met archief):** `network_vpn_peer` krijgt `status`, `key_expires_at`,
   `tailnet_address`, `expiry_warned`; `network_tunnel_health` krijgt `public_targets` en `expiry_warned`. `peer_key` is een
   afgeleide id (`p-` + 16 hex van een hash); de sleutel zelf wordt nooit bewaard of getoond. Het tunnelgeheim blijft in de
   kluis; de tunnelrij heeft alleen `secret_ref` (`vault://source/cloudflared`; de databaseregel `secret_is_vault_ref` blijft).
4. **Status:** peer `healthy` (online, sleutel buiten de termijn), `degraded` (offline of sleutel verloopt binnen
   `HCH_VPN_KEY_EXPIRY_WARNING_DAYS`, standaard 14), `down` (sleutel verlopen/ingetrokken). Tunnel `healthy`, `degraded`
   (certificaat verloopt of beheerdoel publiek), `down` (nul verbindingen). Bron onbereikbaar = `unknown`/`degraded`, nooit `down` voor de tunnel.
5. **Events** (één per overgang, niet per ronde): `network.vpn.degraded` (sleutel verloopt, per peer),
   `network.vpn.down` (toegang ingetrokken, EX34) en `network.vpn.recovered`; `network.tunnel.down`, `.recovered`,
   `.degraded` (certificaat) en `network.tunnel.conflict` (beheerdoel publiek). Payload zonder sleutel, token of adres.
6. **Toegangsregel "alleen via LAN of VPN"** (`vpn.LAN_OR_VPN_ONLY`): beheerconsole van de NAS (hostnaam met
   `truenas`/`nas-beheer`), beheer van Authentik (`/if/admin`, `/api/v3/core|admin`, `authentik-admin`), Hub met
   beheerrechten (`hub-beheer`/`hub-admin`, `/api/v1/admin`). Elke ingress-regel met een hostnaam is publiek; Cloudflare
   Access is lokaal niet te verifiëren en telt niet als bescherming. Een treffer geeft één open `network_security_finding`
   per doel (categorie `overig`, ernst **hoog**, bewijs: bron, tunnel, doel, hostnamen) en een event; `/tunnels` toont ze.
   **De dienst doet zelf geen probe vanaf internet**; de toets is alleen de tunnelinstelling uit de bron.
7. **Rechten:** `kind` → 403, anoniem → 401; `viewer` ziet het tailnet-adres gemaskeerd (`100.*.*.*`) en geen hostnamen;
   `admin`/`operator` zien het volledige adres en de hostnamen van tunnelregels. Sleutels en tokens komen voor niemand terug.

## Gevolgen
- Patroonlijst is een heuristiek op hostnaam, pad en dienst; een beheerdoel onder een onverwachte naam wordt gemist (bekende grens; uitbreiden in `LAN_OR_VPN_ONLY`). Jokertekens in hostnamen worden niet uitgebreid.
- Bevindingen worden niet automatisch gesloten als de tunnelinstelling is hersteld; dat hoort bij het markeren in S-P5-35.
