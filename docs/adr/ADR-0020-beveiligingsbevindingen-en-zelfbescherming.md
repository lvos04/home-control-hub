# ADR-0020 — Beveiligingsbevindingen met bewijs, voorstellen via de Hub en zelfbescherming

Status: aanvaard · Fase: P5 (S-P5-35) · Werkpakket: B10-006

## Context
B10-006 vraagt beveiligingsadvies over het thuisnetwerk: bevindingen met bewijs, en maatregelen (apparaat blokkeren,
DNS-regel, firewallwijziging) die nooit door deze dienst zelf worden uitgevoerd en nooit de eigen toegang afsluiten.
Er is geen taalmodel: elke bevinding komt uit een vaste regel met een instelbare drempel. **NIET GEVALIDEERD:** alles
is getest tegen de Hub-simulator en de AdGuard-simulator; echte apparaten en echte uitvoering via de executor op de
NAS zijn niet gedaan.

## Besluit
1. **Vier regels** (`domains/network/findings.py`), gedraaid door de netwerkstap van de worker na elke ronde:

   | Regel | Categorie | Ernst / zekerheid | Bron | Drempel(s) |
   |---|---|---|---|---|
   | `nieuw_apparaat`: apparaat met classificatie `onbekend` dat binnen het venster voor het eerst is gezien | `nieuw_apparaat` | middel / 0,8 | `network_device`, `network_discovery_event` | `nieuw_apparaat_venster_uren` (24), `leerperiode_uren` (24) |
   | `ongewoon_uur`: `nieuw_apparaat`- of `weer_online`-signaal binnen het nachtvenster (lokale tijd, `HCH_NETWORK_TIMEZONE`, standaard Europe/Amsterdam); infrastructuur telt niet | `onbekend_apparaat` | laag / 0,6 | `network_discovery_event` | `nacht_begin_uur` (0), `nacht_eind_uur` (6); begin = eind zet de regel uit |
   | `dns_sprong`: geblokkeerde vragen van de laatste dag t.o.v. de vorige, beide gemeten (`coverage` ≠ `onbekend`) | `dns_afwijking` | middel / 0,7 | `network_dns_query_aggregate` | `dns_sprong_minimum` (+50), `dns_sprong_procent` (100 %) |
   | `sleutel_verloop`: VPN-sleutel of tunnelcertificaat binnen de termijn of verlopen (dan ernst hoog); Tailscale-toegang ingetrokken (hoog) | `overig` | middel of hoog / 0,95 | `network_vpn_peer`, `network_tunnel_health`, bronstatus `tailscale` | `sleutel_verloop_dagen` (standaard `HCH_VPN_KEY_EXPIRY_WARNING_DAYS`) |

   De leerperiode voorkomt dat bij de eerste start elk apparaat als nieuw wordt gemeld: wat er in de eerste
   `leerperiode_uren` na het oudste apparaat staat, is de bekende lijst. Een publiek beheerdoel blijft de bevinding
   van de VPN- en tunnelbewaking (ADR-0019).
2. **Drempels:** standaard in `config.FINDING_THRESHOLDS`; de beheerder van de Custom App zet `HCH_FINDING_<NAAM>`
   (binnen de grenzen geklemd); daarna kan alleen de rol `admin` ze wijzigen met `PUT /network/findings/thresholds`
   (opgeslagen in `service_state`, grenzen gecontroleerd, auditspoor). `operator`, `viewer` en `kind` krijgen 403 (V-064).
   Lezen (`GET /network/findings/thresholds`) mag elke lezer.
3. **Bewijs:** `evidence[0]` is de regeltoets (`regel`, `onderwerp`, gemeten `waarde`, `drempel`); de overige
   elementen zijn verwijzingen naar waarnemingen (`soort` = tabel, `id`, `waargenomen`). Geen MAC- of IP-adres in het
   bewijs of het event. De Nederlandse uitleg (`uitleg_nl`) volgt uit de regeltoets. De databaseregel
   `malware_requires_evidence` blijft: een regel kent nooit `malware` toe en een bevinding `malware` zonder bewijs
   weigert de database (getest).
4. **Idempotent en terugkoppeling:** per (regel, onderwerp) hooguit één bevinding zolang die `open`, `bevestigd` of
   `onterecht` is; na `opgelost` mag de regel hetzelfde onderwerp opnieuw melden. Onderwerp: apparaat-id; dag van de
   DNS-meting; peer of tunnel plus vervaldatum; `tailscale:ingetrokken`. **`onterecht` telt als terugkoppeling:** dat
   onderwerp wordt voor die regel niet opnieuw gemeld, en bij `dns_sprong` geldt daarna als minimum de grootste
   onterecht gemelde sprong + 1 (een volgende melding vraagt een grotere sprong).
5. **Routes:** `GET /network/findings` (filters `status`, `ernst`, `categorie`; cursorpaginering; `admin`, `operator`,
   `viewer`), `POST /network/findings/{id}/review` (`bevestigd` | `onterecht` | `opgelost`; alleen `admin`/`operator`,
   Idempotency-Key, auditspoor).
6. **Koppeling aan een incident:** een nieuwe bevinding geeft event `network.security.degraded` (probleemwerkwoord,
   `payload.ernst` = ernst van de bevinding, entity `network_security_finding`); `onterecht` of `opgelost` geeft
   `network.security.resolved`. De Hub maakt en sluit het incident; deze dienst schrijft nooit in een andere database.
7. **Maatregelen alleen als voorstel** (`POST /network/findings/{id}/proposals`, alleen `admin`/`operator`):
   - risicoklasse **R2** (`network_policy_change`, status `voorstel`, terugdraaiplan en terugvaltermijn verplicht,
     `requires_independent_test`), altijd goedkeuring door een mens; de dienst schrijft nooit naar AdGuard Home,
     NetAlertX of de router.
   - `dns_regel`: via de bestaande DNS-voorstelstroom (ADR-0018) met de bevinding als bewijs (`evidence_ids`).
   - `apparaat_blokkeren` en `firewall`: alleen uitvoerbaar als een ingestelde, ingeschakelde bron de capability
     `network.device.block.propose` resp. `network.firewall.rule.propose` heeft. Die bestaat nu niet; het voorstel is dan
     **tekstadvies zonder uitvoerbare actie** (`executable: false`, `action_id: null` in event
     `network.security_measure.requested`).
   - Zonder vrijgegeven netwerkvoorstellen (gate P2, `HCH_NETWORK_PROPOSALS_ENABLED`) of zonder Hub-URL: `501`.
     Zonder koppeling met de Hub weigert de dienst elke gebruiker al met 401.
8. **Zelfbescherming (hard, vóór elk Hub-verzoek en elke leesactie bij AdGuard):** een maatregel wordt met
   `422 zelfbescherming` geweigerd (auditspoor, geen voorstel, geen event) als hij een van deze raakt:
   - het apparaat van de aanvrager: client-IP van het verzoek en de naam uit de `Host`-header;
   - de Hub (`HUB_URL` en het adres uit de koppeling) en deze dienst (`HCH_PUBLIC_URL`);
   - de NAS, gateway en andere vaste adressen uit `HCH_NETWORK_PROTECTED_HOSTS` (IP, CIDR of hostnaam);
   - de resolver (AdGuard Home), NetAlertX, Tailscale, Cloudflared en de router (adres uit hun bron);
   - vast: loopback en de Tailscale-adressen (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`).

   Het doel en elk bekend adres van het apparaat van de bevinding (MAC en IP-historie) worden genormaliseerd: kleine
   letters, punt aan het eind weg, `[..]`, zone en poort weg, IPv4-in-IPv6 naar IPv4. Netten raken elkaar als ze
   overlappen (een breed net met een beschermd adres erin wordt dus geweigerd); een naam raakt een beschermde naam als
   hij gelijk is of erboven ligt. Hostnamen worden **niet** via DNS opgelost: wie de NAS alleen op IP kent, zet dat IP
   in `HCH_NETWORK_PROTECTED_HOSTS`.

## Gevolgen
- Getest in `apps/api/tests/integration/test_b10_findings.py` (simulators). De zelfbeschermingstest wordt rood als de
  controle wordt uitgeschakeld (V-003, vastgelegd in het bouwrapport).
- Geen migratie: het schema had al bewijs, ernst, zekerheid, status en de koppeling `network_policy_change.finding_id`.
- Open: de goedkeuring van de Hub terug naar deze dienst (status `goedgekeurd`) en echte uitvoering lopen via de
  executor op de NAS en zijn **NIET GEVALIDEERD**.
