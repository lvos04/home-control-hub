# ADR-0018 — DNS-samenvatting, uitzonderingen als voorstel en fail-safe

Status: aanvaard · Fase: P5 (S-P5-32) · Werkpakketten: B10-003, I12-12-04/06 (lokaal deel), EX31, EX32 (simulatordeel)

## Context
B10-003 wil DNS-filtering met AdGuard Home zonder dat een fout het thuisnetwerk zonder DNS zet. Deze dienst leest en
stelt voor; de Hub beslist (risicobeleid contract §8) en een uitvoerder past toe. **NIET GEVALIDEERD:** alles is getest
tegen de simulator (ADR-0017); de echte AdGuard Home, een pilot op één apparaat en de terugval van de router-DNS (D11) niet.

## Besluit
1. **Harde eis: de dienst schrijft nooit naar AdGuard Home en wijzigt nooit router- of DHCP-instellingen.** De client
   (`adguard.py`) heeft één `GET`-methode en een vaste leeslijst (`/control/status`, `/control/stats`,
   `/control/filtering/status`); een andere route is een programmeerfout. `/control/querylog` wordt nooit gelezen.
2. **Samenvatting** (`GET /network/dns/summary`, `dns.py`): per ronde het totaal van het statistiekvenster van AdGuard
   (het venster is niet via een leesroute vast te stellen; standaard 24 u) in één rij per UTC-dag, zonder `client_key`.
   Categorieën zijn de tellers van AdGuard (filterlijsten, veilig browsen, ouderlijk toezicht) plus maximaal 10 geblokkeerde
   domeinen; nooit clients of vragen per apparaat (een instelling om dat aan te zetten is niet gebouwd).
   `coverage`: `alleen_dns_via_adguard`, `onvolledig` (bescherming uit) of `onbekend` (nul vragen: V-005). Bij storing of
   `onbekend` geeft de route `totals: null`, nooit nullen.
3. **Bewaking:** valt de resolver uit (time-out, onbereikbaar, 5xx, `running: false`), dan komt in dezelfde werkronde één
   event `network.resolver.down` (of `.degraded` bij een afwijkend antwoord of geweigerde aanmelding) met de terugvalroute
   als tekst, en wordt de bronstatus `degraded`/`unknown`, nooit `healthy`. Herstel geeft `network.resolver.recovered`.
4. **Voorstel** (`POST /network/dns/proposals`, operator/admin, `Idempotency-Key`): `network_block_rule.status='voorstel'`,
   `network_policy_change` met risicoklasse **R2** voor elk bereik (`pilot`, `kinderprofiel`, `netwerkbreed`) en altijd
   `approval_required`; het event `network.dns_rule.requested` heeft de vorm van een ActionProposal
   (`action_id network.dns.rule.propose`). De Hub bepaalt risico en goedkeuring; `risk_claim` is alleen informatief.
5. **Fail-safe in de API-dienstlaag (V-065)**, vóór er iets naar de Hub gaat:
   - zonder terugdraaiplan (min. 10 tekens) of terugvaltermijn `rollback_ttl_s` (60 s tot 7 dagen): **422**;
   - de vorige stand (eigen regels uit `filtering/status`) wordt vastgelegd in `network_policy_change.previous_state`;
     is die niet te lezen, dan **503 `vorige_stand_unavailable`** en geen voorstel;
   - een patroon dat alle DNS raakt (`*`, `||*^`) of een heel topdomein (`com`) zou de enige resolver feitelijk uitschakelen:
     **403 `forbidden` (reden in `details.reason`)**; een patroon dat de eigen toegang afsnijdt (de host van het verzoek, de Hub, AdGuard Home of
     NetAlertX, of een bovenliggend domein daarvan): **403**, met een auditregel en zonder rij of event.
   - Alleen gewone domeinnamen worden aangenomen; AdGuard-syntaxis wordt omgezet naar `||naam^` (blokkeren) of `@@||naam^` (toestaan).
6. **Gate P2:** `HCH_NETWORK_PROPOSALS_ENABLED` (standaard aan); uit geeft de voorstelroute 501 `capability_unavailable`.
7. **Schema (migratie 0011):** extra nullable kolommen `block_rule_id`, `rollback_plan`, `rollback_ttl_s`, `previous_state` in
   `network_policy_change`, en `network_dns_query_aggregate.coverage` verbreed naar 30 tekens (`alleen_dns_via_adguard` paste niet
   in 20). Terugmigreren archiveert eerst de plannen (zoals 0010) en ook de DNS-samenvattingen met `coverage` langer dan 20 tekens (die de terugmigratie verwijdert), ook als er geen enkel voorstel is.

## Gevolgen
- Toepassen (`set_rules` met de volledige lijst plus terugdraaien na de termijn) is niet gebouwd; dat is een uitvoerder-stap na goedkeuring.
- Het fail-safe is een controle op naam; een regel die indirect (CNAME, ander domein) de toegang raakt, ziet deze dienst niet. Dat blijft de Hub-review en de pilot (op de NAS).
