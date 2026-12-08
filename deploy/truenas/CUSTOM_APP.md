# Home Control Hub installeren als standaard TrueNAS Custom App

Home Control Hub is de integratiedienst van het TrueNAS Home Platform (netwerk/privacy, Node-RED, Authentik/SSO en
beheerherstel, energie/resources). Het is **één image** waarin alles zit: een eigen PostgreSQL 16 (alleen via een
unix-socket), de API met een kleine statuspagina en een worker. Je installeert hem met het **gewone Custom
App-formulier** van TrueNAS: geen YAML, geen *Install via YAML*, geen docker compose, geen terminal, geen wachtwoorden.

> **Normaal installeer je deze app niet zelf.** Na de eerste installatie van de Hub (`ai-server-manager`) en de
> executor installeert het platform deze app via de TrueNAS-API met precies dezelfde formulierwaarden, en geeft het
> `HUB_URL`, een eenmalig koppeltoken (`HUB_ENROLLMENT_TOKEN`) en de verwachte sleutelset-vingerafdruk
> (`HUB_KEY_FINGERPRINT`) mee (platformcontract 1.3 §3.2). Dit document is voor handmatige installatie en voor
> controle.

> **Verificatiestatus: NIET GEVALIDEERD (echte NAS).** De image is in een Linux/Docker-bouwomgeving gebouwd en gestart
> zoals het formulier hem start (standaard Docker-capabilities, **zonder** no-new-privileges en **zonder** cap-drop;
> `deploy/allinone/smoke-test.sh`): elk proces, ook PID 1, draait na de start als 568 zonder capabilities en met
> no-new-privileges, die de image zelf zet. De rooktest controleert ook B11: de flow-API geeft zonder flow-token
> `401 flow_token_ontbreekt` en met een onbekend flow-token `401 flow_token_ongeldig`, en migratie `0005` is
> uitgevoerd. NIET GEVALIDEERD (echte NAS): niet als Custom App op TrueNAS geïnstalleerd; zie STAPPEN_P6.md. Het
> TrueNAS-formulier zelf is niet op echte TrueNAS-hardware doorlopen; de veldnamen volgen het standaard Custom App-formulier (`ix-app`) van TrueNAS 24.10/25.x en kunnen per versie iets
> afwijken. Jouw TrueNAS-versie (D01), poolnaam/dataset (D02) en NAS-adres (D03) zijn onbekend: vul je eigen waarden in.

## Wat je nodig hebt

| Wat | Waarde |
|---|---|
| Image | `ghcr.io/lvos04/home-control-hub` (publiek pakket; registry-login alleen als terugval, zie stap 0) |
| Tag | `0.1.1@sha256:52dc80ad3b038a8a34b12096bd18791a4f299339629c955ae81c3d8776c40929` (zie `release/digests.json` van de release). Gebruik **nooit** `latest`. |
| Poort | container `30420` → host `30420` (voorstel; de Hub controleert vooraf op conflicten) |
| Opslag | één dataset → `/appdata` |
| Omgevingsvariabelen | geen verplichte; voor koppelen zonder wedloop `HUB_URL` + `HUB_ENROLLMENT_TOKEN` + `HUB_KEY_FINGERPRINT` |

## 0. Image ophalen (publiek; registry-login alleen als terugval)

- Het GHCR-pakket voor versie `0.1.1` is publiek. Laat de registry-login leeg. Weigert GHCR het ophalen
  (`denied`), dan is installatie via het formulier **Geblokkeerd / NIET GEVALIDEERD**.
- **Terugval:** *Apps → Configuration → Sign-in to a Docker registry* → *Other Registry*, URI `https://ghcr.io`, met een
  GitHub-token dat **alleen** pakketten mag lezen (`read:packages`). Dat token is jouw geheim in TrueNAS — nooit in een
  app-formulier, manifest, repo of log. Gedrag met GHCR-tokens: **NIET GEVALIDEERD (echte NAS)**.

## 1. Dataset maken

**Datasets** → kies je pool → **Add Dataset**:

- Name: `home-control-hub` (bijvoorbeeld onder je apps-dataset; gebruik je eigen poolnaam)
- Dataset Preset: **Apps**

Rechten hoef je niet aan te passen: bij de eerste start maakt de app gebruiker `568` (apps) eigenaar van de dataset
en van zijn eigen submappen (`postgres`, `secrets`, `backups`).

## 2. Custom App aanmaken

**Apps** → **Discover Apps** → knop **Custom App** (niet *Install via YAML*). Vul in:

| Sectie | Veld | Waarde |
|---|---|---|
| Application Name | | `home-control-hub` (een andere naam mag; de dienst meldt zich altijd als `home-control-hub`) |
| Image Configuration | Repository | `ghcr.io/lvos04/home-control-hub` |
| | Tag | Neem de volledige tag uit de tabel hierboven over. Weigert het formulier het `@`-teken, vul dan voor deze release `0.1.1` in. De Hub leest de digest na installatie terug en stopt bij een afwijking. **Of het formulier `@` accepteert en of TrueNAS daarmee updates ziet: NIET GEVALIDEERD (echte NAS).** |
| | Pull Policy | *Pull the image if it is not already present on host* |
| Container Configuration | Timezone | jouw tijdzone |
| | Restart Policy | *Unless Stopped* |
| | Environment Variables | leeg laten, of voor koppelen zonder wedloop (aanbevolen): `HUB_URL`, `HUB_ENROLLMENT_TOKEN`, `HUB_KEY_FINGERPRINT` (zie stap 3) |
| | Disable Builtin Healthcheck | **uit** (de image controleert zelf `/readyz`) |
| Security Context | Privileged | **uit** |
| | Capabilities | geen toevoegen |
| | Custom User | **uit** (de app start als root alleen om de rechten van `/appdata` te regelen; daarna draait alles, ook PID 1, als 568 zonder capabilities). Aan met 568:568 werkt ook, mits 568 op de dataset mag schrijven. |
| Network Configuration | Host Network | **uit** |
| | Ports → Add | Container Port `30420`, Host Port `30420`, Protocol TCP |
| Storage Configuration | Add → Type | **Host Path** (of ixVolume; laat bij verwijderen *Remove ixVolumes* uit) |
| | Mount Path | `/appdata` |
| | Host Path | het pad van de dataset uit stap 1 |
| Resources (optioneel) | CPUs / Memory | 1 CPU / 512 MiB is ruim voor deze fase (niet gemeten op een echte NAS) |
| GPU | | geen |

Kies **Install**. De eerste start duurt ongeveer 10–30 seconden (database aanmaken, migraties). Daarna staat de app op
*Running* en na de healthcheck (`/readyz`) op *Healthy*.

Niet doen: geen Docker-socket koppelen, geen extra host-paden zoals `/`, `/mnt`, `/etc` of `/var/run`, geen *Host
Network*, geen *Privileged*. Er is geen enkele reden voor in deze app.

## 3. Koppelen met de Hub

- **Geïnstalleerd door het platform:** de Hub geeft `HUB_URL`, een eenmalig koppeltoken en `HUB_KEY_FINGERPRINT` mee;
  de app koppelt zichzelf bij de eerste start, controleert de sleutelset-vingerafdruk en bevestigt de koppeling. Het
  token vervalt na 60 minuten of na het eerste gebruik.
- **Handmatig, zonder wedloop (aanbevolen):** maak in de Hub-UI (*Diensten*) een enrollment-token voor
  `home-control-hub` en vul in het formulier van stap 2 bij *Environment Variables* in:

  | Variabele | Waarde |
  |---|---|
  | `HUB_URL` | `http://<NAS-adres>:<Hub-poort>` — LAN-adres, geen `localhost`, geen pad |
  | `HUB_ENROLLMENT_TOKEN` | het token uit de Hub (`enr_…`; eenmalig, 60 min — daarna waardeloos) |
  | `HUB_KEY_FINGERPRINT` | de sleutelset-vingerafdruk die de Hub ernaast toont (`XXXX-XXXX-XXXX-XXXX`) |

  Zonder `HUB_KEY_FINGERPRINT` vertrouwt de app de Hub bij de eerste koppeling (*trust on first use*); vergelijk dan
  de vingerafdruk op de statuspagina met die in de Hub-UI.
- **Handmatig via de statuspagina:** open `http://<NAS-adres>:30420`. Zolang de dienst **nog nooit** gekoppeld is,
  staat daar een formulier: adres van de Hub, koppelcode en de **vingerafdruk van de Hub** (de Hub-UI toont
  koppelcode en vingerafdruk samen met een kopieerknop). Maximaal 5 pogingen per kwartier per apparaat. Lukt het
  niet, dan toont de pagina een vaste melding met een **code** en een **trace-ID**; geef die door als je hulp vraagt
  (de trace-ID staat ook in de logs van de app). **Open de pagina via het IP-adres van de NAS** (of een lokale naam
  zoals `nas.local`, `nas.lan`, `*.internal` of `*.home.arpa`): via een gewone domeinnaam weigert de pagina het
  formulier (`host_niet_toegestaan`, bescherming tegen DNS-rebinding, contract 1.3 §3.7). Wie de app via een eigen
  domeinnaam opent, koppelt met het token (hierboven, aanbevolen) of via de Hub. Loopt er al een koppelpoging (bv.
  met het token), dan staat er *Koppelen bezig* en geen formulier.

De statuspagina (ontwerptaal Peil, zonder JavaScript) toont bovenaan altijd de totaalstand. Die is **nooit groen**
zolang de dienst niet gereed is: niet gekoppeld, koppeling nog niet door de Hub bevestigd, ingetrokken of een
probleem met de eigen database. "Gekoppeld" is een neutrale grijze pil, geen groen vinkje.

Na de eerste koppeling verdwijnt het formulier: **ontkoppelen, opnieuw koppelen en intrekken gaan alleen via de Hub**.
Opnieuw koppelen = de Hub zet een nieuw `HUB_ENROLLMENT_TOKEN` (en `HUB_KEY_FINGERPRINT`) in het formulier, of jij doet
dat zelf via **Edit**. Een ingetrokken dienst weigert alle Hub-aanroepen tot hij opnieuw gekoppeld is.

## Optioneel (omgevingsvariabelen)

De `HCH_*`-variabelen hieronder staan **niet in het manifest** (`deploy/manifest/home-control-hub.manifest.yaml`,
`custom_app.env` is leeg): bij een installatie via de Hub worden ze niet gezet en gelden de standaardwaarden. Je zet
ze alleen met de hand via **Edit**. Of een update via de Hub zulke met de hand gezette waarden laat staan, is nog niet
vastgesteld (NIET GEVALIDEERD).

| Variabele | Wanneer |
|---|---|
| `HUB_URL` | Hub-adres bij koppelen met een token (normaal zet het platform dit) |
| `HUB_ENROLLMENT_TOKEN` | eenmalig koppeltoken uit de Hub (vervalt na 60 min of na gebruik; geen blijvend geheim) |
| `HUB_KEY_FINGERPRINT` | verwachte sleutelset-vingerafdruk van de Hub; staat hij er, dan moet hij kloppen |
| `HCH_PUBLIC_URL` | adres waarop de Hub deze app bereikt, alleen ter informatie bij het koppelen |
| `HCH_AUTHENTIK_SYNC_INTERVAL_S` | hoe vaak (seconden) logins en rechten uit Authentik gelezen worden; standaard `300`, `0` = uit |
| `HCH_NODE_RED_SYNC_INTERVAL_S` | hoe vaak (seconden) de flows uit Node-RED gelezen en gecontroleerd worden; standaard `60`, `0` = uit |
| `HCH_NODE_RED_DATA_DIR` | pad in de container waar de datamap van Node-RED **alleen-lezen** is gekoppeld; leeg = versies van flows zonder credentials. Een beschrijfbare koppeling telt niet: de status blijft `niet_gekoppeld` (de synchronisatie noemt dan de reden `niet_alleen_lezen`). **Laat leeg** bij een Node-RED volgens het manifest van `jelly-leon-platform` (zie "Node-RED koppelen") |
| `HCH_NODE_RED_ALLOWED_MODULES` | extra toegestane Node-RED-modules, gescheiden door komma's; leeg = alleen de kern `node-red` |
| `HCH_NETWORK_SYNC_INTERVAL_S` | hoe vaak (seconden) de netwerkbronnen (NetAlertX, AdGuard Home, Tailscale, Cloudflared) gelezen worden; standaard `60`, `0` = uit |
| `HCH_NETWORK_OFFLINE_GRACE_S` | hoe lang (seconden) een apparaat niet gemeld mag worden voor het offline telt; standaard `300` |
| `HCH_NETWORK_ALLOWED_SUBNETS` | subnetten (CIDR, door komma's gescheiden) waarvan apparaten worden bewaard; leeg = alles wat de bron meldt |
| `HCH_NETWORK_HISTORY_RETENTION_DAYS` | hoe lang IP- en MAC-historie bewaard blijft (1 tot 365); standaard `30` |
| `HCH_NETWORK_TIMEZONE` | tijdzone voor netwerktijden; standaard `Europe/Amsterdam` |
| `HCH_NETWORK_PROPOSALS_ENABLED` | `ja` (standaard) of `nee`: DNS-voorstellen aan de Hub aan of uit |
| `HCH_VPN_KEY_EXPIRY_WARNING_DAYS` | waarschuwing voor een verlopende VPN-sleutel of tunnelcertificaat, in dagen; standaard `14` |
| `HCH_FINDING_<NAAM>` | drempel van een beveiligingsregel, bijvoorbeeld `HCH_FINDING_NIEUW_APPARAAT_VENSTER_UREN`; binnen vaste grenzen, daarna alleen door een beheerder aan te passen in de Hub |

De oude naam `ENROLLMENT_TOKEN` wordt in deze release nog gelezen (met een waarschuwing in de app-log) en vervalt
daarna; gebruik `HUB_ENROLLMENT_TOKEN`. Zet hier **nooit** wachtwoorden of API-sleutels. Credentials van andere apps
(bv. Authentik) voer je in de Hub-UI in; de app bewaart ze versleuteld in `/appdata` (`vault.key` in
`/appdata/secrets`). De koppeling met de Hub staat in `/appdata/secrets/hub-link.json` (alleen leesbaar voor 568);
maak externe kopieën van `/appdata/secrets` alleen versleuteld.

## Netwerkbronnen koppelen (B10, optioneel)

Deze app **scant zelf niets**: het scannen doet NetAlertX. Daarom heeft deze app **geen** Host Network en **geen**
extra rechten of capabilities nodig; de instellingen hierboven blijven zoals ze zijn.

De bronnen stel je in via de Hub-UI (stap *Bronnen*), niet met omgevingsvariabelen en niet in een bestand: per bron
het adres (`http://<NAS-adres>:<poort>`) en, waar de bron dat vraagt, een toegangssleutel. Die sleutel bewaart de app
versleuteld in `/appdata`. Het gaat om NetAlertX (apparaten), AdGuard Home (DNS-samenvatting), Tailscale (alleen
lezen, zonder account-sleutel) en Cloudflared (alleen lezen). Een bron die niet is ingesteld telt niet mee; een
ingestelde bron zonder verse meting maakt de dienst `unknown`, nooit `healthy`. De drempels van de bevindingen staan
in de tabel hierboven. NIET GEVALIDEERD: tegen een echte NetAlertX, AdGuard Home, Tailscale of Cloudflared.

## Authentik koppelen (B13, optioneel)

Authentik zelf installeer je als **officiële TrueNAS-catalogusapp** `authentik` (niet met dit formulier); laat daar
**Mount Docker Socket uit**. Daarna in de Hub-UI bij de bron *Authentik*: het LAN-adres van Authentik en een
**API-token van een serviceaccount met alleen leesrechten** (geen superuser — de app meldt een superuser-token of
schrijvende systeemrechten als waarschuwing; de rolrechten van het serviceaccount kan de app niet zelf zien, die
controleer je in Authentik: alleen `view`-rechten). Deze app leest alleen; wijzigingen in Authentik zijn voorstellen
die pas met een door de Hub ondertekende opdracht kunnen worden uitgevoerd (nog niet beschikbaar). Back-up en
upgrade: zie `docs/runbooks/AUTHENTIK_BACKUP_UPGRADE.md`.

## Node-RED koppelen (B11, optioneel)

Node-RED is een **eigen standaard Custom App**. De installatieweg is het manifest van `jelly-leon-platform`
(`install/manifests/node-red.manifest.yaml`, gebruiker `568:568`); deze app beschrijft geen eigen formuliervelden
voor Node-RED. Wat je hier instelt staat in `deploy/truenas/NODE_RED_CUSTOM_APP.md`. In het kort:

1. Installeer Node-RED volgens dat manifest. Er is geen anonieme toegang tot de editor (besluit C-11). Het manifest
   volgt dit sinds stap S-P2-410: `adminAuth` in `FLOWS` zonder anonieme rechten, dus ook geen anoniem lezen. Zodra
   er een dienstaccount is, meet deze app dat: geeft een Node-RED anoniem toch flows, nodes of instellingen terug, dan
   geeft de controle `anoniem_geweigerd` een afwijking.
2. Een beheerder en het dienstaccount voor deze app komen er via een voorziening zonder geheim in het formulier
   (besluit C-12; `appstore-en-fork`). Voor Node-RED geldt nog "Wachten": het manifest heeft geen beheerder en geen
   dienstaccount. Het beveiligingsprofiel van deze app is vervallen (S-P3-360): zet geen argumenten,
   wachtwoord-hashes of sleutels in het formulier van Node-RED.
3. **Nog niet beschikbaar:** het LAN-adres van Node-RED invullen bij de bron *Node-RED* en de isolatie laten meten.
   Het scherm *Automatisering* in de Hub is nog niet gebouwd en er is nog geen dienstaccount (besluit C-12). Een
   wachtwoord of sleutel zet je nooit in een formulier.
4. Zonder dienstaccount meet de app niets: de isolatie heet `onbekend` met de fout `geen_aanmelding` (ook
   `anoniem_geweigerd` wordt dan niet gemeten). Dat is verwacht zolang Node-RED geen dienstaccount heeft (besluit
   C-12). Wat de app niet kan meten (niet als root, geen Docker-socket, alleen LAN) loop je
   zelf na met de controlelijst in dat document.

Flows voeren zelf niets uit: een flow vraagt een actie aan, de Hub beslist. De boiler schakelen, iets verwijderen en
opdrachten op het systeem worden altijd geweigerd. Een flow met een verboden node wordt geblokkeerd.

**Geen tweede opslagregel voor de dataset van Node-RED.** Bij een Node-RED volgens het manifest staat in die dataset
naast het versleutelde `flows_cred.json` ook de sleutel ervan (`.config.runtime.json`). Een koppeling, ook alleen-lezen,
geeft deze app (ook gebruiker 568) dus de sleutel en het versleutelde bestand samen. Koppel die dataset daarom niet en
laat `HCH_NODE_RED_DATA_DIR` leeg; versies van flows worden dan zonder credentials bewaard (`niet_gekoppeld`). Een
koppeling zonder de sleutel volgt pas na een besluit (voorziening van besluit C-12, ontwerp S-P2-510).

Status: met een Node-RED-simulator getest; de aannames over Node-RED gemeten tegen de gepinde image in lokale
containers (met het eigen profiel van deze app, niet met het manifest). **NIET GEVALIDEERD (echte NAS): niet als
Custom App op TrueNAS geïnstalleerd; zie STAPPEN_P6.md.**

## Updaten en terugdraaien

- Open de app, kies **Edit**, vul bij **Tag** de tag met digest van de doelrelease in en kies **Update**.
  Voor versie `0.1.1` staat de volledige tag onder [Wat je nodig hebt](#wat-je-nodig-hebt). Bij openstaande
  databasewijzigingen maakt de app eerst een back-up (`/appdata/backups/voor-upgrade-*.dump`, de nieuwste 3 blijven)
  en voert dan de migraties uit. **Mislukt de back-up, dan migreert de app niet** en stopt hij met een melding in de
  log (bijv. te weinig vrije ruimte op de dataset). Mislukt een migratie, dan blijft de oude database ongewijzigd en
  meldt de log dat ook. Een ZFS-snapshot vooraf blijft verstandig.
- **Controle bij terugzetten.** Kies eerst de dump en open het bijbehorende `.dump.sha256`-bestand. Dit moet precies
  één regel bevatten met de SHA-256, twee spaties en de exacte bestandsnaam van de gekozen dump. Bereken met
  `sha256sum -- "$dump"` de SHA-256 van het gekozen bestand, waarbij `dump` het pad naar dat bestand is. Zet de dump
  alleen terug als zowel de bestandsnaam als de SHA-256 overeenkomen. Gebruik bij een afwijking of ontbrekend
  controlebestand de dataset-snapshot of een andere geverifieerde back-up.
- **Contract 1.2:** de database kreeg migratie `0003` en de koppeling met de Hub verhuist bij de eerste
  start eenmalig uit de database naar `/appdata/secrets/hub-link.json`. Terug naar een oudere image kan alleen met de
  back-up of ZFS-snapshot van vóór de update.
- **Contract 1.3:** migratie `0004` (noodtoegang: `100.64.0.0/10` telt alleen nog als privé als een
  beheerder dat bewust toestaat) en `hub-link.json` met `schema_version` `"1.3"` (oudere versies lezen dat; een
  bestaande koppeling blijft). Terug naar een oudere image: alleen met de back-up of ZFS-snapshot van vóór de update.
- **Automatisering (B11, deze versie):** migratie `0005` (flows, flow-tokens, events en afleveringen, versies en
  herstel). Bestaande gegevens blijven ongewijzigd. Terug naar een oudere image: alleen met de back-up of
  ZFS-snapshot van vóór de update.
- **Terugdraaien:** zolang een release geen databasewijziging heeft (zie de releasenotes, veld
  `tag_only_rollback_safe`), kun je de Tag terugzetten. Bij een schemawijziging: zet de ZFS-snapshot van vóór de
  update terug, of gebruik de back-up uit `/appdata/backups`. `app.rollback` van TrueNAS werkt niet voor een
  tagwijziging van een Custom App.

## Problemen

| Melding | Oplossing |
|---|---|
| App-log: `FOUT: /appdata bestaat niet` | Opslagregel ontbreekt of Mount Path is niet precies `/appdata`. |
| App-log: `FOUT: geen schrijfrechten op /appdata/...` | *Custom User* staat aan met een andere gebruiker: zet het uit, of geef gebruiker 568 schrijfrechten. |
| App-log: `FOUT: rechten verlagen mislukt` | De container mag niet naar 568 wisselen; controleer dat *Privileged* uit staat en er geen afwijkende securityinstellingen zijn. |
| App-log: `oude postmaster.pid ... verwijderd` | Geen fout: de vorige stop was onverwacht (stroom/kill). |
| App-log: `FOUT: back-up vóór de migratie mislukt` | Maak ruimte vrij op de dataset en start de app opnieuw, of zet de vorige Tag terug. Er is niets gewijzigd. |
| Poort bezet bij opslaan | Kies een andere vrije **Host Port**; de Container Port blijft `30420`. |
| Statuspagina: *sleutelset-vingerafdruk van de Hub klopt niet* | Vingerafdruk verkeerd overgenomen, of je praat niet met jouw Hub. Er is niets opgeslagen; maak in de Hub een nieuwe koppelcode of een nieuw token. |
| Statuspagina: *HUB_URL is ongeldig* | Gebruik `http://<NAS-adres>:<Hub-poort>`: geen `localhost`, geen pad, geen inloggegevens. |
| Statuspagina: *ingetrokken* | De Hub heeft de koppeling ingetrokken. Opnieuw koppelen gaat via de Hub (nieuw token). |
| Statuspagina: *Koppelen kan niet via dit adres* (`host_niet_toegestaan`) | Je opende de pagina via een domeinnaam. Open `http://<NAS-adres>:30420`, of koppel met het token of via de Hub. |
| Statuspagina: *Het formulier kwam niet van deze pagina* (`herkomst_onjuist`) | Het formulier werd van een andere pagina of app verstuurd, of de browser stuurde geen herkomst. Laad de statuspagina opnieuw en vul het daar in. |
| Statuspagina: *De koppelstatus is onleesbaar* | Het koppelbestand is beschadigd of heeft de verkeerde rechten. Maak in de Hub een nieuw koppeltoken en zet het in `HUB_ENROLLMENT_TOKEN`; het oude bestand blijft bewaard als `hub-link.json.onleesbaar-<tijd>`. |
| Koppelen mislukt: *koppelstatus niet veilig opslaan* (`koppelbestand_niet_opgeslagen`) | De dataset geeft nieuwe bestanden ruimere rechten dan 0600, weigert `chmod` en de NFSv4-ACL is niet herkenbaar. Er is niets opgeslagen; de dienst staat zoals vóór de poging. Geef de dataset de preset *Apps* (NFSv4-ACL) of zorg dat gebruiker 568 de rechten van zijn eigen bestanden mag zetten, en koppel opnieuw. Vanaf 0.1.1 accepteert de dienst op een dataset met NFSv4-ACL de rechten die de ACL oplegt (een symlink, een andere eigenaar of schrijfrechten voor iedereen blijven onleesbaar). |
| Image kan niet worden opgehaald (`denied`) | Controleer de repository en de tag aan de hand van de tabel hierboven. Zie stap 0 voor de terugval met registry-login. |
