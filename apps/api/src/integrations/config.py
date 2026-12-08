"""Configuratie uit omgevingsvariabelen.

De standaard TrueNAS Custom App heeft **geen verplichte variabelen**: alles heeft een veilige standaard.
Geheimen staan nooit in de omgeving; die maakt de app zelf aan in ``<data>/secrets`` (zie security.secrets).
Uitzondering (contract 1.2 §3.1/§3.2): het eenmalige ``HUB_ENROLLMENT_TOKEN`` (60 min, na gebruik waardeloos), samen
met ``HUB_URL`` en optioneel ``HUB_KEY_FINGERPRINT``. De oude naam ``ENROLLMENT_TOKEN`` wordt in deze release nog
gelezen, met een waarschuwing in de log; daarna vervalt hij.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PORT = 30420
DEFAULT_DATA_DIR = "/appdata"
DEFAULT_DB_URL = "postgresql+psycopg://hch@/hch?host=/tmp/hch-pg"
#: S-P5-35 (B10-006): drempels van de regelgebaseerde bevindingen: naam -> (standaard, minimum, maximum). Instellen via
#: ``HCH_FINDING_<NAAM>`` (de beheerder van de Custom App) of ``PUT /network/findings/thresholds`` (alleen ``admin``).
FINDING_THRESHOLDS: dict[str, tuple[int, int, int]] = {
    "nieuw_apparaat_venster_uren": (24, 1, 720),
    "leerperiode_uren": (24, 0, 720),
    "nacht_begin_uur": (0, 0, 23),
    "nacht_eind_uur": (6, 0, 23),
    "dns_sprong_procent": (100, 10, 10000),
    "dns_sprong_minimum": (50, 1, 10_000_000),
    "sleutel_verloop_dagen": (14, 1, 365),
}


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} moet een geheel getal zijn, niet {raw!r}") from exc


def _bool(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "ja", "yes")


def _opt(name: str) -> str | None:
    raw = os.environ.get(name, "").strip()
    return raw or None


@dataclass(frozen=True)
class Settings:
    data_dir: Path = Path(DEFAULT_DATA_DIR)
    database_url: str = DEFAULT_DB_URL
    port: int = DEFAULT_PORT
    hub_url: str | None = None
    enrollment_token: str | None = None
    hub_key_fingerprint: str | None = None
    # True als het token alleen onder de verouderde naam ENROLLMENT_TOKEN stond (waarschuwing in de log)
    enrollment_token_legacy_name: bool = False
    public_url: str | None = None
    alembic_dir: Path | None = None
    # map met de versie-gepinde kopie van het Peil-statuspaginasjabloon (image: /usr/local/lib/hch/ontwerptaal);
    # leeg = ``design/ontwerptaal`` in de broncode (ontwikkeling en tests)
    peil_dir: Path | None = None
    # Hub-JWT (contract 1.2 §4): iss=hub, aud=home-control-hub, exp - iat <= 120 s, 30 s klokspeling. Vertrouwd worden
    # alleen de bij het koppelen gepinde sleutels uit hub-link.json (§4.5); er is geen JWKS-cache via HTTP meer.
    jwt_issuer: str = "hub"
    jwt_audience: str = "home-control-hub"
    jwt_max_lifetime_s: int = 120
    jwt_leeway_s: int = 30
    # Koppeling (§3.8, §4.5): periodieke bevestiging met services/self (zodat een aangevraagde rotatie binnen 5 min
    # gebeurt en een intrekking tijdig zichtbaar is) en het pollen van ondertekende sleutelrotaties (<= 15 min).
    hub_heartbeat_interval_s: float = 240.0
    hub_key_poll_interval_s: float = 900.0
    # uitgaande calls (contract §5): 5 s connect / 15 s read, max 3 pogingen
    http_connect_timeout_s: float = 5.0
    http_read_timeout_s: float = 15.0
    http_max_attempts: int = 3
    # B13-001
    break_glass_test_max_age_days: int = 90
    # B13-004: hoe vaak de worker events en de rechtenkaart uit Authentik leest (0 = uit)
    authentik_sync_interval_s: int = 300
    # B11: hoe vaak de worker de flows van Node-RED leest en bij een wijziging een momentopname maakt (0 = uit)
    node_red_sync_interval_s: int = 60
    # B11-005: alleen-lezen gekoppelde datamap van Node-RED (voor het door Node-RED zélf versleutelde
    # ``flows_cred.json``); leeg = credentials horen niet bij een momentopname (eerlijk gemeld, nooit verzonnen)
    node_red_data_dir: Path | None = None
    # B11-001: toegestane Node-RED-modules (allowlist voor plugins); alles daarbuiten blokkeert de flow
    node_red_allowed_modules: tuple[str, ...] = ("node-red",)
    # B10 / I11-11-01: alleen apparaten in deze subnetten (CIDR) worden getoond; leeg (standaard) = niets tonen. Bewust
    # geen standaardwaarde met een echt subnet. ``network_history_retention_days``: hoe lang MAC- en IP-historie wordt
    # bewaard (1-365 dagen); de bewaring zelf volgt in S-P5-31 (``housekeeping_step``).
    network_allowed_subnets: tuple[str, ...] = ()
    network_history_retention_days: int = 30
    # S-P5-31: ophaalinterval (0 = uit) en detectiedrempel: een apparaat dat NetAlertX niet meer als online meldt, krijgt
    # pas na zoveel seconden een ``offline``-signaal (dempt korte onderbrekingen).
    network_sync_interval_s: int = 60
    network_offline_grace_s: int = 300
    # S-P5-32: voorstelroutes voor DNS-regels (gate P2: voorstellen lopen via het beleid van de Hub); uit = 501
    network_proposals_enabled: bool = True
    # S-P5-34: zoveel dagen vóór het verlopen van een VPN-sleutel of tunnelcertificaat komt er een melding
    vpn_key_expiry_warning_days: int = 14
    # S-P5-35: drempels (alleen afwijkingen van FINDING_THRESHOLDS), tijdzone van het nachtvenster en extra adressen
    # (IP, CIDR of hostnaam: NAS, gateway) die een maatregelvoorstel nooit mag raken (zelfbescherming, ADR-0020)
    finding_thresholds: tuple[tuple[str, int], ...] = ()
    network_timezone: str = "Europe/Amsterdam"
    network_protected_hosts: tuple[str, ...] = ()
    # Bewust GEEN instelling voor vertrouwde proxies: X-Forwarded-*-headers worden nooit gebruikt (uvicorn met
    # proxy_headers=False; B13-003: geen toegang via X-Forwarded-User of vergelijkbare headers).
    worker_interval_s: float = 10.0
    # alleen voor ontwikkeling/tests: een Hub op 127.0.0.1 toestaan (in de container wijst loopback naar zichzelf)
    allow_loopback_hub: bool = False

    @property
    def secrets_dir(self) -> Path:
        return self.data_dir / "secrets"

    @classmethod
    def from_env(cls) -> Settings:
        alembic_dir = _opt("HCH_ALEMBIC_DIR")
        token = _opt("HUB_ENROLLMENT_TOKEN")
        legacy = _opt("ENROLLMENT_TOKEN")
        return cls(
            data_dir=Path(os.environ.get("HCH_DATA_DIR", DEFAULT_DATA_DIR)),
            database_url=os.environ.get("HCH_DATABASE_URL", DEFAULT_DB_URL),
            port=_int("HCH_PORT", DEFAULT_PORT),
            hub_url=_opt("HUB_URL"),  # gecontroleerd bij het koppelen (hubclient.validate_hub_url)
            enrollment_token=token or legacy,
            enrollment_token_legacy_name=token is None and legacy is not None,
            hub_key_fingerprint=_opt("HUB_KEY_FINGERPRINT"),
            public_url=_normalize_url(_opt("HCH_PUBLIC_URL")),
            alembic_dir=Path(alembic_dir) if alembic_dir else None,
            peil_dir=Path(peil_dir) if (peil_dir := _opt("HCH_PEIL_DIR")) else None,
            hub_heartbeat_interval_s=float(_int("HCH_HUB_HEARTBEAT_S", 240)),
            hub_key_poll_interval_s=float(min(900, max(1, _int("HCH_HUB_KEY_POLL_S", 900)))),
            break_glass_test_max_age_days=_int("HCH_BREAK_GLASS_MAX_AGE_DAYS", 90),
            authentik_sync_interval_s=_int("HCH_AUTHENTIK_SYNC_INTERVAL_S", 300),
            node_red_sync_interval_s=_int("HCH_NODE_RED_SYNC_INTERVAL_S", 60),
            node_red_data_dir=Path(nr_dir) if (nr_dir := _opt("HCH_NODE_RED_DATA_DIR")) else None,
            node_red_allowed_modules=_modules(_opt("HCH_NODE_RED_ALLOWED_MODULES")),
            network_allowed_subnets=_subnets(_opt("HCH_NETWORK_ALLOWED_SUBNETS")),
            network_history_retention_days=_retention_days(_int("HCH_NETWORK_HISTORY_RETENTION_DAYS", 30)),
            network_sync_interval_s=_int("HCH_NETWORK_SYNC_INTERVAL_S", 60),
            network_offline_grace_s=_int("HCH_NETWORK_OFFLINE_GRACE_S", 300),
            network_proposals_enabled=(_opt("HCH_NETWORK_PROPOSALS_ENABLED") or "ja").lower()
            in ("1", "true", "ja", "yes"),
            vpn_key_expiry_warning_days=min(365, max(1, _int("HCH_VPN_KEY_EXPIRY_WARNING_DAYS", 14))),
            finding_thresholds=tuple(
                (k, min(hi, max(lo, _int(f"HCH_FINDING_{k.upper()}", d))))
                for k, (d, lo, hi) in FINDING_THRESHOLDS.items()
                if _opt(f"HCH_FINDING_{k.upper()}")
            ),
            network_timezone=_opt("HCH_NETWORK_TIMEZONE") or "Europe/Amsterdam",
            network_protected_hosts=tuple(
                h.strip() for h in (_opt("HCH_NETWORK_PROTECTED_HOSTS") or "").split(",") if h.strip()
            ),
            worker_interval_s=float(_int("HCH_WORKER_INTERVAL_S", 10)),
            allow_loopback_hub=_bool("HCH_ALLOW_LOOPBACK_HUB"),
        )


_MODULE_RE = re.compile(r"^(@[a-z0-9][a-z0-9._-]{0,60}/)?[a-z0-9][a-z0-9._-]{0,80}$")


def _modules(raw: str | None) -> tuple[str, ...]:
    """Komma-gescheiden allowlist van Node-RED-modules; ``node-red`` (de kern) hoort er altijd bij."""
    names = ["node-red"]
    for part in (raw or "").split(","):
        name = part.strip()
        if not name or name in names:
            continue
        if not _MODULE_RE.match(name):
            raise ValueError(f"HCH_NODE_RED_ALLOWED_MODULES bevat een ongeldige modulenaam: {name!r}")
        names.append(name)
    return tuple(names)


def _subnets(raw: str | None) -> tuple[str, ...]:
    """Komma-gescheiden CIDR-lijst; een ongeldig subnet is een configuratiefout (nooit stilzwijgend negeren)."""
    out: list[str] = []
    for part in (raw or "").split(","):
        if not part.strip():
            continue
        try:
            net = str(ipaddress.ip_network(part.strip(), strict=True))
        except ValueError as exc:
            raise ValueError(f"HCH_NETWORK_ALLOWED_SUBNETS bevat een ongeldig subnet: {part.strip()!r}") from exc
        if net not in out:
            out.append(net)
    return tuple(out)


def _retention_days(days: int) -> int:
    if not 1 <= days <= 365:
        raise ValueError(f"HCH_NETWORK_HISTORY_RETENTION_DAYS moet tussen 1 en 365 liggen, niet {days}")
    return days


def _normalize_url(url: str | None) -> str | None:
    if url is None:
        return None
    return url.rstrip("/")
