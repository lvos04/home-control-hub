"""VPN- en tunnelbewaking (B10-005, I21-21-05, EX34). Alleen lezen; routes en velden: ADR-0019 (NIET GEVALIDEERD).

- Tailscale: ``GET /localapi/v0/status`` (LocalAPI, geen account-sleutel). Cloudflared: ``GET /ready`` en ``GET /config``
  van de metrics-server van de connector. Geen Docker-socket, geen hostnetwerk. Alleen deze routes; nooit een schrijfroute.
- Peers krijgen een afgeleide id (hash); de sleutel zelf wordt nooit bewaard. Het tunnelgeheim blijft in de kluis en
  de tunnelrij heeft alleen de kluisverwijzing (``vault://...``).
- Status is eerlijk: ingetrokken toegang, sleutelverloop, uitval of een publiek beheerdoel is nooit ``healthy``.
- De dienst doet zelf GEEN probe vanaf internet: de toegangsregel toetst alleen de tunnelinstelling uit de bron.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ... import __version__, events
from ...config import Settings
from ...hubclient import HubUrlError, validate_hub_url
from ...models import IntegrationSource
from ...security.vault import Vault
from ...sources import source_ref
from ...timeutil import ensure_aware
from .ingest import ACTOR, IDLE_REASONS, SyncResult
from .models import NetworkSecurityFinding, NetworkTunnelHealth, NetworkVpnPeer

TAILSCALE, CLOUDFLARED = "tailscale", "cloudflared"
READ_ROUTES = {TAILSCALE: ("/localapi/v0/status",), CLOUDFLARED: ("/ready", "/config")}
MAX_BYTES = 1024 * 1024
TUNNEL_KEY = "connector"
DETECTED_BY = "vpn_tunnel_bewaking"

#: de vaste lijst "alleen via LAN of VPN": (id, Nederlands label, patroon op ``hostnaam pad dienst`` van een ingress-regel)
LAN_OR_VPN_ONLY: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "nas_beheer",
        "Beheerconsole van de NAS",
        re.compile(r"(^|[\s./-])(truenas|nas-beheer|nasbeheer|nas-admin)([\s./:-]|$)", re.I),
    ),
    (
        "authentik_beheer",
        "Beheer van Authentik",
        re.compile(r"(/if/admin|/api/v3/(core|admin)|authentik-admin|sso-beheer)", re.I),
    ),
    (
        "hub_beheer",
        "Hub met beheerrechten",
        re.compile(r"((^|[\s./-])(hub-beheer|hub-admin)([\s./:-]|$)|/api/v1/admin)", re.I),
    ),
)
#: dienst-hosts waarvan de hele host publiek maken ook het beheerdeel (/if/admin, /api/v1/admin) openzet
WHOLE_HOST_SERVICES = {
    "authentik_beheer": {"authentik", "authentik-server"},
    "hub_beheer": {"home-control-hub", "ai-server-manager"},
}
TARGET_LABELS = {k: label for k, label, _p in LAN_OR_VPN_ONLY}

REASONS_NL = {
    "niet_geconfigureerd": "De bron is nog niet ingesteld (adres ontbreekt).",
    "uitgeschakeld": "De bron staat uit.",
    "ongeldig_adres": "Het adres van de bron is ongeldig.",
    "onbereikbaar": "De bron is niet bereikbaar.",
    "timeout": "De bron antwoordde niet op tijd.",
    "http_5xx": "De bron gaf een serverfout.",
    "onverwacht_antwoord": "De bron gaf een onverwacht antwoord.",
    "antwoord_ongeldig": "Het antwoord van de bron had niet de verwachte vorm; er is niets ingelezen.",
    "antwoord_te_groot": "Het antwoord van de bron was groter dan toegestaan.",
    "redirect": "De bron antwoordde met een doorverwijzing; die wordt bewust niet gevolgd.",
    "toegang_ingetrokken": "De toegang van deze Tailscale-installatie is ingetrokken of verlopen (opnieuw aanmelden nodig).",
    "tunnel_weg": "De tunnel heeft geen actieve verbindingen.",
    "beheerdoel_publiek": "Een tunnelinstelling maakt een beheerdoel publiek bereikbaar.",
    "sleutel_verloopt": "Een sleutel of certificaat verloopt binnenkort.",
}


class VpnError(Exception):
    def __init__(self, reason: str, http_status: int | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.http_status = http_status


def _invalid() -> VpnError:
    return VpnError("antwoord_ongeldig", 200)


def _get(
    source_id: str,
    base_url: str,
    path: str,
    settings: Settings,
    transport: httpx.BaseTransport | None,
    token: str | None,
    accept_status: tuple[int, ...] = (),
) -> tuple[int, dict[str, Any]]:
    if path not in READ_ROUTES[source_id]:  # harde eis: geen andere route
        raise ValueError(f"{source_id}: route buiten de leeslijst: {path!r}")
    s = settings
    timeout = httpx.Timeout(
        connect=s.http_connect_timeout_s,
        read=s.http_read_timeout_s,
        write=s.http_read_timeout_s,
        pool=s.http_connect_timeout_s,
    )
    headers = {"Accept": "application/json", "User-Agent": f"home-control-hub/{__version__}"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
            trust_env=False,
            headers=headers,
        ) as client:
            resp = client.send(client.build_request("GET", path), stream=True)
            try:
                status = resp.status_code
                body = bytearray()
                for chunk in resp.iter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_BYTES:
                        raise VpnError("antwoord_te_groot", status)
            finally:
                resp.close()
    except httpx.TimeoutException as exc:
        raise VpnError("timeout") from exc
    except httpx.DecodingError as exc:
        raise VpnError("antwoord_ongeldig") from exc
    except httpx.TransportError as exc:
        raise VpnError("onbereikbaar") from exc
    if 300 <= status < 400:
        raise VpnError("redirect", status)
    if not (200 <= status < 300 or status in accept_status):
        raise VpnError("http_5xx" if status >= 500 else "onverwacht_antwoord", status)
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise VpnError("antwoord_ongeldig", status) from exc
    if not isinstance(data, dict):
        raise _invalid()
    return status, data


def _time(value: Any) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise _invalid()
    try:
        out = ensure_aware(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError as exc:
        raise _invalid() from exc
    return None if out.year <= 1 else out  # Tailscale geeft 0001-01-01 voor "nooit"


@dataclass(frozen=True)
class PeerInfo:
    peer_key: str
    name: str
    address: str | None
    online: bool
    expired: bool
    last_seen: datetime | None
    key_expires_at: datetime | None


@dataclass(frozen=True)
class TailscaleState:
    revoked: bool
    peers: tuple[PeerInfo, ...]


def _peer(raw: Any, node_key: str) -> PeerInfo:
    if not isinstance(raw, dict):
        raise _invalid()
    name, ips, online = raw.get("HostName"), raw.get("TailscaleIPs"), raw.get("Online")
    if not isinstance(name, str) or not isinstance(online, bool) or not isinstance(ips, list):
        raise _invalid()
    if not all(isinstance(i, str) for i in ips) or not isinstance(raw.get("Expired", False), bool):
        raise _invalid()
    digest = hashlib.sha256(node_key.encode()).hexdigest()[:16]  # de sleutel zelf wordt nooit bewaard
    return PeerInfo(
        peer_key=f"p-{digest}",
        name=name[:120],
        address=ips[0][:64] if ips else None,
        online=online,
        expired=raw.get("Expired", False),
        last_seen=_time(raw.get("LastSeen")),
        key_expires_at=_time(raw.get("KeyExpiry")),
    )


def read_tailscale(base_url: str, settings: Settings, transport: httpx.BaseTransport | None) -> TailscaleState:
    _s, d = _get(TAILSCALE, base_url, "/localapi/v0/status", settings, transport, None)
    backend, me, peers = d.get("BackendState"), d.get("Self"), d.get("Peer", {})
    if not isinstance(backend, str) or not isinstance(me, dict) or not isinstance(peers, dict):
        raise _invalid()
    nodes = [_peer(me, "self:" + str(me.get("HostName")))]
    nodes += [_peer(v, k) for k, v in peers.items()]
    return TailscaleState(
        revoked=backend in ("NeedsLogin", "NoState", "Stopped") or me.get("Expired") is True, peers=tuple(nodes)
    )


@dataclass(frozen=True)
class TunnelState:
    ready_connections: int
    cert_expires_at: datetime | None
    public_targets: dict[str, list[str]] = field(default_factory=dict)  # doel-id -> hostnamen


def _service_host(service: str) -> str:
    return re.sub(r"^[a-z][a-z0-9+.-]*://", "", service).split("/")[0].split(":")[0].strip("[]")


def exposed_targets(ingress: list[Any]) -> dict[str, list[str]]:
    """Welke doelen uit de vaste lijst "alleen via LAN of VPN" maakt deze ingress publiek? Elke regel met een
    hostnaam is publiek bereikbaar (Cloudflare Access is lokaal niet te verifiëren en telt dus niet als bescherming)."""
    found: dict[str, list[str]] = {}
    for rule in ingress:
        if not isinstance(rule, dict) or not isinstance(rule.get("service"), str):
            raise _invalid()
        host, path = rule.get("hostname") or "", rule.get("path") or ""
        if not isinstance(host, str) or not isinstance(path, str):
            raise _invalid()
        if rule["service"].strip().lower().startswith("http_status:"):
            continue  # alleen een vaste statusregel (bijv. de vangnetregel 404) maakt niets publiek
        # een regel zonder hostnaam geldt voor élke hostnaam van de tunnel en wordt dus ook getoetst
        text = f"{host} {path} {rule['service']}"
        label = host[:253] or "(elke hostnaam)"
        hit = {k for k, _l, pattern in LAN_OR_VPN_ONLY if pattern.search(text)}
        service = rule["service"].strip().lower()
        if not path.strip("/.*"):  # hele host zonder padbeperking: /if/admin resp. /api/v1/admin staan dan ook open
            hit |= {k for k, hosts in WHOLE_HOST_SERVICES.items() if _service_host(service) in hosts}
        for key in hit:
            found.setdefault(key, []).append(label)
    return found


def read_cloudflared(
    base_url: str, settings: Settings, transport: httpx.BaseTransport | None, token: str | None
) -> TunnelState:
    _s, ready = _get(CLOUDFLARED, base_url, "/ready", settings, transport, token, accept_status=(503,))
    n = ready.get("readyConnections")
    if isinstance(n, bool) or not isinstance(n, int) or n < 0:
        raise _invalid()
    _s, cfg = _get(CLOUDFLARED, base_url, "/config", settings, transport, token)
    inner = cfg.get("config")
    ingress = inner.get("ingress") if isinstance(inner, dict) else None
    if not isinstance(ingress, list):
        raise _invalid()
    return TunnelState(n, _time(cfg.get("certExpiresAt")), exposed_targets(ingress))


def _source(session: Session, source_id: str, settings: Settings) -> tuple[IntegrationSource, str]:
    row = session.get(IntegrationSource, source_id)
    if row is None or not row.base_url:
        raise VpnError("niet_geconfigureerd")
    if not row.enabled:
        raise VpnError("uitgeschakeld")
    try:
        return row, validate_hub_url(
            row.base_url, settings.allow_loopback_hub, label="Het adres van de bron", allow_path=True
        )
    except HubUrlError as exc:
        raise VpnError("ongeldig_adres") from exc


def _health(row: IntegrationSource, status: str, reason: str, now: datetime, detail: dict[str, Any]) -> None:
    row.last_probe_at, row.last_probe_status, row.last_probe_reason, row.last_probe_detail = now, status, reason, detail


def _emit(
    session: Session, event_type: str, entity: tuple[str, str], ernst: str, trace_id: str, tekst: str, **extra: Any
) -> None:
    events.emit(
        session,
        event_type=event_type,
        entity_type=entity[0],
        entity_id=entity[1],
        actor_type=ACTOR[0],
        actor_id=ACTOR[1],
        trace_id=trace_id,
        payload={"ernst": ernst, "tekst": tekst, **extra},  # nooit sleutels, tokens of adressen
    )


def _config_problem(session: Session, source_id: str, exc: VpnError, now: datetime) -> SyncResult | None:
    """Niet ingesteld of uit: niets te doen (``None``). Een ongeldig adres maakt de bron ``unknown``."""
    if exc.reason in IDLE_REASONS:
        return None
    row = session.get(IntegrationSource, source_id)
    if row is not None:
        _health(row, "unknown", exc.reason, now, {})
    return SyncResult(False, exc.reason)


def _fail(session: Session, row: IntegrationSource, exc: VpnError, now: datetime) -> SyncResult:
    """Storing: de laatste stand blijft staan; de bron wordt ``degraded``/``unknown``, nooit ``healthy``."""
    model = NetworkVpnPeer if row.source_id == TAILSCALE else NetworkTunnelHealth
    has_state = session.scalars(select(model.id).where(model.source_id == row.source_id).limit(1)).first()
    _health(row, "degraded" if has_state else "unknown", exc.reason, now, {"http_status": exc.http_status})
    return SyncResult(False, exc.reason)


def _expiring(at: datetime | None, now: datetime, days: int) -> bool:
    return at is not None and at - now <= timedelta(days=days)


def sync_tailscale(
    session: Session, settings: Settings, transport: httpx.BaseTransport | None, now: datetime, trace_id: str
) -> SyncResult | None:
    try:
        row, base = _source(session, TAILSCALE, settings)
    except VpnError as exc:
        return _config_problem(session, TAILSCALE, exc, now)
    try:
        state = read_tailscale(base, settings, transport)
    except VpnError as exc:
        return _fail(session, row, exc, now)
    was_revoked = bool((row.last_probe_detail or {}).get("access_revoked"))
    known = {
        p.peer_key: p for p in session.scalars(select(NetworkVpnPeer).where(NetworkVpnPeer.source_id == TAILSCALE))
    }
    seen = {i.peer_key for i in state.peers}
    for key, gone in known.items():
        if key not in seen:  # niet meer in een foutloze respons: nooit ``healthy`` blijven melden
            gone.status, gone.online = "unknown", False
    for info in state.peers:
        peer = known.get(info.peer_key)
        if peer is None:
            peer = NetworkVpnPeer(source_id=TAILSCALE, peer_key=info.peer_key, expiry_warned=False)
            session.add(peer)
        expiring = _expiring(info.key_expires_at, now, settings.vpn_key_expiry_warning_days)
        if state.revoked or info.expired:
            peer.status = "down"
        elif not info.online or expiring:
            peer.status = "degraded"
        else:
            peer.status = "healthy"
        peer.display_name, peer.online = info.name, info.online and not state.revoked
        peer.last_seen, peer.key_expires_at, peer.tailnet_address, peer.observed_at = (
            info.last_seen,
            info.key_expires_at,
            info.address,
            now,
        )
        if expiring and not peer.expiry_warned:
            session.flush()
            _emit(
                session,
                "network.vpn.degraded",
                ("network_vpn_peer", str(peer.id)),
                "middel",
                trace_id,
                f"De sleutel van {info.name} is verlopen."
                if info.key_expires_at and info.key_expires_at <= now
                else f"De sleutel van {info.name} verloopt binnen {settings.vpn_key_expiry_warning_days} dagen.",
                reason_code="sleutel_verloopt",
                key_expires_at=info.key_expires_at.isoformat() if info.key_expires_at else None,
            )
        peer.expiry_warned = expiring
    if state.revoked:
        if not was_revoked:  # EX34: één melding per intrekking
            _emit(
                session,
                "network.vpn.down",
                ("network_source", TAILSCALE),
                "hoog",
                trace_id,
                REASONS_NL["toegang_ingetrokken"],
                reason_code="toegang_ingetrokken",
            )
        _health(row, "degraded", "toegang_ingetrokken", now, {"access_revoked": True})
        return SyncResult(False, "toegang_ingetrokken")
    if was_revoked:
        _emit(
            session,
            "network.vpn.recovered",
            ("network_source", TAILSCALE),
            "info",
            trace_id,
            "De Tailscale-toegang werkt weer.",
        )
    _health(row, "healthy", "ingest_ok", now, {"peers": len(state.peers)})
    return SyncResult(True, "ingest_ok")


def sync_cloudflared(
    session: Session,
    settings: Settings,
    vault: Vault,
    transport: httpx.BaseTransport | None,
    now: datetime,
    trace_id: str,
) -> SyncResult | None:
    try:
        row, base = _source(session, CLOUDFLARED, settings)
    except VpnError as exc:
        return _config_problem(session, CLOUDFLARED, exc, now)
    token = vault.get(session, row.credential_ref) if row.credential_ref else None
    try:
        state = read_cloudflared(base, settings, transport, token)
    except VpnError as exc:
        return _fail(session, row, exc, now)
    prev = session.scalars(
        select(NetworkTunnelHealth)
        .where(NetworkTunnelHealth.source_id == CLOUDFLARED, NetworkTunnelHealth.tunnel_key == TUNNEL_KEY)
        .order_by(NetworkTunnelHealth.observed_at.desc())
        .limit(1)
    ).first()
    expiring = _expiring(state.cert_expires_at, now, settings.vpn_key_expiry_warning_days)
    exposed = sorted(state.public_targets)
    if state.ready_connections == 0:
        status, reason = "down", "tunnel_weg"
    elif exposed:
        status, reason = "degraded", "beheerdoel_publiek"
    elif expiring:
        status, reason = "degraded", "sleutel_verloopt"
    else:
        status, reason = "healthy", "ingest_ok"
    if prev is None:
        prev = NetworkTunnelHealth(source_id=CLOUDFLARED, tunnel_key=TUNNEL_KEY, expiry_warned=False)
        session.add(prev)
        before = None
    else:
        before = prev.status
    prev.status, prev.reason_code, prev.cert_expires_at, prev.observed_at = status, reason, state.cert_expires_at, now
    prev.exposes_admin, prev.public_targets = bool(exposed), exposed
    prev.secret_ref = source_ref(CLOUDFLARED) if row.credential_ref else None  # alleen de kluisverwijzing
    session.flush()
    entity = ("network_tunnel", TUNNEL_KEY)
    if status == "down" and before != "down":
        _emit(
            session, "network.tunnel.down", entity, "hoog", trace_id, REASONS_NL["tunnel_weg"], reason_code="tunnel_weg"
        )
    elif status != "down" and before == "down":
        _emit(
            session, "network.tunnel.recovered", entity, "info", trace_id, "De tunnel heeft weer actieve verbindingen."
        )
    if expiring and not prev.expiry_warned:
        _emit(
            session,
            "network.tunnel.degraded",
            entity,
            "middel",
            trace_id,
            "Het certificaat van de tunnel is verlopen."
            if state.cert_expires_at and state.cert_expires_at <= now
            else f"Het certificaat van de tunnel verloopt binnen {settings.vpn_key_expiry_warning_days} dagen.",
            reason_code="sleutel_verloopt",
        )
    prev.expiry_warned = expiring
    for target in exposed:
        _report_exposure(session, target, state.public_targets[target], now, trace_id)
    _health(
        row,
        "healthy" if status == "healthy" else "degraded",
        reason,
        now,
        {"ready_connections": state.ready_connections},
    )
    return SyncResult(True, reason)


def _report_exposure(session: Session, target: str, hosts: list[str], now: datetime, trace_id: str) -> None:
    """Bevinding met ernst ``hoog`` (één open bevinding per doel) en één event; geen probe vanaf internet."""
    open_findings = session.scalars(
        select(NetworkSecurityFinding).where(
            NetworkSecurityFinding.detected_by == DETECTED_BY, NetworkSecurityFinding.status == "open"
        )
    )
    if any(f.evidence and f.evidence[0].get("doel") == target for f in open_findings):
        return
    session.add(
        NetworkSecurityFinding(
            category="overig",
            severity="hoog",
            confidence=0.9,
            evidence=[
                {
                    "bron": CLOUDFLARED,
                    "tunnel": TUNNEL_KEY,
                    "doel": target,
                    "hostnamen": hosts,
                    "waargenomen": now.isoformat(),
                }
            ],
            status="open",
            detected_by=DETECTED_BY,
        )
    )
    _emit(
        session,
        "network.tunnel.conflict",
        ("network_tunnel", TUNNEL_KEY),
        "hoog",
        trace_id,
        f"{TARGET_LABELS[target]} zou via de tunnel publiek bereikbaar zijn; dit hoort alleen via LAN of VPN.",
        reason_code="beheerdoel_publiek",
        doel=target,
    )
