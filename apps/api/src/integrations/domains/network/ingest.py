"""NetAlertX-ingest (B10-001/B10-002): apparaten, adreshistorie en signalen. Alleen lezen bij NetAlertX.

- Sleutel van een apparaat: (bron, genormaliseerd MAC). Een DHCP-wissel bij gelijk MAC is één apparaat met een extra
  adreswaarneming (``network_address_observation``), nooit een tweede apparaat.
- Alleen apparaten in ``network_allowed_subnets`` worden opgeslagen; leeg (standaard) = niets (privacy, I11-11-01).
- Storing of afwijkende vorm: er wordt niets geschreven behalve de bronstatus (``degraded`` als er een oude stand is,
  anders ``unknown``; nooit ``healthy``) en er komt geen event. De apparaatrijen houden hun oude ``last_seen``.
- Onbekende apparaten krijgen classificatie ``onbekend``. Deze module maakt nooit een ``network_security_finding``
  (EX33: geen malwareclaim zonder bewijs).
- Offline: pas na ``network_offline_grace_s`` zonder online-melding (instelbare drempel).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ... import events
from ...config import Settings
from ...models import IntegrationSource
from ...security.vault import Vault
from .models import NetworkAddressObservation, NetworkDevice, NetworkDiscoveryEvent
from .netalertx import SOURCE_ID, DeviceRow, NetAlertXError, client_from_source, is_randomized

#: configuratietoestanden waarin er niets te doen is (de bronstatus toont dat al)
IDLE_REASONS = ("niet_geconfigureerd", "uitgeschakeld")
ACTOR = ("system", "home-control-hub:worker")


@dataclass
class SyncResult:
    ok: bool
    reason: str
    counts: dict[str, int] = field(default_factory=dict)


def _allowed(ip: str, nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in n for n in nets if n.version == addr.version)


def _last_kind(session: Session, device_id: Any) -> str | None:
    return session.scalars(
        select(NetworkDiscoveryEvent.kind)
        .where(NetworkDiscoveryEvent.device_id == device_id)
        .order_by(NetworkDiscoveryEvent.observed_at.desc(), NetworkDiscoveryEvent.id)
        .limit(1)
    ).first()


def _record(
    session: Session, dev: NetworkDevice, kind: str, now: datetime, details: dict[str, Any] | None = None
) -> None:
    session.add(
        NetworkDiscoveryEvent(
            source_id=SOURCE_ID,
            # nieuw_apparaat eenmalig per apparaat; de rest per tijdstip (een run per tijdstip)
            source_event_id=f"{kind}:{dev.mac_normalized}"
            + ("" if kind == "nieuw_apparaat" else f":{now.isoformat()}"),
            device_id=dev.id,
            kind=kind,
            observed_at=now,
            details=details or {},
        )
    )


def _set_health(session: Session, status: str, reason: str, now: datetime, detail: dict[str, Any]) -> None:
    row = session.get(IntegrationSource, SOURCE_ID)
    if row is not None:
        row.last_probe_at, row.last_probe_status, row.last_probe_reason, row.last_probe_detail = (
            now,
            status,
            reason,
            detail,
        )


def _fail(session: Session, reason: str, http_status: int | None, now: datetime) -> SyncResult:
    has_state = session.scalars(select(NetworkDevice.id).where(NetworkDevice.source_id == SOURCE_ID).limit(1)).first()
    _set_health(session, "degraded" if has_state else "unknown", reason, now, {"http_status": http_status})
    return SyncResult(False, reason)


def sync(
    session: Session,
    settings: Settings,
    vault: Vault,
    transport: httpx.BaseTransport | None,
    now: datetime,
    trace_id: str,
) -> SyncResult | None:
    """Eén ophaalronde. ``None`` = bron niet ingesteld of uit (niets te doen)."""
    try:
        client = client_from_source(session, settings, vault, transport)
        rows = client.get_devices()
    except NetAlertXError as exc:
        if exc.reason in IDLE_REASONS:
            return None
        return _fail(session, exc.reason, exc.http_status, now)
    nets = [ipaddress.ip_network(n) for n in settings.network_allowed_subnets]
    rows = [r for r in rows if _allowed(r.ip, nets)]
    if not nets:  # geen bereik ingesteld: bewust niets bewaren en niet "gezond" melden
        _set_health(session, "unknown", "geen_bereik_ingesteld", now, {})
        return SyncResult(False, "geen_bereik_ingesteld")
    counts = {"nieuw_apparaat": 0, "ip_gewijzigd": 0, "weer_online": 0, "offline": 0}
    known = {
        d.mac_normalized: d for d in session.scalars(select(NetworkDevice).where(NetworkDevice.source_id == SOURCE_ID))
    }
    grace = timedelta(seconds=settings.network_offline_grace_s)
    for r in rows:
        dev = known.get(r.mac)
        if dev is None:
            dev = _add_device(session, r, now)
            counts["nieuw_apparaat"] += 1
            events.emit(
                session,
                event_type="network.device.discovered",
                entity_type="network_device",
                entity_id=str(dev.id),
                actor_type=ACTOR[0],
                actor_id=ACTOR[1],
                trace_id=trace_id,
                payload={
                    "device_id": str(dev.id),
                    "classification": "onbekend",
                    "randomized_mac": dev.mac_is_randomized,
                    "ernst": "info",
                },
            )
            continue
        if r.name and dev.display_name != r.name:
            dev.display_name = r.name
        if r.online:
            _seen_online(session, dev, r, now, counts)
    online_macs = {r.mac for r in rows if r.online}
    for mac, dev in known.items():  # niet (meer) online gemeld, of helemaal niet meer in de lijst
        if mac not in online_macs and now - dev.last_seen >= grace and _last_kind(session, dev.id) != "offline":
            _record(session, dev, "offline", now)
            counts["offline"] += 1
    _set_health(session, "healthy", "ingest_ok", now, {"apparaten": len(rows)})
    return SyncResult(True, "ingest_ok", counts)


def _add_device(session: Session, r: DeviceRow, now: datetime) -> NetworkDevice:
    dev = NetworkDevice(
        source_id=SOURCE_ID,
        mac_normalized=r.mac,
        mac_is_randomized=is_randomized(r.mac),
        display_name=r.name,
        classification="onbekend",  # EX33: nooit "malware"; classificatie volgt pas na een beheerdersbesluit
        first_seen=now,
        last_seen=now,
    )
    session.add(dev)
    session.flush()
    session.add(
        NetworkAddressObservation(device_id=dev.id, ip_address=r.ip, first_seen=now, last_seen=now, source_id=SOURCE_ID)
    )
    _record(session, dev, "nieuw_apparaat", now)
    return dev


def _seen_online(session: Session, dev: NetworkDevice, r: DeviceRow, now: datetime, counts: dict[str, int]) -> None:
    if _last_kind(session, dev.id) == "offline":
        _record(session, dev, "weer_online", now)
        counts["weer_online"] += 1
    obs = session.scalars(
        select(NetworkAddressObservation)
        .where(NetworkAddressObservation.device_id == dev.id)
        .order_by(NetworkAddressObservation.last_seen.desc())
    ).all()
    latest = obs[0] if obs else None
    same = next((o for o in obs if o.ip_address == r.ip), None)
    if same is None:
        session.add(
            NetworkAddressObservation(
                device_id=dev.id, ip_address=r.ip, first_seen=now, last_seen=now, source_id=SOURCE_ID
            )
        )
    else:
        same.last_seen = now
    if latest is not None and latest.ip_address != r.ip:
        _record(session, dev, "ip_gewijzigd", now, {"van": latest.ip_address, "naar": r.ip})
        counts["ip_gewijzigd"] += 1
    dev.last_seen = now


def purge_history(session: Session, settings: Settings, now: datetime) -> None:
    """Bewaartermijn (``HCH_NETWORK_HISTORY_RETENTION_DAYS``): oude adreswaarnemingen en ``ip_gewijzigd``-signalen
    (die bevatten IP-adressen) verdwijnen; het apparaat zelf en zijn toestandssignalen blijven."""
    cutoff = now - timedelta(days=settings.network_history_retention_days)
    session.execute(delete(NetworkAddressObservation).where(NetworkAddressObservation.last_seen < cutoff))
    session.execute(
        delete(NetworkDiscoveryEvent).where(
            NetworkDiscoveryEvent.kind == "ip_gewijzigd", NetworkDiscoveryEvent.observed_at < cutoff
        )
    )
