"""B10-routes: apparatenlijst en -historie uit NetAlertX (S-P5-31); de rest geeft nog een eerlijke 501."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import Depends, Query
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from ...deps import get_session
from ...errors import ApiError, not_found
from ...models import IntegrationSource
from ...pagination import decode_cursor, limit_param, page
from ...security.auth import Principal, require_reader
from ...sources import effective_probe
from ...timeutil import ensure_aware, iso
from ..common import domain_router
from .catalog import SOURCES
from .models import NetworkAddressObservation, NetworkDevice, NetworkDiscoveryEvent
from .netalertx import SOURCE_ID

router = domain_router(
    "network",
    SOURCES,
    {
        "/dns/summary": ("network.dns.summary.read", ("B10-003",)),
        "/vpn/peers": ("network.vpn.status.read", ("B10-005",)),
        "/tunnels": ("network.tunnel.health.read", ("B10-005",)),
        "/findings": ("network.findings.read", ("B10-006",)),
    },
)

#: rollen die het volledige MAC-adres mogen zien; een viewer ziet het gemaskeerd, andere rollen krijgen 403
MAC_ROLES = frozenset({"admin", "operator"})


def mask_mac(mac: str) -> str:
    return "**:**:**:**:**:" + mac[-2:]


def _source(session: Session) -> dict[str, Any]:
    row = session.get(IntegrationSource, SOURCE_ID)
    status, reason = effective_probe(row)
    return {
        "source_id": SOURCE_ID,
        "status": status,
        "reason_code": reason,
        "observed_at": iso(row.last_probe_at) if row is not None else None,
    }


def _device(dev: NetworkDevice, ip: str | None, offline: bool, full_mac: bool) -> dict[str, Any]:
    return {
        "id": str(dev.id),
        "mac": dev.mac_normalized if full_mac else mask_mac(dev.mac_normalized),
        "mac_masked": not full_mac,
        "mac_randomized": dev.mac_is_randomized,
        "display_name": dev.display_name,
        "vendor": dev.vendor,
        "classification": dev.classification,
        "status": "offline" if offline else "online",
        "ip_address": ip,
        "first_seen": iso(dev.first_seen),
        "last_seen": iso(dev.last_seen),
        "observed_at": iso(dev.last_seen),  # laatste waarneming van dit apparaat; blijft staan bij een storing
        "source_id": dev.source_id,
    }


def _offline_ids(session: Session, ids: list[uuid.UUID]) -> set[uuid.UUID]:
    """Apparaten waarvan het laatste signaal ``offline`` is."""
    out: set[uuid.UUID] = set()
    for dev_id in ids:
        kind = session.scalars(
            select(NetworkDiscoveryEvent.kind)
            .where(NetworkDiscoveryEvent.device_id == dev_id)
            .order_by(NetworkDiscoveryEvent.observed_at.desc(), NetworkDiscoveryEvent.id)
            .limit(1)
        ).first()
        if kind == "offline":
            out.add(dev_id)
    return out


def _current_ip(session: Session, dev_id: uuid.UUID) -> str | None:
    return session.scalars(
        select(NetworkAddressObservation.ip_address)
        .where(NetworkAddressObservation.device_id == dev_id)
        .order_by(NetworkAddressObservation.last_seen.desc())
        .limit(1)
    ).first()


@router.get("/devices", summary="Apparatenlijst uit NetAlertX (B10-001/B10-002)")
def list_devices(
    status: Literal["online", "offline"] | None = None,
    nieuw_sinds: datetime | None = Query(
        default=None, description="Alleen apparaten met first_seen vanaf dit tijdstip."
    ),
    cursor: str | None = None,
    limit: int = Depends(limit_param),
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_reader),
) -> dict[str, Any]:
    if nieuw_sinds is not None and nieuw_sinds.tzinfo is None:
        raise ApiError(422, "validation_error", "nieuw_sinds heeft een tijdzone nodig (bv. 2026-01-01T00:00:00Z).")
    stmt = select(NetworkDevice).where(NetworkDevice.source_id == SOURCE_ID)
    if nieuw_sinds is not None:
        stmt = stmt.where(NetworkDevice.first_seen >= ensure_aware(nieuw_sinds))
    key = decode_cursor(cursor)
    if key is not None:
        try:
            last_seen, dev_id = datetime.fromisoformat(key[0]), uuid.UUID(key[1])
        except (ValueError, TypeError, IndexError, KeyError) as exc:
            raise ApiError(400, "invalid_cursor", "De cursor is ongeldig; begin opnieuw zonder cursor.") from exc
        stmt = stmt.where(
            or_(
                NetworkDevice.last_seen < last_seen,
                and_(NetworkDevice.last_seen == last_seen, NetworkDevice.id > dev_id),
            )
        )
    stmt = stmt.order_by(NetworkDevice.last_seen.desc(), NetworkDevice.id)
    devices = list(session.scalars(stmt)) if status else list(session.scalars(stmt.limit(limit + 1)))
    offline = _offline_ids(session, [d.id for d in devices])
    if status:
        devices = [d for d in devices if (d.id in offline) == (status == "offline")][: limit + 1]
    full = principal.has_any(MAC_ROLES)
    result = page(devices, limit, lambda d: [d.last_seen.isoformat(), str(d.id)])  # volle precisie in de cursor
    result["items"] = [_device(d, _current_ip(session, d.id), d.id in offline, full) for d in result["items"]]
    result["source"] = _source(session)
    return result


@router.get("/devices/{device_id}/history", summary="Adres- en signaalhistorie van één apparaat")
def device_history(
    device_id: uuid.UUID,
    cursor: str | None = None,
    limit: int = Depends(limit_param),
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_reader),
) -> dict[str, Any]:
    dev = session.get(NetworkDevice, device_id)
    if dev is None:
        raise not_found("Apparaat")
    stmt = select(NetworkAddressObservation).where(NetworkAddressObservation.device_id == dev.id)
    key = decode_cursor(cursor)
    if key is not None:
        try:
            last_seen, obs_id = datetime.fromisoformat(key[0]), uuid.UUID(key[1])
        except (ValueError, TypeError, IndexError, KeyError) as exc:
            raise ApiError(400, "invalid_cursor", "De cursor is ongeldig; begin opnieuw zonder cursor.") from exc
        stmt = stmt.where(
            or_(
                NetworkAddressObservation.last_seen < last_seen,
                and_(NetworkAddressObservation.last_seen == last_seen, NetworkAddressObservation.id > obs_id),
            )
        )
    rows = session.scalars(
        stmt.order_by(NetworkAddressObservation.last_seen.desc(), NetworkAddressObservation.id).limit(limit + 1)
    ).all()
    signals = session.scalars(
        select(NetworkDiscoveryEvent)
        .where(NetworkDiscoveryEvent.device_id == dev.id)
        .order_by(NetworkDiscoveryEvent.observed_at.desc(), NetworkDiscoveryEvent.id)
        .limit(100)
    ).all()
    offline = bool(signals) and signals[0].kind == "offline"
    result = page(list(rows), limit, lambda o: [o.last_seen.isoformat(), str(o.id)])
    result["items"] = [
        {"id": str(o.id), "ip_address": o.ip_address, "first_seen": iso(o.first_seen), "last_seen": iso(o.last_seen)}
        for o in result["items"]
    ]
    result["device"] = _device(dev, _current_ip(session, dev.id), offline, principal.has_any(MAC_ROLES))
    result["events"] = [{"kind": e.kind, "observed_at": iso(e.observed_at), "details": e.details} for e in signals]
    result["source"] = _source(session)
    return result
