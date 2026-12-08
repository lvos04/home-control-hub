"""Connector-itemtypen ``network.device`` en ``network.dns_summary`` (ADR-0021): strikte witte lijst, nooit meer velden.

``status`` is de toestand van de bron (``healthy|degraded|down|unknown``, versheid volgens §6.2), nooit gunstiger:
een bron in storing of zonder verse meting geeft nooit ``healthy``. ``observed_at`` is het laatste echte meetmoment
en is ``null`` zolang er geen echte meting is (ook bij een storing; zoals ``/network/dns/summary``). Bij ``network.device`` is het ``last_seen``. Het MAC-adres is altijd gemaskeerd, voor elke rol.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...models import IntegrationSource
from ...sources import effective_probe
from ...timeutil import iso
from .adguard import SOURCE_ID as DNS_SOURCE_ID
from .models import NetworkDevice
from .netalertx import SOURCE_ID as DEVICE_SOURCE_ID

DEVICE_FIELDS = (
    "id",
    "classification",
    "mac_masked",
    "mac_is_randomized",
    "first_seen",
    "last_seen",
    "source",
    "observed_at",
    "status",
)
DNS_SUMMARY_FIELDS = (
    "window",
    "total_queries",
    "blocked_queries",
    "blocked_pct",
    "coverage",
    "source",
    "observed_at",
    "status",
)


def mask_mac(mac: str) -> str:
    return "**:**:**:**:**:" + mac[-2:]


def _status(session: Session, source_id: str) -> str:
    return effective_probe(session.get(IntegrationSource, source_id))[0]


def devices(session: Session, limit: int) -> list[dict[str, Any]]:
    status = _status(session, DEVICE_SOURCE_ID)
    rows = session.scalars(
        select(NetworkDevice)
        .where(NetworkDevice.source_id == DEVICE_SOURCE_ID)
        .order_by(NetworkDevice.last_seen.desc(), NetworkDevice.id)
        .limit(limit)
    )
    return [
        {
            "id": str(d.id),
            "classification": d.classification,
            "mac_masked": mask_mac(d.mac_normalized),
            "mac_is_randomized": d.mac_is_randomized,
            "first_seen": iso(d.first_seen),
            "last_seen": iso(d.last_seen),
            "source": DEVICE_SOURCE_ID,
            "observed_at": iso(d.last_seen),
            "status": status,
        }
        for d in rows
    ]


def dns_summary(session: Session) -> list[dict[str, Any]]:
    # late import: router importeert dit pakket niet, maar de meetlogica hoort op één plek
    from .router import _dns_measurement

    row, status, _reason, _detail, agg, down, measured = _dns_measurement(session)
    if down and status == "healthy":
        status = "degraded"
    item: dict[str, Any] = {
        "window": "statistiekvenster van AdGuard Home (standaard 24 u)",
        "total_queries": None,
        "blocked_queries": None,
        "blocked_pct": None,
        "coverage": "onbekend",
        "source": DNS_SOURCE_ID,
        "observed_at": iso(row.last_probe_at) if measured and row is not None and row.last_probe_at else None,
        "status": status,
    }
    if measured and agg is not None:
        item.update(
            total_queries=agg.queries_total,
            blocked_queries=agg.queries_blocked,
            blocked_pct=round(100 * agg.queries_blocked / agg.queries_total, 1) if agg.queries_total else None,
            coverage=agg.coverage,
        )
    return [item]
