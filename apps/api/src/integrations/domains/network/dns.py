"""DNS-samenvatting uit AdGuard Home (B10-003, I12-12-04/06). Alleen lezen; geaggregeerd; nooit schrijven.

- Per ronde wordt het totaal van het statistiekvenster van AdGuard Home (standaard 24 u; het venster is niet via een
  leesroute vast te stellen) opgeslagen in ``network_dns_query_aggregate``, één rij per UTC-dag, zonder ``client_key``:
  er worden **geen** vragen of clients per apparaat bewaard en ``/control/querylog`` wordt nooit gelezen.
- ``coverage`` is eerlijk: ``alleen_dns_via_adguard`` (resolver draait, bescherming aan, vragen gemeten),
  ``onvolledig`` (bescherming tijdelijk of helemaal uit), ``onbekend`` (nul vragen: een meting over lege invoer telt
  niet als "alles goed", V-005).
- Bewaking (I12-12-06): antwoordt de resolver niet (of draait hij niet), dan komt binnen één ronde één event
  (``network.resolver.down``/``degraded``) met de terugvalroute als tekst en wordt de bronstatus ``degraded`` of
  ``unknown``, nooit ``healthy``. De dienst wijzigt zelf nooit router- of DHCP-instellingen. Herstel geeft
  ``network.resolver.recovered``. Een mislukte ronde laat de laatste meting staan en schrijft geen nullen.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ... import events
from ...config import Settings
from ...models import IntegrationSource
from ...security.vault import Vault
from .adguard import SOURCE_ID, AdGuardError, DnsStats, ResolverStatus, client_from_source
from .ingest import ACTOR, IDLE_REASONS, SyncResult
from .models import NetworkDnsQueryAggregate

BUCKET_SECONDS = 86400
FALLBACK_NL = (
    "Terugvalroute: zet de DNS-server van de router of van het apparaat handmatig terug naar de vorige resolver. "
    "Deze dienst wijzigt zelf nooit router- of DHCP-instellingen."
)


def _set_health(session: Session, status: str, reason: str, now: datetime, detail: dict[str, Any]) -> bool:
    """Zet de bronstatus; geeft terug of de vorige ronde een uitval had (voor één event per uitval)."""
    row = session.get(IntegrationSource, SOURCE_ID)
    if row is None:  # pragma: no cover - client_from_source heeft de rij al gelezen
        return False
    was_down = bool((row.last_probe_detail or {}).get("resolver_down"))
    row.last_probe_at, row.last_probe_status, row.last_probe_reason, row.last_probe_detail = (
        now,
        status,
        reason,
        detail,
    )
    return was_down


def _emit(session: Session, verb: str, reason: str, ernst: str, trace_id: str, text: str) -> None:
    events.emit(
        session,
        event_type=f"network.resolver.{verb}",
        entity_type="network_source",
        entity_id=SOURCE_ID,
        actor_type=ACTOR[0],
        actor_id=ACTOR[1],
        trace_id=trace_id,
        payload={"ernst": ernst, "bron": SOURCE_ID, "reason_code": reason, "terugvalroute": FALLBACK_NL, "tekst": text},
    )


def _fail(session: Session, exc: AdGuardError, now: datetime, trace_id: str) -> SyncResult:
    has_state = session.scalars(
        select(NetworkDnsQueryAggregate.id).where(NetworkDnsQueryAggregate.source_id == SOURCE_ID).limit(1)
    ).first()
    detail = {"http_status": exc.http_status, "resolver_down": True}
    was_down = _set_health(session, "degraded" if has_state else "unknown", exc.reason, now, detail)
    if not was_down:
        down = exc.reason in ("timeout", "onbereikbaar", "http_5xx", "resolver_gestopt")
        _emit(session, "down" if down else "degraded", exc.reason, "hoog", trace_id, exc.message_nl)
    return SyncResult(False, exc.reason)


def coverage_of(status: ResolverStatus, stats: DnsStats) -> str:
    if stats.queries_total == 0:
        return "onbekend"
    if not status.protection_enabled or status.protection_disabled_duration_ms > 0:
        return "onvolledig"
    return "alleen_dns_via_adguard"


def _store(session: Session, stats: DnsStats, coverage: str, now: datetime) -> None:
    start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    categories = {
        "filterlijsten": stats.blocked_filtering,
        "veilig_browsen": stats.blocked_safebrowsing,
        "ouderlijk_toezicht": stats.blocked_parental,
    }
    top = {
        "categorieen": {k: v for k, v in categories.items() if v},
        "domeinen": stats.top_blocked_domains,
        "venster": "statistiekvenster van AdGuard Home (standaard 24 u)",
    }
    row = session.scalars(
        select(NetworkDnsQueryAggregate).where(
            NetworkDnsQueryAggregate.source_id == SOURCE_ID,
            NetworkDnsQueryAggregate.bucket_start == start,
            NetworkDnsQueryAggregate.bucket_seconds == BUCKET_SECONDS,
            NetworkDnsQueryAggregate.client_key.is_(None),
        )
    ).first()
    if row is None:
        row = NetworkDnsQueryAggregate(
            source_id=SOURCE_ID, bucket_start=start, bucket_seconds=BUCKET_SECONDS, client_key=None
        )
        session.add(row)
    row.queries_total, row.queries_blocked, row.top_blocked_categories, row.coverage = (
        stats.queries_total,
        stats.queries_blocked,
        top,
        coverage,
    )


def sync(
    session: Session,
    settings: Settings,
    vault: Vault,
    transport: httpx.BaseTransport | None,
    now: datetime,
    trace_id: str,
) -> SyncResult | None:
    """Eén ronde. ``None`` = bron niet ingesteld of uit (niets te doen)."""
    try:
        client = client_from_source(session, settings, vault, transport)
        status = client.get_status()
        if not status.running:
            raise AdGuardError("resolver_gestopt")
        stats = client.get_stats()
    except AdGuardError as exc:
        if exc.reason in IDLE_REASONS:
            return None
        return _fail(session, exc, now, trace_id)
    coverage = coverage_of(status, stats)
    _store(session, stats, coverage, now)
    detail = {
        "resolver_down": False,
        "protection_enabled": status.protection_enabled,
        "protection_disabled_duration_ms": status.protection_disabled_duration_ms,
        "version": status.version,
        "dns_addresses": len(status.dns_addresses),
        "coverage": coverage,
    }
    if coverage == "onbekend":
        health, reason = "unknown", "geen_vragen_gemeten"
    elif coverage == "onvolledig":
        health, reason = "degraded", "beveiliging_uit"
    else:
        health, reason = "healthy", "ingest_ok"
    if _set_health(session, health, reason, now, detail):
        _emit(session, "recovered", reason, "info", trace_id, "De resolver antwoordt weer.")
    return SyncResult(True, reason)
