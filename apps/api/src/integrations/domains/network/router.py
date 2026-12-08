"""B10-routes: apparaten (S-P5-31), DNS (S-P5-32), verkeer (S-P5-33), VPN en tunnels (S-P5-34), bevindingen (S-P5-35)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import Depends, Query, Request
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from ... import audit
from ...deps import get_session, trace_id
from ...errors import ApiError, capability_unavailable, not_found
from ...idempotency import idempotency_key, run_idempotent
from ...models import IntegrationSource
from ...pagination import decode_cursor, limit_param, page
from ...security.auth import Principal, require_admin, require_admin_or_operator, require_reader
from ...sources import effective_probe
from ...timeutil import ensure_aware, iso
from ..common import domain_router
from . import findings, proposals, vpn
from .adguard import SOURCE_ID as DNS_SOURCE_ID
from .catalog import SOURCES
from .dns import FALLBACK_NL
from .models import (
    NetworkAddressObservation,
    NetworkDevice,
    NetworkDiscoveryEvent,
    NetworkDnsQueryAggregate,
    NetworkSecurityFinding,
    NetworkTunnelHealth,
    NetworkVpnPeer,
)
from .netalertx import SOURCE_ID

router = domain_router("network", SOURCES, {})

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


def _dns_measurement(session: Session) -> tuple[Any, str, str | None, dict[str, Any], Any, bool, bool]:
    row = session.get(IntegrationSource, DNS_SOURCE_ID)
    status, reason = effective_probe(row)
    detail = (row.last_probe_detail or {}) if row is not None else {}
    agg = session.scalars(
        select(NetworkDnsQueryAggregate)
        .where(NetworkDnsQueryAggregate.source_id == DNS_SOURCE_ID)
        .order_by(NetworkDnsQueryAggregate.bucket_start.desc())
        .limit(1)
    ).first()
    down = bool(detail.get("resolver_down"))
    measured = agg is not None and not down and status in ("healthy", "degraded") and agg.coverage != "onbekend"
    return row, status, reason, detail, agg, down, measured


RESOLVER_STATE = {"healthy": "actief", "degraded": "beperkt", "unknown": "onbekend"}


@router.get("/dns/summary", summary="DNS-samenvatting uit AdGuard Home (B10-003): eerlijk bij storing of nul vragen")
def dns_summary(session: Session = Depends(get_session), _p: Principal = Depends(require_reader)) -> dict[str, Any]:
    """Totalen en categorieën alleen als er echt gemeten is; bij storing of nul vragen ``totals: null`` en
    ``coverage: onbekend``, nooit nullen die op "niets geblokkeerd" lijken (V-005)."""
    row, status, reason, detail, agg, down, measured = _dns_measurement(session)
    out: dict[str, Any] = {
        "source": {
            "source_id": DNS_SOURCE_ID,
            "status": status,
            "reason_code": reason,
            "observed_at": iso(row.last_probe_at) if row is not None else None,
        },
        "resolver": {
            "status": "onbekend" if down else RESOLVER_STATE.get(status, "onbekend"),
            "protection_enabled": None if down else detail.get("protection_enabled"),
            "version": None if down else detail.get("version"),
        },
        "coverage": agg.coverage if measured and agg is not None else "onbekend",
        "observed_at": iso(row.last_probe_at) if measured and row is not None else None,
        "totals": None,
        "top_blocked_categories": None,
        "note_nl": None,
    }
    if measured and agg is not None:
        out["totals"] = {"queries": agg.queries_total, "blocked": agg.queries_blocked}
        out["top_blocked_categories"] = agg.top_blocked_categories
        if agg.coverage == "onvolledig":
            out["note_nl"] = "De bescherming van AdGuard Home staat (deels) uit; de cijfers zijn onvolledig."
    elif down:
        out["note_nl"] = f"De resolver antwoordt niet; er zijn geen actuele cijfers. {FALLBACK_NL}"
    else:
        out["note_nl"] = "Er is nog geen DNS-verkeer gemeten; dat betekent niet dat er niets geblokkeerd is."
    return out


@router.post("/dns/proposals", status_code=202, summary="DNS-uitzondering of blokkeerregel voorstellen (B10-003, R2)")
def propose_dns_rule(
    body: proposals.DnsRuleProposal,
    request: Request,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_admin_or_operator),
    key: uuid.UUID = Depends(idempotency_key),
    tid: str = Depends(trace_id),
) -> Any:
    """Alleen een voorstel naar de Hub; deze dienst schrijft nooit naar AdGuard Home en wijzigt nooit router of DHCP."""
    state = request.app.state
    if not state.settings.network_proposals_enabled:
        raise capability_unavailable(
            "network.dns.rule.propose", "Voorstellen voor DNS-regels zijn nog niet vrijgegeven."
        )

    def action() -> tuple[int, Any, dict[str, str]]:
        status, view = proposals.create(
            session,
            body=body,
            principal=principal,
            key=key,
            trace_id=tid,
            settings=state.settings,
            vault=state.vault,
            transport=state.http_transport,
            request_host=request.headers.get("host"),
            hub_url=state.hublink_store.read().hub_url,
        )
        return status, view, {}

    return run_idempotent(request, session, principal, key, body.model_dump(), action)


TRAFFIC_NOTE_NL = (
    "DNS-gegevens zijn niet al het netwerkverkeer: apparaten en apps kunnen ook verbinden zonder DNS-vraag via deze "
    "resolver. Wat hier ontbreekt of niet beschikbaar is, betekent niet dat er geen verkeer is."
)


def _nb(reden: str) -> dict[str, str]:
    return {"label": "niet_beschikbaar", "reden": reden}


@router.get(
    "/traffic", summary="Verkeersdiagnose met eerlijke labels (B10-004): geobserveerd, geschat of niet beschikbaar"
)
def traffic(
    app: str | None = Query(default=None, max_length=120, description="Alleen deze app."),
    device_id: uuid.UUID | None = None,
    cursor: str | None = None,
    limit: int = Depends(limit_param),
    session: Session = Depends(get_session),
    _p: Principal = Depends(require_reader),
) -> dict[str, Any]:
    """Enige bron is de DNS-samenvatting van de resolver; die bewaart niets per apparaat of app (``client_key`` leeg).
    Daarom is elke bestemming per app of apparaat ``niet_beschikbaar`` en is bandbreedte dat altijd (V-005): afwezigheid
    in DNS is nooit "geen verkeer" en nooit 0."""
    row, status, reason, _detail, agg, down, measured = _dns_measurement(session)
    if measured and agg is not None:
        seen = iso(row.last_probe_at)
        blocked = (agg.top_blocked_categories or {}).get("domeinen") or {}
        dns: dict[str, Any] = {
            "label": "geobserveerd",
            "bron": DNS_SOURCE_ID,
            "observed_at": seen,
            "dekking": agg.coverage,
            "bestemmingen": [
                {"domein": d, "label": "geobserveerd", "bron": DNS_SOURCE_ID, "observed_at": seen, "geblokkeerd": n}
                for d, n in blocked.items()
            ],
            "toelichting": "Alleen geblokkeerde topdomeinen van de hele resolver; niet per app of apparaat.",
        }
    else:
        dns = dict[str, Any](_nb("resolver_storing" if down else (reason or "geen_dns_gegevens")))
        dns["bestemmingen"] = []
    why_dest = "resolver_storing" if down else "dns_niet_per_app_of_apparaat_bewaard"
    subjects: list[dict[str, Any]] = []
    result: dict[str, Any]
    if app is not None:
        subjects.append({"type": "app", "naam": app})
        result = {"items": [], "next_cursor": None}
    else:
        stmt = select(NetworkDevice).where(NetworkDevice.source_id == SOURCE_ID)
        if device_id is not None:
            stmt = stmt.where(NetworkDevice.id == device_id)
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
        devices = list(
            session.scalars(stmt.order_by(NetworkDevice.last_seen.desc(), NetworkDevice.id).limit(limit + 1))
        )
        if device_id is not None and not devices and session.get(NetworkDevice, device_id) is None:
            raise not_found("Apparaat")
        result = page(devices, limit, lambda d: [d.last_seen.isoformat(), str(d.id)])
        subjects = [{"type": "apparaat", "id": str(d.id), "display_name": d.display_name} for d in result["items"]]
    result["items"] = [
        {"onderwerp": s, "bestemmingen": _nb(why_dest), "bandbreedte": _nb("geen_host_of_routerbron")} for s in subjects
    ]
    result["dns"] = dns
    result["toelichting_nl"] = TRAFFIC_NOTE_NL
    result["source"] = {
        "source_id": DNS_SOURCE_ID,
        "status": status,
        "reason_code": reason,
        "observed_at": iso(row.last_probe_at) if row is not None else None,
    }
    return result


#: rollen die het volledige tailnet-adres en de hostnamen van tunnelregels mogen zien; een viewer krijgt een samenvatting
ADDRESS_ROLES = frozenset({"admin", "operator"})


def mask_address(address: str | None) -> str | None:
    return None if address is None else address.split(".")[0] + ".*.*.*" if "." in address else "****"


def _vpn_source(session: Session, source_id: str, cap: str, what_nl: str) -> tuple[IntegrationSource, str, str]:
    """501 met reden zolang de bron niet is ingesteld en aan staat; nooit een lege lijst als antwoord."""
    row = session.get(IntegrationSource, source_id)
    if row is None or not row.base_url or not row.enabled:
        raise capability_unavailable(
            cap, f"{what_nl} is nog niet als bron ingesteld of staat uit; stel het adres van de bron in (zie ADR-0019)."
        )
    status, reason = effective_probe(row)
    return row, status, reason


def _honest(stored: str, source_status: str, fresh: bool = True) -> str:
    """Een verouderde of mislukte waarneming is nooit ``healthy`` (V-051)."""
    return "unknown" if stored == "healthy" and (source_status != "healthy" or not fresh) else stored


def _fresh(observed_at: datetime, row: IntegrationSource) -> bool:
    """De waarneming hoort bij de laatste foutloze meting van de bron."""
    return row.last_probe_at is None or ensure_aware(observed_at) >= ensure_aware(row.last_probe_at)


def _source_view(source_id: str, row: IntegrationSource, status: str, reason: str) -> dict[str, Any]:
    return {"source_id": source_id, "status": status, "reason_code": reason, "observed_at": iso(row.last_probe_at)}


@router.get("/vpn/peers", summary="VPN-peers uit Tailscale (B10-005): status, sleutelverloop, observed_at")
def vpn_peers(
    session: Session = Depends(get_session), principal: Principal = Depends(require_reader)
) -> dict[str, Any]:
    row, status, reason = _vpn_source(session, vpn.TAILSCALE, "network.vpn.status.read", "Tailscale")
    full = principal.has_any(ADDRESS_ROLES)
    peers = session.scalars(
        select(NetworkVpnPeer).where(NetworkVpnPeer.source_id == vpn.TAILSCALE).order_by(NetworkVpnPeer.display_name)
    )
    revoked = bool((row.last_probe_detail or {}).get("access_revoked"))
    return {
        "source": _source_view(vpn.TAILSCALE, row, status, reason),
        "access_revoked": revoked,
        "items": [
            {
                "id": p.peer_key,
                "display_name": p.display_name,
                "status": "down" if revoked else _honest(p.status, status, _fresh(p.observed_at, row)),
                "online": p.online,
                "last_seen": iso(p.last_seen) if p.last_seen else None,
                "key_expires_at": iso(p.key_expires_at) if p.key_expires_at else None,
                "tailnet_address": p.tailnet_address if full else mask_address(p.tailnet_address),
                "address_masked": not full,
                "observed_at": iso(p.observed_at),
            }
            for p in peers
        ],
    }


@router.get("/tunnels", summary="Tunnelstatus uit Cloudflared (B10-005): status, certificaatverloop, beheerdoelen")
def tunnels(session: Session = Depends(get_session), principal: Principal = Depends(require_reader)) -> dict[str, Any]:
    row, status, reason = _vpn_source(session, vpn.CLOUDFLARED, "network.tunnel.health.read", "Cloudflared")
    full = principal.has_any(ADDRESS_ROLES)
    out = []
    for t in session.scalars(select(NetworkTunnelHealth).where(NetworkTunnelHealth.source_id == vpn.CLOUDFLARED)):
        findings = [
            {
                "ernst": f.severity,
                "doel": f.evidence[0]["doel"],
                "doel_nl": vpn.TARGET_LABELS.get(f.evidence[0]["doel"], f.evidence[0]["doel"]),
                "uitleg_nl": "Dit beheerdoel hoort alleen via LAN of VPN bereikbaar te zijn.",
                **({"hostnamen": f.evidence[0].get("hostnamen", [])} if full else {}),
            }
            for f in session.scalars(
                select(NetworkSecurityFinding).where(
                    NetworkSecurityFinding.detected_by == vpn.DETECTED_BY, NetworkSecurityFinding.status == "open"
                )
            )
            if f.evidence and f.evidence[0].get("doel") in t.public_targets
        ]
        out.append(
            {
                "id": t.tunnel_key,
                "status": _honest(t.status, status),
                "reason_code": t.reason_code,
                "cert_expires_at": iso(t.cert_expires_at) if t.cert_expires_at else None,
                "exposes_admin": t.exposes_admin,
                "public_targets": [{"doel": k, "doel_nl": vpn.TARGET_LABELS.get(k, k)} for k in t.public_targets],
                "findings": findings,
                "secret_ref": t.secret_ref,  # alleen de kluisverwijzing, nooit het geheim
                "observed_at": iso(t.observed_at),
            }
        )
    return {"source": _source_view(vpn.CLOUDFLARED, row, status, reason), "items": out}


# --- bevindingen (B10-006, S-P5-35, ADR-0020) ------------------------------------------------------------------------
def _finding(session: Session, finding_id: uuid.UUID) -> NetworkSecurityFinding:
    f = session.get(NetworkSecurityFinding, finding_id, with_for_update=True)
    if f is None:
        raise not_found("Bevinding")
    return f


@router.get("/findings", summary="Beveiligingsbevindingen met bewijs, ernst, zekerheid en uitleg (B10-006)")
def list_findings(
    status: Literal["open", "bevestigd", "onterecht", "opgelost"] | None = None,
    ernst: Literal["info", "laag", "middel", "hoog"] | None = None,
    categorie: Literal["nieuw_apparaat", "onbekend_apparaat", "dns_afwijking", "loginpogingen", "malware", "overig"]
    | None = None,
    cursor: str | None = None,
    limit: int = Depends(limit_param),
    session: Session = Depends(get_session),
    _p: Principal = Depends(require_reader),
) -> dict[str, Any]:
    stmt = select(NetworkSecurityFinding)
    if status:
        stmt = stmt.where(NetworkSecurityFinding.status == status)
    if ernst:
        stmt = stmt.where(NetworkSecurityFinding.severity == ernst)
    if categorie:
        stmt = stmt.where(NetworkSecurityFinding.category == categorie)
    key = decode_cursor(cursor)
    if key is not None:
        try:
            created, fid = datetime.fromisoformat(key[0]), uuid.UUID(key[1])
        except (ValueError, TypeError, IndexError, KeyError) as exc:
            raise ApiError(400, "invalid_cursor", "De cursor is ongeldig; begin opnieuw zonder cursor.") from exc
        stmt = stmt.where(
            or_(
                NetworkSecurityFinding.created_at < created,
                and_(NetworkSecurityFinding.created_at == created, NetworkSecurityFinding.id > fid),
            )
        )
    rows = session.scalars(
        stmt.order_by(NetworkSecurityFinding.created_at.desc(), NetworkSecurityFinding.id).limit(limit + 1)
    ).all()
    result = page(list(rows), limit, lambda f: [f.created_at.isoformat(), str(f.id)])
    result["items"] = [findings.view(f) for f in result["items"]]
    return result


@router.get("/findings/thresholds", summary="Drempels van de detectieregels (B10-006)")
def finding_thresholds(
    request: Request, session: Session = Depends(get_session), _p: Principal = Depends(require_reader)
) -> dict[str, Any]:
    return {
        "drempels": findings.thresholds(session, request.app.state.settings),
        "tijdzone": str(findings.zone(request.app.state.settings)),
    }


@router.put("/findings/thresholds", summary="Drempels wijzigen (alleen admin, V-064)")
def set_finding_thresholds(
    body: findings.Thresholds,
    request: Request,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_admin),
    key: uuid.UUID = Depends(idempotency_key),
    tid: str = Depends(trace_id),
) -> Any:
    def action() -> tuple[int, Any, dict[str, str]]:
        findings.save_thresholds(session, body)
        audit.record(
            session,
            domain="network",
            action="network.finding.thresholds.changed",
            entity_type="service_state",
            entity_id=findings.STATE_KEY,
            principal=principal,
            trace_id=tid,
            message_nl="Drempels van de detectieregels gewijzigd.",
            details=body.model_dump(exclude_none=True),
        )
        session.flush()
        return 200, finding_thresholds(request, session, principal), {}

    return run_idempotent(request, session, principal, key, body.model_dump(), action)


@router.post("/findings/{finding_id}/review", summary="Bevinding markeren: bevestigd, onterecht of opgelost")
def review_finding(
    finding_id: uuid.UUID,
    body: findings.Review,
    request: Request,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_admin_or_operator),
    key: uuid.UUID = Depends(idempotency_key),
    tid: str = Depends(trace_id),
) -> Any:
    def action() -> tuple[int, Any, dict[str, str]]:
        return 200, findings.review(session, _finding(session, finding_id), body, principal, tid), {}

    return run_idempotent(request, session, principal, key, body.model_dump(), action)


@router.post(
    "/findings/{finding_id}/proposals",
    status_code=202,
    summary="Maatregel voorstellen bij de Hub (R2; nooit zelf uitvoeren, nooit jezelf buitensluiten)",
)
def propose_measure(
    finding_id: uuid.UUID,
    body: findings.Measure,
    request: Request,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_admin_or_operator),
    key: uuid.UUID = Depends(idempotency_key),
    tid: str = Depends(trace_id),
) -> Any:
    state = request.app.state
    hub_url = state.hublink_store.read().hub_url
    if not state.settings.network_proposals_enabled or not hub_url:
        raise capability_unavailable(
            "network.findings.measure.propose",
            "Maatregelen voorstellen kan pas met een gekoppelde Hub en vrijgegeven netwerkvoorstellen (gate P2).",
        )

    def action() -> tuple[int, Any, dict[str, str]]:
        status, view = findings.propose_measure(
            session,
            _finding(session, finding_id),
            body=body,
            principal=principal,
            key=key,
            trace_id=tid,
            settings=state.settings,
            vault=state.vault,
            transport=state.http_transport,
            request_host=request.headers.get("host"),
            client_ip=request.client.host if request.client else None,
            hub_url=hub_url,
        )
        return status, view, {}

    return run_idempotent(request, session, principal, key, body.model_dump(), action)
