"""Beveiligingsbevindingen met bewijs (B10-006, S-P5-35, ADR-0020). Regelgebaseerd, zonder taalmodel.

- Vier regels met drempels uit ``FINDING_THRESHOLDS`` (standaard, ``HCH_FINDING_*``, daarna de beheerder via de API):
  nieuw apparaat buiten de bekende lijst, apparaat dat in het nachtvenster verschijnt, sprong in geblokkeerde
  DNS-vragen, VPN-sleutel of tunnelcertificaat die verloopt of ingetrokken is.
- Deterministisch en idempotent: per (regel, onderwerp) hooguit één bevinding zolang die ``open``, ``bevestigd`` of
  ``onterecht`` is. ``onterecht`` is terugkoppeling: dat onderwerp wordt voor die regel niet opnieuw gemeld, en bij de
  DNS-regel moet een volgende sprong groter zijn dan de onterecht gemelde.
- ``evidence[0]`` is de regeltoets (regel, onderwerp, gemeten waarde, drempel); de rest zijn verwijzingen naar de
  waarnemingen (tabel, id, tijdstip). De Nederlandse uitleg volgt uit de regeltoets.
- Een nieuwe bevinding gaat als event ``network.security.degraded`` naar de Hub (incident bij de Hub); deze dienst
  maakt zelf nooit een incident aan. Maatregelen zijn alleen voorstellen (R2) en worden nooit door deze dienst
  uitgevoerd.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ... import audit, events
from ...config import FINDING_THRESHOLDS, Settings
from ...errors import ApiError
from ...models import IntegrationSource, ServiceState
from ...security.auth import Principal
from ...security.vault import Vault
from ...timeutil import ensure_aware, iso, utcnow
from . import proposals, vpn
from .adguard import SOURCE_ID as DNS_SOURCE_ID
from .catalog import SOURCES
from .ingest import ACTOR
from .models import (
    NetworkAddressObservation,
    NetworkDevice,
    NetworkDiscoveryEvent,
    NetworkDnsQueryAggregate,
    NetworkPolicyChange,
    NetworkSecurityFinding,
    NetworkTunnelHealth,
    NetworkVpnPeer,
)

STATE_KEY = "network_finding_thresholds"
PREFIX = "regel:"
#: statussen die een nieuwe melding voor hetzelfde onderwerp tegenhouden; na ``opgelost`` mag de regel opnieuw melden
BLOCKING = ("open", "bevestigd", "onterecht")
#: regel -> (categorie, ernst, zekerheid)
RULES: dict[str, tuple[str, str, float]] = {
    "nieuw_apparaat": ("nieuw_apparaat", "middel", 0.8),
    "ongewoon_uur": ("onbekend_apparaat", "laag", 0.6),
    "dns_sprong": ("dns_afwijking", "middel", 0.7),
    "sleutel_verloop": ("overig", "middel", 0.95),
}
EVENT_NEW, EVENT_CLOSED = "network.security.degraded", "network.security.resolved"


def thresholds(session: Session, settings: Settings) -> dict[str, int]:
    out = {k: d for k, (d, _lo, _hi) in FINDING_THRESHOLDS.items()}
    out["sleutel_verloop_dagen"] = settings.vpn_key_expiry_warning_days
    out.update(dict(settings.finding_thresholds))
    row = session.get(ServiceState, STATE_KEY)
    if row is not None:
        out.update({k: int(v) for k, v in row.value.items() if k in FINDING_THRESHOLDS})
    return out


def zone(settings: Settings) -> ZoneInfo:
    try:
        return ZoneInfo(settings.network_timezone)
    except (ValueError, ZoneInfoNotFoundError):  # shortcut: zonder tzdata UTC; dan klopt het nachtvenster in UTC
        return ZoneInfo("UTC")


def in_night(hour: int, start: int, end: int) -> bool:
    if start == end:
        return False  # leeg venster: regel uit
    return start <= hour < end if start < end else hour >= start or hour < end


def _ref(kind: str, row_id: Any, at: datetime | None, **extra: Any) -> dict[str, Any]:
    return {"soort": kind, "id": str(row_id), "waargenomen": iso(at) if at else None, **extra}


class _Run:
    def __init__(self, session: Session, settings: Settings, now: datetime, trace_id: str) -> None:
        self.session, self.settings, self.now, self.trace_id = session, settings, now, trace_id
        self.t = thresholds(session, settings)
        self.zone = zone(settings)
        self.known: dict[tuple[str, str], list[NetworkSecurityFinding]] = {}
        # shortcut: alle regelbevindingen in het geheugen; bij duizenden bevindingen een index op (regel, onderwerp)
        for f in session.scalars(
            select(NetworkSecurityFinding).where(NetworkSecurityFinding.detected_by.like(PREFIX + "%"))
        ):
            test = f.evidence[0] if f.evidence else {}
            self.known.setdefault((test.get("regel", ""), test.get("onderwerp", "")), []).append(f)
        self.created: list[NetworkSecurityFinding] = []

    def seen(self, rule: str, subject: str) -> bool:
        return any(f.status in BLOCKING for f in self.known.get((rule, subject), []))

    def add(
        self,
        rule: str,
        subject: str,
        refs: list[dict[str, Any]],
        device_id: uuid.UUID | None = None,
        severity: str | None = None,
        **test: Any,
    ) -> None:
        if self.seen(rule, subject):
            return
        category, default_severity, confidence = RULES[rule]
        f = NetworkSecurityFinding(
            id=uuid.uuid4(),
            device_id=device_id,
            category=category,
            severity=severity or default_severity,
            confidence=confidence,
            evidence=[{"soort": "regeltoets", "regel": rule, "onderwerp": subject, **test}, *refs],
            status="open",
            detected_by=PREFIX + rule,
        )
        self.session.add(f)
        self.session.flush()
        self.known.setdefault((rule, subject), []).append(f)
        self.created.append(f)
        events.emit(
            self.session,
            event_type=EVENT_NEW,
            entity_type="network_security_finding",
            entity_id=str(f.id),
            actor_type=ACTOR[0],
            actor_id=ACTOR[1],
            trace_id=self.trace_id,
            payload={
                "ernst": f.severity,
                "regel": rule,
                "categorie": category,
                "zekerheid": confidence,
                "tekst": explain(f),
                "bewijs": [{"soort": r["soort"], "id": r["id"]} for r in refs],
            },
        )

    # --- regels ----------------------------------------------------------------------------------------------------
    def new_devices(self) -> None:
        oldest = self.session.scalar(select(func.min(NetworkDevice.first_seen)))
        learn = timedelta(hours=self.t["leerperiode_uren"])
        if oldest is None or self.now - ensure_aware(oldest) < learn:
            return  # leerperiode: wat er dan staat is de bekende lijst
        since = max(self.now - timedelta(hours=self.t["nieuw_apparaat_venster_uren"]), ensure_aware(oldest) + learn)
        for d in self.session.scalars(
            select(NetworkDevice).where(NetworkDevice.classification == "onbekend", NetworkDevice.first_seen >= since)
        ):
            refs = [_ref("network_device", d.id, d.first_seen, naam=d.display_name)]
            ev = self.session.scalars(
                select(NetworkDiscoveryEvent).where(
                    NetworkDiscoveryEvent.device_id == d.id, NetworkDiscoveryEvent.kind == "nieuw_apparaat"
                )
            ).first()
            if ev is not None:
                refs.append(_ref("network_discovery_event", ev.id, ev.observed_at))
            self.add(
                "nieuw_apparaat",
                str(d.id),
                refs,
                device_id=d.id,
                waarde=iso(d.first_seen),
                drempel=self.t["nieuw_apparaat_venster_uren"],
                naam=d.display_name,
            )

    def unusual_hour(self) -> None:
        start, end = self.t["nacht_begin_uur"], self.t["nacht_eind_uur"]
        since = self.now - timedelta(hours=self.t["nieuw_apparaat_venster_uren"])
        for ev in self.session.scalars(
            select(NetworkDiscoveryEvent)
            .where(
                NetworkDiscoveryEvent.kind.in_(("nieuw_apparaat", "weer_online")),
                NetworkDiscoveryEvent.observed_at >= since,
                NetworkDiscoveryEvent.device_id.is_not(None),
            )
            .order_by(NetworkDiscoveryEvent.observed_at, NetworkDiscoveryEvent.id)
        ):
            local = ensure_aware(ev.observed_at).astimezone(self.zone)
            if not in_night(local.hour, start, end):
                continue
            dev = self.session.get(NetworkDevice, ev.device_id)
            if dev is None or dev.classification == "infrastructuur":
                continue
            self.add(
                "ongewoon_uur",
                str(dev.id),
                [_ref("network_discovery_event", ev.id, ev.observed_at), _ref("network_device", dev.id, dev.last_seen)],
                device_id=dev.id,
                waarde=local.strftime("%H:%M"),
                drempel=f"{start:02d}:00-{end:02d}:00",
                tijdzone=str(self.zone),
                naam=dev.display_name,
            )

    def dns_jump(self) -> None:
        rows = list(
            self.session.scalars(
                select(NetworkDnsQueryAggregate)
                .where(
                    NetworkDnsQueryAggregate.source_id == DNS_SOURCE_ID,
                    NetworkDnsQueryAggregate.client_key.is_(None),
                    NetworkDnsQueryAggregate.coverage != "onbekend",  # geen meting is geen sprong (V-005)
                )
                .order_by(NetworkDnsQueryAggregate.bucket_start.desc())
                .limit(2)
            )
        )
        if len(rows) < 2:
            return
        cur, prev = rows
        jump = cur.queries_blocked - prev.queries_blocked
        # terugkoppeling: na "onterecht" moet een volgende sprong groter zijn dan de onterecht gemelde
        dismissed = [
            int(f.evidence[0].get("waarde", 0))
            for (rule, _s), fs in self.known.items()
            if rule == "dns_sprong"
            for f in fs
            if f.status == "onterecht"
        ]
        minimum = max([self.t["dns_sprong_minimum"], *(d + 1 for d in dismissed)])
        if jump < minimum or cur.queries_blocked * 100 < prev.queries_blocked * (100 + self.t["dns_sprong_procent"]):
            return
        self.add(
            "dns_sprong",
            ensure_aware(cur.bucket_start).date().isoformat(),
            [
                _ref("network_dns_query_aggregate", cur.id, cur.bucket_start, geblokkeerd=cur.queries_blocked),
                _ref("network_dns_query_aggregate", prev.id, prev.bucket_start, geblokkeerd=prev.queries_blocked),
            ],
            waarde=jump,
            drempel=minimum,
            procent=self.t["dns_sprong_procent"],
            van=prev.queries_blocked,
            naar=cur.queries_blocked,
        )

    def key_expiry(self) -> None:
        horizon = self.now + timedelta(days=self.t["sleutel_verloop_dagen"])
        for p in self.session.scalars(
            select(NetworkVpnPeer).where(
                NetworkVpnPeer.source_id == vpn.TAILSCALE,
                NetworkVpnPeer.key_expires_at.is_not(None),
                NetworkVpnPeer.key_expires_at <= horizon,
            )
        ):
            at = ensure_aware(p.key_expires_at) if p.key_expires_at else self.now
            self.add(
                "sleutel_verloop",
                f"peer:{p.peer_key}:{at.date().isoformat()}",
                [_ref("network_vpn_peer", p.id, p.observed_at)],
                severity="hoog" if at <= self.now else None,
                waarde=iso(at),
                drempel=self.t["sleutel_verloop_dagen"],
                wat="vpn_sleutel",
                naam=p.display_name,
            )
        ts = self.session.get(IntegrationSource, vpn.TAILSCALE)
        if ts is not None and (ts.last_probe_detail or {}).get("access_revoked"):
            self.add(
                "sleutel_verloop",
                "tailscale:ingetrokken",
                [_ref("integration_source", vpn.TAILSCALE, ts.last_probe_at)],
                severity="hoog",
                waarde="ingetrokken",
                drempel=self.t["sleutel_verloop_dagen"],
                wat="vpn_toegang",
            )
        t = self.session.scalars(
            select(NetworkTunnelHealth)
            .where(NetworkTunnelHealth.source_id == vpn.CLOUDFLARED, NetworkTunnelHealth.cert_expires_at.is_not(None))
            .order_by(NetworkTunnelHealth.observed_at.desc())
            .limit(1)
        ).first()
        if t is not None and t.cert_expires_at is not None and ensure_aware(t.cert_expires_at) <= horizon:
            at = ensure_aware(t.cert_expires_at)
            self.add(
                "sleutel_verloop",
                f"tunnel:{t.tunnel_key}:{at.date().isoformat()}",
                [_ref("network_tunnel_health", t.id, t.observed_at)],
                severity="hoog" if at <= self.now else None,
                waarde=iso(at),
                drempel=self.t["sleutel_verloop_dagen"],
                wat="tunnelcertificaat",
            )


def evaluate(session: Session, settings: Settings, now: datetime, trace_id: str) -> list[NetworkSecurityFinding]:
    """Alle regels op de huidige waarnemingen; geeft de nieuwe bevindingen (de aanroeper commit)."""
    run = _Run(session, settings, ensure_aware(now), trace_id)
    run.new_devices()
    run.unusual_hour()
    run.dns_jump()
    run.key_expiry()
    return run.created


def explain(f: NetworkSecurityFinding) -> str:
    """Nederlandse uitleg uit de regeltoets (``evidence[0]``)."""
    t = f.evidence[0] if f.evidence else {}
    rule, naam = t.get("regel"), t.get("naam") or "een apparaat zonder naam"
    if rule == "nieuw_apparaat":
        return (
            f"Nieuw apparaat buiten de bekende lijst: {naam}, voor het eerst gezien op {t.get('waarde')}. "
            "Herken je het niet, controleer dan wie het is; herken je het wel, markeer de melding dan als onterecht."
        )
    if rule == "ongewoon_uur":
        return (
            f"{naam} verscheen om {t.get('waarde')} ({t.get('tijdzone')}), binnen het ingestelde nachtvenster "
            f"{t.get('drempel')}. Dat kan normaal zijn (bijvoorbeeld een update), maar is ongebruikelijk."
        )
    if rule == "dns_sprong":
        return (
            f"Het aantal geblokkeerde DNS-vragen steeg van {t.get('van')} naar {t.get('naar')} (+{t.get('waarde')}; "
            f"drempel: minstens +{t.get('drempel')} en {t.get('procent')}% meer). Dit zijn alleen DNS-gegevens van de "
            "resolver, niet al het verkeer; per apparaat is het niet bekend."
        )
    if rule == "sleutel_verloop":
        wat = t.get("wat")
        if wat == "vpn_toegang":
            return "De toegang van deze Tailscale-installatie is ingetrokken of verlopen; VPN-toegang werkt niet meer."
        onderwerp = f"De VPN-sleutel van {naam}" if wat == "vpn_sleutel" else "Het certificaat van de tunnel"
        return f"{onderwerp} verloopt op {t.get('waarde')} (melding vanaf {t.get('drempel')} dagen vooraf)."
    return "Bevinding zonder bekende regel; zie het bewijs."


def view(f: NetworkSecurityFinding) -> dict[str, Any]:
    test = f.evidence[0] if f.evidence and f.evidence[0].get("soort") == "regeltoets" else {}
    return {
        "id": str(f.id),
        "categorie": f.category,
        "regel": test.get("regel") or f.detected_by,
        "ernst": f.severity,
        "zekerheid": float(f.confidence),
        "status": f.status,
        "uitleg_nl": explain(f) if test else "Bevinding van de VPN- en tunnelbewaking; zie het bewijs.",
        "bewijs": f.evidence,
        "device_id": str(f.device_id) if f.device_id else None,
        "detected_by": f.detected_by,
        "created_at": iso(f.created_at),
        "updated_at": iso(f.updated_at),
    }


def capability_configured(session: Session, cap_id: str) -> bool:
    """Is er een ingestelde, ingeschakelde bron met deze voorstelcapability? Zonder: alleen tekstadvies."""
    for spec in SOURCES:
        if any(c.capability_id == cap_id and c.kind == "propose" for c in spec.capabilities):
            row = session.get(IntegrationSource, spec.source_id)
            if row is not None and row.base_url and row.enabled:
                return True
    return False


# --- terugkoppeling en maatregelen ----------------------------------------------------------------------------------
class Review(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["bevestigd", "onterecht", "opgelost"]
    toelichting: Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)] | None = None


class Thresholds(BaseModel):
    """Gedeeltelijke wijziging van de drempels (alleen ``admin``, V-064); grenzen uit ``FINDING_THRESHOLDS``."""

    model_config = ConfigDict(extra="forbid")
    nieuw_apparaat_venster_uren: int | None = Field(default=None, ge=1, le=720)
    leerperiode_uren: int | None = Field(default=None, ge=0, le=720)
    nacht_begin_uur: int | None = Field(default=None, ge=0, le=23)
    nacht_eind_uur: int | None = Field(default=None, ge=0, le=23)
    dns_sprong_procent: int | None = Field(default=None, ge=10, le=10000)
    dns_sprong_minimum: int | None = Field(default=None, ge=1, le=10_000_000)
    sleutel_verloop_dagen: int | None = Field(default=None, ge=1, le=365)


class Measure(BaseModel):
    model_config = ConfigDict(extra="forbid")
    maatregel: Literal["apparaat_blokkeren", "dns_regel", "firewall"]
    doel: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253)] | None = None
    scope: Literal["pilot", "kinderprofiel", "netwerkbreed"] = "pilot"
    reason: proposals.Text
    rollback_plan: Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=1000)]
    rollback_ttl_s: int = Field(ge=60, le=7 * 86400)


#: maatregel -> (action_kind in network_policy_change, capability die een bron moet hebben om uitvoerbaar te zijn)
MEASURES = {
    "apparaat_blokkeren": ("device_block", "network.device.block.propose"),
    "firewall": ("firewall", "network.firewall.rule.propose"),
}


def save_thresholds(session: Session, body: Thresholds) -> None:
    row = session.get(ServiceState, STATE_KEY)
    if row is None:
        row = ServiceState(key=STATE_KEY, value={})
        session.add(row)
    row.value = {**row.value, **body.model_dump(exclude_none=True)}


def review(
    session: Session, f: NetworkSecurityFinding, body: Review, principal: Principal, trace_id: str
) -> dict[str, Any]:
    before, f.status = f.status, body.status
    audit.record(
        session,
        domain="network",
        action="network.finding.reviewed",
        entity_type="network_security_finding",
        entity_id=str(f.id),
        principal=principal,
        trace_id=trace_id,
        message_nl=f"Bevinding gemarkeerd als {body.status} (was {before}).",
        details={"van": before, "naar": body.status, "toelichting": body.toelichting},
    )
    if body.status in ("onterecht", "opgelost") and before not in ("onterecht", "opgelost"):
        events.emit(
            session,
            event_type=EVENT_CLOSED,
            entity_type="network_security_finding",
            entity_id=str(f.id),
            actor_type=principal.actor_type,
            actor_id=principal.audit_id,
            trace_id=trace_id,
            payload={"ernst": "info", "tekst": f"Bevinding gemarkeerd als {body.status}.", "status": body.status},
        )
    session.flush()
    return view(f)


def _identities(session: Session, f: NetworkSecurityFinding, doel: str | None) -> list[proposals.Target]:
    """Alles waarmee de maatregel een apparaat raakt: het opgegeven doel plus MAC en elk bekend IP van het apparaat
    van de bevinding (een MAC-blokkade raakt ook het IP van dat apparaat)."""
    raw: list[str] = [doel] if doel else []
    dev_ids = {f.device_id} if f.device_id else set()
    target = proposals.normalize_target(doel) if doel else None
    if isinstance(target, str) and target.startswith("mac:"):
        dev_ids |= set(session.scalars(select(NetworkDevice.id).where(NetworkDevice.mac_normalized == target[4:])))
    for dev_id in dev_ids:
        dev = session.get(NetworkDevice, dev_id)
        if dev is not None:
            raw.append(dev.mac_normalized)
            raw += session.scalars(
                select(NetworkAddressObservation.ip_address).where(NetworkAddressObservation.device_id == dev_id)
            )
    return [proposals.normalize_target(r) for r in raw]


def propose_measure(
    session: Session,
    f: NetworkSecurityFinding,
    *,
    body: Measure,
    principal: Principal,
    key: uuid.UUID,
    trace_id: str,
    settings: Settings,
    vault: Vault,
    transport: httpx.BaseTransport | None,
    request_host: str | None,
    client_ip: str | None,
    hub_url: str | None,
) -> tuple[int, dict[str, Any]]:
    """Alleen een voorstel (R2) bij de Hub; zelfbescherming vóór alles (0 Hub-verzoeken, 0 schrijfverzoeken)."""
    if body.maatregel == "dns_regel":
        if not body.doel:
            raise ApiError(
                422, "validation_error", "Geef de domeinnaam op die de DNS-regel blokkeert.", {"veld": "doel"}
            )
        targets = [proposals.normalize_target(body.doel)]
    else:
        targets = _identities(session, f, body.doel)
        if not targets:
            raise ApiError(422, "validation_error", "Geef een doel op; de bevinding hoort bij geen apparaat.")
    protected = proposals.protected_targets(request_host, client_ip, settings, hub_url, session)
    hit = next((h for t in targets if (h := proposals.protected_hit(t, protected)) is not None), None)
    if hit is not None:
        audit.record(
            session,
            domain="network",
            action="network.measure.refused",
            entity_type="network_security_finding",
            entity_id=str(f.id),
            principal=principal,
            trace_id=trace_id,
            message_nl="Maatregel geweigerd: hij zou de aanvrager, de NAS, de Hub, de resolver of de VPN afsluiten.",
            details={"reden": "zelfbescherming", "maatregel": body.maatregel},
        )
        session.commit()  # de weigering blijft in het auditspoor
        raise ApiError(
            422,
            "zelfbescherming",
            "Dit voorstel zou het apparaat van de aanvrager, de NAS, de Hub, de resolver of de VPN-toegang afsluiten; "
            "het is niet ingediend.",
            {"reason": "zelfbescherming", "maatregel": body.maatregel},
        )
    evidence_ids = [str(r["id"]) for r in f.evidence[1:] if isinstance(r, dict) and "id" in r]
    if body.maatregel == "dns_regel":
        dns = proposals.DnsRuleProposal(
            rule_kind="blokkeren",
            pattern=body.doel or "",
            scope=body.scope,
            reason=body.reason,
            rollback_plan=body.rollback_plan,
            rollback_ttl_s=body.rollback_ttl_s,
        )
        status, out = proposals.create(
            session,
            body=dns,
            principal=principal,
            key=key,
            trace_id=trace_id,
            settings=settings,
            vault=vault,
            transport=transport,
            request_host=request_host,
            hub_url=hub_url,
            finding_id=f.id,
            evidence_ids=[str(f.id), *evidence_ids],
        )
        return status, {**out, "finding_id": str(f.id), "executable": True}
    kind, cap_id = MEASURES[body.maatregel]
    executable = capability_configured(session, cap_id)
    doel = ", ".join(str(t) for t in targets)
    change = NetworkPolicyChange(
        id=uuid.uuid4(),
        finding_id=f.id,
        action_kind=kind,
        risk_class=proposals.RISK_CLASS,
        status="voorstel",
        requires_independent_test=True,
        created_at=utcnow(),
        created_by=principal.audit_id,
        rollback_plan=body.rollback_plan,
        rollback_ttl_s=body.rollback_ttl_s,
        previous_state={"uitvoerbaar": executable, "doel": doel},
    )
    session.add(change)
    session.flush()
    events.emit(
        session,
        event_type="network.security_measure.requested",
        entity_type="network_policy_change",
        entity_id=str(change.id),
        actor_type=principal.actor_type,
        actor_id=principal.audit_id,
        trace_id=trace_id,
        payload={
            # zonder bron met die mogelijkheid: tekstadvies, geen uitvoerbare actie voor de executor
            "action_id": cap_id if executable else None,
            "executable": executable,
            "idempotency_key": str(key),
            "target": {"type": "network_security_finding", "id": str(f.id)},
            "parameters": {
                "maatregel": body.maatregel,
                "doel": doel,
                "rollback_plan": body.rollback_plan,
                "rollback_ttl_s": body.rollback_ttl_s,
                "policy_change_id": str(change.id),
                "approval_required": True,
            },
            "reason": body.reason,
            "actor": {"type": principal.actor_type, "id": principal.audit_id},
            "evidence_ids": [str(f.id), *evidence_ids],
            "risk_claim": proposals.RISK_CLASS,
        },
    )
    audit.record(
        session,
        domain="network",
        action="network.measure.proposed",
        entity_type="network_policy_change",
        entity_id=str(change.id),
        principal=principal,
        trace_id=trace_id,
        message_nl=f"Maatregel {body.maatregel} als voorstel bij de Hub ingediend; niets is gewijzigd.",
        details={"finding_id": str(f.id), "uitvoerbaar": executable, "risk_class": proposals.RISK_CLASS},
    )
    return 202, {
        "policy_change_id": str(change.id),
        "finding_id": str(f.id),
        "status": "voorstel",
        "risk_class": proposals.RISK_CLASS,
        "approval_required": True,
        "executable": executable,
        "applied": False,
        "message_nl": (
            "Voorstel ingediend bij de Hub; de Hub beslist en niets is gewijzigd."
            if executable
            else "Tekstadvies zonder uitvoerbare actie: er is geen bron ingesteld die dit kan uitvoeren. "
            "Voer het zo nodig zelf uit op de router of firewall."
        ),
    }
