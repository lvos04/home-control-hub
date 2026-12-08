"""DNS-uitzondering of blokkeerregel als **voorstel** (B10-003, EX31). Deze dienst schrijft nooit naar AdGuard Home.

Stroom: operator/admin → ``POST /network/dns/proposals`` → fail-safe-controles (ADR-0018) → rij ``network_block_rule``
(status ``voorstel``) + ``network_policy_change`` (risico R2, vorige stand, terugdraaiplan, terugvaltermijn) → event
``network.dns_rule.requested`` in de vorm van een ActionProposal naar de Hub, die risico en goedkeuring bepaalt.
De weigeringen zitten hier in de dienstlaag (V-065): een uitgeschakelde knop in een scherm telt niet.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from contextlib import suppress
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy.orm import Session

from ... import audit, events
from ...config import Settings
from ...errors import ApiError
from ...models import IntegrationSource
from ...security.auth import Principal
from ...security.vault import Vault
from ...timeutil import utcnow
from .adguard import SOURCE_ID, AdGuardError, client_from_source
from .netalertx import SOURCE_ID as NETALERTX_ID

ACTION_ID = "network.dns.rule.propose"
RISK_CLASS = "R2"
EXPIRES_S = 900
HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")
#: wat overblijft als je de AdGuard-syntaxis (``||``, ``@@``, ``^``, ``*``, ``.``, ``/``) weghaalt: alles of niets
_CATCH_ALL = re.compile(r"^[\s|@^*./$-]*$")
#: effectieve topdomeinen en lokale zones: blokkeren raakt het hele thuisnetwerk of de router (vaste lijst, geen PSL)
_TOPDOMEINEN = frozenset({"home.arpa", "in-addr.arpa", "ip6.arpa", "fritz.box", "co.uk", "org.uk", "com.au"})
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]


class DnsRuleProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule_kind: Literal["blokkeren", "toestaan"]
    pattern: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253)]
    scope: Literal["pilot", "kinderprofiel", "netwerkbreed"]
    reason: Text
    # fail-safe: zonder terugdraaiplan en terugvaltermijn is er geen voorstel (422)
    rollback_plan: Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=1000)]
    rollback_ttl_s: int = Field(ge=60, le=7 * 86400)


def refuse(code: str, message: str, **details: Any) -> ApiError:
    return ApiError(403, "forbidden", message, {"reason": code, **details})


def normalize_pattern(raw: str) -> str:
    """Een gewone domeinnaam; AdGuard-syntaxis die alles of een heel topdomein raakt wordt geweigerd (403), de rest
    wat geen domeinnaam is geeft 422."""
    p = raw.strip().lower()
    if _CATCH_ALL.match(p):
        raise refuse(
            "alle_dns_geraakt", "Dit patroon raakt alle DNS-vragen en zou de enige resolver feitelijk uitschakelen."
        )
    name = p.removeprefix("@@").removeprefix("||").removesuffix("^").removeprefix("*.").removeprefix(".")
    if _LABEL.match(name) or name in _TOPDOMEINEN:
        raise refuse("heel_topdomein", "Dit patroon raakt een heel topdomein; kies een volledige domeinnaam.")
    if not HOST_RE.match(name):
        raise ApiError(
            422, "validation_error", "Geef een gewone domeinnaam op (bijvoorbeeld voorbeeld.nl).", {"veld": "pattern"}
        )
    return name


#: S-P5-35: alle bronnen van het netwerkdomein (resolver, detectie, VPN en tunnel, router): hun adres is nooit een doel
PROTECTED_SOURCES = (SOURCE_ID, NETALERTX_ID, "tailscale", "cloudflared", "router")
#: vaste netten die nooit een doel zijn: loopback en de adressen van Tailscale (CGNAT-bereik en de eigen IPv6-ULA)
FIXED_PROTECTED = ("127.0.0.0/8", "::1/128", "100.64.0.0/10", "fd7a:115c:a1e0::/48")


def protected_hosts(request_host: str | None, settings: Settings, hub_url: str | None, session: Session) -> set[str]:
    """Namen waarvan blokkeren de eigen toegang van de aanvrager, de Hub, de NAS of de bronnen van deze dienst
    (resolver, VPN, tunnel) afsnijdt; plus de adressen uit ``HCH_NETWORK_PROTECTED_HOSTS``."""
    urls = [settings.hub_url, hub_url, settings.public_url]
    for sid in PROTECTED_SOURCES:
        row = session.get(IntegrationSource, sid)
        urls.append(row.base_url if row else None)
    hosts: set[str | None] = set()
    for u in urls:
        with suppress(ValueError):  # een misvormd adres levert geen naam op, maar ook geen 500
            hosts.add(urlsplit(u).hostname if u else None)
    with suppress(ValueError):  # misvormde Host-header (bv. "[bad"): overslaan, geen 500
        hosts.add(urlsplit("//" + request_host).hostname if request_host else None)
    hosts.update(settings.network_protected_hosts)
    return {h.lower().rstrip(".") for h in hosts if h}


Target = ipaddress.IPv4Network | ipaddress.IPv6Network | str
_MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def normalize_target(raw: str) -> Target:
    """Doel van een maatregel: IPv4/IPv6-adres of -net (ook ``[..]``, zone, poort en IPv4-in-IPv6), MAC (``mac:``)
    of hostnaam (kleine letters, zonder punt aan het eind). Iets anders geeft 422."""
    t = raw.strip().lower()
    if t.startswith("[") and "]" in t:
        t = t[1 : t.index("]")]
    elif t.count(":") == 1:  # host:poort of ipv4:poort
        t = t.split(":", 1)[0]
    t = t.split("%", 1)[0].rstrip(".")
    try:
        net: ipaddress.IPv4Network | ipaddress.IPv6Network = ipaddress.ip_network(t, strict=False)
    except ValueError:
        pass
    else:
        mapped = net.network_address.ipv4_mapped if isinstance(net, ipaddress.IPv6Network) else None
        if mapped is not None and net.prefixlen >= 96:
            return ipaddress.ip_network(f"{mapped}/{net.prefixlen - 96}")
        return net
    if _MAC.match(t.replace("-", ":")):
        return "mac:" + t.replace("-", ":")
    if HOST_RE.match(t) or _LABEL.match(t):
        return t
    raise ApiError(
        422, "validation_error", "Geef als doel een IP-adres, net, MAC-adres of hostnaam op.", {"veld": "doel"}
    )


def protected_targets(
    request_host: str | None, client_ip: str | None, settings: Settings, hub_url: str | None, session: Session
) -> list[Target]:
    """De zelfbeschermingslijst als doelen: aanvrager (Host én client-IP), Hub, NAS, resolver, VPN, tunnel, router."""
    out: list[Target] = []
    for raw in [*protected_hosts(request_host, settings, hub_url, session), client_ip, *FIXED_PROTECTED]:
        if raw:
            with suppress(ApiError):
                out.append(normalize_target(raw))
    return out


def protected_hit(target: Target, protected: list[Target]) -> Target | None:
    """Het eerste beschermde doel dat deze maatregel zou raken: overlappende netten (een breed net raakt alles erin),
    dezelfde MAC, of een naam die gelijk is aan of boven een beschermde naam ligt."""
    for p in protected:
        if isinstance(target, str) or isinstance(p, str):
            if isinstance(target, str) and isinstance(p, str) and covers(target, p):
                return p
        elif target.version == p.version and target.overlaps(p):
            return p
    return None


def covers(pattern: str, host: str) -> bool:
    """Het patroon is de host zelf of een bovenliggend domein ervan (op labelgrens)."""
    return host == pattern or host.endswith("." + pattern)


def adguard_rule(kind: str, name: str) -> str:
    return ("@@" if kind == "toestaan" else "") + f"||{name}^"


def create(
    session: Session,
    *,
    body: DnsRuleProposal,
    principal: Principal,
    key: uuid.UUID,
    trace_id: str,
    settings: Settings,
    vault: Vault,
    transport: httpx.BaseTransport | None,
    request_host: str | None,
    hub_url: str | None,
    finding_id: uuid.UUID | None = None,
    evidence_ids: list[str] | None = None,
) -> tuple[int, dict[str, Any]]:
    from .models import NetworkBlockRule, NetworkPolicyChange

    name = normalize_pattern(body.pattern)
    protected = next(
        (h for h in sorted(protected_hosts(request_host, settings, hub_url, session)) if covers(name, h)), None
    )
    if protected is not None:
        audit.record(
            session,
            domain="network",
            action="network.dns.proposal.refused",
            entity_type="network_source",
            entity_id=SOURCE_ID,
            principal=principal,
            trace_id=trace_id,
            message_nl="DNS-voorstel geweigerd: het zou de eigen toegang of de lokale Hub-beheertoegang blokkeren.",
            details={"reden": "eigen_toegang"},
        )
        session.commit()  # de weigering blijft in het auditspoor, ook al eindigt het verzoek met een fout
        raise refuse(
            "eigen_toegang",
            "Dit voorstel zou de eigen toegang van de aanvrager of de lokale Hub-beheertoegang blokkeren; het is niet ingediend.",
        )
    # de vorige stand is nodig om terug te kunnen draaien; zonder die stand is er geen veilig voorstel
    try:
        state = client_from_source(session, settings, vault, transport).get_filtering()
    except AdGuardError as exc:
        raise ApiError(
            503,
            "vorige_stand_unavailable",
            "De huidige regels van AdGuard Home konden niet worden gelezen; zonder vorige stand is er geen terugdraaiplan.",
            {"reason": exc.reason},
        ) from exc
    rule = adguard_rule(body.rule_kind, name)
    now = utcnow()
    block = NetworkBlockRule(
        id=uuid.uuid4(),
        source_id=SOURCE_ID,
        rule_kind=body.rule_kind,
        pattern=name,
        scope=body.scope,
        status="voorstel",
        rollback_ttl_s=body.rollback_ttl_s,
        created_by=principal.audit_id,
    )
    session.add(block)
    session.flush()
    change = NetworkPolicyChange(
        id=uuid.uuid4(),
        block_rule_id=block.id,
        finding_id=finding_id,
        action_kind="dns_rule",
        risk_class=RISK_CLASS,
        status="voorstel",
        requires_independent_test=True,
        created_at=now,
        created_by=principal.audit_id,
        rollback_plan=body.rollback_plan,
        rollback_ttl_s=body.rollback_ttl_s,
        previous_state={"user_rules": list(state.user_rules), "rules_enabled": state.enabled, "bron": SOURCE_ID},
    )
    session.add(change)
    session.flush()
    parameters = {
        "rule_kind": body.rule_kind,
        "rule": rule,
        "scope": body.scope,
        "rollback_plan": body.rollback_plan,
        "rollback_ttl_s": body.rollback_ttl_s,
        "previous_rules_count": len(state.user_rules),
        "policy_change_id": str(change.id),
        "approval_required": True,  # netwerkbreed en elk ander bereik: altijd goedkeuring door een mens
    }
    events.emit(
        session,
        event_type="network.dns_rule.requested",
        entity_type="network_policy_change",
        entity_id=str(change.id),
        actor_type=principal.actor_type,
        actor_id=principal.audit_id,
        trace_id=trace_id,
        payload={
            "action_id": ACTION_ID,
            "idempotency_key": str(key),
            "target": {"type": "dns_resolver", "id": SOURCE_ID},
            "parameters": parameters,
            "reason": body.reason,
            "actor": {"type": principal.actor_type, "id": principal.audit_id},
            "expected_version": None,
            "evidence_ids": evidence_ids or [],
            "expires_in_seconds": EXPIRES_S,
            "risk_claim": RISK_CLASS,
        },
    )
    audit.record(
        session,
        domain="network",
        action="network.dns.proposal.created",
        entity_type="network_policy_change",
        entity_id=str(change.id),
        principal=principal,
        trace_id=trace_id,
        message_nl=f"DNS-voorstel ({body.rule_kind}, bereik {body.scope}) bij de Hub ingediend; niets is gewijzigd.",
        details={"block_rule_id": str(block.id), "scope": body.scope, "risk_class": RISK_CLASS},
    )
    return 202, {
        "policy_change_id": str(change.id),
        "block_rule_id": str(block.id),
        "status": "voorstel",
        "risk_class": RISK_CLASS,
        "approval_required": True,
        "scope": body.scope,
        "rule": rule,
        "rollback_ttl_s": body.rollback_ttl_s,
        "applied": False,
        "message_nl": "Voorstel ingediend bij de Hub. Er is niets in AdGuard Home gewijzigd; de Hub beslist.",
    }
