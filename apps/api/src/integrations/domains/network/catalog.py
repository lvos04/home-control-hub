"""Inventaris B10. NetAlertX en AdGuard Home: API vastgesteld uit de documentatie van upstream (ADR-0017), niet tegen de
echte app. Tailscale, Cloudflared en de router blijven ``te_verifieren``."""

from __future__ import annotations

from .. import SourceSpec, cap

SOURCES: tuple[SourceSpec, ...] = (
    SourceSpec(
        source_id="netalertx",
        domain="network",
        display_name="NetAlertX",
        role_nl="LAN-apparaatdetectie (passief eerst).",
        owner_nl="NetAlertX is eigenaar van de ruwe scans; deze dienst bewaart alleen genormaliseerde apparaat-identiteit.",
        install_doc="I11",
        install_method="custom_app",
        upstream="https://github.com/netalertx/NetAlertX",
        required_decisions=("D03",),
        api_verification="geverifieerd_docs",
        api_verification_ref=(
            "ADR-0017 (NetAlertX v26.11.1, docs/API*.md); gebouwd tegen een simulator; NIET GEVALIDEERD (echte NAS)"
        ),
        capabilities=(
            cap(
                "network.devices.read",
                "Apparatenlijst met first/last seen en IP/MAC-historie",
                "read",
                ("B10-001", "B10-002"),
                build_status="gebouwd",
            ),
            cap("network.discovery.stream", "Nieuwe-apparaat-signalen", "stream", ("B10-002",), build_status="gebouwd"),
        ),
        notes_nl="Discovery kan host-/bridge-netwerk vereisen; privacy- en privilege-impact eerst expliciet maken (B10 §5).",
        forbidden_nl=("Geen onbekend apparaat als malware categoriseren zonder bewijs (B10-001).",),
    ),
    SourceSpec(
        source_id="adguard_home",
        domain="network",
        display_name="AdGuard Home",
        role_nl="DNS-advertentie- en trackerfilter met fail-safe.",
        owner_nl="AdGuard Home is eigenaar van DNS-config en querylog; deze dienst leest geaggregeerd.",
        install_doc="I12",
        install_method="custom_app",
        upstream="https://github.com/AdguardTeam/AdGuardHome",
        required_decisions=("D03", "D11"),
        api_verification="geverifieerd_docs",
        api_verification_ref=(
            "ADR-0017 (AdGuard Home v1.0.2, openapi/openapi.yaml); gebouwd tegen een simulator; "
            "NIET GEVALIDEERD (echte NAS)"
        ),
        capabilities=(
            cap(
                "network.dns.summary.read",
                "DNS-status en geaggregeerde blokkades",
                "read",
                ("B10-003",),
                build_status="gebouwd",
            ),
            cap(
                "network.dns.rule.propose",
                "Uitzondering/blokregel voorstellen",
                "propose",
                ("B10-003",),
                "R2",
                build_status="gebouwd",
                notes_nl="Alleen met network_proposals_enabled; alleen een voorstel naar de Hub",
            ),
        ),
        notes_nl="Nooit automatisch router-DNS wijzigen; terugval naar oude resolver moet getest zijn (D11).",
        forbidden_nl=("Geen LAN-afsluiting of self-block zonder goedkeuring (B10-006).",),
    ),
    SourceSpec(
        source_id="tailscale",
        domain="network",
        display_name="Tailscale",
        role_nl="Bestaande VPN-toegang (behouden, scope verstrengen).",
        owner_nl="Bestaande installatie; alleen status lezen.",
        install_doc="I21/A15",
        install_method="bestaand",
        upstream="https://tailscale.com/kb/",
        required_decisions=("D03",),
        api_verification="geverifieerd_docs",
        api_verification_ref=(
            "ADR-0019 (Tailscale LocalAPI GET /localapi/v0/status, zonder account-sleutel); gebouwd tegen een "
            "simulator; NIET GEVALIDEERD (echt account)"
        ),
        capabilities=(
            cap(
                "network.vpn.status.read",
                "VPN-peers en verbindingsstatus",
                "read",
                ("B10-005",),
                build_status="gebouwd",
            ),
        ),
        forbidden_nl=("TrueNAS-console alleen via LAN/VPN; nooit publiek (A15).",),
    ),
    SourceSpec(
        source_id="cloudflared",
        domain="network",
        display_name="Cloudflared",
        role_nl="Bestaande tunnel voor geselecteerde apps (behouden).",
        owner_nl="Bestaande installatie; alleen status lezen; tunnelgeheimen alleen in de vault.",
        install_doc="I21/A16",
        install_method="bestaand",
        upstream="https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/",
        required_decisions=("D03",),
        api_verification="geverifieerd_docs",
        api_verification_ref=(
            "ADR-0019 (cloudflared metrics GET /ready en /config); gebouwd tegen een simulator; "
            "NIET GEVALIDEERD (echte tunnel)"
        ),
        capabilities=(
            cap(
                "network.tunnel.health.read",
                "Tunnel-health en certificaatverloop",
                "read",
                ("B10-005",),
                build_status="gebouwd",
            ),
        ),
        forbidden_nl=("Geen algemene tunnel naar NAS-beheer, Authentik-admin of geprivilegieerde Hub (I21 stap 2).",),
    ),
    SourceSpec(
        source_id="router",
        domain="network",
        display_name="Router (optioneel)",
        role_nl="Gateway-API alleen als die bestaat én veilig is.",
        owner_nl="Router; routermodel onbekend (D11).",
        install_doc="B10",
        install_method="extern",
        upstream="",
        required_decisions=("D11",),
        api_verification="te_verifieren",
        capabilities=(cap("network.router.read", "DHCP-leases en gateway-info", "read", ("B10-001",)),),
        notes_nl="Firewall-/routerbeheer alleen als de gateway-API beschikbaar en veilig is (B10 §5).",
    ),
)
