"""Integratie (PostgreSQL, Hub-simulator): connector-health en versheid volgens contract 1.3 §6/§6.2 (C1.3-HCH-07).

- ``status`` = de slechtste check (``healthy`` < ``unknown`` < ``degraded`` < ``down``), met de ``reason_code`` van die
  check; vaste namen ``database``, ``worker`` (``observed_at`` = laatste hartslag), ``jobs`` (wachtrij, bezig,
  laatste job klaar) en ``hub_link``.
- Niet ingesteld (geen bron, leeg herstelregister) is geen check; een ingestelde bron zonder verse meting is ``unknown``
  met ``meting_verouderd``. ``discover`` noemt ``limits.max_age_s``.

Sim-getest."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from integrations.models import IntegrationSource, ServiceState
from integrations.timeutil import iso, utcnow
from integrations.worker import HEARTBEAT_KEY, Worker
from tests.conftest import idem

pytestmark = pytest.mark.integration


def _health(c: Any, h: Any) -> dict[str, Any]:
    r = c.get("/connector/v1/health", headers=h)
    assert r.status_code == 200
    return dict(r.json())


def _checks(health: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {x["name"]: x for x in health["checks"]}


def _hartslag(c: Any, *, at: Any, mislukt: list[str] | None = None) -> None:
    with c.app.state.db.sessions() as s:
        row = s.get(ServiceState, HEARTBEAT_KEY)
        value = {"at": iso(at), "mislukte_stappen": mislukt or [], "laatste_job_klaar": iso(at), "interval_s": 10}
        if row is None:
            s.add(ServiceState(key=HEARTBEAT_KEY, value=value))
        else:
            row.value = value
        s.commit()


def test_fixed_check_names_and_worst_check_wins(
    paired_client: Any, auth: Any, make_settings: Any, fake_hub: Any
) -> None:
    c, h = paired_client, auth("viewer")
    Worker(make_settings(), transport=fake_hub.transport).run_once()  # echte hartslag van een worker-ronde
    health = _health(c, h)
    checks = _checks(health)
    assert {"database", "worker", "jobs", "hub_link"} <= set(checks)
    assert all({"name", "status", "observed_at", "detail"} <= set(x) for x in health["checks"])
    assert all(x["observed_at"].endswith("Z") for x in health["checks"])
    assert checks["worker"]["status"] == "healthy" and checks["worker"]["detail"]["laatste_hartslag"]
    assert {"wachtrij", "bezig", "laatste_job_klaar"} <= set(checks["jobs"]["detail"])
    assert (health["status"], health["reason_code"]) == ("healthy", None)
    # een stille worker: degraded, en het totaal volgt de slechtste check
    _hartslag(c, at=utcnow() - timedelta(minutes=10))
    health = _health(c, h)
    assert (_checks(health)["worker"]["status"], health["status"], health["reason_code"]) == (
        "degraded",
        "degraded",
        "worker_stil",
    )
    # een mislukte stap is ook geen 'healthy'
    _hartslag(c, at=utcnow(), mislukt=["push"])
    assert _checks(_health(c, h))["worker"]["reason_code"] == "workerstap_mislukt"


def test_unknown_never_green_and_not_configured_is_no_check(paired_client: Any, auth: Any) -> None:
    c, h = paired_client, auth("viewer")
    _hartslag(c, at=utcnow())
    checks = _checks(_health(c, h))
    assert "bronnen" not in checks and "herstelregister" not in checks  # niets ingesteld → geen meting
    # een ingestelde bron zonder verse meting telt als unknown (meting_verouderd) en maakt het totaal unknown
    with c.app.state.db.sessions() as s:
        s.add(
            IntegrationSource(
                source_id="adguard_home",
                domain="network",
                base_url="http://bron-adguard.test:3000",
                enabled=True,
                last_probe_at=utcnow() - timedelta(minutes=16),
                last_probe_status="healthy",
                updated_by="test",
            )
        )
        s.commit()
    health = _health(c, h)
    bronnen = _checks(health)["bronnen"]
    assert (bronnen["status"], bronnen["reason_code"]) == ("unknown", "meting_verouderd")
    assert health["status"] == "unknown" and health["reason_code"] == "meting_verouderd"
    # vers en gezond → healthy; vers en down → down (slechtste)
    with c.app.state.db.sessions() as s:
        row = s.get(IntegrationSource, "adguard_home")
        row.last_probe_at = utcnow()  # type: ignore[union-attr]
        s.commit()
    assert _health(c, h)["status"] == "healthy"
    with c.app.state.db.sessions() as s:
        row = s.get(IntegrationSource, "adguard_home")
        row.last_probe_status = "down"  # type: ignore[union-attr]
        s.commit()
    health = _health(c, h)
    assert (health["status"], health["reason_code"]) == ("down", "bron_down")


def test_recovery_register_counts_once_it_has_accounts(paired_client: Any, auth: Any) -> None:
    c = paired_client
    _hartslag(c, at=utcnow())
    r = c.post(
        "/integrations/v1/sso/recovery/accounts",
        json={"system": "authentik", "username": "akadmin", "login_kind": "sso"},
        headers=idem(auth("admin")),
    )
    assert r.status_code == 201
    health = _health(c, auth("viewer"))
    assert _checks(health)["herstelregister"]["status"] == "degraded" and health["status"] == "degraded"


def test_link_problems_in_hub_link(paired_client: Any, auth: Any, fake_hub: Any) -> None:
    c = paired_client
    _hartslag(c, at=utcnow())
    link = c.app.state.hublink

    def onbevestigd(st: Any) -> Any:
        st.confirmed_at = None
        return st

    c.app.state.hublink_store.update(onbevestigd)
    health = _health(c, auth("viewer"))
    assert (_checks(health)["hub_link"]["status"], health["reason_code"]) == ("degraded", "niet_bevestigd")
    assert link.state().linked


def test_discover_names_max_age(paired_client: Any, auth: Any) -> None:
    d = paired_client.get("/connector/v1/discover", headers=auth("viewer")).json()
    assert d["limits"]["max_age_s"] == {"source": 900, "health": 900, "energy.coverage": 300}


def test_worker_writes_a_heartbeat_each_round(make_settings: Any, fake_hub: Any, clean_db: str) -> None:
    w = Worker(make_settings(), transport=fake_hub.transport)
    w.run_once()
    with w.db.sessions() as s:
        beat = s.get(ServiceState, HEARTBEAT_KEY)
        assert beat is not None and beat.value["at"].endswith("Z") and beat.value["mislukte_stappen"] == []
        eerste = beat.value["at"]
    w.run_once()
    with w.db.sessions() as s:
        assert s.get(ServiceState, HEARTBEAT_KEY).value["at"] >= eerste  # type: ignore[union-attr]


def test_stale_source_names_its_time_and_never_hides_a_fresh_failure(paired_client: Any, auth: Any) -> None:
    """§6.2: een verouderde meting is ``unknown`` met ``meting_verouderd`` en de tijd van de laatste meting (de check is
    nooit "nu gemeten"); een verse storing van een andere bron blijft de oorzaak (``bron_down``), ook als er daarnaast
    een verouderde meting is."""
    c, h = paired_client, auth("viewer")
    _hartslag(c, at=utcnow())
    oud = (utcnow() - timedelta(minutes=40)).replace(microsecond=0)
    with c.app.state.db.sessions() as s:
        s.add(
            IntegrationSource(
                source_id="node_red",
                domain="automation",
                base_url="http://bron-node-red.test:1880",
                enabled=True,
                last_probe_at=oud,
                last_probe_status="healthy",
                updated_by="test",
            )
        )
        s.commit()
    bronnen = _checks(_health(c, h))["bronnen"]
    assert (bronnen["status"], bronnen["reason_code"]) == ("unknown", "meting_verouderd")
    assert bronnen["observed_at"] == iso(oud) and bronnen["detail"]["laatste_meting_verouderd"] == iso(oud)
    assert bronnen["detail"]["healthy"] == 0  # de oude stand gaat niet als actueel naar buiten
    with c.app.state.db.sessions() as s:
        s.add(
            IntegrationSource(
                source_id="adguard_home",
                domain="network",
                base_url="http://bron-adguard.test:3000",
                enabled=True,
                last_probe_at=utcnow(),
                last_probe_status="down",
                updated_by="test",
            )
        )
        s.commit()
    health = _health(c, h)
    bronnen = _checks(health)["bronnen"]
    assert (bronnen["status"], bronnen["reason_code"], bronnen["detail"]["verouderd"]) == ("down", "bron_down", 1)
    assert (health["status"], health["reason_code"]) == ("down", "bron_down")
    assert bronnen["observed_at"] == iso(oud)  # zo vers als de oudste meting die meetelt


# --- S-P5-37 / ADR-0021: netwerk.device en network.dns_summary --------------------------------------------------


def _items(c: Any, h: Any, soort: str) -> list[dict[str, Any]]:
    r = c.get("/connector/v1/items", params={"type": soort}, headers=h)
    assert r.status_code == 200, r.text
    return list(r.json()["items"])


def _netwerk_bronnen(c: Any, *, status: str, at: Any) -> None:
    from datetime import UTC, datetime

    from integrations.domains.network.models import NetworkDevice, NetworkDnsQueryAggregate

    with c.app.state.db.sessions() as s:
        for sid in ("netalertx", "adguard_home"):
            s.add(
                IntegrationSource(
                    source_id=sid,
                    domain="network",
                    base_url=f"http://bron-{sid}.test:3000",
                    enabled=True,
                    last_probe_at=at,
                    last_probe_status=status,
                    updated_by="test",
                )
            )
        seen = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)
        s.add(
            NetworkDevice(
                source_id="netalertx",
                mac_normalized="aa:bb:cc:dd:ee:ff",
                mac_is_randomized=True,
                display_name="Mijn telefoon",
                vendor="Acme",
                classification="persoonlijk",
                first_seen=seen,
                last_seen=seen,
            )
        )
        s.add(
            NetworkDnsQueryAggregate(
                source_id="adguard_home",
                bucket_start=seen,
                bucket_seconds=86400,
                client_key=None,
                queries_total=200,
                queries_blocked=50,
                top_blocked_categories={"domeinen": [["ads.example", 3]]},
                coverage="alleen_dns_via_adguard",
            )
        )
        s.commit()


def test_network_item_types_are_built_and_discoverable(paired_client: Any, auth: Any) -> None:
    d = paired_client.get("/connector/v1/discover", headers=auth("viewer")).json()
    assert {"network.device", "network.dns_summary"} <= set(d["item_types"])
    assert "network.device" not in d["unbuilt_item_types"] and "network.dns_summary" not in d["unbuilt_item_types"]
    # geen verzonnen typen voor VPN, tunnels of bevindingen (ADR-0021)
    assert not {t for t in d["item_types"] if t.startswith("network.")} - {"network.device", "network.dns_summary"}
    r = paired_client.get("/connector/v1/items", params={"type": "network.vpn_peer"}, headers=auth("viewer"))
    assert r.status_code == 400


@pytest.mark.parametrize("rol", ["admin", "operator", "viewer", "service"])
def test_network_items_only_whitelisted_fields_and_masked_mac(
    paired_client: Any, auth: Any, fake_hub: Any, rol: str
) -> None:
    from integrations.connector import ITEM_TYPES
    from integrations.domains.network.connector_items import DEVICE_FIELDS, DNS_SUMMARY_FIELDS

    c = paired_client
    _netwerk_bronnen(c, status="healthy", at=utcnow())
    h = fake_hub.service_auth() if rol == "service" else auth(rol)
    assert ITEM_TYPES["network.device"]["roles"] >= {"service", "viewer"}
    dev = _items(c, h, "network.device")
    assert len(dev) == 1 and set(dev[0]) == set(DEVICE_FIELDS)
    assert dev[0]["mac_masked"] == "**:**:**:**:**:ff" and dev[0]["mac_is_randomized"] is True
    dns = _items(c, h, "network.dns_summary")
    assert len(dns) == 1 and set(dns[0]) == set(DNS_SUMMARY_FIELDS)
    assert (dns[0]["total_queries"], dns[0]["blocked_queries"], dns[0]["blocked_pct"]) == (200, 50, 25.0)
    tekst = str((dev, dns))
    for verboden in ("aa:bb:cc:dd:ee:ff", "Mijn telefoon", "Acme", "ads.example"):
        assert verboden not in tekst
    assert dev[0]["status"] == dns[0]["status"] == "healthy"


@pytest.mark.parametrize(("status", "oud"), [("down", False), ("degraded", False), ("healthy", True)])
def test_network_items_never_healthier_than_source(paired_client: Any, fake_hub: Any, status: str, oud: bool) -> None:
    c, h = paired_client, fake_hub.service_auth()
    _netwerk_bronnen(c, status=status, at=utcnow() - timedelta(minutes=20 if oud else 1))
    for soort in ("network.device", "network.dns_summary"):
        (item,) = _items(c, h, soort)
        assert item["status"] != "healthy"
        assert item["status"] == ("unknown" if oud else status)
    (dev,) = _items(c, h, "network.device")
    assert dev["observed_at"] == "2026-12-01T08:00:00Z"  # blijft het oude meetmoment, nooit "nu"


def test_network_dns_summary_failure_never_shows_time_of_failed_attempt(paired_client: Any, fake_hub: Any) -> None:
    import uuid

    from integrations.domains.network import dns
    from integrations.domains.network.adguard import AdGuardError

    c, h = paired_client, fake_hub.service_auth()
    t = utcnow()
    _netwerk_bronnen(c, status="healthy", at=t - timedelta(minutes=5))
    (gezond,) = _items(c, h, "network.dns_summary")
    assert gezond["status"] == "healthy" and gezond["observed_at"] == iso(t - timedelta(minutes=5))
    with c.app.state.db.sessions() as s:
        dns._fail(s, AdGuardError("onbereikbaar"), t, str(uuid.uuid4()))
        s.commit()
    (item,) = _items(c, h, "network.dns_summary")
    assert item["status"] != "healthy"
    assert item["observed_at"] != iso(t)
    assert item["observed_at"] is None and item["total_queries"] is None


def test_network_dns_summary_without_measurement_is_honest(paired_client: Any, auth: Any) -> None:
    (item,) = _items(paired_client, auth("viewer"), "network.dns_summary")
    assert item["total_queries"] is None and item["blocked_pct"] is None
    assert (item["coverage"], item["status"]) == ("onbekend", "unknown")
    assert _items(paired_client, auth("viewer"), "network.device") == []


def test_stale_network_source_keeps_service_from_healthy(paired_client: Any, auth: Any) -> None:
    c = paired_client
    _hartslag(c, at=utcnow())
    _netwerk_bronnen(c, status="healthy", at=utcnow() - timedelta(minutes=20))
    health = _health(c, auth("viewer"))
    assert health["status"] != "healthy"
    assert _checks(health)["bronnen"]["reason_code"] == "meting_verouderd"
