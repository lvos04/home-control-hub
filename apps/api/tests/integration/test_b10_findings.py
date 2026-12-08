"""B10-006 (S-P5-35): beveiligingsbevindingen met bewijs en maatregelen alleen als voorstel, tegen de simulators.

Sim-getest (Hub-simulator, AdGuard-simulator; ADR-0020). NIET GEVALIDEERD: echte apparaten en echte uitvoering via de
executor op de NAS.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from integrations.domains.network import findings
from integrations.domains.network.models import (
    NetworkAddressObservation,
    NetworkDevice,
    NetworkDiscoveryEvent,
    NetworkDnsQueryAggregate,
    NetworkSecurityFinding,
    NetworkTunnelHealth,
    NetworkVpnPeer,
)
from integrations.models import IntegrationSource
from integrations.worker import Worker
from tests.conftest import BROWSER_HEADERS, idem, pair
from tests.fakes.netwerk_sims import ADGUARD_PASSWORD, ADGUARD_USER, AdGuardFake
from tests.netwerk import CGNAT_CLIENT, LAN

BASE = "/integrations/v1/network"
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
REQUESTER = str(LAN[50])  # het apparaat waarmee de aanvrager binnenkomt
NAS = str(LAN[2])
PROPOSAL_EVENTS = ("network.dns_rule.requested", "network.security_measure.requested")
MEASURE = {
    "maatregel": "apparaat_blokkeren",
    "reason": "Onbekend apparaat op het netwerk.",
    "rollback_plan": "Blokkade opheffen in de router via de vorige lijst.",
    "rollback_ttl_s": 900,
}


class Env:
    def __init__(self, client: Any, fake: AdGuardFake, worker: Worker, auth: Any, url: str, hub: Any) -> None:
        self.client, self.fake, self.worker, self.auth, self.url, self.hub = client, fake, worker, auth, url, hub
        self.engine = create_engine(url)

    def q(self, sql: str, **params: Any) -> Any:
        with self.engine.begin() as c:
            res = c.execute(text(sql), params)
            return res.scalar() if res.returns_rows else None

    def add(self, *rows: Any) -> None:
        with Session(self.engine) as s:
            for row in rows:  # op volgorde: de adreshistorie verwijst naar het apparaat
                s.add(row)
                s.flush()
            s.commit()

    def evaluate(self, now: datetime = NOW) -> int:
        with Session(self.engine) as s:
            found = findings.evaluate(s, self.client.app.state.settings, now, str(uuid.uuid4()))
            s.commit()
            return len(found)

    def items(self, role: str = "viewer", **params: Any) -> list[dict[str, Any]]:
        r = self.client.get(f"{BASE}/findings", params=params, headers=self.auth(role))
        assert r.status_code == 200, r.text
        return r.json()["items"]  # type: ignore[no-any-return]

    def review(self, fid: str, status: str, role: str = "operator") -> Any:
        return self.client.post(f"{BASE}/findings/{fid}/review", json={"status": status}, headers=idem(self.auth(role)))

    def propose(self, fid: str, role: str = "operator", **body: Any) -> Any:
        return self.client.post(
            f"{BASE}/findings/{fid}/proposals", json={**MEASURE, **body}, headers=idem(self.auth(role))
        )

    def events(self, kind: str) -> int:
        return int(self.q("SELECT count(*) FROM outbox_event WHERE event_type=:t", t=kind))

    def hub_proposals(self) -> list[dict[str, Any]]:
        self.worker.push_step()
        return [e for e in self.hub.inbox if e["event_type"] in PROPOSAL_EVENTS]


@pytest.fixture
def env_factory(
    make_settings: Callable[..., Any], fake_hub: Any, auth: Any, clean_db: str
) -> Iterator[Callable[..., Env]]:
    from fastapi.testclient import TestClient

    from integrations.app import create_app

    envs: list[tuple[Any, Env]] = []

    def make(paired: bool = True, **settings: Any) -> Env:
        fake = AdGuardFake()

        def mux(request: httpx.Request) -> httpx.Response:
            return fake.handle(request) if request.url.host == fake.host else fake_hub.handler(request)  # type: ignore[no-any-return]

        transport = httpx.MockTransport(mux)
        client = TestClient(
            create_app(make_settings(**settings), transport=transport),
            headers=BROWSER_HEADERS,
            client=(REQUESTER, 50000),
        )
        client.__enter__()
        e = Env(client, fake, Worker(client.app.state.settings, transport=transport), auth, clean_db, fake_hub)
        envs.append((client, e))
        if not paired:
            return e
        assert pair(client, fake_hub).ok
        r = client.put(
            "/integrations/v1/sources/adguard_home",
            json={
                "base_url": f"http://{fake.host}",
                "enabled": True,
                "credential": f"{ADGUARD_USER}:{ADGUARD_PASSWORD}",
            },
            headers=idem(auth("admin"), **{"If-Match": "*"}),
        )
        assert r.status_code in (200, 201), r.text
        return e

    yield make
    for client, e in envs:
        client.__exit__(None, None, None)
        e.engine.dispose()


@pytest.fixture
def env(env_factory: Callable[..., Env]) -> Env:
    return env_factory(network_protected_hosts=(NAS,))


def device(mac_end: int, first_seen: datetime, name: str = "Apparaat", ip: str | None = None) -> list[Any]:
    dev = NetworkDevice(
        id=uuid.uuid4(),
        source_id="netalertx",
        mac_normalized=f"02:00:00:00:00:{mac_end:02x}",
        display_name=name,
        classification="onbekend",
        first_seen=first_seen,
        last_seen=first_seen,
    )
    rows: list[Any] = [dev]
    if ip:
        rows.append(
            NetworkAddressObservation(
                device_id=dev.id, ip_address=ip, first_seen=first_seen, last_seen=first_seen, source_id="netalertx"
            )
        )
    return rows


def new_device_finding(e: Env, ip: str | None = None, mac_end: int = 2) -> str:
    """Bekende lijst (een apparaat van tien dagen oud) plus één nieuw apparaat -> één bevinding."""
    e.add(*device(1, NOW - timedelta(days=10), "Router"), *device(mac_end, NOW - timedelta(hours=2), "Onbekend", ip))
    assert e.evaluate() == 1
    return e.items(categorie="nieuw_apparaat")[0]["id"]  # type: ignore[no-any-return]


# --- positief: regels, bewijs, uitleg, event ----------------------------------------------------------------------


def test_new_device_gives_finding_with_evidence_explanation_and_event_via_the_worker(env: Env) -> None:
    now = datetime.now(UTC)
    env.add(*device(1, now - timedelta(days=10), "Router"), *device(2, now - timedelta(hours=1), "Telefoon gast"))
    env.worker.network_step(10_000.0)  # de netwerkstap draait de regels na de waarnemingen
    items = env.items()
    assert len(items) == 1
    f = items[0]
    assert f["categorie"] == "nieuw_apparaat" and f["regel"] == "nieuw_apparaat" and f["status"] == "open"
    assert f["ernst"] == "middel" and 0 < f["zekerheid"] <= 1
    assert "Nieuw apparaat buiten de bekende lijst: Telefoon gast" in f["uitleg_nl"]
    assert f["bewijs"][0]["soort"] == "regeltoets" and f["bewijs"][1]["soort"] == "network_device"
    assert env.events("network.security.degraded") == 1
    env.worker.state.next_network_sync = 0
    env.worker.network_step(20_000.0)  # herhaalde run: geen duplicaat
    assert len(env.items()) == 1 and env.events("network.security.degraded") == 1
    env.worker.push_step()
    sent = [e for e in env.hub.inbox if e["event_type"] == "network.security.degraded"]
    assert len(sent) == 1 and sent[0]["payload"]["ernst"] == "middel"


def test_learning_period_and_known_devices_give_no_findings(env: Env) -> None:
    env.add(*device(1, NOW - timedelta(hours=3)), *device(2, NOW - timedelta(hours=2)))  # netwerk jonger dan 24 u
    assert env.evaluate() == 0
    env.q("UPDATE network_device SET classification='bekend'")  # door de gebruiker herkend
    env.add(*device(3, NOW - timedelta(days=20)))  # nu is het netwerk ouder dan de leerperiode
    assert env.evaluate() == 0


def test_device_at_an_unusual_hour(env: Env) -> None:
    [dev] = device(5, NOW - timedelta(days=30), "Slimme lamp")
    env.add(
        dev,
        NetworkDiscoveryEvent(
            source_id="netalertx",
            source_event_id="e-nacht",
            device_id=dev.id,
            kind="weer_online",
            observed_at=datetime(2026, 12, 7, 2, 0, tzinfo=UTC),  # 03:00 in Amsterdam (CET)
        ),
        NetworkDiscoveryEvent(
            source_id="netalertx",
            source_event_id="e-dag",
            device_id=dev.id,
            kind="weer_online",
            observed_at=datetime(2026, 12, 7, 10, 0, tzinfo=UTC),
        ),
    )
    assert env.evaluate() == 1 and env.evaluate() == 0
    [f] = env.items()
    assert f["regel"] == "ongewoon_uur" and f["ernst"] == "laag" and f["categorie"] == "onbekend_apparaat"
    assert "03:00 (Europe/Amsterdam)" in f["uitleg_nl"] and "00:00-06:00" in f["uitleg_nl"]
    assert f["bewijs"][1]["soort"] == "network_discovery_event"


def _agg(day: int, blocked: int) -> NetworkDnsQueryAggregate:
    return NetworkDnsQueryAggregate(
        source_id="adguard_home",
        bucket_start=datetime(2026, 12, day, tzinfo=UTC),
        bucket_seconds=86400,
        client_key=None,
        queries_total=10_000,
        queries_blocked=blocked,
        top_blocked_categories={},
        coverage="alleen_dns_via_adguard",
    )


def test_dns_jump_and_onterecht_raises_the_threshold(env: Env) -> None:
    env.add(_agg(5, 100), _agg(6, 400))
    assert env.evaluate(datetime(2026, 12, 6, 12, tzinfo=UTC)) == 1
    [f] = env.items()
    assert f["categorie"] == "dns_afwijking" and "van 100 naar 400 (+300" in f["uitleg_nl"]
    assert [b["soort"] for b in f["bewijs"][1:]] == ["network_dns_query_aggregate"] * 2
    assert env.review(f["id"], "onterecht").status_code == 200
    r = env.client.put(f"{BASE}/findings/thresholds", json={"dns_sprong_procent": 10}, headers=idem(env.auth("admin")))
    assert r.status_code == 200 and r.json()["drempels"]["dns_sprong_procent"] == 10
    env.add(_agg(7, 650))  # +250: boven de standaarddrempel (50), maar niet groter dan de onterecht gemelde +300
    assert env.evaluate(datetime(2026, 12, 7, 12, tzinfo=UTC)) == 0
    env.q("UPDATE network_dns_query_aggregate SET queries_blocked=800 WHERE bucket_start=:d", d=datetime(2026, 12, 7))
    assert env.evaluate(datetime(2026, 12, 7, 12, tzinfo=UTC)) == 1  # +400 > +300: opnieuw gemeld


def test_onterecht_suppresses_the_same_device_and_opgelost_allows_a_new_report(env: Env) -> None:
    fid = new_device_finding(env)
    assert env.review(fid, "onterecht").json()["status"] == "onterecht"
    assert env.evaluate() == 0
    assert env.events("network.security.resolved") == 1
    assert env.review(fid, "opgelost").status_code == 200
    assert env.evaluate() == 1  # na "opgelost" mag de regel weer melden


def test_expiring_key_revoked_vpn_and_expired_tunnel_certificate(env: Env) -> None:
    with Session(env.engine) as s:
        s.add(IntegrationSource(source_id="tailscale", domain="network", enabled=True, updated_by="test"))
        s.flush()
        row = s.get(IntegrationSource, "tailscale")
        assert row is not None
        row.last_probe_detail, row.last_probe_at = {"access_revoked": True}, NOW
        s.add_all(
            [
                NetworkVpnPeer(
                    source_id="tailscale",
                    peer_key="p-1",
                    display_name="Laptop",
                    observed_at=NOW,
                    key_expires_at=NOW + timedelta(days=3),
                ),
                NetworkVpnPeer(
                    source_id="tailscale",
                    peer_key="p-2",
                    display_name="Oud",
                    observed_at=NOW,
                    key_expires_at=NOW + timedelta(days=90),
                ),
                NetworkTunnelHealth(
                    source_id="cloudflared",
                    tunnel_key="connector",
                    status="degraded",
                    cert_expires_at=NOW - timedelta(days=1),
                    observed_at=NOW,
                ),
            ]
        )
        s.commit()
    assert env.evaluate() == 3 and env.evaluate() == 0
    texts = {f["uitleg_nl"]: f["ernst"] for f in env.items()}
    assert any(t.startswith("De VPN-sleutel van Laptop verloopt") and e == "middel" for t, e in texts.items())
    assert any("ingetrokken" in t and e == "hoog" for t, e in texts.items())
    assert any(t.startswith("Het certificaat van de tunnel") and e == "hoog" for t, e in texts.items())


def test_list_filters_and_pagination(env: Env) -> None:
    for i in range(3):
        env.add(*device(10 + i, NOW - timedelta(days=10)))
    env.add(*device(20, NOW - timedelta(hours=1)), *device(21, NOW - timedelta(hours=2)))
    assert env.evaluate() == 2
    r = env.client.get(f"{BASE}/findings", params={"limit": 1}, headers=env.auth("viewer")).json()
    assert len(r["items"]) == 1 and r["next_cursor"]
    r2 = env.client.get(
        f"{BASE}/findings", params={"limit": 1, "cursor": r["next_cursor"]}, headers=env.auth("viewer")
    ).json()
    assert r2["items"][0]["id"] != r["items"][0]["id"]
    assert len(env.items(ernst="middel", status="open")) == 2 and env.items(ernst="hoog") == []
    assert env.items(categorie="dns_afwijking") == []
    bad = env.client.get(f"{BASE}/findings", params={"cursor": "zzz"}, headers=env.auth("viewer"))
    assert bad.status_code == 400


# --- negatief: database, rollen, drempels -------------------------------------------------------------------------


def test_malware_without_evidence_is_refused_by_the_database(env: Env) -> None:
    def finding(evidence: list[Any]) -> NetworkSecurityFinding:
        return NetworkSecurityFinding(
            category="malware", severity="hoog", confidence=0.5, evidence=evidence, status="open", detected_by="test"
        )

    with pytest.raises(IntegrityError, match="malware_requires_evidence"):
        env.add(finding([]))
    env.add(finding([{"soort": "network_device", "id": "x"}]))  # mét bewijs mag het wel
    assert env.q("SELECT count(*) FROM network_security_finding WHERE category='malware'") == 1


@pytest.mark.parametrize("rol", ["viewer", "kind"])
def test_viewer_and_kind_can_not_mark_or_propose(env: Env, rol: str) -> None:
    fid = new_device_finding(env)
    assert env.review(fid, "onterecht", rol).status_code == 403
    assert env.propose(fid, rol).status_code == 403
    assert env.q("SELECT status FROM network_security_finding") == "open"
    assert env.q("SELECT count(*) FROM network_policy_change") == 0


def test_reading_needs_a_reader_role(env: Env) -> None:
    assert env.client.get(f"{BASE}/findings", headers=env.auth("kind")).status_code == 403
    assert env.client.get(f"{BASE}/findings").status_code in (401, 403)
    assert env.client.get(f"{BASE}/findings/thresholds", headers=env.auth("viewer")).status_code == 200


@pytest.mark.parametrize("rol", ["operator", "viewer", "kind"])
def test_thresholds_only_for_admin(env: Env, rol: str) -> None:
    r = env.client.put(f"{BASE}/findings/thresholds", json={"leerperiode_uren": 0}, headers=idem(env.auth(rol)))
    assert r.status_code == 403
    assert env.q("SELECT count(*) FROM service_state WHERE key=:k", k=findings.STATE_KEY) == 0
    r = env.client.put(f"{BASE}/findings/thresholds", json={"leerperiode_uren": 9999}, headers=idem(env.auth("admin")))
    assert r.status_code == 422


def test_review_of_unknown_finding_is_404(env: Env) -> None:
    assert env.review(str(uuid.uuid4()), "bevestigd").status_code == 404


# --- maatregelen: alleen voorstel, zelfbescherming ----------------------------------------------------------------


def _refused(env: Env, r: Any) -> None:
    assert r.status_code == 422 and r.json()["code"] == "zelfbescherming", r.text
    assert env.q("SELECT count(*) FROM network_policy_change") == 0
    assert env.q("SELECT count(*) FROM network_block_rule") == 0
    assert env.hub_proposals() == []  # 0 voorstellen bij de Hub
    assert env.fake.writes == [] and env.fake.requests == []  # 0 (schrijf)verzoeken aan AdGuard Home


@pytest.mark.parametrize(
    "case",
    [
        "aanvrager_ip",
        "aanvrager_host",
        "nas",
        "nas_ipv4_in_ipv6",
        "hub",
        "hub_punt_achteraan",
        "resolver_dns",
        "resolver_apparaat",
        "vpn",
        "breed_net",
    ],
)
def test_measure_that_cuts_off_own_access_is_refused_before_the_hub(env: Env, case: str) -> None:
    device_ip = REQUESTER if case == "aanvrager_ip" else NAS if case == "nas" else str(LAN[77])
    fid = new_device_finding(env, ip=device_ip)
    body: dict[str, Any] = {
        "aanvrager_ip": {},
        "aanvrager_host": {"doel": "Testserver."},  # Host-header van het verzoek, hoofdletters en punt achteraan
        "nas": {},
        "nas_ipv4_in_ipv6": {"doel": f"[::ffff:{NAS}]"},
        "hub": {"doel": "hub.test", "maatregel": "firewall"},
        "hub_punt_achteraan": {"doel": "HUB.test.", "maatregel": "firewall"},
        "resolver_dns": {"doel": "adguard.sim", "maatregel": "dns_regel"},
        "resolver_apparaat": {"doel": "adguard.sim"},
        "vpn": {"doel": str(CGNAT_CLIENT)},
        "breed_net": {"doel": str(LAN), "maatregel": "firewall"},
    }[case]
    _refused(env, env.propose(fid, **body))
    assert env.q("SELECT count(*) FROM audit_event WHERE action='network.measure.refused'") == 1


def test_device_block_is_text_advice_and_stays_voorstel_without_any_write(env: Env) -> None:
    fid = new_device_finding(env, ip=str(LAN[77]))
    for maatregel in ("apparaat_blokkeren", "firewall"):
        r = env.propose(fid, maatregel=maatregel)
        assert r.status_code == 202, r.text
        body = r.json()
        assert body["executable"] is False and body["applied"] is False and body["risk_class"] == "R2"
        assert "Tekstadvies zonder uitvoerbare actie" in body["message_nl"]
    sent = env.hub_proposals()
    assert len(sent) == 2 and all(e["payload"]["action_id"] is None for e in sent)
    assert all(e["payload"]["executable"] is False and e["payload"]["risk_claim"] == "R2" for e in sent)
    assert {e["payload"]["evidence_ids"][0] for e in sent} == {fid}
    # de Hub-simulator meldt geen goedkeuring: alles blijft een voorstel en er is niets geschreven
    assert env.q("SELECT count(*) FROM network_policy_change WHERE status <> 'voorstel'") == 0
    assert env.q("SELECT count(*) FROM network_policy_change WHERE finding_id=:f", f=uuid.UUID(fid)) == 2
    assert env.fake.writes == []


def test_dns_measure_goes_to_the_hub_as_r2_proposal_with_evidence(env: Env) -> None:
    fid = new_device_finding(env)
    r = env.propose(fid, maatregel="dns_regel", doel="adverteerder2.sim")
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "voorstel" and r.json()["finding_id"] == fid
    [sent] = env.hub_proposals()
    assert sent["event_type"] == "network.dns_rule.requested" and sent["payload"]["risk_claim"] == "R2"
    assert sent["payload"]["evidence_ids"][0] == fid
    assert env.q("SELECT status FROM network_block_rule") == "voorstel"
    assert env.fake.writes == [] and {m for m, _p in env.fake.requests} <= {"GET"}


def test_dns_measure_without_domain_is_422(env: Env) -> None:
    fid = new_device_finding(env)
    assert env.propose(fid, maatregel="dns_regel").status_code == 422


def test_gate_not_passed_keeps_the_proposal_route_501(env_factory: Callable[..., Env]) -> None:
    e = env_factory(network_proposals_enabled=False)
    fid = new_device_finding(e)
    r = e.propose(fid)
    assert r.status_code == 501 and r.json()["code"] == "capability_unavailable"
    assert e.q("SELECT count(*) FROM network_policy_change") == 0


def test_without_hub_link_nothing_is_proposed(env_factory: Callable[..., Env]) -> None:
    """Zonder koppeling (geen Hub-URL) weigert de dienst elke gebruiker; de route komt dan niet eens aan de 501 toe."""
    e = env_factory(paired=False)
    e.add(*device(1, NOW - timedelta(days=10)), *device(2, NOW - timedelta(hours=2)))
    assert e.evaluate() == 1
    fid = e.q("SELECT id FROM network_security_finding")
    assert e.propose(str(fid)).status_code == 401
    assert e.q("SELECT count(*) FROM network_policy_change") == 0 and e.fake.requests == []
