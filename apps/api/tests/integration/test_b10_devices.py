"""B10-001/B10-002 (S-P5-31): NetAlertX-ingest tegen de simulator — apparaten, adreshistorie en signalen.

Sim-getest (``tests/fakes/netwerk_sims.py``, ADR-0017). NIET GEVALIDEERD: echte NetAlertX op de NAS, echte apparaten,
hostnetwerk-rechten.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import create_engine, text

from integrations.timeutil import utcnow
from integrations.worker import Worker
from tests.conftest import idem, pair
from tests.fakes.netwerk_sims import NETALERTX_TOKEN, NetAlertXFake

BASE = "/integrations/v1/network"
MAC_NEW = "02:00:00:00:00:03"
MAC_PLAYER = "02:00:00:00:00:02"
SUBNET = ("192.0.2.0/24",)


class Env:
    def __init__(self, client: Any, fake: NetAlertXFake, worker: Worker, auth: Any, url: str) -> None:
        self.client, self.fake, self.worker, self.auth, self.url = client, fake, worker, auth, url
        self.tick = 1000.0

    def run(self) -> None:
        self.tick += 1000.0
        self.worker.network_step(self.tick)

    def q(self, sql: str, **params: Any) -> Any:
        eng = create_engine(self.url)
        try:
            with eng.connect() as c:
                return c.execute(text(sql), params).scalar()
        finally:
            eng.dispose()

    def source(self) -> dict[str, Any]:
        return self.client.get(f"{BASE}/devices", headers=self.auth("viewer")).json()["source"]  # type: ignore[no-any-return]


@pytest.fixture
def env_factory(app_factory: Callable[..., Any], fake_hub: Any, auth: Any, clean_db: str) -> Callable[..., Env]:
    def make(configure: bool = True, **settings: Any) -> Env:
        client = app_factory(**{"network_allowed_subnets": SUBNET, **settings})
        assert pair(client, fake_hub).ok
        fake = NetAlertXFake()
        worker = Worker(client.app.state.settings, transport=httpx.MockTransport(fake.handle))
        if configure:
            r = client.put(
                "/integrations/v1/sources/netalertx",
                json={"base_url": f"http://{fake.host}", "enabled": True, "credential": NETALERTX_TOKEN},
                headers=idem(auth("admin"), **{"If-Match": "*"}),
            )
            assert r.status_code in (200, 201), r.text
        return Env(client, fake, worker, auth, clean_db)

    return make


@pytest.fixture
def env(env_factory: Callable[..., Env]) -> Env:
    return env_factory()


def devices(e: Env, role: str = "admin", **params: Any) -> Any:
    return e.client.get(f"{BASE}/devices", params=params, headers=e.auth(role))


# --- positief ----------------------------------------------------------------------------------------------------


def test_list_has_observed_at_source_and_status(env: Env) -> None:
    env.run()
    body = devices(env).json()
    assert len(body["items"]) == 3
    assert body["source"]["source_id"] == "netalertx" and body["source"]["status"] == "healthy"
    item = next(i for i in body["items"] if i["mac"] == MAC_PLAYER)
    assert item["observed_at"].endswith("Z") and item["first_seen"].endswith("Z") and item["ip_address"] == "192.0.2.20"
    assert item["status"] == "online" and item["classification"] == "onbekend" and item["source_id"] == "netalertx"
    assert set(item) == {  # witte lijst (V-046): niets buiten dit antwoord
        "id", "mac", "mac_masked", "mac_randomized", "display_name", "vendor", "classification", "status",
        "ip_address", "first_seen", "last_seen", "observed_at", "source_id",
    }  # fmt: skip


def test_new_device_gets_an_event_and_never_a_malware_finding(env: Env) -> None:
    """EX33 (simulatordeel) en B10-001: een onbekend apparaat is ``onbekend``, nooit malware."""
    env.run()
    assert env.q("SELECT count(*) FROM network_discovery_event WHERE kind='nieuw_apparaat'") == 3
    assert env.q("SELECT count(*) FROM network_device WHERE classification='onbekend'") == 3
    assert env.q("SELECT count(*) FROM network_security_finding WHERE category='malware'") == 0
    assert env.q("SELECT count(*) FROM network_security_finding") == 0
    assert env.q("SELECT count(*) FROM outbox_event WHERE event_type='network.device.discovered'") == 3
    payload = env.q("SELECT payload::text FROM outbox_event WHERE event_type='network.device.discovered' LIMIT 1")
    assert "02:00" not in payload and "192.0.2" not in payload  # geen MAC of IP in het event
    env.run()  # tweede ronde zonder wijziging: geen nieuwe signalen
    assert env.q("SELECT count(*) FROM outbox_event WHERE event_type='network.device.discovered'") == 3


def test_dhcp_ip_change_keeps_one_device_with_two_observations(env: Env) -> None:
    """B10-002: twee runs met een ander IP bij gelijk MAC -> één ``network_device``, twee adreswaarnemingen."""
    env.run()
    env.fake.devices[1]["devIP"] = "192.0.2.99"
    env.run()
    assert env.q("SELECT count(*) FROM network_device WHERE mac_normalized=:m", m=MAC_PLAYER) == 1
    assert env.q("SELECT count(*) FROM network_device") == 3
    assert (
        env.q(
            "SELECT count(*) FROM network_address_observation o JOIN network_device d ON d.id=o.device_id "
            "WHERE d.mac_normalized=:m",
            m=MAC_PLAYER,
        )
        == 2
    )
    assert env.q("SELECT count(*) FROM network_discovery_event WHERE kind='ip_gewijzigd'") == 1
    item = next(i for i in devices(env).json()["items"] if i["mac"] == MAC_PLAYER)
    assert item["ip_address"] == "192.0.2.99"
    hist = env.client.get(f"{BASE}/devices/{item['id']}/history", headers=env.auth("admin")).json()
    assert [o["ip_address"] for o in hist["items"]] == ["192.0.2.99", "192.0.2.20"]
    assert hist["events"][0]["kind"] == "ip_gewijzigd" and hist["device"]["mac"] == MAC_PLAYER
    env.fake.devices[1]["devIP"] = "192.0.2.20"  # terug naar het oude adres: geen derde waarneming
    env.run()
    assert env.q("SELECT count(*) FROM network_address_observation") == 4


def test_offline_after_grace_and_back_online(env_factory: Callable[..., Env]) -> None:
    e = env_factory(network_offline_grace_s=0)
    e.run()
    e.fake.devices[1]["devStatus"] = "offline"
    e.run()
    e.run()  # tweede ronde: geen tweede offline-signaal
    assert e.q("SELECT count(*) FROM network_discovery_event WHERE kind='offline'") == 1
    assert next(i for i in devices(e).json()["items"] if i["mac"] == MAC_PLAYER)["status"] == "offline"
    assert [i["mac"] for i in devices(e, status="offline").json()["items"]] == [MAC_PLAYER]
    assert len(devices(e, status="online").json()["items"]) == 2
    e.fake.devices[1]["devStatus"] = "online"
    e.run()
    assert e.q("SELECT count(*) FROM network_discovery_event WHERE kind='weer_online'") == 1
    assert devices(e, status="offline").json()["items"] == []


def test_offline_threshold_is_tunable(env_factory: Callable[..., Env]) -> None:
    e = env_factory(network_offline_grace_s=3600)
    e.run()
    e.fake.devices[1]["devStatus"] = "offline"
    e.run()
    assert e.q("SELECT count(*) FROM network_discovery_event WHERE kind='offline'") == 0


def test_filters_pagination_and_nieuw_sinds(env: Env) -> None:
    env.run()
    first = devices(env, limit=2).json()
    assert len(first["items"]) == 2 and first["next_cursor"]
    second = devices(env, limit=2, cursor=first["next_cursor"]).json()
    assert len(second["items"]) == 1 and second["next_cursor"] is None
    ids = {i["id"] for i in first["items"] + second["items"]}
    assert len(ids) == 3
    future = (utcnow() + timedelta(days=1)).isoformat().replace("+00:00", "Z")
    assert devices(env, nieuw_sinds=future).json()["items"] == []
    past = (utcnow() - timedelta(days=1)).isoformat().replace("+00:00", "Z")
    assert len(devices(env, nieuw_sinds=past).json()["items"]) == 3
    assert devices(env, cursor="rommel").status_code == 400
    assert devices(env, nieuw_sinds="2026-01-01T00:00:00").status_code == 422


def test_history_unknown_device_is_404(env: Env) -> None:
    r = env.client.get(f"{BASE}/devices/00000000-0000-0000-0000-000000000000/history", headers=env.auth("admin"))
    assert r.status_code == 404 and r.json()["code"] == "not_found"


# --- rollen en MAC -----------------------------------------------------------------------------------------------


def test_mac_is_masked_for_viewer_and_full_for_admin_and_operator(env: Env) -> None:
    env.run()
    for role in ("admin", "operator"):
        items = devices(env, role).json()["items"]
        assert MAC_PLAYER in {i["mac"] for i in items} and not any(i["mac_masked"] for i in items)
    viewer = devices(env, "viewer")
    assert "02:00:00" not in viewer.text and all(i["mac_masked"] for i in viewer.json()["items"])
    assert {i["mac"] for i in viewer.json()["items"]} == {"**:**:**:**:**:01", "**:**:**:**:**:02", "**:**:**:**:**:03"}
    dev_id = viewer.json()["items"][0]["id"]
    hist = env.client.get(f"{BASE}/devices/{dev_id}/history", headers=env.auth("viewer"))
    assert "02:00:00" not in hist.text


def test_role_without_right_gets_403_without_mac(env: Env) -> None:
    env.run()
    dev_id = devices(env).json()["items"][0]["id"]
    for path in (f"{BASE}/devices", f"{BASE}/devices/{dev_id}/history"):
        for headers in (env.auth("kind"), env.auth()):
            r = env.client.get(path, headers=headers)
            assert r.status_code == 403 and "02:00:00" not in r.text and "192.0.2" not in r.text
    assert env.client.get(f"{BASE}/devices").status_code == 401


# --- storing en afwijkende vorm ----------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["storing", "time_out", "andere_versie"])
def test_failure_keeps_last_state_adds_nothing_and_is_never_healthy(env: Env, mode: str) -> None:
    env.run()
    before = {
        t: env.q(f"SELECT count(*) FROM {t}")  # noqa: S608 - vaste tabelnamen
        for t in ("network_device", "network_address_observation", "network_discovery_event", "outbox_event")
    }
    seen = env.q("SELECT max(last_seen)::text FROM network_device")
    env.fake.mode = mode
    env.fake.devices.append(
        {"devName": "Nieuw", "devMAC": "02:00:00:00:00:09", "devIP": "192.0.2.9", "devType": "", "devStatus": "online"}
    )
    env.fake.devices[1]["devIP"] = "192.0.2.98"
    env.run()
    after = {t: env.q(f"SELECT count(*) FROM {t}") for t in before}  # noqa: S608
    assert after == before and env.q("SELECT max(last_seen)::text FROM network_device") == seen
    assert env.source()["status"] == "degraded" and env.source()["status"] != "healthy"
    assert len(devices(env).json()["items"]) == 3  # de laatste stand blijft zichtbaar, met zijn oude observed_at


def test_first_run_failure_is_unknown_with_a_reason_and_no_rows(env: Env) -> None:
    env.fake.mode = "andere_versie"  # verplicht veld weg, onbekend veld erbij
    env.run()
    assert env.q("SELECT count(*) FROM network_device") == 0
    assert env.q("SELECT count(*) FROM outbox_event WHERE event_type LIKE 'network.device.%'") == 0
    src = env.source()
    assert src["status"] == "unknown" and src["reason_code"] == "antwoord_ongeldig"


def test_partly_wrong_answer_reads_nothing(env: Env) -> None:
    """Eén afwijkend apparaat tussen goede: de hele lijst wordt geweigerd, geen half ingelezen lijst."""
    env.fake.devices[2]["devMAC"] = "geen-mac"
    env.run()
    assert env.q("SELECT count(*) FROM network_device") == 0
    assert env.source()["reason_code"] == "antwoord_ongeldig"


def test_wrong_token_is_a_clear_failure(env: Env) -> None:
    env.fake.token = "ander-token"
    env.run()
    assert env.q("SELECT count(*) FROM network_device") == 0
    assert env.source()["reason_code"] == "aanmelding_geweigerd" and env.source()["status"] == "unknown"


def test_unconfigured_source_does_nothing(env_factory: Callable[..., Env]) -> None:
    e = env_factory(configure=False)
    e.run()
    assert e.fake.requests == [] and e.q("SELECT count(*) FROM network_device") == 0


# --- bereik en bewaartermijn -------------------------------------------------------------------------------------


def test_only_allowed_subnets_are_stored(env_factory: Callable[..., Env]) -> None:
    e = env_factory(network_allowed_subnets=("192.0.2.0/28",))
    e.run()  # alleen 192.0.2.1 valt binnen /28
    assert [i["ip_address"] for i in devices(e).json()["items"]] == ["192.0.2.1"]


def test_without_allowed_subnets_nothing_is_stored_and_not_healthy(env_factory: Callable[..., Env]) -> None:
    e = env_factory(network_allowed_subnets=())
    e.run()
    assert e.q("SELECT count(*) FROM network_device") == 0
    assert e.source()["status"] == "unknown" and e.source()["reason_code"] == "geen_bereik_ingesteld"


def test_retention_removes_old_history_only(env_factory: Callable[..., Env]) -> None:
    e = env_factory(network_history_retention_days=7)
    e.run()
    e.fake.devices[1]["devIP"] = "192.0.2.99"
    e.run()
    old = utcnow() - timedelta(days=30)
    eng = create_engine(e.url)
    with eng.begin() as c:
        c.execute(
            text("UPDATE network_address_observation SET first_seen=:o, last_seen=:o WHERE ip_address='192.0.2.20'"),
            {"o": old},
        )
        c.execute(text("UPDATE network_discovery_event SET observed_at=:o WHERE kind='ip_gewijzigd'"), {"o": old})
    eng.dispose()
    e.worker.housekeeping_step(100000.0)
    assert e.q("SELECT count(*) FROM network_address_observation WHERE ip_address='192.0.2.20'") == 0
    assert e.q("SELECT count(*) FROM network_address_observation") == 3
    assert e.q("SELECT count(*) FROM network_discovery_event WHERE kind='ip_gewijzigd'") == 0
    assert e.q("SELECT count(*) FROM network_device") == 3  # het apparaat zelf blijft
