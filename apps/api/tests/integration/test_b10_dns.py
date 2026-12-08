"""B10-003 (S-P5-32): DNS-samenvatting, uitzonderingen als voorstel en fail-safe, tegen de AdGuard-simulator.

Sim-getest (``tests/fakes/netwerk_sims.py``, ADR-0017/0018). NIET GEVALIDEERD: echte AdGuard Home, pilot op één
apparaat, terugval van de router-DNS (D11; I12-12-03 en I12-12-05 op de NAS).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest
from sqlalchemy import create_engine, text

from integrations.worker import Worker
from tests.conftest import BROWSER_HEADERS, idem, pair
from tests.fakes.netwerk_sims import ADGUARD_PASSWORD, ADGUARD_USER, AdGuardFake

BASE = "/integrations/v1/network"
GOOD = {
    "rule_kind": "blokkeren",
    "pattern": "adverteerder2.sim",
    "scope": "pilot",
    "reason": "Proef op het pilotapparaat.",
    "rollback_plan": "Regel verwijderen via de vorige lijst eigen regels.",
    "rollback_ttl_s": 900,
}


class Env:
    def __init__(self, client: Any, fake: AdGuardFake, worker: Worker, auth: Any, url: str, hub: Any) -> None:
        self.client, self.fake, self.worker, self.auth, self.url, self.hub = client, fake, worker, auth, url, hub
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

    def summary(self, role: str = "viewer") -> dict[str, Any]:
        r = self.client.get(f"{BASE}/dns/summary", headers=self.auth(role))
        assert r.status_code == 200, r.text
        return r.json()  # type: ignore[no-any-return]

    def propose(self, role: str = "operator", body: dict[str, Any] | None = None, **kw: Any) -> Any:
        return self.client.post(f"{BASE}/dns/proposals", json=body or GOOD, headers=idem(self.auth(role), **kw))


@pytest.fixture
def env_factory(
    make_settings: Callable[..., Any], fake_hub: Any, auth: Any, clean_db: str
) -> Iterator[Callable[..., Env]]:
    from fastapi.testclient import TestClient

    from integrations.app import create_app

    clients: list[Any] = []

    def make(**settings: Any) -> Env:
        fake = AdGuardFake()

        def mux(request: httpx.Request) -> httpx.Response:
            return fake.handle(request) if request.url.host == fake.host else fake_hub.handler(request)  # type: ignore[no-any-return]

        transport = httpx.MockTransport(mux)
        client = TestClient(create_app(make_settings(**settings), transport=transport), headers=BROWSER_HEADERS)
        client.__enter__()
        clients.append(client)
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
        worker = Worker(client.app.state.settings, transport=transport)
        return Env(client, fake, worker, auth, clean_db, fake_hub)

    yield make
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def env(env_factory: Callable[..., Env]) -> Env:
    return env_factory()


def events_of(e: Env, kind: str) -> int:
    return int(e.q("SELECT count(*) FROM outbox_event WHERE event_type=:t", t=kind))


# --- samenvatting (EX31, simulatordeel) ----------------------------------------------------------------------------


def test_summary_has_totals_categories_coverage_and_observed_at(env: Env) -> None:
    env.run()
    s = env.summary()
    assert s["totals"] == {"queries": 1200, "blocked": 300}
    assert s["coverage"] == "alleen_dns_via_adguard" and s["observed_at"].endswith("Z")
    assert s["top_blocked_categories"]["categorieen"] == {"filterlijsten": 300}
    assert s["top_blocked_categories"]["domeinen"] == {"adverteerder.sim": 250}
    assert s["resolver"]["status"] == "actief" and s["source"]["status"] == "healthy"


def test_no_per_device_data_is_stored_and_querylog_is_never_read(env: Env) -> None:
    env.run()
    assert env.q("SELECT count(*) FROM network_dns_query_aggregate WHERE client_key IS NOT NULL") == 0
    stored = env.q("SELECT top_blocked_categories::text FROM network_dns_query_aggregate")
    assert "192.0.2.20" not in stored  # top_clients van de simulator komt nergens terecht
    assert all(path != "/control/querylog" for _m, path in env.fake.requests)


def test_zero_queries_is_unknown_not_all_good(env: Env) -> None:
    """V-005: een meting over nul vragen is ``onbekend`` en geeft geen totalen."""
    env.fake.mode = "leeg"
    env.run()
    s = env.summary()
    assert s["coverage"] == "onbekend" and s["totals"] is None and s["top_blocked_categories"] is None
    assert s["source"]["status"] == "unknown"


def test_protection_off_is_incomplete_not_healthy(env: Env) -> None:
    orig = env.fake._route

    def off(request: httpx.Request) -> httpx.Response:
        resp = orig(request)
        if request.url.path == "/control/status":
            body = resp.json() | {"protection_enabled": False}
            return httpx.Response(200, json=body)
        return resp  # type: ignore[no-any-return]

    env.fake._route = off  # type: ignore[method-assign]
    env.run()
    s = env.summary()
    assert s["coverage"] == "onvolledig" and s["source"]["status"] == "degraded" and s["note_nl"]


# --- bewaking (EX32, I12-12-06) ------------------------------------------------------------------------------------


def test_resolver_stops_gives_event_and_status_within_one_round(env: Env) -> None:
    env.run()
    assert events_of(env, "network.resolver.down") == 0
    env.fake.mode = "time_out"
    env.run()  # één werkronde
    assert events_of(env, "network.resolver.down") == 1
    payload = env.q("SELECT payload::text FROM outbox_event WHERE event_type='network.resolver.down'")
    assert "router" in payload and "terugvalroute" in payload and '"ernst": "hoog"' in payload
    s = env.summary()
    assert s["source"]["status"] in ("degraded", "unknown") and s["source"]["status"] != "healthy"
    assert s["coverage"] == "onbekend" and s["totals"] is None and s["resolver"]["status"] == "onbekend"
    env.run()  # nog steeds uit: geen tweede event
    assert events_of(env, "network.resolver.down") == 1
    env.fake.mode = "normaal"
    env.run()
    assert events_of(env, "network.resolver.recovered") == 1 and env.summary()["source"]["status"] == "healthy"


def test_failure_without_earlier_state_is_unknown_and_writes_no_zeroes(env: Env) -> None:
    env.fake.mode = "storing"
    env.run()
    assert env.summary()["source"]["status"] == "unknown"
    assert env.q("SELECT count(*) FROM network_dns_query_aggregate") == 0
    assert events_of(env, "network.resolver.down") == 1


def test_changed_api_shape_is_rejected_whole(env: Env) -> None:
    env.fake.mode = "andere_versie"
    env.run()
    s = env.summary()
    assert s["source"]["reason_code"] == "antwoord_ongeldig" and s["totals"] is None
    assert env.q("SELECT count(*) FROM network_dns_query_aggregate") == 0


def test_wrong_credentials_give_a_clear_failure(env: Env) -> None:
    env.fake._basic = "Basic x"
    env.run()
    assert env.summary()["source"]["reason_code"] == "aanmelding_geweigerd"


# --- voorstellen (EX31, B10-003) -----------------------------------------------------------------------------------


def test_pilot_proposal_reaches_the_hub_as_r2_and_nothing_is_written(env: Env) -> None:
    r = env.propose()
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["status"] == "voorstel" and body["risk_class"] == "R2" and body["applied"] is False
    assert body["rule"] == "||adverteerder2.sim^" and body["approval_required"] is True
    assert env.q("SELECT status FROM network_block_rule") == "voorstel"
    assert env.q("SELECT risk_class FROM network_policy_change") == "R2"
    prev = env.q("SELECT previous_state::text FROM network_policy_change")
    assert "adverteerder.sim" in prev  # vorige stand vastgelegd
    assert env.q("SELECT rollback_ttl_s FROM network_policy_change") == 900
    env.worker.push_step()
    sent = [e for e in env.hub.inbox if e["event_type"] == "network.dns_rule.requested"]
    assert len(sent) == 1
    assert sent[0]["payload"]["risk_claim"] == "R2" and sent[0]["payload"]["action_id"] == "network.dns.rule.propose"
    assert sent[0]["payload"]["parameters"]["rollback_ttl_s"] == 900
    assert env.fake.writes == []  # HARDE EIS: geen schrijfverzoek aan AdGuard Home
    assert {m for m, _p in env.fake.requests} <= {"GET"}


def test_idempotent_replay_makes_one_proposal(env: Env) -> None:
    key = "11111111-1111-4111-8111-111111111111"
    assert env.propose(key=key).status_code == 202
    assert env.propose(key=key).status_code == 202
    assert env.q("SELECT count(*) FROM network_policy_change") == 1


def test_netwerkbreed_always_needs_approval(env: Env) -> None:
    r = env.propose("admin", {**GOOD, "scope": "netwerkbreed", "rule_kind": "toestaan"})
    assert r.status_code == 202 and r.json()["approval_required"] is True and r.json()["rule"].startswith("@@||")
    assert env.q("SELECT scope FROM network_block_rule") == "netwerkbreed"


@pytest.mark.parametrize("missing", ["rollback_plan", "rollback_ttl_s"])
def test_proposal_without_rollback_plan_or_ttl_is_422(env: Env, missing: str) -> None:
    body = {k: v for k, v in GOOD.items() if k != missing}
    assert env.propose(body=body).status_code == 422
    assert env.q("SELECT count(*) FROM network_policy_change") == 0


def test_blank_or_tiny_rollback_plan_is_422(env: Env) -> None:
    assert env.propose(body={**GOOD, "rollback_plan": "   "}).status_code == 422
    assert env.propose(body={**GOOD, "rollback_ttl_s": 5}).status_code == 422


@pytest.mark.parametrize("pattern", ["adguard.sim", "hub.test", "testserver.nl", "sim", "||*^", "*", "com"])
def test_proposal_that_cuts_own_access_or_all_dns_is_refused_before_the_hub(env: Env, pattern: str) -> None:
    if pattern == "testserver.nl":  # het adres waarmee de aanvrager zelf binnenkomt (Host van het verzoek)
        r = env.client.post(
            f"{BASE}/dns/proposals",
            json={**GOOD, "pattern": "testserver.nl"},
            headers=idem(env.auth("operator"), Host="testserver.nl"),
        )
    else:
        r = env.propose(body={**GOOD, "pattern": pattern})
    assert r.status_code == 403 and r.json()["code"] == "forbidden", r.text
    assert env.q("SELECT count(*) FROM network_block_rule") == 0
    assert env.q("SELECT count(*) FROM network_policy_change") == 0
    assert events_of(env, "network.dns_rule.requested") == 0
    assert env.fake.writes == []


@pytest.mark.parametrize("pattern", ["||home.arpa^", "||in-addr.arpa^", "fritz.box", "co.uk"])
def test_effective_top_domains_are_refused(env: Env, pattern: str) -> None:
    r = env.propose(body={**GOOD, "pattern": pattern})
    assert r.status_code == 403 and r.json()["details"]["reason"] == "heel_topdomein", r.text


def test_trailing_dot_and_ipv6_host_header(env: Env) -> None:
    r = env.client.post(
        f"{BASE}/dns/proposals",
        json={**GOOD, "pattern": "||testserver.nl^"},
        headers=idem(env.auth("operator"), Host="Testserver.Nl.:8080"),
    )
    assert r.status_code == 403 and r.json()["details"]["reason"] == "eigen_toegang", r.text
    r = env.client.post(f"{BASE}/dns/proposals", json=GOOD, headers=idem(env.auth("operator"), Host="[fe80::1]:8000"))
    assert r.status_code == 202, r.text


def test_parent_domain_of_a_protected_host_is_refused(env: Env) -> None:
    assert env.propose(body={**GOOD, "pattern": "||test^"}).status_code == 403  # heel topdomein
    r = env.propose(body={**GOOD, "pattern": "not a domain!"})
    assert r.status_code == 422


def test_proposal_needs_the_previous_state(env: Env) -> None:
    env.fake.mode = "storing"
    r = env.propose()
    assert r.status_code == 503 and r.json()["code"] == "vorige_stand_unavailable"
    assert env.q("SELECT count(*) FROM network_policy_change") == 0


@pytest.mark.parametrize("rol", ["viewer", "kind"])
def test_viewer_cannot_propose_and_anonymous_is_refused(env: Env, rol: str) -> None:
    assert env.propose(rol).status_code == 403
    assert env.client.post(f"{BASE}/dns/proposals", json=GOOD, headers=idem()).status_code in (401, 403)
    assert env.q("SELECT count(*) FROM network_policy_change") == 0


def test_gate_not_passed_keeps_the_proposal_route_501(env_factory: Callable[..., Env]) -> None:
    e = env_factory(network_proposals_enabled=False)
    r = e.propose()
    assert r.status_code == 501 and r.json()["code"] == "capability_unavailable"
    assert e.q("SELECT count(*) FROM network_policy_change") == 0


def test_adguard_simulator_never_gets_a_write_in_any_scenario(env: Env) -> None:
    env.run()
    env.propose()
    env.propose(body={**GOOD, "pattern": "adguard.sim"})
    env.fake.mode = "time_out"
    env.run()
    assert env.fake.writes == []
    assert all(
        m == "GET" and p in ("/control/status", "/control/stats", "/control/filtering/status")
        for m, p in env.fake.requests
    )
