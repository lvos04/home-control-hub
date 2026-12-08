"""B10-005 (S-P5-34): VPN- en tunnelbewaking tegen de simulators van Tailscale en Cloudflared.

Sim-getest (``tests/fakes/netwerk_sims.py``, ADR-0019). NIET GEVALIDEERD: echt Tailscale-account, echte
Cloudflare-tunnel en de proef "beheerconsole niet bereikbaar zonder VPN" (I21-21-02) op het echte netwerk.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest
from sqlalchemy import create_engine, text

from integrations.worker import Worker
from tests.conftest import BROWSER_HEADERS, idem, pair
from tests.fakes.netwerk_sims import CLOUDFLARED_TOKEN, CloudflaredFake, TailscaleFake

BASE = "/integrations/v1/network"


class Env:
    def __init__(
        self, client: Any, ts: TailscaleFake, cf: CloudflaredFake, worker: Worker, auth: Any, url: str
    ) -> None:
        self.client, self.ts, self.cf, self.worker, self.auth, self.url = client, ts, cf, worker, auth, url
        self.tick = 1000.0
        self.foreign: list[str] = []  # verzoeken aan een andere host dan de simulators (geen internetprobe)

    def run(self) -> None:
        self.tick += 1000.0
        self.worker.network_step(self.tick)

    def q(self, sql: str, **params: Any) -> Any:
        eng = create_engine(self.url)
        try:
            with eng.begin() as c:
                res = c.execute(text(sql), params)
                return res.scalar() if res.returns_rows else None
        finally:
            eng.dispose()

    def get(self, path: str, role: str = "admin") -> Any:
        return self.client.get(f"{BASE}{path}", headers=self.auth(role))

    def events(self, kind: str) -> int:
        return int(self.q("SELECT count(*) FROM outbox_event WHERE event_type=:t", t=kind))


@pytest.fixture
def env_factory(
    make_settings: Callable[..., Any], fake_hub: Any, auth: Any, clean_db: str
) -> Iterator[Callable[..., Env]]:
    from fastapi.testclient import TestClient

    from integrations.app import create_app

    clients: list[Any] = []

    def make(configure: bool = True) -> Env:
        ts, cf = TailscaleFake(), CloudflaredFake()
        seen: list[str] = []

        def mux(request: httpx.Request) -> httpx.Response:
            for fake in (ts, cf):
                if request.url.host == fake.host:
                    assert request.method == "GET"
                    return fake.handle(request)
            if request.url.host not in ("hub.test", "127.0.0.1", "localhost") and "hub" not in request.url.host:
                seen.append(request.url.host)
            return fake_hub.handler(request)  # type: ignore[no-any-return]

        transport = httpx.MockTransport(mux)
        client = TestClient(create_app(make_settings(), transport=transport), headers=BROWSER_HEADERS)
        client.__enter__()
        clients.append(client)
        assert pair(client, fake_hub).ok
        if configure:
            for sid, host, cred in (("tailscale", ts.host, None), ("cloudflared", cf.host, CLOUDFLARED_TOKEN)):
                body: dict[str, Any] = {"base_url": f"http://{host}", "enabled": True}
                if cred:
                    body["credential"] = cred
                r = client.put(
                    f"/integrations/v1/sources/{sid}", json=body, headers=idem(auth("admin"), **{"If-Match": "*"})
                )
                assert r.status_code in (200, 201), r.text
        e = Env(client, ts, cf, Worker(client.app.state.settings, transport=transport), auth, clean_db)
        e.foreign = seen
        return e

    yield make
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def env(env_factory: Callable[..., Env]) -> Env:
    return env_factory()


# --- bron niet ingesteld: 501, geen lege lijst --------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/vpn/peers", "/tunnels"])
def test_source_not_configured_is_501_with_reason_not_empty_list(env_factory: Callable[..., Env], path: str) -> None:
    e = env_factory(configure=False)
    r = e.get(path)
    assert r.status_code == 501, r.text
    body = r.json()
    assert "items" not in body and "ingesteld" in r.text and "capability_unavailable" in r.text


# --- positief -----------------------------------------------------------------------------------------------------


def test_connected_peers_and_healthy_tunnel_have_observed_at(env: Env) -> None:
    env.run()
    peers = env.get("/vpn/peers").json()
    assert peers["source"]["status"] == "healthy" and len(peers["items"]) == 3
    assert {p["status"] for p in peers["items"] if p["online"]} == {"healthy"}
    assert all(p["observed_at"].endswith("Z") for p in peers["items"])
    t = env.get("/tunnels").json()["items"][0]
    assert t["status"] == "healthy" and t["observed_at"].endswith("Z") and t["exposes_admin"] is False
    assert t["secret_ref"] == "vault://source/cloudflared"
    assert env.events("network.vpn.degraded") == env.events("network.tunnel.down") == 0


def test_key_expiring_within_threshold_emits_one_event_and_is_not_healthy(env: Env) -> None:
    env.ts.mode = env.cf.mode = "verlopen_sleutel"
    env.run()
    env.run()  # tweede ronde: geen tweede melding
    assert env.events("network.vpn.degraded") == 3  # één per peer (met zichzelf), niet per ronde
    assert env.events("network.tunnel.degraded") == 1
    peers = env.get("/vpn/peers").json()["items"]
    assert all(p["status"] != "healthy" for p in peers)
    assert env.get("/tunnels").json()["items"][0]["status"] == "degraded"


# --- EX34: toegang ingetrokken --------------------------------------------------------------------------------------


def test_revoked_access_is_down_with_event_never_healthy(env: Env) -> None:
    env.run()
    env.ts.mode = "ingetrokken"
    env.run()
    env.run()
    peers = env.get("/vpn/peers").json()
    assert peers["access_revoked"] is True and peers["source"]["status"] != "healthy"
    assert {p["status"] for p in peers["items"]} == {"down"} and not any(p["online"] for p in peers["items"])
    assert env.events("network.vpn.down") == 1
    env.ts.mode = "verbonden"
    env.run()
    assert env.events("network.vpn.recovered") == 1


def test_tunnel_gone_is_down_with_event_once(env: Env) -> None:
    env.cf.mode = "tunnel_weg"
    env.run()
    env.run()
    t = env.get("/tunnels").json()["items"][0]
    assert t["status"] == "down" and env.events("network.tunnel.down") == 1


# --- toegangsregel: beheerdoel publiek -------------------------------------------------------------------------------


def test_tunnel_exposing_admin_target_gives_high_finding_and_no_internet_probe(env: Env) -> None:
    env.cf.mode = "publiek_beheerdoel"
    env.run()
    env.run()
    t = env.get("/tunnels").json()["items"][0]
    assert t["status"] == "degraded" and t["exposes_admin"] is True
    assert {x["doel"] for x in t["public_targets"]} == {"nas_beheer", "authentik_beheer"}
    assert {f["ernst"] for f in t["findings"]} == {"hoog"} and "truenas.sim.example" in str(t["findings"])
    assert (
        env.q("SELECT count(*) FROM network_security_finding WHERE severity='hoog' AND status='open'") == 2
    )  # geen dubbelen
    assert env.events("network.tunnel.conflict") == 2
    assert env.foreign == []  # de dienst bereikt alleen de bronnen; zelf geen verzoek naar buiten
    assert {m for m, _p in env.cf.requests} == {"GET"} and {p for _m, p in env.cf.requests} == {"/ready", "/config"}
    viewer = env.get("/tunnels", "viewer").json()["items"][0]
    assert "truenas.sim.example" not in str(viewer)  # hostnamen alleen voor beheerders en operators


# --- geheimen (V-094) ------------------------------------------------------------------------------------------------


def test_secret_never_in_response_logs_or_database(env: Env, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    for mode in ("verbonden", "storing", "time_out", "tunnel_weg", "publiek_beheerdoel", "verlopen_sleutel"):
        env.cf.mode = mode
        env.run()
        for role in ("admin", "operator", "viewer"):
            for path in ("/tunnels", "/vpn/peers"):
                assert CLOUDFLARED_TOKEN not in env.get(path, role).text
    assert CLOUDFLARED_TOKEN not in caplog.text
    dump = env.q("SELECT string_agg(t::text, ' ') FROM network_tunnel_health t") or ""
    dump += env.q("SELECT string_agg(o::text, ' ') FROM outbox_event o") or ""
    dump += env.q("SELECT string_agg(s::text, ' ') FROM network_security_finding s") or ""
    assert CLOUDFLARED_TOKEN not in dump
    assert "nodekey:" not in dump and "nodekey:" not in env.get("/vpn/peers").text  # sleutel zelf nooit bewaard
    assert env.q("SELECT count(*) FROM network_tunnel_health WHERE secret_ref NOT LIKE 'vault://%'") == 0


# --- rollen ------------------------------------------------------------------------------------------------------------


def test_roles_kind_forbidden_anonymous_rejected_viewer_masked(env: Env) -> None:
    env.run()
    for path in ("/vpn/peers", "/tunnels"):
        assert env.get(path, "kind").status_code == 403
        assert env.client.get(f"{BASE}{path}").status_code in (401, 403)
    viewer = env.get("/vpn/peers", "viewer")
    assert viewer.status_code == 200 and "100.64.0." not in viewer.text
    assert all(p["address_masked"] for p in viewer.json()["items"])
    for role in ("admin", "operator"):
        full = env.get("/vpn/peers", role).json()["items"]
        assert any(p["tailnet_address"] == "100.64.0.2" for p in full)


# --- verouderd of storing: nooit healthy (V-051) ---------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["storing", "time_out"])
def test_failure_after_good_round_is_never_healthy(env: Env, mode: str) -> None:
    env.run()
    env.ts.mode = env.cf.mode = mode
    env.run()
    peers, tun = env.get("/vpn/peers").json(), env.get("/tunnels").json()
    assert peers["source"]["status"] != "healthy" and tun["source"]["status"] != "healthy"
    assert all(p["status"] != "healthy" for p in peers["items"] + tun["items"])
    assert env.events("network.vpn.down") == env.events("network.tunnel.down") == 0  # een storing is geen intrekking


def test_stale_observation_is_never_healthy(env: Env) -> None:
    env.run()
    env.q(
        "UPDATE integration_source SET last_probe_at = now() - interval '2 days' WHERE source_id IN ('tailscale','cloudflared')"
    )
    peers, tun = env.get("/vpn/peers").json(), env.get("/tunnels").json()
    assert all(p["status"] != "healthy" for p in peers["items"] + tun["items"])
    assert peers["source"]["reason_code"] == "meting_verouderd"


# --- ronde 2: regels zonder hostnaam, verdwenen peers, verlopen sleutel -------------------------------------------------


@pytest.mark.parametrize(
    ("ingress", "doel"),
    [
        (
            [{"hostname": "media.example.org", "service": "http://emby:8096"}, {"service": "https://truenas:443"}],
            "nas_beheer",
        ),
        ([{"path": "/if/admin/.*", "service": "http://authentik"}, {"service": "http_status:404"}], "authentik_beheer"),
        ([{"hostname": "sso.example.org", "service": "http://authentik-server:9000"}], "authentik_beheer"),
        ([{"hostname": "hub.example.org", "service": "http://home-control-hub:8080"}], "hub_beheer"),
    ],
)
def test_ingress_rule_without_hostname_or_whole_host_is_high_finding(env: Env, ingress: list[Any], doel: str) -> None:
    env.cf.ingress = ingress
    env.run()
    t = env.get("/tunnels").json()["items"][0]
    assert t["status"] == "degraded" and [x["doel"] for x in t["public_targets"]] == [doel]
    assert {f["ernst"] for f in t["findings"]} == {"hoog"}


def test_status_only_rules_are_not_public(env: Env) -> None:
    env.cf.ingress = [{"hostname": "a.example.org", "service": "HTTP_STATUS:503 "}, {"service": "http_status:404"}]
    env.run()
    assert env.get("/tunnels").json()["items"][0]["exposes_admin"] is False


def test_peer_missing_from_status_is_not_healthy_after_next_sync(env: Env) -> None:
    env.run()
    assert {p["status"] for p in env.get("/vpn/peers").json()["items"] if p["online"]} == {"healthy"}
    env.ts.hidden = {"laptop-sim"}
    env.run()
    peers = {p["display_name"]: p for p in env.get("/vpn/peers").json()["items"]}
    assert peers["laptop-sim"]["status"] == "unknown" and peers["laptop-sim"]["online"] is False


def test_peer_with_old_observation_is_not_healthy_while_source_is(env: Env) -> None:
    env.run()
    env.q("UPDATE network_vpn_peer SET observed_at = now() - interval '3 days' WHERE display_name = 'laptop-sim'")
    peers = {p["display_name"]: p for p in env.get("/vpn/peers").json()["items"]}
    assert env.get("/vpn/peers").json()["source"]["status"] == "healthy"
    assert peers["laptop-sim"]["status"] == "unknown"


def test_expired_key_event_says_expired(env: Env) -> None:
    env.ts.expiry_days = -1
    env.run()
    text_ = env.q("SELECT string_agg(payload::text, ' ') FROM outbox_event WHERE event_type='network.vpn.degraded'")
    assert "is verlopen" in text_ and "verloopt binnen" not in text_
