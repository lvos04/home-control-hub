"""B10-004 (S-P5-33): verkeersdiagnose met eerlijke labels, op de DNS-samenvatting uit de AdGuard-simulator.

Sim-getest. NIET GEVALIDEERD: echte gegevens; bandbreedte per app is niet beschikbaar zonder host- of routerbron.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import create_engine, text

from integrations.domains.network.netalertx import SOURCE_ID as DEVICE_SOURCE
from tests.integration.test_b10_dns import BASE, GOOD, Env, env, env_factory  # noqa: F401

DEV_ID = "11111111-1111-1111-1111-111111111111"


def add_device(e: Env) -> None:
    eng = create_engine(e.url)
    with eng.begin() as c:
        c.execute(
            text(
                "INSERT INTO network_device (id, source_id, mac_normalized, classification, first_seen, last_seen, version,"
                " created_at, updated_at, mac_is_randomized) VALUES (:i, :s, 'aa:bb:cc:dd:ee:ff', 'bekend', now(), now(), 1,"
                " now(), now(), false) "
            ),
            {"i": DEV_ID, "s": DEVICE_SOURCE},
        )
    eng.dispose()


def traffic(e: Env, role: str = "viewer", **params: Any) -> Any:
    return e.client.get(f"{BASE}/traffic", params=params, headers=e.auth(role))


def no_numbers_without_source(body: dict[str, Any]) -> None:
    for item in body["items"]:
        assert item["bandbreedte"] == {"label": "niet_beschikbaar", "reden": "geen_host_of_routerbron"}
        assert item["bestemmingen"]["label"] == "niet_beschikbaar" and item["bestemmingen"]["reden"]
        assert "bytes" not in item and 0 not in item.values()


def test_destination_from_simulator_is_observed_with_source_and_time(env: Env) -> None:  # noqa: F811
    env.run()
    body = traffic(env).json()
    assert body["dns"]["label"] == "geobserveerd" and body["dns"]["bron"] == "adguard_home"
    dest = body["dns"]["bestemmingen"][0]
    assert dest["domein"] == "adverteerder.sim" and dest["label"] == "geobserveerd"
    assert dest["bron"] == "adguard_home" and dest["observed_at"].endswith("Z")


def test_note_says_dns_is_not_all_traffic_in_every_answer(env: Env) -> None:  # noqa: F811
    for _ in range(2):  # ook zonder metingen
        assert "niet al het netwerkverkeer" in traffic(env).json()["toelichting_nl"]
        env.run()


def test_app_without_dns_queries_is_not_available_not_no_traffic_or_zero(env: Env) -> None:  # noqa: F811
    env.run()
    body = traffic(env, app="onbekende-app").json()
    assert body["items"][0]["onderwerp"] == {"type": "app", "naam": "onbekende-app"}
    no_numbers_without_source(body)
    assert "geen verkeer" not in str(body["items"]).lower()


def test_device_without_dns_queries_is_not_available_and_bandwidth_never_a_number(env: Env) -> None:  # noqa: F811
    env.run()
    add_device(env)
    body = traffic(env, device_id=DEV_ID).json()
    assert [i["onderwerp"]["id"] for i in body["items"]] == [DEV_ID]
    no_numbers_without_source(body)


def test_resolver_down_makes_everything_not_available_with_reason(env: Env) -> None:  # noqa: F811
    env.run()
    add_device(env)
    env.fake.mode = "time_out"
    env.run()
    body = traffic(env).json()
    assert body["dns"]["label"] == "niet_beschikbaar" and body["dns"]["reden"] and body["dns"]["bestemmingen"] == []
    assert body["items"] and all(i["bestemmingen"]["reden"] == "resolver_storing" for i in body["items"])
    no_numbers_without_source(body)


def test_no_measurement_yet_is_not_available(env: Env) -> None:  # noqa: F811
    body = traffic(env).json()
    assert body["dns"]["label"] == "niet_beschikbaar" and body["dns"]["bestemmingen"] == []


def test_unknown_device_is_404_and_bad_cursor_400_and_anonymous_refused(env: Env) -> None:  # noqa: F811
    assert traffic(env, device_id="22222222-2222-2222-2222-222222222222").status_code == 404
    assert traffic(env, cursor="@@").status_code == 400
    assert env.client.get(f"{BASE}/traffic").status_code in (401, 403)


def test_malformed_host_header_gives_no_500_on_proposal(env: Env) -> None:  # noqa: F811
    from tests.conftest import idem

    r = env.client.post(f"{BASE}/dns/proposals", json=GOOD, headers=idem(env.auth("operator"), Host="[bad"))
    assert r.status_code < 500, r.text
