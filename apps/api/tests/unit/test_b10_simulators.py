"""B10 (S-P5-30): de nep-NetAlertX en nep-AdGuard Home geven elk antwoordtype (Sim-getest).

De simulators volgen de documentatie van upstream (ADR-0017); de echte apps zijn NIET GEVALIDEERD (echte NAS).
"""

from __future__ import annotations

import base64
from typing import Any

import httpx
import pytest

from integrations.config import Settings
from tests.fakes.netwerk_sims import (
    ADGUARD_PASSWORD,
    ADGUARD_USER,
    DRIFT_EXTRA_ADGUARD,
    DRIFT_EXTRA_NETALERTX,
    DRIFT_MISSING_ADGUARD,
    DRIFT_MISSING_NETALERTX,
    NETALERTX_TOKEN,
    AdGuardFake,
    NetAlertXFake,
    asgi_app,
)

BASIC = "Basic " + base64.b64encode(f"{ADGUARD_USER}:{ADGUARD_PASSWORD}".encode()).decode()
NA_AUTH = {"Authorization": f"Bearer {NETALERTX_TOKEN}"}
AG_AUTH = {"Authorization": BASIC}


def _client(fake: Any, headers: dict[str, str]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(fake.handle), base_url=f"http://{fake.host}", headers=headers)


# --- NetAlertX -------------------------------------------------------------------------------------------------


def test_netalertx_normal_answers() -> None:
    with _client(NetAlertXFake(), NA_AUTH) as c:
        devices = c.get("/devices").json()["devices"]
        assert len(devices) == 3 and all("devMAC" in d for d in devices)
        assert c.get("/devices/totals").json() == [3, 2, 0, 1, 0, 0]
        assert [d["id"] for d in c.get("/devices/by-status", params={"status": "new"}).json()] == ["02:00:00:00:00:03"]
        assert c.get("/device/02:00:00:00:00:02").json()["devVendor"] == "Sim"
        assert c.get("/device/02:00:00:00:00:99").status_code == 404
        assert c.get("/events/recent").json()["events"][0]["eveEventType"] == "New Device"
        assert c.get("/events", params={"mac": "02:00:00:00:00:01"}).json()["events"] == []


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer fout"}, {"Authorization": NETALERTX_TOKEN}])
def test_netalertx_wrong_or_missing_key_is_403_not_an_empty_list(headers: dict[str, str]) -> None:
    fake = NetAlertXFake()
    fake.mode = "leeg"  # zelfs bij een lege stand: nooit 200 met een lege lijst
    with _client(fake, headers) as c:
        for path in ("/devices", "/devices/totals", "/events"):
            r = c.get(path)
            assert r.status_code == 403 and r.json()["success"] is False  # docs/API.md: 403, niet 401


def test_netalertx_empty_failure_and_timeout() -> None:
    fake = NetAlertXFake()
    with _client(fake, NA_AUTH) as c:
        fake.mode = "leeg"
        assert c.get("/devices").json() == {"success": True, "devices": []}
        assert c.get("/events/recent").json()["events"] == []
        fake.mode = "storing"
        assert c.get("/devices").status_code == 500
        fake.mode = "time_out"
        with pytest.raises(httpx.ReadTimeout):
            c.get("/devices")


def test_netalertx_other_version_really_differs() -> None:
    fake = NetAlertXFake()
    with _client(fake, NA_AUTH) as c:
        normal = c.get("/devices").json()["devices"][0]
        fake.mode = "andere_versie"
        other = c.get("/devices").json()["devices"][0]
        assert other != normal
        assert DRIFT_MISSING_NETALERTX in normal and DRIFT_MISSING_NETALERTX not in other
        assert DRIFT_EXTRA_NETALERTX in other and DRIFT_EXTRA_NETALERTX not in normal
        assert "eveMac" not in c.get("/events").json()["events"][0]


def test_netalertx_simulator_only_reads() -> None:
    with _client(NetAlertXFake(), NA_AUTH) as c:
        for method in ("POST", "DELETE"):
            assert c.request(method, "/devices").status_code == 405


# --- AdGuard Home ----------------------------------------------------------------------------------------------


def test_adguard_normal_answers() -> None:
    with _client(AdGuardFake(), AG_AUTH) as c:
        status = c.get("/control/status").json()
        assert status["running"] is True and status["protection_enabled"] is True
        assert status["protection_disabled_duration"] == 0  # verplicht veld van ServerStatus (S-P5-32 valideert strikt)
        stats = c.get("/control/stats").json()
        assert stats["num_dns_queries"] == 1200 and stats["num_blocked_filtering"] == 300
        assert c.get("/control/querylog").json()["data"][0]["question"]["name"] == "adverteerder.sim"
        assert c.get("/control/filtering/status").json()["user_rules"] == ["||adverteerder.sim^"]


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Basic Zm9vOmJhcg=="}, {"Authorization": "Bearer x"}])
def test_adguard_wrong_login_is_401_not_an_empty_answer(headers: dict[str, str]) -> None:
    fake = AdGuardFake()
    fake.mode = "leeg"
    with _client(fake, headers) as c:
        for path in ("/control/status", "/control/stats", "/control/querylog", "/control/filtering/status"):
            r = c.get(path)
            assert r.status_code == 401 and "Basic" in r.headers["www-authenticate"]
        assert c.post("/control/filtering/set_rules", json={"rules": []}).status_code == 401
        assert fake.writes == []


def test_adguard_empty_failure_and_timeout() -> None:
    fake = AdGuardFake()
    with _client(fake, AG_AUTH) as c:
        fake.mode = "leeg"
        assert c.get("/control/stats").json()["num_dns_queries"] == 0
        assert c.get("/control/querylog").json()["data"] == []
        assert c.get("/control/filtering/status").json()["user_rules"] == []
        fake.mode = "storing"
        assert c.get("/control/stats").status_code == 500
        fake.mode = "time_out"
        with pytest.raises(httpx.ReadTimeout):
            c.get("/control/status")


def test_adguard_other_version_really_differs() -> None:
    fake = AdGuardFake()
    with _client(fake, AG_AUTH) as c:
        normal = c.get("/control/stats").json()
        fake.mode = "andere_versie"
        other = c.get("/control/stats").json()
        assert DRIFT_MISSING_ADGUARD in normal and DRIFT_MISSING_ADGUARD not in other
        assert DRIFT_EXTRA_ADGUARD in other and DRIFT_EXTRA_ADGUARD not in normal
        assert "user_rules" not in c.get("/control/filtering/status").json()


def test_adguard_set_rules_replaces_all_rules() -> None:
    """Upstream vervangt de hele lijst: een voorstel moet eerst lezen en dan de volledige nieuwe lijst sturen."""
    fake = AdGuardFake()
    with _client(fake, AG_AUTH) as c:
        assert c.post("/control/filtering/set_rules", json={"rules": ["@@||ok.sim^"]}).status_code == 200
        assert c.get("/control/filtering/status").json()["user_rules"] == ["@@||ok.sim^"]
        assert c.post("/control/filtering/set_rules", json={"rules": "geen lijst"}).status_code == 400
        assert fake.writes == [["@@||ok.sim^"]]


# --- ASGI (voor de E2E) ----------------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_asgi_modes_and_auth() -> None:
    fake = NetAlertXFake()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi_app(fake)), base_url="http://x") as c:
        assert (await c.get("/devices")).status_code == 403
        assert (await c.get("/devices", headers=NA_AUTH)).status_code == 200
        assert (await c.post("/sim/state", json={"mode": "storing"})).json() == {"mode": "storing"}
        assert (await c.get("/devices", headers=NA_AUTH)).status_code == 500
        assert (await c.post("/sim/state", json={"mode": "bestaat-niet"})).status_code == 400


# --- instellingen (I11-11-01) ----------------------------------------------------------------------------------


def test_network_settings_have_no_real_subnet_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    for k in ("HCH_NETWORK_ALLOWED_SUBNETS", "HCH_NETWORK_HISTORY_RETENTION_DAYS"):
        monkeypatch.delenv(k, raising=False)
    s = Settings.from_env()
    assert s.network_allowed_subnets == () and s.network_history_retention_days == 30
    monkeypatch.setenv("HCH_NETWORK_ALLOWED_SUBNETS", "192.0.2.0/24, 198.51.100.0/24,192.0.2.0/24")
    monkeypatch.setenv("HCH_NETWORK_HISTORY_RETENTION_DAYS", "7")
    s = Settings.from_env()
    assert s.network_allowed_subnets == ("192.0.2.0/24", "198.51.100.0/24") and s.network_history_retention_days == 7


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("HCH_NETWORK_ALLOWED_SUBNETS", "geen-subnet"),
        ("HCH_NETWORK_ALLOWED_SUBNETS", "192.0.2.5/24"),  # strict: hostbits gezet
        ("HCH_NETWORK_HISTORY_RETENTION_DAYS", "0"),
        ("HCH_NETWORK_HISTORY_RETENTION_DAYS", "366"),
    ],
)
def test_network_settings_reject_invalid_values(monkeypatch: pytest.MonkeyPatch, name: str, value: str) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        Settings.from_env()
