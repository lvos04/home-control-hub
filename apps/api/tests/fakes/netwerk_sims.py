"""Nep-NetAlertX en nep-AdGuard Home (B10, S-P5-30). ALLEEN voor tests; geen productiecode.

De routes en velden volgen de documentatie van upstream (NetAlertX v26.11.1: ``docs/API*.md``; AdGuard Home v1.0.2:
``openapi/openapi.yaml``), zie ``docs/adr/ADR-0017-netwerkbronnen-api-vastgesteld.md``. Niets is tegen de echte apps
gemeten: de simulators kunnen afwijken (V-002). Resultaten heten "Sim-getest"; de echte apps zijn
NIET GEVALIDEERD (echte NAS).

Alle testgegevens zijn verzonnen: MAC-adressen in het lokaal beheerde bereik ``02:00:00:..``, IP-adressen uit
TEST-NET-1 (``192.0.2.0/24``) en hostnamen op ``.sim``. Geen enkel gegeven komt van een echt netwerk.

Standen (``mode``), bedienbaar via ``POST /sim/state`` ``{"mode": ...}``; de aanmelding wordt altijd eerst getoetst:
``normaal``, ``leeg`` (lege lijsten), ``storing`` (500), ``time_out`` (geen antwoord; ``httpx.ReadTimeout``) en
``andere_versie`` (onbekend veld erbij, verplicht veld weg).
"""

from __future__ import annotations

import asyncio
import base64
import copy
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

MODES = ("normaal", "leeg", "storing", "time_out", "andere_versie")
NETALERTX_VERSION = "v26.11.1"
ADGUARD_VERSION = "v1.0.2"
NETALERTX_TOKEN = "sim-netalertx-token"  # verzonnen testwaarde
ADGUARD_USER, ADGUARD_PASSWORD = "sim", "sim-adguard-wachtwoord"  # verzonnen testwaarden

# veld (bron: docs/API_DEVICES.md "Get All Devices") dat in ``andere_versie`` ontbreekt, plus een onbekend veld
DRIFT_MISSING_NETALERTX = "devMAC"
DRIFT_EXTRA_NETALERTX = "devNieuwVeld"
DRIFT_MISSING_ADGUARD = "num_dns_queries"
DRIFT_EXTRA_ADGUARD = "nieuw_veld"


def _json(status: int, payload: Any, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(status, json=payload, headers=headers)


class _Sim:
    def __init__(self, host: str) -> None:
        self.host = host
        self.mode = "normaal"
        self.modes: tuple[str, ...] = MODES
        self.requests: list[tuple[str, str]] = []

    def _authorized(self, request: httpx.Request) -> bool:  # pragma: no cover - overschreven
        raise NotImplementedError

    def _unauthorized(self) -> httpx.Response:  # pragma: no cover - overschreven
        raise NotImplementedError

    def _route(self, request: httpx.Request) -> httpx.Response:  # pragma: no cover - overschreven
        raise NotImplementedError

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append((request.method, request.url.path))
        if not self._authorized(request):
            return self._unauthorized()
        if self.mode == "storing":
            return _json(500, {"success": False, "message": "interne fout"})
        if self.mode == "time_out":
            raise httpx.ReadTimeout("nep: geen antwoord", request=request)
        return self._route(request)


class NetAlertXFake(_Sim):
    """NetAlertX: ``Authorization: Bearer <API_TOKEN>``; fout of ontbrekend token → 403 (docs/API.md "Authentication")."""

    def __init__(self, host: str = "netalertx.sim", token: str = NETALERTX_TOKEN) -> None:
        super().__init__(host)
        self.token = token
        self.devices: list[dict[str, Any]] = [
            {
                "devName": "Router-sim",
                "devMAC": "02:00:00:00:00:01",
                "devIP": "192.0.2.1",
                "devType": "Router",
                "devFavorite": 1,
                "devStatus": "online",
            },
            {
                "devName": "Speler-sim",
                "devMAC": "02:00:00:00:00:02",
                "devIP": "192.0.2.20",
                "devType": "Smart TV",
                "devFavorite": 0,
                "devStatus": "online",
            },
            {
                "devName": "(unknown)",
                "devMAC": "02:00:00:00:00:03",
                "devIP": "192.0.2.77",
                "devType": "",
                "devFavorite": 0,
                "devStatus": "new",
            },
        ]
        self.events: list[dict[str, Any]] = [
            {
                "eveDateTime": "2026-01-01 12:00:00",
                "eveEventType": "New Device",
                "eveMac": "02:00:00:00:00:03",
                "eveIp": "192.0.2.77",
                "eveAdditionalInfo": "Device detected",
            }
        ]

    def _authorized(self, request: httpx.Request) -> bool:
        return request.headers.get("authorization") == f"Bearer {self.token}"

    def _unauthorized(self) -> httpx.Response:
        return _json(403, {"success": False, "message": "ERROR: Not authorized", "error": "Forbidden"})

    def _devices(self, status: str | None = None) -> list[dict[str, Any]]:
        if self.mode == "leeg":
            return []
        rows = copy.deepcopy(self.devices)
        if status == "new":
            rows = [r for r in rows if r["devStatus"] == "new"]
        elif status in ("online", "offline", "down"):
            rows = [r for r in rows if r["devStatus"] == status]
        if self.mode == "andere_versie":
            for r in rows:
                r.pop(DRIFT_MISSING_NETALERTX, None)
                r[DRIFT_EXTRA_NETALERTX] = "x"
        return rows

    def _route(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path.rstrip("/") or "/", request.method
        if method != "GET":  # de dienst leest alleen (ADR-0017); schrijfroutes van upstream bestaan hier niet
            return _json(405, {"success": False, "message": "alleen lezen in de simulator"})
        query = dict(request.url.params)
        if path == "/devices":
            return _json(200, {"success": True, "devices": self._devices()})
        if path == "/devices/by-status":
            return _json(
                200, [{"id": d.get("devMAC"), "title": d["devName"]} for d in self._devices(query.get("status"))]
            )
        if path == "/devices/totals":
            rows = self._devices()
            totals = [
                len(rows),
                sum(r["devStatus"] == "online" for r in rows),
                0,
                sum(r["devStatus"] == "new" for r in rows),
                0,
                0,
            ]
            return _json(200, totals)
        if path == "/devices/latest":
            rows = self._devices()
            if not rows:
                return _json(404, {"success": False, "message": "geen apparaten"})
            return _json(200, [{**rows[-1], "devMac": "02:00:00:00:00:03", "devLastIP": "192.0.2.77"}])
        if path.startswith("/device/"):
            mac = path.removeprefix("/device/").upper()
            hit = [d for d in self._devices() if str(d.get("devMAC", "")).upper() == mac]
            if not hit and self.mode != "andere_versie":
                return _json(404, {"success": False, "message": "apparaat niet gevonden"})
            row = hit[0] if hit else {"devMac": mac}
            return _json(200, {**row, "devMac": mac, "devVendor": "Sim", "devSessions": 1, "devEvents": 1})
        if path in ("/events", "/events/recent"):
            rows = [] if self.mode == "leeg" else copy.deepcopy(self.events)
            if "mac" in query:
                rows = [r for r in rows if r["eveMac"].upper() == query["mac"].upper()]
            if self.mode == "andere_versie":
                for r in rows:
                    r.pop("eveMac", None)
                    r["eveNieuwVeld"] = 1
            body: dict[str, Any] = {"success": True, "events": rows}
            if path == "/events/recent":
                body.update(hours=24, count=len(rows))
            return _json(200, body)
        return _json(404, {"success": False, "message": "onbekende route"})


class AdGuardFake(_Sim):
    """AdGuard Home: HTTP Basic onder ``/control`` (``securitySchemes.basicAuth``); fout → 401 (zie ADR-0017)."""

    def __init__(self, host: str = "adguard.sim", user: str = ADGUARD_USER, password: str = ADGUARD_PASSWORD) -> None:
        super().__init__(host)
        self._basic = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.user_rules: list[str] = ["||adverteerder.sim^"]
        self.writes: list[list[str]] = []

    def _authorized(self, request: httpx.Request) -> bool:
        return request.headers.get("authorization") == self._basic

    def _unauthorized(self) -> httpx.Response:
        return _json(401, {"message": "Unauthorized"}, {"WWW-Authenticate": 'Basic realm="AdGuard Home"'})

    def _route(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path.rstrip("/"), request.method
        if not path.startswith("/control/"):
            return _json(404, {"message": "onbekende route"})
        route = path.removeprefix("/control")
        if method == "GET" and route == "/status":
            return _json(
                200,
                {
                    "dns_addresses": ["192.0.2.2"],
                    "dns_port": 53,
                    "http_port": 80,
                    "protection_enabled": True,
                    "protection_disabled_duration": 0,
                    "dhcp_available": False,
                    "running": True,
                    "version": ADGUARD_VERSION,
                    "language": "nl",
                    "start_time": 1767225600000,
                },
            )
        if method == "GET" and route == "/stats":
            if self.mode == "leeg":
                stats: dict[str, Any] = {
                    "time_units": "hours",
                    "num_dns_queries": 0,
                    "num_blocked_filtering": 0,
                    "num_replaced_safebrowsing": 0,
                    "num_replaced_safesearch": 0,
                    "num_replaced_parental": 0,
                    "avg_processing_time": 0,
                    "top_queried_domains": [],
                    "top_clients": [],
                    "top_blocked_domains": [],
                }
            else:
                stats = {
                    "time_units": "hours",
                    "num_dns_queries": 1200,
                    "num_blocked_filtering": 300,
                    "num_replaced_safebrowsing": 0,
                    "num_replaced_safesearch": 0,
                    "num_replaced_parental": 0,
                    "avg_processing_time": 0.012,
                    "top_queried_domains": [{"voorbeeld.sim": 400}],
                    "top_clients": [{"192.0.2.20": 900}],
                    "top_blocked_domains": [{"adverteerder.sim": 250}],
                }
            if self.mode == "andere_versie":
                stats.pop(DRIFT_MISSING_ADGUARD, None)
                stats[DRIFT_EXTRA_ADGUARD] = 1
            return _json(200, stats)
        if method == "GET" and route == "/querylog":
            data = (
                []
                if self.mode == "leeg"
                else [
                    {
                        "client": "192.0.2.20",
                        "question": {"name": "adverteerder.sim", "type": "A", "class": "IN"},
                        "reason": "FilteredBlackList",
                        "status": "NOERROR",
                        "time": "2026-01-01T12:00:00+00:00",
                        "rules": [{"text": "||adverteerder.sim^", "filter_list_id": 0}],
                    }
                ]
            )
            if self.mode == "andere_versie":
                for r in data:
                    r.pop("question", None)
                    r[DRIFT_EXTRA_ADGUARD] = 1
            return _json(200, {"oldest": "", "data": data})
        if method == "GET" and route == "/filtering/status":
            body: dict[str, Any] = {
                "enabled": True,
                "interval": 24,
                "filters": []
                if self.mode == "leeg"
                else [{"id": 1, "enabled": True, "name": "lijst-sim", "rules_count": 10}],
                "whitelist_filters": [],
                "user_rules": [] if self.mode == "leeg" else list(self.user_rules),
            }
            if self.mode == "andere_versie":
                body.pop("user_rules")
                body[DRIFT_EXTRA_ADGUARD] = 1
            return _json(200, body)
        if method == "POST" and route == "/filtering/set_rules":  # vervangt ALLE eigen regels (openapi.yaml)
            try:
                rules = json.loads(request.content or b"{}")["rules"]
            except (ValueError, KeyError, TypeError):
                return _json(400, {"message": "ongeldige aanvraag"})
            if not isinstance(rules, list) or not all(isinstance(r, str) for r in rules):
                return _json(400, {"message": "ongeldige aanvraag"})
            self.user_rules = list(rules)
            self.writes.append(list(rules))
            return httpx.Response(200)
        return _json(404, {"message": "onbekende route"})


TAILSCALE_MODES = ("verbonden", "verlopen_sleutel", "ingetrokken", "storing", "time_out")
CLOUDFLARED_MODES = ("verbonden", "verlopen_sleutel", "tunnel_weg", "publiek_beheerdoel", "storing", "time_out")
#: verzonnen testgeheim: de dienst bewaart het alleen in de kluis; het mag nergens in antwoord of log voorkomen
CLOUDFLARED_TOKEN = "sim-tunnel-token-GEHEIM-4711"


def _iso_in(days: float) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


class TailscaleFake(_Sim):
    """Tailscale LocalAPI ``GET /localapi/v0/status`` (alleen lezen, zonder account-sleutel; ADR-0019).

    ``ingetrokken``: ``BackendState: NeedsLogin`` en alle sleutels ``Expired``."""

    def __init__(self, host: str = "tailscale.sim") -> None:
        super().__init__(host)
        self.mode = "verbonden"
        self.modes = TAILSCALE_MODES
        self.expiry_days: float | None = None  # eigen verloop (negatief = al verlopen)
        self.hidden: set[str] = set()  # peers die uit het antwoord verdwijnen

    def _authorized(self, request: httpx.Request) -> bool:
        return True  # de LocalAPI vraagt geen account-sleutel

    def _unauthorized(self) -> httpx.Response:  # pragma: no cover - nooit nodig
        return _json(403, {})

    def _route(self, request: httpx.Request) -> httpx.Response:
        if request.method != "GET" or request.url.path != "/localapi/v0/status":
            return _json(404, {"message": "onbekende route"})
        revoked = self.mode == "ingetrokken"
        expiry = _iso_in(
            self.expiry_days if self.expiry_days is not None else 3 if self.mode == "verlopen_sleutel" else 90
        )

        def node(name: str, ip: str, online: bool) -> dict[str, Any]:
            return {
                "HostName": name,
                "TailscaleIPs": [ip],
                "Online": online and not revoked,
                "LastSeen": _iso_in(0),
                "KeyExpiry": expiry,
                "Expired": revoked,
            }

        return _json(
            200,
            {
                "Version": "1.80.0-sim",
                "BackendState": "NeedsLogin" if revoked else "Running",
                "Self": node("hub-sim", "100.64.0.1", True),
                "Peer": {
                    k: v
                    for k, v in {
                        "nodekey:aaaa1111": node("laptop-sim", "100.64.0.2", True),
                        "nodekey:bbbb2222": node("telefoon-sim", "100.64.0.3", False),
                    }.items()
                    if v["HostName"] not in self.hidden
                },
            },
        )


class CloudflaredFake(_Sim):
    """Cloudflared-connector: ``GET /ready`` (metrics-server) en ``GET /config`` (ingress). Alleen lezen.

    Het certificaatverloop is geen bekende leesroute van upstream; de simulator geeft het als optioneel veld
    ``certExpiresAt`` (NIET GEVALIDEERD, ADR-0019). Een ingesteld token wordt nooit teruggegeven of gelogd."""

    def __init__(self, host: str = "cloudflared.sim") -> None:
        super().__init__(host)
        self.mode = "verbonden"
        self.modes = CLOUDFLARED_MODES
        self.ingress: list[dict[str, Any]] | None = None  # eigen ingress (proef)

    def _authorized(self, request: httpx.Request) -> bool:
        return True  # /ready en /config werken zonder token; een voorgeschakelde proxy mag er een eisen

    def _unauthorized(self) -> httpx.Response:  # pragma: no cover - nooit nodig
        return _json(403, {})

    def _route(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method != "GET":
            return _json(405, {"message": "alleen lezen in de simulator"})
        if path == "/ready":
            down = self.mode == "tunnel_weg"
            return _json(
                503 if down else 200,
                {"status": 503 if down else 200, "readyConnections": 0 if down else 4, "connectorId": "sim-connector"},
            )
        if path == "/config":
            ingress: list[dict[str, Any]] = [
                {"hostname": "media.sim.example", "service": "http://emby.sim:8096"},
                {"service": "http_status:404"},
            ]
            if self.mode == "publiek_beheerdoel":
                ingress.insert(1, {"hostname": "truenas.sim.example", "service": "https://truenas.sim:443"})
                ingress.insert(
                    1, {"hostname": "sso.sim.example", "path": "/if/admin/.*", "service": "http://authentik.sim"}
                )
            body: dict[str, Any] = {"version": 3, "config": {"ingress": self.ingress or ingress}}
            if self.mode == "verlopen_sleutel":
                body["certExpiresAt"] = _iso_in(3)
            elif self.mode != "publiek_beheerdoel":
                body["certExpiresAt"] = _iso_in(90)
            return _json(200, body)
        return _json(404, {"message": "onbekende route"})


def asgi_app(fake: _Sim) -> Any:
    """De nep als ASGI-app (uvicorn, E2E) plus ``/sim/state`` (``{"mode": ...}``) en ``/sim/requests``."""

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        body = b""
        while True:
            msg = await receive()
            body += msg.get("body", b"")
            if not msg.get("more_body"):
                break
        path, qs = scope["path"], scope.get("query_string", b"").decode()
        if path == "/sim/state" and scope["method"] == "POST":
            mode = json.loads(body or b"{}").get("mode")
            if mode not in fake.modes:
                await _send(send, 400, {"detail": f"mode moet een van {fake.modes} zijn"})
                return
            fake.mode = mode
            await _send(send, 200, {"mode": fake.mode})
            return
        if path == "/sim/requests":
            await _send(send, 200, fake.requests)
            return
        headers = {k.decode(): v.decode() for k, v in scope["headers"]}
        req = httpx.Request(scope["method"], f"http://{fake.host}{path}?{qs}", headers=headers, content=body)
        try:
            resp = fake.handle(req)
        except httpx.TimeoutException:
            await asyncio.sleep(60)  # geen antwoord: de aanroeper loopt op zijn eigen time-out
            return
        await _send(send, resp.status_code, None, resp)

    return app


async def _send(send: Any, status: int, payload: Any, resp: httpx.Response | None = None) -> None:
    raw = resp.content if resp is not None else json.dumps(payload).encode()
    extra = (
        [(k.encode(), v.encode()) for k, v in resp.headers.items() if k.lower() not in ("content-length",)]
        if resp
        else [(b"content-type", b"application/json")]
    )
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [*extra, (b"content-length", str(len(raw)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": raw})
