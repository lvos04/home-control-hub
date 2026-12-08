"""Gedeelde fixtures: Hub-sleutels/JWT's, een nep-Hub (httpx.MockTransport) en een test-PostgreSQL.

Integratietests gebruiken ``HCH_TEST_DATABASE_URL`` (standaard de gedeelde ontwikkel-PostgreSQL op 127.0.0.1:5432,
database ``hch_test_api``). Er worden nooit echte apps, NAS'en of accounts aangesproken.
"""

from __future__ import annotations

import importlib.util
import os
import secrets
import stat
import sys
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import create_engine, text

from integrations.config import Settings
from tests import netwerk
from tests.fakes.authentik_fake import AuthentikFake
from tests.fakes.node_red_fake import TEST_SERVICE_USER, NodeRedFake, hardening_arguments, hash_password

ADMIN_DB_URL = os.environ.get("HCH_TEST_ADMIN_URL", "postgresql+psycopg://postgres@127.0.0.1:5432/postgres")
TEST_DB_NAME = os.environ.get("HCH_TEST_DB_NAME", "hch_test_api")
REPO_ROOT = Path(__file__).resolve().parents[3]

ENV_TOKEN = "enr_" + ("hchTestEnvToken_" * 3)[:43]  # testwaarde (alleen de nep-Hub kent hem)
PAIR_CODE = "KOPP-ELCO-DE42"  # normaliseert naar 12 Crockford-tekens (O→0, L→1)
HUB_URL = "http://hub.test:30400"
AUTHENTIK_URL = "http://authentik.test:9000"
NODE_RED_URL = "http://nodered.test:1880"
SIM_CLIENT_IP = str(netwerk.TEST_NET_1[10])  # RFC 5737-documentatieadres; alleen voor de rate-limit van de nep-Hub
#: wat een browser bij een formulier-POST van de eigen pagina meestuurt (contract 1.3 §3.7): Origin = schema://Host van
#: de TestClient (``http://testserver``; 'testserver' is een naam zonder punt en dus een toegestane Host)
BROWSER_HEADERS = {"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"}


def _load_sim_hub() -> Any:
    """De Hub-simulator van de dienst-E2E (``tests/e2e/sim_hub.py``) is ook de nep-Hub van deze tests (§3.3 exact)."""
    name = "hch_sim_hub"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "tests" / "e2e" / "sim_hub.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


sim_hub = _load_sim_hub()
HubSim = sim_hub.HubSim
SimKey = sim_hub.SimKey


def _db_url(name: str) -> str:
    base = os.environ.get("HCH_TEST_DATABASE_URL")
    if base:
        return base
    return ADMIN_DB_URL.rsplit("/", 1)[0] + "/" + name


def recreate_database(name: str) -> str:
    eng = create_engine(ADMIN_DB_URL, isolation_level="AUTOCOMMIT")
    with eng.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        c.execute(text(f'CREATE DATABASE "{name}"'))
    eng.dispose()
    return _db_url(name)


envelope_problems = sim_hub.envelope_problems


@dataclass
class HubKeys:
    """De ondertekensleutel van de nep-Hub (gepind bij het koppelen) en hulp om JWT's te maken."""

    sim: Any = field(default_factory=lambda: HubSim())

    @property
    def key(self) -> Any:
        return self.sim.signing

    @property
    def private(self) -> Ed25519PrivateKey:
        return self.key.private  # type: ignore[no-any-return]

    @property
    def jwk(self) -> dict[str, str]:
        return self.key.jwk()  # type: ignore[no-any-return]

    @property
    def kid(self) -> str:
        return str(self.key.kid)

    def jwks(self) -> dict[str, Any]:
        return self.sim.jwks()  # type: ignore[no-any-return]

    def token(
        self,
        roles: list[str] | None = None,
        sub: str = "user-1",
        aud: str = "home-control-hub",
        iss: str = "hub",
        lifetime: int = 60,
        iat_offset: int = 0,
        kid: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> str:
        """Gebruikers-JWT zoals de Hub die maakt (§4.2): ``token_use: user``, ``nbf``, ``jti``."""
        now = int(time.time()) + iat_offset
        claims = {
            "iss": iss,
            "aud": aud,
            "sub": sub,
            "token_use": "user",
            "roles": roles or [],
            "iat": now,
            "nbf": now,
            "exp": now + lifetime,
            "jti": str(uuid.uuid4()),
            **(extra or {}),
        }
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, self.private, algorithm="EdDSA", headers={"kid": kid or self.kid, "typ": "JWT"})


@dataclass
class FakeHub:
    """Nep-Hub (``HubSim`` uit ``tests/e2e/sim_hub.py``) + nep-Authentik + nep-Node-RED voor ``httpx.MockTransport``."""

    keys: HubKeys
    up: bool = True
    authentik_up: bool = True
    authentik: AuthentikFake = field(default_factory=AuthentikFake)
    node_red: NodeRedFake = field(default_factory=NodeRedFake)
    client_ip: str = SIM_CLIENT_IP
    requests: list[httpx.Request] = field(default_factory=list)
    # paden waarvan de Hub het verzoek wél verwerkt maar het antwoord verloren gaat (crash/time-out halverwege)
    drop_response: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        from integrations.security.hubkeys import normalize_code, sha256_hex

        now = time.time()
        Grant = sim_hub.Grant
        self.sim.grants[("token", sha256_hex(ENV_TOKEN))] = Grant(
            "token", sha256_hex(ENV_TOKEN), "home-control-hub", now + 3600
        )
        code = normalize_code(PAIR_CODE)
        self.sim.grants[("koppelcode", sha256_hex(code))] = Grant(
            "koppelcode", sha256_hex(code), "home-control-hub", now + 3600
        )

    @property
    def sim(self) -> Any:
        return self.keys.sim

    @property
    def enroll_requests(self) -> list[dict[str, Any]]:
        return self.sim.enroll_requests  # type: ignore[no-any-return]

    @property
    def inbox(self) -> list[dict[str, Any]]:
        return self.sim.inbox  # type: ignore[no-any-return]

    @property
    def rejected(self) -> list[dict[str, Any]]:
        return self.sim.rejected  # type: ignore[no-any-return]

    def fingerprint(self) -> str:
        return str(self.sim.fingerprint())

    def service_auth(self) -> TokenHeaders:
        """Dienst-JWT van de Hub (§4.3), per mutatie (via ``idem``) een nieuwe."""
        return TokenHeaders(lambda: self.sim.service_jwt())

    def handler(self, request: httpx.Request) -> httpx.Response:
        # een aanmelding alleen met methode en adres in de historie, nooit met het wachtwoord (V-094, R-VEILIG-3)
        self.requests.append(
            httpx.Request(request.method, request.url) if request.url.path == "/auth/token" else request
        )
        url = request.url
        if url.host == "authentik.test":
            if not self.authentik_up:
                raise httpx.ConnectError("verbinding geweigerd", request=request)
            return self.authentik.handle(request)
        if url.host == "nodered.test":
            return self.node_red.handle(request)  # gooit zelf ConnectError als de nep-Node-RED uit staat
        if url.host != "hub.test":
            raise httpx.ConnectError("onbekende host", request=request)
        if not self.up:
            raise httpx.ConnectError("hub offline", request=request)
        headers = {k.lower(): v for k, v in request.headers.items()}
        headers["x-sim-query"] = url.query.decode() if isinstance(url.query, bytes) else str(url.query)
        reply = self.sim.handle(request.method, url.path, headers, request.content, self.client_ip)
        if url.path in self.drop_response:
            self.drop_response.remove(url.path)
            raise httpx.ReadTimeout("antwoord verloren", request=request)
        return httpx.Response(reply.status, json=reply.body, headers=reply.headers)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)


@pytest.fixture
def hub_keys() -> HubKeys:
    return HubKeys()


@pytest.fixture
def fake_hub(hub_keys: HubKeys) -> FakeHub:
    return FakeHub(hub_keys)


@pytest.fixture
def authentik_fake(fake_hub: FakeHub) -> AuthentikFake:
    return fake_hub.authentik


@pytest.fixture
def node_red_fake(fake_hub: FakeHub, tmp_path: Path) -> NodeRedFake:
    """De nep-Node-RED achter ``NODE_RED_URL``; schrijft zijn ``flows_cred.json`` in een eigen tijdelijke datamap."""
    fake_hub.node_red.data_dir = tmp_path / "node-red-data"
    fake_hub.node_red.data_dir.mkdir()
    return fake_hub.node_red


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    d = tmp_path / "appdata"
    d.mkdir()
    return d


# ------------------------------------------------------------------ integratie (PostgreSQL)
@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    try:
        url = recreate_database(TEST_DB_NAME)
    except Exception as exc:  # pragma: no cover - lokaal overslaan, in CI hard falen
        if os.environ.get("CI"):
            pytest.fail(
                f"PostgreSQL niet beschikbaar in CI: {type(exc).__name__} (integratietests mogen niet stil vervallen)"
            )
        pytest.skip(f"PostgreSQL niet beschikbaar: {type(exc).__name__}")
    settings = Settings(database_url=url)
    from integrations.migrations import upgrade

    upgrade(settings)
    yield url


TRUNCATE = (
    "TRUNCATE service_state, idempotency_record, outbox_event, vault_secret, integration_source, audit_event, "
    "sso_admin_account, sso_recovery_method, sso_emergency_access, sso_break_glass_activation, sso_break_glass_drill, "
    "sso_recovery_kit_export, jwt_jti_use, sso_app_setting, sso_group_role_mapping, sso_proposal, "
    "sso_authentik_snapshot, sso_auth_event, sso_anomaly, automation_flow, automation_snapshot, "
    "automation_flow_version, automation_trigger, automation_flow_token, automation_event, automation_delivery, "
    "automation_flow_run, automation_action_request, automation_replay_key, automation_rate_limit, "
    "automation_flow_owner, automation_restore, automation_execution_nonce, energy_usage_interval, "
    "energy_estimate_provenance, energy_tariff, energy_meter_role, energy_meter, energy_workload_reservation, energy_workload, network_security_finding, network_policy_change, network_block_rule, network_dns_query_aggregate, "
    "network_discovery_event, network_address_observation, network_device, network_vpn_peer, network_tunnel_health "
    "RESTART IDENTITY CASCADE"
)


CLEAN_TABLES = [
    t.strip() for t in TRUNCATE.removeprefix("TRUNCATE ").removesuffix(" RESTART IDENTITY CASCADE").split(",")
]


def _clean(url: str) -> None:
    """Snel leegmaken: DELETE (zonder FK-triggers) is ~50x sneller dan TRUNCATE op kleine tabellen; anders TRUNCATE."""
    eng = create_engine(url)
    try:
        with eng.begin() as c:
            c.execute(text("SET LOCAL session_replication_role = replica"))
            for table in CLEAN_TABLES:
                c.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - vaste tabelnamen uit deze module
            c.execute(text("ALTER TABLE outbox_event ALTER COLUMN seq RESTART"))
    except Exception:  # geen superuser: dan de langzame, altijd werkende weg
        with eng.begin() as c:
            c.execute(text(TRUNCATE))
    finally:
        eng.dispose()


@pytest.fixture
def clean_db(database_url: str) -> Iterator[str]:
    _clean(database_url)
    yield database_url


@pytest.fixture
def make_settings(data_dir: Path, clean_db: str) -> Callable[..., Settings]:
    def _make(**overrides: Any) -> Settings:
        base: dict[str, Any] = {
            "data_dir": data_dir,
            "database_url": clean_db,
            "hub_url": None,
            "enrollment_token": None,
            "allow_loopback_hub": False,
        }
        base.update(overrides)
        return Settings(**base)

    return _make


@pytest.fixture
def app_factory(make_settings: Callable[..., Settings], fake_hub: FakeHub) -> Callable[..., Any]:
    from fastapi.testclient import TestClient

    from integrations.app import create_app

    clients: list[TestClient] = []

    def _make(**overrides: Any) -> TestClient:
        app = create_app(make_settings(**overrides), transport=fake_hub.transport)
        client = TestClient(app, headers=BROWSER_HEADERS)
        client.__enter__()
        clients.append(client)
        return client

    yield _make
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def client(app_factory: Callable[..., Any]) -> Any:
    return app_factory()


def pair(client: Any, fake_hub: FakeHub, code: str = PAIR_CODE) -> Any:
    """Koppelen via de koppelcode + vingerafdruk (zoals de statuspagina, §3.7); geeft de uitkomst."""
    return client.app.state.hublink.pair_with_code(
        hub_url=HUB_URL, pairing_code=code, fingerprint=fake_hub.fingerprint(), trace_id=str(uuid.uuid4())
    )


@pytest.fixture
def paired_client(client: Any, fake_hub: FakeHub) -> Any:
    """App die via de koppelcode met de nep-Hub gekoppeld is."""
    outcome = pair(client, fake_hub)
    assert outcome.ok, outcome.code
    return client


@pytest.fixture
def linked(paired_client: Any) -> Any:
    """Korte naam voor de gekoppelde app (de B11-tests gebruiken hem overal)."""
    return paired_client


class TokenHeaders(dict[str, str]):
    """Authorization-header die bij **elk** verzoek (en elke ``idem``/``fresh``) een nieuwe JWT maakt, zoals de Hub:
    een JWT (``jti``) mag voor hooguit één mutatie gebruikt worden (§4.6). Tests die hergebruik willen bewijzen,
    gebruiken een vaste token-tekst."""

    def __init__(self, mint: Callable[[], str]) -> None:
        super().__init__({"Authorization": f"Bearer {mint()}"})
        self.mint = mint

    def items(self) -> Any:  # httpx leest headers via items(): per verzoek een nieuwe JWT
        return {**dict(super().items()), "Authorization": f"Bearer {self.mint()}"}.items()


@pytest.fixture
def auth(hub_keys: HubKeys) -> Callable[..., dict[str, str]]:
    def _auth(*roles: str, sub: str = "user-1") -> dict[str, str]:
        return TokenHeaders(lambda: hub_keys.token(list(roles), sub=sub))

    return _auth


def setup_node_red(
    client: Any,
    fake_hub: FakeHub,
    auth: Callable[..., dict[str, str]],
    *,
    harden: bool = True,
    herstelproef: bool = False,
    flows: list[dict[str, Any]] | None = None,
    credentials: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Zoals de beheerder het doet (besluit C-12): Node-RED zelf beveiligen met een beheerder en het dienstaccount
    (zonder ``credentialSecret``: Node-RED maakt zijn sleutel zelf) en daarna de bron instellen met de aanmelding van
    het dienstaccount. Geeft de testwachtwoorden en de argumenten terug."""
    service_password, admin_password = secrets.token_urlsafe(32), secrets.token_urlsafe(18)
    profile: dict[str, Any] = {
        "arguments": hardening_arguments(
            hash_password(service_password), hash_password(admin_password), herstelproef=herstelproef
        ),
        "beheerwachtwoord": admin_password,
        "dienstwachtwoord": service_password,
    }
    if harden:
        fake_hub.node_red.apply_arguments(profile["arguments"])
    if flows is not None:
        fake_hub.node_red.deploy(flows, credentials)
    r = client.put(
        "/integrations/v1/sources/node_red",
        json={"base_url": NODE_RED_URL, "enabled": True, "credential": f"{TEST_SERVICE_USER}:{service_password}"},
        headers=idem(auth("admin"), **{"If-Match": "*"}),
    )
    assert r.status_code in (200, 201), r.text
    return profile


def fresh(headers: dict[str, str]) -> dict[str, str]:
    """Dezelfde soort token, maar met een nieuwe ``jti`` (per mutatie een nieuwe JWT, §4.6)."""
    if isinstance(headers, TokenHeaders):
        return {**headers, "Authorization": f"Bearer {headers.mint()}"}
    return dict(headers)


def idem(headers: dict[str, str] | None = None, key: str | None = None, **extra: str) -> dict[str, str]:
    base = dict(headers or {})
    if isinstance(headers, TokenHeaders):
        base["Authorization"] = f"Bearer {headers.mint()}"
    return {**base, "Idempotency-Key": key or str(uuid.uuid4()), **extra}


def acl_dataset(monkeypatch: pytest.MonkeyPatch, *, chmod: str, herkend: bool) -> None:
    """Bootst een ZFS-dataset met NFSv4-ACL na (TrueNAS-preset Apps; lokaal niet beschikbaar): elk nieuw bestand krijgt
    0770 uit de overgeërfde ACE's (``aclinherit=passthrough`` negeert de 0600 van open()). ``chmod``: ``werkt``
    (aclmode=passthrough), ``geweigerd`` (aclmode=restricted) of ``genegeerd``. ``herkend``: of de NFSv4-ACL zichtbaar
    is als xattr (``system.nfs4_acl_xdr``). Zelfde nabootsing als in de executor (ai-server-manager 0.1.1)."""
    import errno

    import integrations.security.geheimbestand as geheimbestand

    echte_open, echte_fchmod = os.open, os.fchmod

    def open_acl(path: Any, flags: int, mode: int = 0o777, *args: Any, **kwargs: Any) -> int:
        fd = echte_open(path, flags, mode, *args, **kwargs)
        if flags & os.O_CREAT and stat.S_ISREG(os.fstat(fd).st_mode):
            echte_fchmod(fd, 0o770)
        return fd

    def fchmod_acl(fd: int, mode: int) -> None:
        if chmod == "geweigerd":
            raise PermissionError(errno.EPERM, "Operation not permitted")
        if chmod == "werkt":
            echte_fchmod(fd, mode)

    monkeypatch.setattr(os, "open", open_acl)
    monkeypatch.setattr(os, "fchmod", fchmod_acl)
    monkeypatch.setattr(geheimbestand, "nfs4_acl", lambda fd: herkend)
