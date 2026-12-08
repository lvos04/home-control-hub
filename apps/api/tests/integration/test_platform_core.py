"""Integratie (PostgreSQL): migraties, auth/rollen, foutformaat, Idempotency-Key, ETag, connector, statuspagina."""

from __future__ import annotations

import json
import secrets
import uuid
from typing import Any

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, select, text

from integrations.config import Settings
from integrations.migrations import downgrade, head_revision, upgrade
from integrations.models import IdempotencyRecord, IntegrationSource, VaultSecret, all_models
from integrations.sources import source_ref
from tests.conftest import AUTHENTIK_URL, FakeHub, fresh, idem, recreate_database

pytestmark = pytest.mark.integration


@pytest.mark.parametrize(
    "source_id",
    ["netalertx", "adguard_home", "tailscale", "cloudflared", "router", "truenas_metrics", "mediaguard_encoding"],
)
def test_bronadres_bindt_de_aanmelding(paired_client: Any, auth: Any, source_id: str) -> None:
    url = f"/integrations/v1/sources/{source_id}"

    def put(address: str, **fields: str) -> dict[str, Any]:
        r = paired_client.put(
            url, json={"base_url": address, **fields}, headers=idem(auth("admin"), **{"If-Match": "*"})
        )
        assert r.status_code in (200, 201), r.text
        return r.json()["runtime"]

    original = "https://eerste.test"
    assert put(original, credential=secrets.token_urlsafe(32))["credential_present"]
    assert put(original)["credential_present"]
    assert not put("https://tweede.test")["credential_present"]
    with paired_client.app.state.db.sessions() as db:
        assert db.get(VaultSecret, source_ref(source_id)) is None


def test_adreswissel_bewaart_kluisrij_van_andere_bron(paired_client: Any, auth: Any) -> None:
    url = "/integrations/v1/sources/router"
    c = paired_client

    def headers() -> dict[str, str]:
        return idem(auth("admin"), **{"If-Match": "*"})

    assert c.put(url, json={"base_url": "https://eerste.test"}, headers=headers()).status_code == 201
    foreign = source_ref("authentik")
    with c.app.state.db.sessions.begin() as db:
        c.app.state.vault.put(db, foreign, secrets.token_urlsafe(32))
        db.get(IntegrationSource, "router").credential_ref = foreign
    with c.app.state.db.sessions() as db:
        before = bytes(db.get(VaultSecret, foreign).ciphertext)
    moved = c.put(url, json={"base_url": "https://tweede.test"}, headers=headers())
    assert moved.status_code == 200 and not moved.json()["runtime"]["credential_present"]
    with c.app.state.db.sessions() as db:
        row = db.get(VaultSecret, foreign)
        assert row is not None and bytes(row.ciphertext) == before


# ------------------------------------------------------------------ migraties
def test_migrations_up_down_up_and_no_drift() -> None:
    url = recreate_database("hch_test_migrations")
    settings = Settings(database_url=url)
    upgrade(settings)
    eng = create_engine(url)
    tables = set(inspect(eng).get_table_names())
    assert {"sso_admin_account", "network_device", "automation_flow", "energy_meter", "outbox_event"} <= tables
    with eng.connect() as c:
        labels = {r[0] for r in c.execute(text("SELECT code FROM energy_sample_quality"))}
        assert labels == {"gemeten", "geschat", "onbekend"}
        ctx = MigrationContext.configure(c, opts={"compare_type": True})
        diff = compare_metadata(ctx, all_models().metadata)
    assert diff == [], f"schema-drift tussen modellen en migraties: {diff}"
    downgrade(settings, "base")
    assert set(inspect(eng).get_table_names()) <= {"alembic_version"}
    upgrade(settings)
    with eng.connect() as c:
        assert c.execute(text("SELECT version_num FROM alembic_version")).scalar() == head_revision(settings)
    eng.dispose()


def test_schema_invariants_enforced_by_database(clean_db: str) -> None:
    """Invarianten uit B10/B13/B14 worden door PostgreSQL zelf afgedwongen."""
    eng = create_engine(clean_db)
    bad_statements = [
        # B10-001: geen malware zonder bewijs
        "INSERT INTO network_security_finding (id, category, severity, confidence, evidence, status, detected_by, "
        "created_at, updated_at) VALUES (gen_random_uuid(), 'malware', 'hoog', 0.9, '[]', 'open', 'regel', now(), now())",
        # B13-001: noodaccount niet SSO-only
        "INSERT INTO sso_admin_account (id, system, username, display_name, is_break_glass, login_kind, mfa_status, "
        "mfa_methods, status, notes, version, created_by, updated_by, created_at, updated_at) VALUES "
        "(gen_random_uuid(), 'hub_local', 'x', '', true, 'sso', 'onbekend', '[]', 'actief', '', 1, 't', 't', now(), now())",
        # B14: meter altijd read-only (boiler nooit schakelen)
        "INSERT INTO energy_meter (id, source_id, source_meter_id, display_name, unit, read_only, version, created_at, "
        "updated_at) VALUES (gen_random_uuid(), 'my_house', 'boiler', 'Boiler', 'kWh', false, 1, now(), now())",
        # B14-001: geen CPU-model zonder kalibratie
        "INSERT INTO energy_estimate_provenance (id, method, assumptions, confidence, created_at) VALUES "
        "(gen_random_uuid(), 'cpu_model', '{}', 0.5, now())",
        # netwerkwijzigingen nooit R0/R1
        "INSERT INTO network_policy_change (id, action_kind, risk_class, status, requires_independent_test, "
        "created_at, created_by) VALUES (gen_random_uuid(), 'firewall', 'R1', 'voorstel', true, now(), 't')",
    ]
    for stmt in bad_statements:
        with eng.connect() as c, pytest.raises(Exception, match="check constraint"):
            c.execute(text(stmt))
    eng.dispose()


# ------------------------------------------------------------------ auth, rollen, foutformaat
def test_error_format_and_trace_id(client: Any) -> None:
    tid = str(uuid.uuid4())
    r = client.get("/connector/v1/discover", headers={"X-Trace-Id": tid})
    assert r.status_code == 401
    body = r.json()
    assert set(body) == {"code", "message", "details", "trace_id"}
    assert body["code"] == "unauthorized" and body["trace_id"] == tid and r.headers["X-Trace-Id"] == tid
    assert client.get("/bestaat-niet").json()["code"] == "not_found"


def test_not_paired_is_fail_closed(client: Any, auth: Any) -> None:
    r = client.get("/connector/v1/discover", headers=auth("admin"))
    assert r.status_code == 401 and r.json()["details"]["reason"] == "not_linked"


def test_roles_least_privilege(paired_client: Any, auth: Any) -> None:
    c = paired_client
    assert c.get("/integrations/v1/sso/recovery/overview", headers=auth("admin")).status_code == 200
    r = c.get("/integrations/v1/sso/recovery/overview", headers=auth("operator"))
    assert r.status_code == 403 and r.json()["code"] == "forbidden"
    assert c.get("/integrations/v1/sso/recovery/status", headers=auth("operator")).status_code == 200
    assert c.get("/integrations/v1/sso/recovery/status", headers=auth("viewer")).status_code == 403
    assert c.get("/integrations/v1/sso/app-coverage", headers=auth("viewer")).status_code == 200
    assert c.get("/integrations/v1/sso/app-coverage", headers=auth("kind")).status_code == 403
    r = c.put("/integrations/v1/sources/authentik", json={"base_url": AUTHENTIK_URL}, headers=idem(auth("viewer")))
    assert r.status_code == 403


def test_hub_service_jwt_access(paired_client: Any, fake_hub: FakeHub) -> None:
    svc = fake_hub.service_auth()
    assert paired_client.get("/connector/v1/discover", headers=svc).status_code == 200
    assert paired_client.get("/connector/v1/events", headers=svc).status_code == 200
    # de dienst-JWT geeft geen beheerrechten op het herstelregister
    assert paired_client.get("/integrations/v1/sso/recovery/overview", headers=svc).status_code == 403
    # een service-token (svc_…) wordt inkomend nooit geaccepteerd (§4.3)
    bad = {"Authorization": "Bearer svc_" + "0" * 43}
    r = paired_client.get("/connector/v1/discover", headers=bad)
    assert r.status_code == 401 and r.json()["details"]["reason"] == "service_token_not_accepted"


def test_pinned_keys_work_while_hub_is_down(paired_client: Any, fake_hub: FakeHub, hub_keys: Any) -> None:
    """§4.5: de vertrouwensset zijn de gepinde sleutels; de Hub hoeft niet bereikbaar te zijn en de JWKS wordt niet
    via HTTP opgehaald (die voegt nooit vertrouwen toe)."""
    fake_hub.up = False
    token = {"Authorization": f"Bearer {hub_keys.token(['admin'])}"}
    assert paired_client.get("/connector/v1/discover", headers=token).status_code == 200
    assert not [r for r in fake_hub.requests if r.url.path == "/api/v1/auth/jwks"]
    health = paired_client.get("/connector/v1/health", headers=fake_hub.service_auth()).json()
    keys_check = next(x for x in health["checks"] if x["name"] == "hub_sleutels")
    assert keys_check["status"] == "healthy" and keys_check["detail"]["keyset_fingerprint"] == fake_hub.fingerprint()


# ------------------------------------------------------------------ idempotency en ETag
def test_bronherhaling_van_voor_de_my_house_koppelvelden(paired_client: Any, auth: Any) -> None:
    path = "/integrations/v1/sources/authentik"
    body = {"base_url": AUTHENTIK_URL, "enabled": True}
    headers = idem(auth("admin"))
    first = paired_client.put(path, json=body, headers=headers)
    assert first.status_code == 201

    # De oude dienst nam uitsluitend deze vier configuratievelden en de bron-ID in de verzoekhash op.
    prior = {"source_id": "authentik", **body, "credential": False, "clear_credential": False}
    data = json.dumps({"m": "PUT", "p": path, "b": prior}, sort_keys=True, separators=(",", ":")).encode()
    with paired_client.app.state.db.sessions.begin() as session:
        record = session.scalars(
            select(IdempotencyRecord).where(IdempotencyRecord.key == uuid.UUID(headers["Idempotency-Key"]))
        ).one()
        record.request_hash = paired_client.app.state.vault.request_hmac(data)

    replay = paired_client.put(path, json=body, headers=fresh(headers))
    assert replay.status_code == first.status_code and replay.json() == first.json()


def test_idempotency_required_replay_and_conflict(paired_client: Any, auth: Any) -> None:
    c, h = paired_client, auth("admin")
    body = {"system": "hub_local", "username": "nood", "is_break_glass": True, "login_kind": "lokaal"}
    r = c.post("/integrations/v1/sso/recovery/accounts", json=body, headers=fresh(h))
    assert r.status_code == 400 and r.json()["code"] == "idempotency_key_required"
    r = c.post(
        "/integrations/v1/sso/recovery/accounts", json=body, headers={**fresh(h), "Idempotency-Key": "geen-uuid"}
    )
    assert r.json()["code"] == "idempotency_key_invalid"
    key = str(uuid.uuid4())
    first = c.post("/integrations/v1/sso/recovery/accounts", json=body, headers=idem(h, key))
    second = c.post("/integrations/v1/sso/recovery/accounts", json=body, headers=idem(h, key))
    assert first.status_code == second.status_code == 201
    assert first.json()["id"] == second.json()["id"] and second.headers["Idempotent-Replay"] == "true"
    listing = c.get("/integrations/v1/sso/recovery/accounts", headers=h).json()
    assert len(listing["items"]) == 1  # géén tweede uitvoering
    other = c.post("/integrations/v1/sso/recovery/accounts", json={**body, "username": "ander"}, headers=idem(h, key))
    assert other.status_code == 422 and other.json()["code"] == "idempotency_key_reused"  # foutcatalogus §5 (1.3)
    dup = c.post("/integrations/v1/sso/recovery/accounts", json=body, headers=idem(h))
    assert dup.status_code == 409 and dup.json()["code"] == "conflict"


def test_etag_if_match(paired_client: Any, auth: Any) -> None:
    c, h = paired_client, auth("admin")
    created = c.post(
        "/integrations/v1/sso/recovery/accounts",
        json={"system": "authentik", "username": "akadmin", "login_kind": "beide"},
        headers=idem(h),
    )
    acc_id, etag = created.json()["id"], created.headers["ETag"]
    url = f"/integrations/v1/sso/recovery/accounts/{acc_id}"
    r = c.patch(url, json={"display_name": "Authentik-beheer"}, headers=idem(h))
    assert r.status_code == 428 and r.json()["code"] == "precondition_required"
    ok = c.patch(url, json={"display_name": "Authentik-beheer"}, headers=idem(h, **{"If-Match": etag}))
    assert ok.status_code == 200 and ok.headers["ETag"] != etag
    stale = c.patch(url, json={"display_name": "x"}, headers=idem(h, **{"If-Match": etag}))
    assert stale.status_code == 412 and stale.json()["code"] == "precondition_failed"
    assert c.get(url, headers=h).headers["ETag"] == ok.headers["ETag"]


# ------------------------------------------------------------------ connectorcontract
def test_connector_discover_health_items(paired_client: Any, auth: Any) -> None:
    c, h = paired_client, auth("admin")
    d = c.get("/connector/v1/discover", headers=h).json()
    assert d["app_id"] == "home-control-hub" and d["schema_version"] == "1.0"
    # B11-005: apply bestaat alleen voor acties met apply_status 'vereist_execution_request'; rollback blijft 501
    assert set(d["capabilities"]) == {"read", "propose", "apply", "stream"}
    assert set(d["unavailable_capabilities"]) == {"rollback"}
    assert {a["action_id"]: a["apply_status"] for a in d["actions"]} == {
        "sso.oidc.hub.register": "nog_niet_toepasbaar",
        "sso.sessions.revoke": "nog_niet_toepasbaar",
        "energy.reservations.propose": "alleen_voorstel",
        "automation.flows.restore": "vereist_execution_request",
    }
    assert set(d["domains"]) == {"network", "automation", "sso", "energy"} and d["timestamp_utc"].endswith("Z")
    assert d["limits"]["max_age_s"] == {"source": 900, "health": 900, "energy.coverage": 300}  # contract 1.3 §6.2
    health = c.get("/connector/v1/health", headers=h).json()
    assert health["status"] in ("healthy", "degraded", "down", "unknown")
    names = {x["name"]: x for x in health["checks"]}
    assert names["hub_link"]["status"] == "healthy"  # vaste naam (1.3 §6)
    # niet ingesteld is geen meting: geen check voor bronnen of een leeg herstelregister (1.3 §6, ADR-0014)
    assert "bronnen" not in names and "herstelregister" not in names
    # nog geen hartslag van de worker (geen worker in deze test): onbekend, dus het totaal is nooit groen
    assert names["worker"]["status"] == "unknown" and health["status"] == "unknown"
    items = c.get("/connector/v1/items", params={"type": "source", "limit": 3}, headers=h).json()
    assert len(items["items"]) == 3 and items["next_cursor"]
    rest = c.get(
        "/connector/v1/items", params={"type": "source", "cursor": items["next_cursor"], "limit": 200}, headers=h
    ).json()
    assert len(items["items"]) + len(rest["items"]) == 10 and rest["next_cursor"] is None
    assert all(i["runtime"]["health"]["status"] == "unknown" for i in items["items"] + rest["items"])
    assert c.get("/connector/v1/items", params={"type": "bestaat-niet"}, headers=h).json()["code"] == "invalid_type"
    for built in ("network.device", "network.dns_summary"):  # gebouwd sinds S-P5-37 (ADR-0021)
        r = c.get("/connector/v1/items", params={"type": built}, headers=h)
        assert r.status_code == 200 and isinstance(r.json()["items"], list) and r.json()["next_cursor"] is None
    r = c.get("/connector/v1/items", params={"type": "energy.usage"}, headers=h)
    assert r.status_code == 501 and r.json()["code"] == "capability_unavailable"
    r = c.get("/connector/v1/items", params={"type": "sso.admin_account"}, headers=auth("viewer"))
    assert r.status_code == 403


def test_connector_rollback_honestly_unavailable(paired_client: Any, auth: Any) -> None:
    r = paired_client.post("/connector/v1/rollback", json={}, headers=auth("admin"))
    assert r.status_code == 501 and r.json()["code"] == "capability_unavailable"
    assert paired_client.post("/connector/v1/rollback", json={}, headers=auth("viewer")).status_code == 403


def test_connector_apply_needs_key_and_a_real_execution_request(paired_client: Any, auth: Any) -> None:
    """B11-005: apply voert alleen een ondertekend ExecutionRequest uit; een leeg of los verzoek doet niets."""
    c = paired_client
    r = c.post("/connector/v1/apply", json={}, headers=auth("admin"))
    assert r.status_code == 400 and r.json()["code"] == "idempotency_key_required"
    r = c.post("/connector/v1/apply", json={}, headers=idem(auth("admin")))
    assert r.status_code == 422 and r.json()["code"] == "execution_request_ongeldig"
    for role in ("viewer", "operator"):
        assert c.post("/connector/v1/apply", json={}, headers=idem(auth(role))).status_code == 403


def test_network_has_no_unbuilt_routes_left(paired_client: Any, auth: Any) -> None:
    """S-P5-35: ook ``/network/findings`` is gebouwd; er staat geen 501-stub meer in het netwerkdomein."""
    r = paired_client.get("/integrations/v1/network/capabilities", headers=auth("viewer"))
    assert r.status_code == 200 and r.json()["unavailable_routes"] == {}
    assert paired_client.get("/integrations/v1/network/findings", headers=auth("viewer")).status_code == 200


def test_kostenadvies_zonder_bron_geeft_de_meterreden(paired_client: Any, auth: Any) -> None:
    response = paired_client.get("/integrations/v1/energy/advice", headers=auth("viewer"))
    assert response.status_code == 200
    assert response.json() == {"items": [], "comparable_days": 0, "reason_nl": "geen meter, geen bedrag"}


def test_verbruik_zonder_bron_geeft_geen_leeg_rapport(paired_client: Any, auth: Any) -> None:
    response = paired_client.get("/integrations/v1/energy/usage", headers=auth("viewer"))
    assert response.status_code == 501
    assert response.json()["code"] == "capability_unavailable"
    assert response.json()["details"]["reason"] == "bron_niet_beschikbaar"


def test_domain_structures(paired_client: Any, auth: Any) -> None:
    c, h = paired_client, auth("viewer")
    meters = c.get("/integrations/v1/energy/meters", headers=h)
    assert meters.status_code == 200 and meters.json()["items"] == [] and meters.json()["reason_nl"]
    cov = c.get("/integrations/v1/energy/coverage", headers=h).json()
    roles = {i["role"]: i for i in cov["items"]}
    assert set(roles) == {"p1_net", "boiler_socket", "airco_outdoor", "nas_host"}
    assert all(
        i["measurement_status"] == "onbekend" and i["quality"] == "onbekend" and i["read_only"] for i in cov["items"]
    )
    pol = c.get("/integrations/v1/automation/policy", headers=h).json()
    # B11-001: gemeten tegen een lokale container van de gepinde image (echte NAS: NIET GEVALIDEERD)
    assert "exec" in pol["forbidden_node_types"]
    assert pol["forbidden_node_types_verification"] == "geverifieerd_installatie"
    # B11: niet ingesteld is een eerlijke lege stand met 'ingesteld: false', geen 501 meer en geen verzonnen flows
    flows = c.get("/integrations/v1/automation/flows", headers=h)
    assert flows.status_code == 200 and flows.json()["items"] == [] and flows.json()["ingesteld"] is False
    types = c.get("/integrations/v1/automation/event-types", headers=h)
    assert types.status_code == 200 and types.json()["items"]
    caps = c.get("/integrations/v1/network/capabilities", headers=h).json()
    assert {s["source_id"] for s in caps["sources"]} == {
        "netalertx",
        "adguard_home",
        "tailscale",
        "cloudflared",
        "router",
    }
    apps = {a["app_id"]: a for a in c.get("/integrations/v1/sso/app-coverage", headers=h).json()["items"]}
    # B13-003: eigen apps niet aannemen (in de broncode gecontroleerd), standaard overal de eigen login
    assert {apps[x]["oidc_support"] for x in ("mediaguard", "media-source-optimizer", "my_house")} == {
        "niet_ondersteund"
    }
    assert all(
        a["setting"]["login_mode"] == "native" and a["trusted_header_sso"] == "niet_toegestaan" for a in apps.values()
    )


def test_source_config_vault_and_probe(paired_client: Any, auth: Any, fake_hub: FakeHub) -> None:
    c, h = paired_client, auth("admin")
    r = c.put(
        "/integrations/v1/sources/authentik",
        json={"base_url": "http://127.0.0.1:9000", "enabled": True},
        headers=idem(h),
    )
    assert r.status_code == 422  # loopback wijst naar de container zelf
    r = c.put(
        "/integrations/v1/sources/authentik",
        json={"base_url": AUTHENTIK_URL, "enabled": True, "credential": "ak-api-token-abcdefgh1234"},
        headers=idem(h),
    )
    assert r.status_code == 201
    view = r.json()["runtime"]
    assert view["credential_present"] and view["credential_last4"] == "1234" and "ak-api-token" not in r.text
    assert view["health"]["status"] == "unknown"
    p = c.post("/integrations/v1/sources/authentik/probe", headers=idem(h)).json()
    assert p["status"] == "healthy" and p["reason_code"] == "liveness_ok"
    fake_hub.authentik_up = False
    p = c.post("/integrations/v1/sources/authentik/probe", headers=idem(h)).json()
    assert p["status"] == "down" and p["reason_code"] == "onbereikbaar"
    r = c.post("/integrations/v1/sources/netalertx/probe", headers=idem(h))
    assert r.status_code == 501 and r.json()["code"] == "capability_unavailable"
    # update zonder If-Match → 428
    r = c.put("/integrations/v1/sources/authentik", json={"base_url": AUTHENTIK_URL}, headers=idem(h))
    assert r.status_code == 428
    with c.app.state.db.sessions() as s:
        raw = s.execute(text("SELECT ciphertext FROM vault_secret WHERE ref='vault://source/authentik'")).scalar()
        assert raw is not None and b"ak-api-token" not in raw
        idem_rows = s.execute(text("SELECT response_body::text, request_hash FROM idempotency_record")).all()
        assert all("ak-api-token" not in (row[0] or "") for row in idem_rows)


def test_stale_probe_is_never_shown_as_healthy(paired_client: Any, auth: Any, fake_hub: FakeHub) -> None:
    """Review contract 1.2 (ADR-0013; 05_OPERATIES "nooit healthy op stale cache"): een 'healthy'-meting ouder dan
    15 min is in de API, de connector-items, de connector-health en op de statuspagina 'unknown' (meting_verouderd),
    nooit de laatst bekende stand. Eerder gold die grens alleen op de statuspagina."""
    c, h = paired_client, auth("admin")
    r = c.put("/integrations/v1/sources/authentik", json={"base_url": AUTHENTIK_URL, "enabled": True}, headers=idem(h))
    assert r.status_code == 201
    assert c.post("/integrations/v1/sources/authentik/probe", headers=idem(h)).json()["status"] == "healthy"

    def view() -> dict[str, Any]:
        return dict(c.get("/integrations/v1/sources/authentik", headers=h).json()["runtime"]["health"])

    def connector() -> tuple[dict[str, Any], dict[str, Any]]:
        items = c.get("/connector/v1/items", params={"type": "source"}, headers=fake_hub.service_auth()).json()
        item = next(i for i in items["items"] if i["source_id"] == "authentik")["runtime"]["health"]
        health = c.get("/connector/v1/health", headers=fake_hub.service_auth()).json()
        return item, next(x for x in health["checks"] if x["name"] == "bronnen")

    fresh_view = view()
    assert (fresh_view["status"], fresh_view["reason_code"]) == ("healthy", "liveness_ok")
    item, bronnen = connector()
    assert item["status"] == "healthy" and bronnen["detail"]["healthy"] == 1 and bronnen["detail"]["verouderd"] == 0
    with c.app.state.db.sessions() as s:  # de meting 16 minuten laten verouderen
        s.execute(text("UPDATE integration_source SET last_probe_at = now() - interval '16 minutes'"))
        s.commit()
    stale = view()
    assert (stale["status"], stale["reason_code"]) == ("unknown", "meting_verouderd")
    assert stale["observed_at"] is not None and stale["detail"] == {"max_leeftijd_s": 900}
    item, bronnen = connector()
    assert (item["status"], item["reason_code"]) == ("unknown", "meting_verouderd")
    assert bronnen["status"] == "unknown" and bronnen["reason_code"] == "meting_verouderd"
    assert bronnen["detail"]["healthy"] == 0 and bronnen["detail"]["verouderd"] == 1
    assert "laatst bekend" in c.get("/").text  # statuspagina: 'verouderd (laatst bekend …)', nooit Gezond
    # uitgeschakeld blijft 'uitgeschakeld' (ook met een oude meting)
    etag = c.get("/integrations/v1/sources/authentik", headers=h).json()["runtime"]["etag"]
    r = c.put(
        "/integrations/v1/sources/authentik",
        json={"base_url": AUTHENTIK_URL, "enabled": False},
        headers=idem(h, **{"If-Match": etag}),
    )
    assert r.status_code == 200 and r.json()["runtime"]["health"]["reason_code"] == "uitgeschakeld"


# ------------------------------------------------------------------ gezondheid en statuspagina
def test_healthz_readyz_without_auth(client: Any) -> None:
    assert client.get("/healthz").json()["status"] == "ok"
    r = client.get("/readyz")
    assert r.status_code == 200 and {c["name"] for c in r.json()["checks"]} == {"database", "migraties", "geheimen"}


def test_status_page_not_paired(client: Any) -> None:
    r = client.get("/")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    html = r.text
    assert (
        'lang="nl"' in html and "Niet gekoppeld" in html and "Koppelcode" in html and "Vingerafdruk van de Hub" in html
    )
    assert "default-src 'none'" in r.headers["Content-Security-Policy"] and "<script" not in html
    assert r.cookies.get("hch_csrf")
