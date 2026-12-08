"""B10-006 (S-P5-35): de events van bevindingen en maatregelvoorstellen tegen de ECHTE Hub-code (envelope en
incidentregels van ``ai-server-manager``), zonder netwerk of database. Overgeslagen als het pakket ``hub`` ontbreekt."""

import uuid
from typing import Any

import pytest

from integrations import APP_ID, events


class _Sink:
    def __init__(self) -> None:
        self.rows: list[Any] = []

    def add(self, row: Any) -> None:
        self.rows.append(row)


def _event(event_type: str, entity: tuple[str, str], payload: dict[str, Any]) -> Any:
    sink = _Sink()
    events.emit(
        sink,  # type: ignore[arg-type]
        event_type=event_type,
        entity_type=entity[0],
        entity_id=entity[1],
        actor_type="system",
        actor_id="home-control-hub:worker",
        trace_id=str(uuid.uuid4()),
        payload=payload,
    )
    return sink.rows[0]


def test_bevinding_wordt_incident_en_markering_herstelt_het():
    envelope = pytest.importorskip("hub.events.envelope", reason="Het pakket hub ontbreekt op het Python-pad.")
    rules = pytest.importorskip("hub.incidents.rules")
    fid = str(uuid.uuid4())

    def signaal(event_type: str, entity: tuple[str, str], payload: dict[str, Any]) -> Any:
        row = _event(event_type, entity, payload)
        env = envelope.EventEnvelope.model_validate(events.envelope(row))  # de inbox van de Hub aanvaardt het
        return rules.classify(
            rules.EventIn(
                stroom="inbox",
                ref=f"inbox:{env.event_id}",
                source_app=APP_ID,
                event_type=env.event_type,
                entity_type=env.entity.type,
                entity_id=env.entity.id,
                payload=env.payload,
                classification=env.classification,
                op=env.timestamp_utc,
            )
        )

    nieuw = signaal(
        "network.security.degraded",
        ("network_security_finding", fid),
        {"ernst": "middel", "regel": "nieuw_apparaat", "categorie": "nieuw_apparaat", "zekerheid": 0.8, "tekst": "x"},
    )
    assert nieuw is not None and nieuw.rol == "probleem" and nieuw.ernst_bron == "middel"
    dicht = signaal(
        "network.security.resolved", ("network_security_finding", fid), {"ernst": "info", "status": "onterecht"}
    )
    assert dicht is not None and dicht.rol == "herstel" and dicht.vingerafdruk == nieuw.vingerafdruk
    advies = signaal(
        "network.security_measure.requested",
        ("network_policy_change", str(uuid.uuid4())),
        {"action_id": None, "executable": False, "risk_claim": "R2", "evidence_ids": [fid]},
    )
    assert advies is None or advies.rol == "info"  # een voorstel is geen incident
