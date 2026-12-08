"""Worker: koppelen met het env-token, de koppeling onderhouden (bevestigen, token roteren op verzoek van de Hub,
ondertekende sleutelrotaties pollen; contract 1.3 §3.6–§3.8, §4.5), outbox pushen, Authentik synchroniseren (B13-004),
Node-RED uitlezen (B11: momentopnamen, flowbeleid, isolatiemeting — alleen lezen), eigen events aanbieden aan flows,
verlopen noodactivaties, claims, proefruns en herstelvoorstellen sluiten en opruimen (idempotency, JWT-replaycache,
oude Authentik-events, afgehandelde afleveringen).

Na elke ronde schrijft de worker een **hartslag** in ``service_state`` (``worker_hartslag``: tijd, duur, mislukte
stappen, laatste geslaagde push); de connector-health leest die als de vaste checks ``worker`` en ``jobs`` (contract
1.3 §6: zo herkent de Hub "geeft 200 maar voert geen jobs uit")."""

from __future__ import annotations

import logging
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx
from sqlalchemy.exc import DBAPIError

from . import events
from .config import Settings
from .db import Database
from .domains.automation import inbox as flow_inbox
from .domains.automation import restore as flow_restore
from .domains.automation import simulate as flow_simulate
from .domains.automation import snapshots as flow_snapshots
from .domains.energy.alerts import notify_changes
from .domains.energy.meters import refresh_inventory
from .domains.energy.readings import LIVE_MAX_AGE
from .domains.energy.usage_sync import sync_usage
from .domains.network import dns as network_dns
from .domains.network import findings as network_findings
from .domains.network import ingest as network_ingest
from .domains.network import vpn as network_vpn
from .domains.sso import authaudit
from .domains.sso.authentik.client import AuthentikError, client_from_source
from .domains.sso.service import close_expired_activations
from .enrollment import EVENTS_INBOX_PATH, HubLink
from .hubclient import HubClient
from .hublink_store import HubLinkStore
from .idempotency import purge_expired
from .logfilter import db_error_text
from .security.replay import purge_expired as purge_jti
from .security.secrets import enroll_public_jwk, ensure_secrets, load_identity, load_vault_key
from .security.vault import Vault
from .timeutil import iso, utcnow

log = logging.getLogger("integrations.worker")


#: sleutel in service_state met de hartslag van de worker (geen geheimen)
HEARTBEAT_KEY = "worker_hartslag"
#: de isolatie van Node-RED wordt ruim binnen de houdbaarheid van een meting (15 minuten) opnieuw gemeten
ISOLATION_INTERVAL_S = 300.0


@dataclass
class WorkerState:
    last_purge: float = 0.0
    next_authentik_sync: float = 0.0
    next_node_red_sync: float = 0.0
    next_isolation_check: float = 0.0
    next_network_sync: float = 0.0
    next_energy_sync: float = 0.0
    next_meter_read: float = 0.0
    energy_sync_ok: bool = True
    last_push_ok: str | None = None
    stats: dict[str, int] = field(
        default_factory=lambda: {
            "pushed": 0,
            "push_failed": 0,
            "closed_activations": 0,
            "authentik_syncs": 0,
            "node_red_syncs": 0,
            "node_red_sync_failed": 0,
            "flow_events": 0,
            "network_syncs": 0,
            "network_sync_failed": 0,
            "dns_syncs": 0,
            "dns_sync_failed": 0,
            "vpn_syncs": 0,
            "vpn_sync_failed": 0,
            "findings_created": 0,
            "findings_failed": 0,
            "tunnel_syncs": 0,
            "tunnel_sync_failed": 0,
        }
    )


class Worker:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None) -> None:
        self.settings = settings
        ensure_secrets(settings.secrets_dir)
        self.vault = Vault(load_vault_key(settings.secrets_dir))
        self.db = Database(settings.database_url)
        self.hub = HubClient(settings, transport=transport)
        self.transport = transport
        self.store = HubLinkStore(settings.secrets_dir)
        self.hublink = HubLink(
            settings,
            self.store,
            enroll_public_jwk(load_identity(settings.secrets_dir)),
            self.hub,
            self.db,
            self.vault,
        )
        self.state = WorkerState()
        self._started = False

    def start_step(self) -> None:
        """Eén keer per proces (§3.5/§3.6 stap 5): oude koppeling overzetten, onderbroken pogingen afsluiten."""
        if self._started:
            return
        if not self.hublink.ensure_migrated():
            return  # database nog niet bereikbaar: volgende ronde opnieuw (tot dan wordt er niet gekoppeld)
        self.hublink.recover_after_restart(process="worker")
        self._started = True

    def enroll_step(self) -> None:
        if not self._started:
            return
        self.hublink.env_tick(str(uuid.uuid4()))

    def link_step(self) -> None:
        if self._started:
            self.hublink.maintenance_tick(str(uuid.uuid4()))

    def push_step(self) -> None:
        if not self.store.read().linked:
            return  # niet gekoppeld: events blijven 'pending' (geen poging geteld); de Hub kan ook pollen
        trace = str(uuid.uuid4())
        with self.db.sessions() as s:
            for ev in events.due_for_push(s):
                try:
                    resp = self.hublink.call("POST", EVENTS_INBOX_PATH, json_body=events.envelope(ev), trace_id=trace)
                except httpx.HTTPError as exc:
                    resp, err = None, type(exc).__name__
                else:
                    err = "niet_gekoppeld" if resp is None else f"http_{resp.status_code}"
                if resp is None and err == "niet_gekoppeld":
                    break  # intussen ontkoppeld of ingetrokken (bv. 401 + services/self 401): niets meer pushen
                ok = resp is not None and resp.status_code in (200, 201, 202, 204)  # 200 = al ontvangen (duplicaat)
                if resp is not None and resp.status_code == 409:
                    events.mark_conflict(ev)  # bron_id_conflict: andere inhoud onder dezelfde sleutel (zichtbaar)
                    self.state.stats["push_failed"] += 1
                elif ok:
                    events.mark_delivered(ev)
                    self.state.stats["pushed"] += 1
                else:
                    events.mark_failed(ev, err)
                    self.state.stats["push_failed"] += 1
                if resp is not None and resp.status_code == 401:
                    break  # de koppeling is (mogelijk) ingetrokken; services/self is al gevraagd
            s.commit()

    def authentik_step(self, now: float) -> None:
        """B13-004: events en rechtenkaart uit Authentik lezen (alleen als de bron ingesteld en aan staat)."""
        interval = self.settings.authentik_sync_interval_s
        if interval <= 0 or now < self.state.next_authentik_sync:
            return
        self.state.next_authentik_sync = now + interval
        with self.db.sessions() as s:
            try:
                client = client_from_source(s, self.settings, self.vault, self.transport)
            except AuthentikError:
                return  # niet ingesteld/uit: niets te doen (de status toont dat al)
            authaudit.sync(s, client, ("system", "home-control-hub:worker"), str(uuid.uuid4()))
            s.commit()
        self.state.stats["authentik_syncs"] += 1

    def automation_step(self, now: float) -> None:
        """B11: eigen events aanbieden aan flows, verlopen claims/proefruns/herstelvoorstellen sluiten en — alleen als
        Node-RED als bron is ingesteld en aan staat — flows uitlezen (momentopname, flowbeleid) en de isolatie meten.
        Deze stap schrijft nooit naar Node-RED."""
        moment = utcnow()
        trace = str(uuid.uuid4())
        with self.db.sessions() as s:
            self.state.stats["flow_events"] += flow_inbox.feed_own_outbox(s, moment, trace)
            flow_inbox.release_expired(s, moment, trace)
            flow_simulate.expire_runs(s, moment)
            flow_restore.expire(s, moment)
            s.commit()
        interval = self.settings.node_red_sync_interval_s
        if interval <= 0 or now < self.state.next_node_red_sync:
            return
        self.state.next_node_red_sync = now + interval
        with self.db.sessions() as s:
            if not flow_snapshots.configured(s):
                return  # niet ingesteld/uit: niets te doen (de status toont dat al)
            result = flow_snapshots.sync(s, self.settings, self.vault, self.transport, trace_id=trace)
            s.commit()
            self.state.stats["node_red_syncs" if result.ok else "node_red_sync_failed"] += 1
            if now >= self.state.next_isolation_check:
                self.state.next_isolation_check = now + ISOLATION_INTERVAL_S
                flow_snapshots.run_isolation_check(s, self.settings, self.vault, self.transport, trace_id=trace)
                s.commit()

    def network_step(self, now: float) -> None:
        """B10: apparaten, adreshistorie en signalen uit NetAlertX lezen (alleen als de bron is ingesteld en aan staat).
        Bij een storing blijft de laatste stand staan en wordt de bron ``degraded``/``unknown``; er komt geen event."""
        interval = self.settings.network_sync_interval_s
        if interval <= 0 or now < self.state.next_network_sync:
            return
        self.state.next_network_sync = now + interval
        try:  # NetAlertX en AdGuard Home vallen onafhankelijk van elkaar uit (EX32: bewaking binnen één ronde)
            with self.db.sessions() as s:
                result = network_ingest.sync(s, self.settings, self.vault, self.transport, utcnow(), str(uuid.uuid4()))
                s.commit()
            if result is not None:
                self.state.stats["network_syncs" if result.ok else "network_sync_failed"] += 1
        except Exception as exc:
            self.state.stats["network_sync_failed"] += 1
            log.warning("NetAlertX-stap mislukt (%s)", type(exc).__name__)
        with self.db.sessions() as s:  # AdGuard Home: alleen lezen, geaggregeerd
            dns_result = network_dns.sync(s, self.settings, self.vault, self.transport, utcnow(), str(uuid.uuid4()))
            s.commit()
        if dns_result is not None:
            self.state.stats["dns_syncs" if dns_result.ok else "dns_sync_failed"] += 1
        # Tailscale en Cloudflared (S-P5-34): alleen lezen; elk met eigen sessie zodat de een de ander niet blokkeert
        for name, run in (
            ("vpn", lambda s, n, t: network_vpn.sync_tailscale(s, self.settings, self.transport, n, t)),
            (
                "tunnel",
                lambda s, n, t: network_vpn.sync_cloudflared(s, self.settings, self.vault, self.transport, n, t),
            ),
        ):
            try:
                with self.db.sessions() as s:
                    res = run(s, utcnow(), str(uuid.uuid4()))
                    s.commit()
                if res is not None:
                    self.state.stats[f"{name}_syncs" if res.ok else f"{name}_sync_failed"] += 1
            except Exception as exc:
                self.state.stats[f"{name}_sync_failed"] += 1
                log.warning("%s-stap mislukt (%s)", name, type(exc).__name__)
        # S-P5-35: de detectieregels op de nieuwe waarnemingen (deterministisch, idempotent; geen taalmodel)
        try:
            with self.db.sessions() as s:
                found = network_findings.evaluate(s, self.settings, utcnow(), str(uuid.uuid4()))
                s.commit()
            self.state.stats["findings_created"] += len(found)
        except Exception as exc:
            self.state.stats["findings_failed"] += 1
            log.warning("Bevindingenstap mislukt (%s)", type(exc).__name__)

    def energy_step(self, now: float) -> bool:
        if now >= self.state.next_energy_sync:
            self.state.next_energy_sync = now + 300
            self.state.energy_sync_ok = False
            with self.db.sessions() as session:
                synced = sync_usage(session, self.settings, self.vault, self.transport, utcnow())
            with self.db.sessions() as session:
                notify_changes(session, utcnow(), self.store.read())
            self.state.energy_sync_ok = synced
        return self.state.energy_sync_ok

    def meter_step(self, now: float) -> None:
        """Ververs het livevermogen los van de uurcijfers, ook als niemand de pagina opent."""
        if now >= self.state.next_meter_read:
            self.state.next_meter_read = now + LIVE_MAX_AGE.total_seconds() / 2
            with self.db.sessions() as session:
                refresh_inventory(session, self.settings, self.vault, self.transport)

    def housekeeping_step(self, now: float) -> None:
        with self.db.sessions() as s:
            self.state.stats["closed_activations"] += close_expired_activations(s)
            if now - self.state.last_purge > 3600:
                purge_expired(s)
                purge_jti(s)
                authaudit.purge_old_events(s)
                flow_inbox.purge(s, utcnow())
                network_ingest.purge_history(s, self.settings, utcnow())
                self.state.last_purge = now
            s.commit()

    def run_once(self) -> None:
        now = time.monotonic()
        started = utcnow()
        failed: list[str] = []
        names = (
            "start",
            "koppelen",
            "koppeling",
            "push",
            "authentik",
            "automatisering",
            "netwerk",
            "energie",
            "meters",
            "onderhoud",
        )
        for name, step in zip(
            names,
            (
                self.start_step,
                self.enroll_step,
                self.link_step,
                self.push_step,
                lambda: self.authentik_step(now),
                lambda: self.automation_step(now),
                lambda: self.network_step(now),
                lambda: self.energy_step(now),
                lambda: self.meter_step(now),
                lambda: self.housekeeping_step(now),
            ),
            strict=True,
        ):
            try:
                if step() is False:
                    failed.append(name)
            except DBAPIError as exc:  # KLEIN-32: zonder de DETAIL-regel van PostgreSQL
                failed.append(name)
                log.error("workerstap %s mislukt: %s", name, db_error_text(exc))
            except Exception:  # een fout in één stap mag de andere niet blokkeren
                failed.append(name)
                log.exception("workerstap mislukt")
        self.heartbeat(started, failed)

    def heartbeat(self, started: Any, failed: list[str]) -> None:
        """Hartslag voor de connector-health (§6: ``worker``/``jobs``); best effort (database weg = geen hartslag)."""
        from .models import ServiceState

        if "push" not in failed:
            self.state.last_push_ok = iso(utcnow())
        value = {
            "at": iso(utcnow()),
            "duur_ms": int((utcnow() - started).total_seconds() * 1000),
            "mislukte_stappen": failed,
            "laatste_job_klaar": self.state.last_push_ok,
            "interval_s": self.settings.worker_interval_s,
        }
        try:
            with self.db.sessions() as s:
                row = s.get(ServiceState, HEARTBEAT_KEY)
                if row is None:
                    s.add(ServiceState(key=HEARTBEAT_KEY, value=value))
                else:
                    row.value = value
                s.commit()
        except Exception as exc:
            log.warning("hartslag van de worker niet vastgelegd (%s)", type(exc).__name__)

    def run(self, stop: threading.Event) -> None:
        log.info("worker gestart (interval %.0f s)", self.settings.worker_interval_s)
        while not stop.is_set():
            self.run_once()
            stop.wait(self.settings.worker_interval_s)
        self.db.dispose()
        log.info("worker gestopt")
