"""Client voor de API van AdGuard Home (B10-003), naar het voorbeeld van ``netalertx.py``.

Routes en velden komen uit de documentatie van upstream (ADR-0017, AdGuard Home v1.0.2); een echte AdGuard Home op de
NAS is NIET GEVALIDEERD. **HARDE EIS:** deze client kan alleen lezen. Er is één ``GET``-methode en een vaste lijst
leesroutes (``READ_ROUTES``); een schrijfroute en ``/control/querylog`` (client-IP per vraag) bestaan hier niet.

- Aanmelden: HTTP Basic; het geheim ``gebruiker:wachtwoord`` staat alleen als kluisverwijzing in de bron en wordt nooit
  gelogd. Een foute aanmelding geeft 401 (te bevestigen op de echte app).
- Contract §5: 5 s connect / 15 s read, geen redirects, proxy-variabelen genegeerd, één poging per ronde.
- Strikte vorm: een ontbrekend of verkeerd veld maakt het hele antwoord ``antwoord_ongeldig``; nooit een lege stand
  als "geen DNS-verkeer" bij een fout.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any

import httpx
from sqlalchemy.orm import Session

from ... import __version__
from ...config import Settings
from ...hubclient import HubUrlError, validate_hub_url
from ...models import IntegrationSource
from ...security.vault import Vault

SOURCE_ID = "adguard_home"
MAX_BYTES = 4 * 1024 * 1024
#: de enige routes die deze client aanroept (ADR-0017); alles anders is een programmeerfout
READ_ROUTES = ("/control/status", "/control/stats", "/control/filtering/status")
MAX_TOP = 10

REASONS_NL = {
    "niet_geconfigureerd": "AdGuard Home is nog niet als bron ingesteld (adres ontbreekt).",
    "uitgeschakeld": "De bron AdGuard Home staat uit.",
    "geen_aanmelding": "Er is geen aanmelding voor AdGuard Home opgeslagen.",
    "ongeldig_adres": "Het adres van AdGuard Home is ongeldig.",
    "onbereikbaar": "AdGuard Home is niet bereikbaar.",
    "timeout": "AdGuard Home antwoordde niet op tijd.",
    "aanmelding_geweigerd": "AdGuard Home weigerde de aanmelding (401).",
    "http_5xx": "AdGuard Home gaf een serverfout.",
    "onverwacht_antwoord": "AdGuard Home gaf een onverwacht antwoord.",
    "antwoord_ongeldig": "Het antwoord van AdGuard Home had niet de verwachte vorm; er is niets ingelezen.",
    "antwoord_te_groot": "Het antwoord van AdGuard Home was groter dan toegestaan.",
    "redirect": "AdGuard Home antwoordde met een doorverwijzing; die wordt bewust niet gevolgd.",
    "resolver_gestopt": "De DNS-resolver van AdGuard Home draait niet.",
}


class AdGuardError(Exception):
    def __init__(self, reason: str, http_status: int | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.http_status = http_status

    @property
    def message_nl(self) -> str:
        return REASONS_NL.get(self.reason, "Onbekende fout bij AdGuard Home.")


@dataclass(frozen=True)
class ResolverStatus:
    running: bool
    protection_enabled: bool
    protection_disabled_duration_ms: int
    version: str
    dns_addresses: tuple[str, ...]


@dataclass(frozen=True)
class DnsStats:
    queries_total: int
    blocked_filtering: int
    blocked_safebrowsing: int
    blocked_parental: int
    safesearch_rewrites: int
    top_blocked_domains: dict[str, int]  # geaggregeerd en begrensd; nooit per client

    @property
    def queries_blocked(self) -> int:
        return self.blocked_filtering + self.blocked_safebrowsing + self.blocked_parental


@dataclass(frozen=True)
class FilteringState:
    enabled: bool
    user_rules: tuple[str, ...]


def _invalid() -> AdGuardError:
    return AdGuardError("antwoord_ongeldig", 200)


def _count(data: dict[str, Any], key: str) -> int:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise _invalid()
    return value


def _flag(data: dict[str, Any], key: str) -> bool:
    value = data.get(key)
    if not isinstance(value, bool):
        raise _invalid()
    return value


class AdGuardClient:
    def __init__(
        self, base_url: str, secret: str, settings: Settings, transport: httpx.BaseTransport | None = None
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._basic = "Basic " + base64.b64encode(secret.encode("utf-8")).decode()
        self.settings = settings
        self.transport = transport

    def _get(self, path: str) -> Any:
        if path not in READ_ROUTES:  # harde eis: geen andere route, nooit een schrijfroute
            raise ValueError(f"AdGuard Home: route buiten de leeslijst: {path!r}")
        s = self.settings
        timeout = httpx.Timeout(
            connect=s.http_connect_timeout_s,
            read=s.http_read_timeout_s,
            write=s.http_read_timeout_s,
            pool=s.http_connect_timeout_s,
        )
        headers = {
            "Authorization": self._basic,
            "Accept": "application/json",
            "User-Agent": f"home-control-hub/{__version__}",
        }
        try:
            with httpx.Client(
                base_url=self.base_url,
                timeout=timeout,
                transport=self.transport,
                follow_redirects=False,
                trust_env=False,  # contract §5: proxy-omgevingsvariabelen negeren
                headers=headers,
            ) as client:
                resp = client.send(client.build_request("GET", path), stream=True)
                try:
                    status = resp.status_code
                    body = bytearray()
                    for chunk in resp.iter_bytes():
                        body.extend(chunk)
                        if len(body) > MAX_BYTES:
                            raise AdGuardError("antwoord_te_groot", status)
                finally:
                    resp.close()
        except httpx.TimeoutException as exc:
            raise AdGuardError("timeout") from exc
        except httpx.DecodingError as exc:
            raise AdGuardError("antwoord_ongeldig") from exc
        except httpx.TransportError as exc:
            raise AdGuardError("onbereikbaar") from exc
        if 200 <= status < 300:
            try:
                data = json.loads(body)
            except ValueError as exc:
                raise AdGuardError("antwoord_ongeldig", status) from exc
            if not isinstance(data, dict):
                raise _invalid()
            return data
        if 300 <= status < 400:
            raise AdGuardError("redirect", status)
        if status in (401, 403):
            raise AdGuardError("aanmelding_geweigerd", status)
        if status >= 500:
            raise AdGuardError("http_5xx", status)
        raise AdGuardError("onverwacht_antwoord", status)

    def get_status(self) -> ResolverStatus:
        d = self._get("/control/status")
        duration = d.get("protection_disabled_duration")
        if isinstance(duration, bool) or not isinstance(duration, int | float) or duration < 0:
            raise _invalid()
        version, addresses = d.get("version"), d.get("dns_addresses")
        if not isinstance(version, str) or not isinstance(addresses, list):
            raise _invalid()
        if not all(isinstance(a, str) for a in addresses):
            raise _invalid()
        return ResolverStatus(
            running=_flag(d, "running"),
            protection_enabled=_flag(d, "protection_enabled"),
            protection_disabled_duration_ms=int(duration),
            version=version[:40],
            dns_addresses=tuple(addresses),
        )

    def get_stats(self) -> DnsStats:
        d = self._get("/control/stats")
        top = d.get("top_blocked_domains")
        if not isinstance(top, list):
            raise _invalid()
        domains: dict[str, int] = {}
        for entry in top:
            if not isinstance(entry, dict) or len(entry) != 1:
                raise _invalid()
            ((name, count),) = entry.items()
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise _invalid()
            domains[name[:253]] = count
        stats = DnsStats(
            queries_total=_count(d, "num_dns_queries"),
            blocked_filtering=_count(d, "num_blocked_filtering"),
            blocked_safebrowsing=_count(d, "num_replaced_safebrowsing"),
            blocked_parental=_count(d, "num_replaced_parental"),
            safesearch_rewrites=_count(d, "num_replaced_safesearch"),
            top_blocked_domains=dict(sorted(domains.items(), key=lambda kv: -kv[1])[:MAX_TOP]),
        )
        if stats.queries_blocked > stats.queries_total:
            raise _invalid()
        return stats

    def get_filtering(self) -> FilteringState:
        """De actuele eigen regels: nodig vóór een voorstel (de vorige stand voor het terugdraaien)."""
        d = self._get("/control/filtering/status")
        rules = d.get("user_rules")
        if not isinstance(rules, list) or not all(isinstance(r, str) for r in rules):
            raise _invalid()
        return FilteringState(enabled=_flag(d, "enabled"), user_rules=tuple(rules))


def client_from_source(
    session: Session, settings: Settings, vault: Vault, transport: httpx.BaseTransport | None
) -> AdGuardClient:
    """Bouwt een client uit de bronconfiguratie (adres + ``gebruiker:wachtwoord`` in de vault). Fail-closed."""
    row = session.get(IntegrationSource, SOURCE_ID)
    if row is None or not row.base_url:
        raise AdGuardError("niet_geconfigureerd")
    if not row.enabled:
        raise AdGuardError("uitgeschakeld")
    try:
        base = validate_hub_url(
            row.base_url, settings.allow_loopback_hub, label="Het AdGuard Home-adres", allow_path=True
        )
    except HubUrlError as exc:
        raise AdGuardError("ongeldig_adres") from exc
    secret = vault.get(session, row.credential_ref) if row.credential_ref else None
    if not secret or ":" not in secret:
        raise AdGuardError("geen_aanmelding")
    return AdGuardClient(base, secret, settings, transport=transport)
