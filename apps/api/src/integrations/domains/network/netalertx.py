"""Client voor de API van NetAlertX (B10-001/B10-002), naar het voorbeeld van ``automation/nodered.py``.

De routes en velden komen uit de documentatie van upstream (ADR-0017, NetAlertX v26.11.1); een echte NetAlertX op de
NAS is NIET GEVALIDEERD. De dienst **leest alleen** ``GET /devices``.

- Aanmelden: ``Authorization: Bearer <API_TOKEN>``; het token staat alleen als kluisverwijzing in de bron
  (``vault://source/netalertx``) en wordt nooit gelogd. Een fout of ontbrekend token geeft 403 (niet 401).
- Contract §5: 5 s connect / 15 s read, geen redirects, proxy-variabelen genegeerd. Eén poging per ophaalronde: de
  worker haalt de lijst elke ronde opnieuw op, dus een herhaling in de client voegt niets toe.
- Strikte vorm: elk apparaat heeft de verplichte velden (``devMAC``, ``devIP``, ``devStatus``) met de juiste soort
  waarde; een afwijking maakt het hele antwoord ``antwoord_ongeldig``. Nooit een half ingelezen lijst, nooit een lege
  lijst als "geen apparaten" bij een fout.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any

import httpx
from sqlalchemy.orm import Session

from ... import __version__
from ...config import Settings
from ...hubclient import HubUrlError, validate_hub_url
from ...models import IntegrationSource
from ...security.vault import Vault

SOURCE_ID = "netalertx"
MAX_BYTES = 8 * 1024 * 1024
MAC_RE = re.compile(r"^([0-9a-f]{2}[:-]?){5}[0-9a-f]{2}$")

REASONS_NL = {
    "niet_geconfigureerd": "NetAlertX is nog niet als bron ingesteld (adres ontbreekt).",
    "uitgeschakeld": "De bron NetAlertX staat uit.",
    "geen_aanmelding": "Er is geen token voor NetAlertX opgeslagen.",
    "ongeldig_adres": "Het adres van NetAlertX is ongeldig.",
    "onbereikbaar": "NetAlertX is niet bereikbaar.",
    "timeout": "NetAlertX antwoordde niet op tijd.",
    "aanmelding_geweigerd": "NetAlertX weigerde het token (403).",
    "http_5xx": "NetAlertX gaf een serverfout.",
    "onverwacht_antwoord": "NetAlertX gaf een onverwacht antwoord.",
    "antwoord_ongeldig": "Het antwoord van NetAlertX had niet de verwachte vorm; er is niets ingelezen.",
    "antwoord_te_groot": "Het antwoord van NetAlertX was groter dan toegestaan.",
    "redirect": "NetAlertX antwoordde met een doorverwijzing; die wordt bewust niet gevolgd.",
}


class NetAlertXError(Exception):
    def __init__(self, reason: str, http_status: int | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.http_status = http_status

    @property
    def message_nl(self) -> str:
        return REASONS_NL.get(self.reason, "Onbekende fout bij NetAlertX.")


@dataclass(frozen=True)
class DeviceRow:
    mac: str  # genormaliseerd: kleine letters, dubbele punten
    ip: str
    name: str | None
    device_type: str | None
    online: bool


def normalize_mac(raw: str) -> str | None:
    """``AA-BB-..`` / ``aabb..`` / ``AA:BB:..`` -> ``aa:bb:..``; iets anders is ``None`` (geen geldig MAC)."""
    value = raw.strip().lower()
    if not MAC_RE.fullmatch(value):
        return None
    digits = value.replace(":", "").replace("-", "")
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def is_randomized(mac: str) -> bool:
    """Lokaal beheerd bit (tweede teken ``2``, ``6``, ``a`` of ``e``): vaak een privacy-MAC van een telefoon."""
    return mac[1] in "26ae"


def _online(status: str) -> bool:
    # de lijst zegt ``online``; het detail ``On-line`` (ADR-0017): beide tellen als online, ``new`` is nieuw én aanwezig
    return status.strip().lower().replace("-", "") in ("online", "new")


class NetAlertXClient:
    def __init__(
        self, base_url: str, token: str, settings: Settings, transport: httpx.BaseTransport | None = None
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.settings = settings
        self.transport = transport

    def _get(self, path: str) -> Any:
        s = self.settings
        timeout = httpx.Timeout(
            connect=s.http_connect_timeout_s,
            read=s.http_read_timeout_s,
            write=s.http_read_timeout_s,
            pool=s.http_connect_timeout_s,
        )
        headers = {
            "Authorization": f"Bearer {self._token}",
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
                            raise NetAlertXError("antwoord_te_groot", status)
                finally:
                    resp.close()
        except httpx.TimeoutException as exc:
            raise NetAlertXError("timeout") from exc
        except httpx.DecodingError as exc:
            raise NetAlertXError("antwoord_ongeldig") from exc
        except httpx.TransportError as exc:
            raise NetAlertXError("onbereikbaar") from exc
        if 200 <= status < 300:
            try:
                return json.loads(body)
            except ValueError as exc:
                raise NetAlertXError("antwoord_ongeldig", status) from exc
        if 300 <= status < 400:
            raise NetAlertXError("redirect", status)
        if status in (401, 403):
            raise NetAlertXError("aanmelding_geweigerd", status)
        if status >= 500:
            raise NetAlertXError("http_5xx", status)
        raise NetAlertXError("onverwacht_antwoord", status)

    def get_devices(self) -> list[DeviceRow]:
        """``GET /devices``; alles-of-niets: één afwijkend apparaat maakt het hele antwoord ongeldig."""
        data = self._get("/devices")
        raw = data.get("devices") if isinstance(data, dict) else None
        if not isinstance(raw, list):
            raise NetAlertXError("antwoord_ongeldig", 200)
        rows: list[DeviceRow] = []
        seen: set[str] = set()
        for item in raw:
            if not isinstance(item, dict):
                raise NetAlertXError("antwoord_ongeldig", 200)
            mac_raw, ip_raw, status = item.get("devMAC"), item.get("devIP"), item.get("devStatus")
            if not (isinstance(mac_raw, str) and isinstance(ip_raw, str) and isinstance(status, str)):
                raise NetAlertXError("antwoord_ongeldig", 200)
            mac = normalize_mac(mac_raw)
            try:
                ip = str(ipaddress.ip_address(ip_raw.strip()))
            except ValueError:
                mac = None
            if mac is None or mac in seen:
                raise NetAlertXError("antwoord_ongeldig", 200)
            seen.add(mac)
            name, dtype = item.get("devName"), item.get("devType")
            if not all(v is None or isinstance(v, str) for v in (name, dtype)):
                raise NetAlertXError("antwoord_ongeldig", 200)
            rows.append(
                DeviceRow(
                    mac=mac,
                    ip=ip,
                    name=(name or "").strip()[:120] or None if name != "(unknown)" else None,
                    device_type=(dtype or "").strip()[:120] or None,
                    online=_online(status),
                )
            )
        return rows


def client_from_source(
    session: Session, settings: Settings, vault: Vault, transport: httpx.BaseTransport | None
) -> NetAlertXClient:
    """Bouwt een client uit de bronconfiguratie (adres + token in de vault). Fail-closed."""
    row = session.get(IntegrationSource, SOURCE_ID)
    if row is None or not row.base_url:
        raise NetAlertXError("niet_geconfigureerd")
    if not row.enabled:
        raise NetAlertXError("uitgeschakeld")
    try:
        base = validate_hub_url(row.base_url, settings.allow_loopback_hub, label="Het NetAlertX-adres", allow_path=True)
    except HubUrlError as exc:
        raise NetAlertXError("ongeldig_adres") from exc
    token = vault.get(session, row.credential_ref) if row.credential_ref else None
    if not token:
        raise NetAlertXError("geen_aanmelding")
    return NetAlertXClient(base, token, settings, transport=transport)
