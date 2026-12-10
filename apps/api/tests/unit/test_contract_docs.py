"""Contract 1.4 (kop, §10, §11; C1.4-ALG-01, eerder C1.3-HCH-14, C1.3-ALG-01/-02): de kopieën van het platformcontract
en van de conformiteitslijsten zijn byte-gelijk aan de bron (``ai-server-manager``, ``contracts 1.4``, vaste bron-commit) en
``docs/platform-v2/EVIDENCE.json`` volgt §11 van 1.3 (vaste statussen en validatiewaarden, nooit
``Gereed``/``Geslaagd``, nooit een lege ``validatie``, ``Niet getest`` alleen bij ``Niet gestart``, een
``NIET GEVALIDEERD (…)`` in ``blokkade`` staat ook in ``validatie``; contractpunten ``C1.3-HCH-<nn>`` en reviews
``REVIEW-home-control-hub-…`` mogen een eigen regel hebben)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import REPO_ROOT

PV2 = REPO_ROOT / "docs" / "platform-v2"
#: vaste bron-commit van ai-server-manager (branch ccr-c133d7a0-kuz1cv) waarop de kopieën zijn gemaakt
BRON_COMMIT = "59e30bf8adae4b8fb97fca3d98ae234c9efb7a0d"
#: sha256 van de bronbestanden op die commit; een nieuwe kopie overnemen is een stap van de orkestratie (nooit lokaal
#: aanpassen, ook niet om een link te repareren). Dezelfde pins staan in CONTRACT_HERKOMST.json (tools/contract_kopie.py)
KOPIEEN = {
    "PLATFORM_CONTRACTEN.md": "bdf7c0db1427988625d4f89861c96d92918142ce022102139a6945adb8f96c38",
    "CONTRACT_1.3_CONFORMITEIT.md": "b5ebba073a8fe8beb715d58e6760feae38e33ad445956d107e64840133dd7924",
    # historie (contract 1.3 C1.3-ALG-01: "mag als historie blijven staan"), zelfde bron-commit
    "CONTRACT_1.2_CONFORMITEIT.md": "634941340afd2d9a55846076ab468ea4aacddb32dd8be6a7b92dd113661d39a4",
    "CONTRACT_1.4_CONFORMITEIT.md": "416fc2f6312eaa34c5e5d06d9ea2a0ff22ac92cb47759d4d5a35c3f20377bd22",
}


def _tool() -> Any:
    import importlib.util
    import sys

    name = "hch_contract_kopie"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "tools" / "contract_kopie.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_provenance_file_pins_the_same_commit_and_hashes() -> None:
    herkomst = json.loads((PV2 / "CONTRACT_HERKOMST.json").read_text(encoding="utf-8"))
    assert herkomst["bron_commit"] == BRON_COMMIT and herkomst["bestanden"] == KOPIEEN
    assert herkomst["contract"] == "contracts 1.4" and herkomst["bron_repo"] == "leon/ai-server-manager"
    assert _tool().controleer() == []


def test_drift_tool_detects_a_local_change(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    import shutil

    tool = _tool()
    kopie = tmp_path / "platform-v2"
    kopie.mkdir()
    for naam in [*KOPIEEN, "CONTRACT_HERKOMST.json"]:
        shutil.copy(PV2 / naam, kopie / naam)
    monkeypatch.setattr(tool, "PV2", kopie)
    monkeypatch.setattr(tool, "HERKOMST", kopie / "CONTRACT_HERKOMST.json")
    assert tool.controleer() == []
    pad = kopie / "PLATFORM_CONTRACTEN.md"
    pad.write_bytes(pad.read_bytes().replace(b"contracts 1.4", b"contracts 1.4 (lokaal)", 1))
    assert tool.controleer() == ["PLATFORM_CONTRACTEN.md: inhoud wijkt af van de pin (lokaal aangepast?)"]


#: naast elkaar uitgecheckt (zoals in de bouwomgeving): dan ook rechtstreeks met de werkmap van de bron vergelijken
SOURCE = REPO_ROOT.parent / "ai-server-manager" / "docs" / "platform-v2"

STATUS_WORK = {"Niet gestart", "Bezig", "Geblokkeerd", "N.v.t."}  # 'Gereed' nooit in deze bouwomgeving
STATUS_TEST = {"Niet gestart", "Bezig", "Mislukt", "Geblokkeerd", "N.v.t."}  # 'Geslaagd' nooit
STATUS_DECISION = {"Open", "Ingevuld", "Getest", "Geblokkeerd", "N.v.t."}
NIET_GEVALIDEERD_WAARDEN = {
    "NIET GEVALIDEERD (echte NAS)",
    "NIET GEVALIDEERD (hardware)",
    "NIET GEVALIDEERD (account)",
    "NIET GEVALIDEERD (Mac/Xcode)",
    "NIET GEVALIDEERD (echte Hub)",  # aanvulling C-12 (C12-6)
}
VALIDATION = {
    "Sim-getest",
    "Unit-getest",
    "Intel-iGPU-getest (ontwikkelmachine)",  # nieuw in 1.3
    "Niet getest",  # nieuw in 1.3: alleen bij status 'Niet gestart'
    *NIET_GEVALIDEERD_WAARDEN,
}
VALIDATION_TEST = {"Sim-geslaagd", "Sim-mislukt"}  # alleen Testmatrix-ID's (EX.., JLT-..)
FIELDS = {"id", "status", "validatie", "bewijs", "blokkade", "opmerking", "repo", "bijgewerkt"}
TESTMATRIX = re.compile(r"EX\d{2}|JLT-\d{2}")
BESLUIT = re.compile(r"D\d{2}")
CONTRACTPUNT = re.compile(r"C1\.3-HCH-\d{2}|C1\.3-ALG-\d{2}|C1\.2-[A-Z]+\d+")
REVIEW = re.compile(r"REVIEW-home-control-hub-[a-z0-9][a-z0-9.-]*")
NIET_GEVALIDEERD = re.compile(r"NIET GEVALIDEERD \([^)]*\)")


@pytest.mark.parametrize(("name", "digest"), sorted(KOPIEEN.items()))
def test_contract_copy_is_byte_equal_to_the_source(name: str, digest: str) -> None:
    data = (PV2 / name).read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest, f"{name} wijkt af van de bron op {BRON_COMMIT[:7]}"
    if name == "PLATFORM_CONTRACTEN.md":
        assert b"Versie: `contracts 1.4`" in data
    source = SOURCE / name
    if source.is_file() and not os.environ.get("HCH_SKIP_SOURCE_COMPARE"):
        # wijzigt de bron later, dan faalt deze test lokaal: de kopie (en de hash hierboven) moet dan mee
        assert source.read_bytes() == data, f"{name}: de bron in ai-server-manager is gewijzigd; kopieer opnieuw"


def test_contract_copy_has_no_relative_links_to_the_source_repo() -> None:
    """Kop van het contract: verwijzingen naar de bronrepo staan als tekst ``ai-server-manager:<pad>``; een relatieve
    link zou in deze kopie kapot zijn (A35)."""
    text = (PV2 / "PLATFORM_CONTRACTEN.md").read_text(encoding="utf-8")
    links = re.findall(r"\[[^\]\n]{2,}\]\((?!https?://|#)([^)\s]*(?:\.md|/)[^)\s]*)\)", text)
    assert not links, f"relatieve link(s) in de contractkopie: {links}"


def _items() -> list[dict[str, Any]]:
    data = json.loads((PV2 / "EVIDENCE.json").read_text(encoding="utf-8"))
    assert isinstance(data, list) and data
    return data


def _kind(ident: str) -> str:
    if TESTMATRIX.fullmatch(ident):
        return "test"
    if BESLUIT.fullmatch(ident):
        return "besluit"
    if ident.startswith("C1."):
        assert CONTRACTPUNT.fullmatch(ident), f"{ident}: contractpunt heeft niet de vorm C1.3-HCH-<nn>"
        return "werk"
    if ident.startswith("REVIEW-"):
        assert REVIEW.fullmatch(ident), f"{ident}: review heeft niet de vorm REVIEW-home-control-hub-<onderwerp>"
        return "werk"
    assert re.fullmatch(r"B\d{2}-\d{3}|I\d{2}-\d{2}-\d{2}|APP-\d{2}", ident), f"{ident}: geen Excel-ID"
    return "werk"


def test_evidence_follows_section_11() -> None:
    items = _items()
    ids = [i["id"] for i in items]
    assert len(ids) == len(set(ids))
    for item in items:
        ident = item["id"]
        assert set(item) == FIELDS, ident
        assert item["repo"] == "home-control-hub" and re.fullmatch(r"\d{4}-\d{2}-\d{2}", item["bijgewerkt"])
        kind = _kind(ident)
        statuses = {"test": STATUS_TEST, "besluit": STATUS_DECISION}.get(kind, STATUS_WORK)
        values = VALIDATION | VALIDATION_TEST if kind == "test" else VALIDATION
        assert item["status"] in statuses, (ident, item["status"])
        assert item["status"] not in ("Gereed", "Geslaagd")
        assert item["validatie"].strip(), f"{ident}: een lege validatie is nooit toegestaan (1.3 §11)"
        parts = item["validatie"].split("; ")
        assert all(p in values for p in parts), (ident, item["validatie"])
        assert len(parts) == len(set(parts)), ident
        if item["status"] == "Geblokkeerd" or NIET_GEVALIDEERD_WAARDEN.intersection(parts):
            assert item["blokkade"].strip(), f"{ident}: beschrijf in 'blokkade' wat er nog nodig is"
        if "Niet getest" in parts:
            assert item["status"] == "Niet gestart", f"{ident}: 'Niet getest' alleen bij 'Niet gestart'"
            assert parts == ["Niet getest"] or set(parts) - {"Niet getest"} <= NIET_GEVALIDEERD_WAARDEN, ident


def test_vaste_lijst_is_de_tabel_van_paragraaf_11() -> None:
    """De vaste lijst volgt het contract: een waarde erbij of eraf zonder contracttekst is rood (C12-6: echte Hub)."""
    tekst = (PV2 / "PLATFORM_CONTRACTEN.md").read_text(encoding="utf-8")
    begin = tekst.index("## 11. Bewijs en Excel")
    p11 = tekst[begin : tekst.index("## 12.", begin)]
    in_tabel: set[str] = set()
    for ruw in p11.splitlines():
        regel = ruw.strip()
        if regel.startswith("| `"):
            in_tabel.update(re.findall(r"`([^`]+)`", regel.split(" | ")[0]))
    vast = VALIDATION | VALIDATION_TEST
    assert in_tabel == vast, f"verschil met contract §11: {sorted(in_tabel ^ vast)}"
    assert "NIET GEVALIDEERD (echte Hub)" in NIET_GEVALIDEERD_WAARDEN


def test_niet_gevalideerd_in_blokkade_staat_ook_in_validatie() -> None:
    """1.3 §11: elke ``NIET GEVALIDEERD (…)`` uit ``blokkade`` is een waarde uit de vaste lijst en staat ook in
    ``validatie``."""
    problems = []
    for item in _items():
        parts = item["validatie"].split("; ")
        for found in NIET_GEVALIDEERD.findall(item["blokkade"]):
            if found not in NIET_GEVALIDEERD_WAARDEN:
                problems.append(f"{item['id']}: {found!r} is geen waarde uit de vaste lijst")
            elif found not in parts:
                problems.append(f"{item['id']}: {found!r} staat in blokkade maar niet in validatie")
    assert not problems, "\n".join(problems)


def test_node_red_dienstaccount_staat_in_validatie() -> None:
    """C-12 en N-P6-04: de praktijkproef voor deze vier werkpakketten vraagt een Node-RED-dienstaccount."""
    ids = {"B11-001", "B11-002", "B11-003", "B11-004"}
    gemarkeerd = {item["id"] for item in _items() if "NIET GEVALIDEERD (account)" in item["validatie"].split("; ")}
    assert ids <= gemarkeerd


@pytest.mark.parametrize(
    ("ident", "soort"),
    [
        # N-P6-07 en de I11-controlelijst. P5 §7.6 noemt ook het account voor NetAlertX.
        ("B10-001", "hardware"),
        ("B10-001", "account"),
        ("B10-002", "hardware"),
        ("B10-002", "account"),
        ("I11-11-01", "hardware"),
        ("I11-11-01", "account"),
        ("I11-11-03", "hardware"),
        ("I11-11-03", "account"),
        ("I11-11-04", "hardware"),
        ("I11-11-04", "account"),
        ("I11-11-05", "hardware"),
        ("I11-11-05", "account"),
        ("EX33", "hardware"),
        ("EX33", "account"),
        # DNS op de pilotclient, de host- of routermeting en het goedgekeurde netwerkherstel.
        ("B10-003", "hardware"),
        ("B10-004", "hardware"),
        ("B10-006", "hardware"),
        ("B10-006", "account"),
        ("I12-12-01", "hardware"),
        ("I12-12-04", "hardware"),
        ("I12-12-06", "hardware"),
        ("EX31", "hardware"),
        ("EX32", "hardware"),
        ("C1.3-HCH-10", "account"),
        # N-P6-04, I09 en I10. De SSO-voorstellen lezen Authentik met het dienstaccount.
        ("B11-005", "account"),
        ("B13-003", "account"),
        ("B13-004", "echte NAS"),
        ("C1.3-HCH-06", "echte NAS"),
        ("EX18", "account"),
        ("EX19", "account"),
        # N-P6-06 en ADR-0034 §4. De praktijkcijfers komen via de my_house-viewerkoppeling.
        ("B14-001", "echte NAS"),
        ("B14-001", "account"),
        ("B14-002", "echte NAS"),
        ("B14-002", "account"),
        ("B14-004", "echte NAS"),
        ("B14-004", "account"),
        ("B14-005", "echte NAS"),
        ("B14-005", "account"),
        # De kijkpauzeproef speelt met een Jellyfin-testprofiel om MediaGuard de AV1-taak te laten uitstellen.
        ("B14-003", "account"),
        # EX16 trekt een testsleutel in. De schermlezer- en telefoonproef hoort bij de Peil-review (V-3).
        ("EX16", "account"),
        ("EX16", "hardware"),
        ("REVIEW-home-control-hub-contract-1.3", "hardware"),
        # Gate P3 ronde 7: AdGuard-beheerder (T-22), Gotify-ontvanger bij DNS-uitval, koppelcode van een Hub-beheerder.
        ("I12-12-04", "account"),
        ("I12-12-06", "account"),
        ("EX32", "account"),
        ("C1.3-HCH-02", "account"),
    ],
)
def test_praktijkproef_vermeldt_de_vereiste_markering(ident: str, soort: str) -> None:
    per_id = {item["id"]: item for item in _items()}
    assert f"NIET GEVALIDEERD ({soort})" in per_id[ident]["validatie"].split("; ")


def test_b11_001_note_names_the_installation_user_and_the_uid_1000_measurement_together() -> None:
    """S-P2-320 vervolg (KLEIN-59, A-13): de opmerking bij B11-001 noemt de profielgebruiker niet meer als "uid 1000";
    de eerste zin zegt dat het profiel 568:568 noemt en dat 1000 alleen de meting van de image is."""
    opmerking = next(i for i in _items() if i["id"] == "B11-001")["opmerking"]
    eerste_zin = opmerking.split("; ")[0]
    assert "uid 1000" not in opmerking
    assert "568:568" in eerste_zin and "1000" in eerste_zin


_TEST_REF = re.compile(r"((?:apps/api/tests|tests)/[\w/.-]+\.(?:py|ts|mjs|sh))|(?<![\w/])::(\w+)|(?<=\.py)::(\w+)")


def test_evidence_references_existing_tests() -> None:
    """§11/EERLIJKHEID: elk bewijs moet controleerbaar zijn. Elk genoemd testbestand bestaat en elke genoemde testfunctie
    (``pad::naam``, of ``::naam`` na het vorige pad) staat in dat bestand; geen sjabloonresten zoals ``{T}``. Zo blijft
    EVIDENCE.json niet wijzen naar tests die bij een contractwijziging zijn vervallen (review contract 1.2)."""
    problems: list[str] = []
    for item in _items():
        text = item["bewijs"]
        if re.search(r"\{[A-Za-z_]*\}", text):
            problems.append(f"{item['id']}: sjabloonrest in bewijs")
        last: str | None = None
        for m in _TEST_REF.finditer(text):
            if m.group(1):
                last = m.group(1)
                if not (REPO_ROOT / last).is_file():
                    problems.append(f"{item['id']}: {last} bestaat niet")
                continue
            name = m.group(2) or m.group(3)
            if last is None or not (REPO_ROOT / last).is_file():
                continue
            source = (REPO_ROOT / last).read_text(encoding="utf-8")
            if not re.search(rf"(def |test\(`?'?){re.escape(name)}\b", source):
                problems.append(f"{item['id']}: {last}::{name} bestaat niet")
    assert not problems, "\n".join(problems)


def test_no_session_links_in_docs() -> None:
    """§12 / A2: geen vaste sessielink meer in de eigen docs (de contractkopieën zelf tellen niet mee)."""
    own = [
        p
        for p in (REPO_ROOT / "docs").rglob("*.md")
        if "platform-v2" not in p.parts or p.name in ("README.md", "DELTA_MATRIX.md")
    ]
    own += [REPO_ROOT / "README.md", REPO_ROOT / "CHANGELOG.md"]
    # alle installatiedocumenten, ook NODE_RED_CUSTOM_APP.md (R-TECH-3, S-P2-290)
    own += sorted((REPO_ROOT / "deploy" / "truenas").glob("*.md"))
    assert REPO_ROOT / "deploy" / "truenas" / "NODE_RED_CUSTOM_APP.md" in own
    for p in own:
        text = p.read_text(encoding="utf-8")
        assert "Claude-Session" not in text and "claude.ai/code/session" not in text, p


@pytest.mark.parametrize("afwijking", [False, True])
def test_online_contractcontrole_op_forgejo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, afwijking: bool) -> None:
    config = tmp_path / "forgejo"
    config.mkdir()
    (config / "token").write_text(tmp_path.name, encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.delenv("FORGEJO_TOKEN", raising=False)
    toegang = tmp_path.name
    if afwijking:
        toegang += "-ci"
        monkeypatch.setenv("FORGEJO_TOKEN", toegang)

    docs = PV2
    pin = BRON_COMMIT
    pins = dict.fromkeys(KOPIEEN, pin)
    tak = "ccr-c133d7a0-kuz1cv"
    gelezen = set()

    def bron(verzoek: urllib.request.Request, timeout: int) -> io.BytesIO:
        url = urllib.parse.urlsplit(verzoek.full_url)
        naam = Path(url.path).name
        assert url.scheme == "https" and url.netloc == "git.medialeon.nl"
        assert url.path == f"/api/v1/repos/leon/ai-server-manager/raw/docs/platform-v2/{naam}"
        assert verzoek.get_header("Authorization") == f"token {toegang}"
        assert "Authorization" not in verzoek.headers  # leestoegang gaat niet mee bij een redirect
        assert verzoek.get_header("User-agent")
        assert timeout > 0
        [ref] = urllib.parse.parse_qs(url.query)["ref"]
        assert ref in (pins[naam], tak)
        gelezen.add((naam, ref))
        inhoud = (docs / naam).read_bytes()
        return io.BytesIO(inhoud + b" " if afwijking and ref == pin else inhoud)

    monkeypatch.setattr(urllib.request, "urlopen", bron)
    assert _tool().main(["vergelijk", "--online"]) == int(afwijking)
    assert set(pins.items()) <= gelezen
    if not afwijking:
        assert {(naam, tak) for naam, ref in pins.items() if ref == pin} <= gelezen
