"""Nep-AdGuard Home als echte HTTP-dienst voor de E2E. ALLEEN voor tests; geen productiecode.

De vorm volgt de documentatie van AdGuard Home v1.0.2 (zie ADR-0017); bediening via ``POST /sim/state``
``{"mode": "normaal|leeg|storing|time_out|andere_versie"}``. NIET GEVALIDEERD tegen de echte app.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "apps" / "api" / "tests" / "fakes"))

from netwerk_sims import AdGuardFake, asgi_app

FAKE = AdGuardFake()
app = asgi_app(FAKE)
