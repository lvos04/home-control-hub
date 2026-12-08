"""Nep-Cloudflared als echte HTTP-dienst voor de E2E. ALLEEN voor tests; geen productiecode.

Bediening via ``POST /sim/state`` ``{"mode": ...}`` (zie ``tests/fakes/netwerk_sims.py``). NIET GEVALIDEERD tegen de
echte dienst (ADR-0019). Het geheim komt nooit in een log of antwoord.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "apps" / "api" / "tests" / "fakes"))

from netwerk_sims import CloudflaredFake, asgi_app

FAKE = CloudflaredFake()
app = asgi_app(FAKE)
