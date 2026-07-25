from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def conformant_path() -> Path:
    return FIXTURES / "conformant.cdx.json"


@pytest.fixture
def broken_path() -> Path:
    return FIXTURES / "broken.cdx.json"
