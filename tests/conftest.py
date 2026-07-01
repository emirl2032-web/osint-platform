"""Shared fixtures. The whole suite runs offline (no network) and deterministic."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from osint.core import Settings, discover  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _discover_plugins():
    discover()


@pytest.fixture
def offline_settings(tmp_path) -> Settings:
    return Settings(offline=True, home=tmp_path, cache_ttl=0)


SAMPLE_TEXT = (
    "Beacon to hxxp://malware[.]example[.]com/payload from 185.220.101.5. "
    "Operator email admin@bad-domain.com, fallback C2 evil[.]net. "
    "Sample md5 44d88612fea8a8f36de82e1278abb02f exploiting CVE-2021-44228. "
    "Donations to bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq. Ignore report.pdf."
)
