"""Общие фикстуры и маркеры pytest."""

from __future__ import annotations

import pytest


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "root: тесты, которым нужны root или CAP_NET_RAW",
    )
    config.addinivalue_line(
        "markers",
        "benchmark: микробенчмарки (скорость разбора)",
    )
