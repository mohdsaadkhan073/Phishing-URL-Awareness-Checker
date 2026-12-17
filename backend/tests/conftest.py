"""Pytest configuration isolating each test case onto its own temporary SQLite DB."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolated_sqlite_db(tmp_path, monkeypatch):
    db_file = tmp_path / "test_threatscan.db"
    monkeypatch.setenv("THREATSCAN_DB_PATH", str(db_file))
    yield db_file
