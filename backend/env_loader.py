"""Minimal, dependency-free `.env` loader for ThreatScan backend configuration."""

from __future__ import annotations

import os
from pathlib import Path
import re

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def load_env_file(env_path: Path, *, override: bool = False) -> list[str]:
    """Load `KEY=VALUE` pairs from `env_path` without exposing or overwriting explicit env vars."""
    if not env_path.is_file():
        return []

    loaded_keys: list[str] = []
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if not _ENV_KEY_RE.match(key):
            continue

        value = raw_value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]

        if override or key not in os.environ:
            os.environ[key] = value
            loaded_keys.append(key)

    return loaded_keys


def load_project_env() -> list[str]:
    """Load `.env` from project root and `backend/` at backend startup outside pytest."""
    if "PYTEST_CURRENT_TEST" in os.environ:
        return []

    backend_dir = Path(__file__).resolve().parent
    root_dir = backend_dir.parent
    loaded: list[str] = []
    for candidate in (root_dir / ".env", backend_dir / ".env"):
        loaded.extend(load_env_file(candidate, override=False))
    return loaded
