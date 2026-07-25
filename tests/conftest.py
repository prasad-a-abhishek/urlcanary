"""Shared pytest fixtures for the urlcanary test suite."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Make sure `src/` is importable when tests run without install.
ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


@pytest.fixture
def default_rules():
    """The default allowlist used in most tests."""
    from urlcanary.allowlist import allowlist_default

    return allowlist_default()


@pytest.fixture
def permissive_rules():
    """An allowlist that lets nearly anything through (no rule violations)."""
    from urlcanary import Allowlist

    return Allowlist()
