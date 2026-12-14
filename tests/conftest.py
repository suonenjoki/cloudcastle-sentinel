"""Shared pytest fixtures resetting synthetic state between tests."""

from __future__ import annotations

import pytest

from cloudcastle_sentinel.orchestration.hitl import DEFAULT_APPROVAL_GATE
from cloudcastle_sentinel.synthetic_estate import DEFAULT_ESTATE


@pytest.fixture(autouse=True)
def _reset_synthetic_singletons() -> None:
    """Ensure deterministic synthetic estate and HITL state for every test."""
    DEFAULT_ESTATE.reset()
    DEFAULT_APPROVAL_GATE.reset()
