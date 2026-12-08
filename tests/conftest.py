from __future__ import annotations

import pytest

_GHA_ENV_VARS: tuple[str, ...] = (
    "GITHUB_ACTIONS",
    "GITHUB_STEP_SUMMARY",
    "GITHUB_OUTPUT",
    "GITHUB_EVENT_PATH",
    "GITHUB_SHA",
    "GITHUB_HEAD_REF",
    "GITHUB_REF_NAME",
    "GITHUB_REPOSITORY",
)


@pytest.fixture(autouse=True)
def _isolate_github_actions_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent pytest runs inside CI from writing mock scan data to real GHA summaries."""
    for var in _GHA_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
