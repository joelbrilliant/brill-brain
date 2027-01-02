"""Pytest configuration, fast SQLite lock timeouts, and session-cached fixtures for brill-brain."""
from __future__ import annotations

from functools import wraps
from pathlib import Path
import sys
from typing import Any, Callable

import pytest

_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

from _helpers import (  # noqa: E402
    REPO_ROOT,
    cleanup_session_resources,
    export_git_revision,
    get_built_root_bundle,
    run_in_rev as _run_in_rev,
)
from brill_brain import store  # noqa: E402
from brill_brain.sessions import store as sstore  # noqa: E402

_FAST_LOCK_TIMEOUT_S = 0.05


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "real_lock_timeout: opt out of fast 50ms test SQLite busy_timeout override",
    )


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    del session, exitstatus
    cleanup_session_resources()


def _wrap_default_timeout(fn: Callable[..., Any], fast_timeout: float) -> Callable[..., Any]:
    @wraps(fn)
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        if "timeout" not in kwargs:
            kwargs["timeout"] = fast_timeout
        return fn(*args, **kwargs)

    return _wrapped


@pytest.fixture(autouse=True)
def _fast_sqlite_busy_timeout(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    """Use a 50ms default SQLite busy_timeout in tests so locked-DB contention fails fast.

    Any test that passes an explicit `timeout=...` argument or carries `@pytest.mark.real_lock_timeout`
    retains its exact configured timeout.
    """
    if request.node.get_closest_marker("real_lock_timeout") is not None:
        return

    monkeypatch.setattr(store, "DEFAULT_SQLITE_TIMEOUT", _FAST_LOCK_TIMEOUT_S)
    for attr in ("_connect_rw", "_connect_ro", "forget_session", "scrub_sessions_for_forget"):
        orig = getattr(sstore, attr)
        monkeypatch.setattr(sstore, attr, _wrap_default_timeout(orig, _FAST_LOCK_TIMEOUT_S))


@pytest.fixture(scope="session")
def rev_50e7ef3_src() -> Path:
    return export_git_revision(REPO_ROOT, "50e7ef3")


@pytest.fixture(scope="session")
def run_in_rev() -> Callable[..., str]:
    return _run_in_rev


@pytest.fixture(scope="session")
def built_root_bundle() -> dict[str, Any]:
    return get_built_root_bundle()
