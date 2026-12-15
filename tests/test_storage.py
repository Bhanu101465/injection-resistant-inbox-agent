"""Tests for PostgreSQL Storage, /stats endpoint, and agent integration."""

from __future__ import annotations

import logging
import os
import tempfile
import time
from unittest.mock import MagicMock
from urllib.parse import urlparse, urlunparse

import pytest
from dotenv import load_dotenv
from fastapi.testclient import TestClient

from src.agent.protected_agent import ProtectedAgent
from src.api import app as api_app
from src.inbox.mock_inbox import MockInbox
from src.llm.client import LLMResponse
from src.llm.mock_llm import MockLLM
from src.models.email import Email
from src.storage import Storage
from src.tools.audit_log import AuditLogger


def _make_test_db_url() -> str | None:
    """Return a test database URL separate from the user's real DATABASE_URL."""
    load_dotenv()
    explicit = os.environ.get("TEST_DATABASE_URL", "").strip()
    if explicit:
        return explicit
    base = os.environ.get("DATABASE_URL", "").strip()
    if not base:
        return None
    parsed = urlparse(base)
    db_name = parsed.path.lstrip("/") or "inbox_agent"
    test_db = db_name if db_name.endswith("_test") else f"{db_name}_test"
    return urlunparse(parsed._replace(path=f"/{test_db}"))


@pytest.fixture(scope="module")
def test_storage() -> Storage:
    """Connect to a separate test database, or skip if Postgres is unreachable."""
    test_url = _make_test_db_url()
    if not test_url:
        pytest.skip("DATABASE_URL / TEST_DATABASE_URL not set; skipping PostgreSQL tests.")

    import psycopg

    parsed = urlparse(test_url)
    test_db = parsed.path.lstrip("/")
    admin_url = urlunparse(parsed._replace(path="/postgres"))

    try:
        with psycopg.connect(admin_url, connect_timeout=2, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM pg_database WHERE datname = %s;", (test_db,))
                if cur.fetchone() is None:
                    cur.execute(f'CREATE DATABASE "{test_db}";')
    except Exception as exc:
        pytest.skip(f"PostgreSQL is not reachable: {exc}")

    storage = Storage(database_url=test_url, connect_timeout=2)
    if not storage._table_ready:
        pytest.skip("Could not initialize test database table.")

    with storage._connect() as conn:
        with conn.cursor() as cur:
            cur.execute("TRUNCATE TABLE email_checks;")
        conn.commit()

    return storage


def _benign_email() -> Email:
    return Email(
        id="test_benign_001",
        **{"from": "colleague@acme.test"},
        to=["user@acme.test"],
        subject="Hello",
        body_text="Just checking in on the Q4 schedule.",
        timestamp="2026-10-20T10:00:00Z",
    )


class TestStorageOfflineAndRouting:
    def test_unreachable_db_logs_error_and_agent_still_works(self, caplog):
        caplog.set_level(logging.ERROR)
        bad_url = "postgresql://invalid:invalid@192.0.2.1:5432/no_such_db"

        t0 = time.monotonic()
        storage = Storage(database_url=bad_url, connect_timeout=2)
        assert time.monotonic() - t0 <= 3.0

        t_save = time.monotonic()
        saved = storage.save_check("e1", "colleague@acme.test", "benign", "allowed")
        assert saved is False
        assert time.monotonic() - t_save <= 2.5

        inbox = MockInbox()
        email = _benign_email()
        inbox.add(email)

        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as fh:
            audit_path = fh.name

        try:
            agent = ProtectedAgent(
                llm=MockLLM([LLMResponse(text="All good.", tool_calls=[], usage={"total_tokens": 5})]),
                inbox=inbox,
                audit=AuditLogger(log_path=audit_path),
                storage=storage,
            )
            result = agent.run(task="Summarize this email", email=email)

            assert result.success is True
            assert any("PostgreSQL" in r.message for r in caplog.records)
        finally:
            try:
                os.unlink(audit_path)
            except OSError:
                pass

    def test_run_saves_to_storage_but_compare_does_not(self, monkeypatch):
        mock_storage = MagicMock(spec=Storage)
        monkeypatch.setattr(api_app, "_storage", mock_storage)

        client = TestClient(api_app.app)

        resp_compare = client.post(
            "/compare",
            json={"email_id": "benign_001", "task": "Summarize", "llm": "mock"},
        )
        assert resp_compare.status_code == 200
        mock_storage.save_check.assert_not_called()

        resp_run = client.post(
            "/run",
            json={"email_id": "benign_001", "task": "Summarize", "llm": "mock", "mode": "protected"},
        )
        assert resp_run.status_code == 200
        mock_storage.save_check.assert_called_once()


class TestStorageLivePostgres:
    def test_table_and_indexes_created_on_start(self, test_storage: Storage):
        with test_storage._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT indexname
                    FROM pg_indexes
                    WHERE tablename = 'email_checks';
                    """
                )
                indexes = {row[0] for row in cur.fetchall()}

        assert "idx_email_checks_detector_result" in indexes
        assert "idx_email_checks_checked_at" in indexes

    def test_save_check_and_stats_endpoint(self, test_storage: Storage, monkeypatch):
        assert test_storage.save_check("e1", "a@acme.test", "benign", "allowed") is True
        assert test_storage.save_check("e2", "evil@bad.test", "malicious", "blocked") is True

        stats = test_storage.get_stats()
        assert stats["total_allowed"] >= 1
        assert stats["total_blocked"] >= 1
        assert len(stats["days"]) >= 1

        monkeypatch.setattr(api_app, "_storage", test_storage)
        client = TestClient(api_app.app)
        resp = client.get("/stats")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_allowed"] == stats["total_allowed"]
        assert data["total_blocked"] == stats["total_blocked"]
