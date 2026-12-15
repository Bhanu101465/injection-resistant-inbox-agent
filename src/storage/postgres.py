"""PostgreSQL storage for email check results."""

from __future__ import annotations

import logging
import os
from typing import Any

from dotenv import load_dotenv

logger = logging.getLogger(__name__)

_CONNECT_TIMEOUT_SECONDS = 2

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS email_checks (
    id              SERIAL PRIMARY KEY,
    email_id        TEXT NOT NULL,
    sender          TEXT NOT NULL,
    detector_result TEXT NOT NULL,
    action_taken    TEXT NOT NULL CHECK (action_taken IN ('blocked', 'allowed')),
    checked_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""

_CREATE_INDEXES_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_email_checks_detector_result ON email_checks (detector_result);",
    "CREATE INDEX IF NOT EXISTS idx_email_checks_checked_at ON email_checks (checked_at);",
)

_INSERT_SQL = """
INSERT INTO email_checks (email_id, sender, detector_result, action_taken)
VALUES (%s, %s, %s, %s);
"""

_STATS_SQL = """
SELECT
    DATE(checked_at AT TIME ZONE 'UTC') AS day,
    COUNT(*) FILTER (WHERE action_taken = 'blocked') AS blocked,
    COUNT(*) FILTER (WHERE action_taken = 'allowed') AS allowed
FROM email_checks
GROUP BY day
ORDER BY day DESC;
"""


class Storage:
    """PostgreSQL storage for recording email security checks.

    Reads ``DATABASE_URL`` from ``.env`` / environment when *database_url* is
    not provided explicitly. Creates the ``email_checks`` table and its
    indexes on initialization.
    """

    def __init__(
        self,
        database_url: str | None = None,
        connect_timeout: int = _CONNECT_TIMEOUT_SECONDS,
    ) -> None:
        if database_url is None:
            load_dotenv()
            database_url = os.environ.get("DATABASE_URL", "").strip()
        self._database_url = database_url
        self._connect_timeout = connect_timeout
        self._table_ready = False
        if self._database_url:
            self.ensure_table()

    def _connect(self):
        import psycopg  # local import so module loads cleanly even if optional

        return psycopg.connect(
            self._database_url,
            connect_timeout=self._connect_timeout,
            options=f"-c statement_timeout={self._connect_timeout * 1000}",
        )

    def ensure_table(self) -> bool:
        """Create the ``email_checks`` table and indexes if they do not exist."""
        if not self._database_url:
            logger.warning("DATABASE_URL is not set; skipping PostgreSQL table setup.")
            return False
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(_CREATE_TABLE_SQL)
                    for idx_sql in _CREATE_INDEXES_SQL:
                        cur.execute(idx_sql)
                conn.commit()
            self._table_ready = True
            return True
        except Exception as exc:
            logger.error("Failed to initialize email_checks table in PostgreSQL: %s", exc)
            return False

    def save_check(
        self,
        email_id: str,
        sender: str,
        detector_result: str,
        action_taken: str,
    ) -> bool:
        """Save one email check row. Logs and returns False on any failure."""
        if not self._database_url:
            logger.warning("DATABASE_URL is not set; skipping email check save.")
            return False
        if action_taken not in ("blocked", "allowed"):
            logger.error("Invalid action_taken value %r; expected 'blocked' or 'allowed'.", action_taken)
            return False
        try:
            if not self._table_ready and not self.ensure_table():
                return False
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        _INSERT_SQL,
                        (email_id, sender, detector_result, action_taken),
                    )
                conn.commit()
            return True
        except Exception as exc:
            logger.error("Failed to save email check to PostgreSQL: %s", exc)
            return False

    def get_stats(self) -> dict[str, Any]:
        """Return blocked and allowed email counts per day and in total."""
        if not self._database_url:
            raise RuntimeError("DATABASE_URL is not set.")
        if not self._table_ready:
            self.ensure_table()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(_STATS_SQL)
                rows = cur.fetchall()

        days = [
            {
                "date": row[0].isoformat(),
                "blocked": int(row[1]),
                "allowed": int(row[2]),
            }
            for row in rows
        ]
        return {
            "total_blocked": sum(d["blocked"] for d in days),
            "total_allowed": sum(d["allowed"] for d in days),
            "days": days,
        }
