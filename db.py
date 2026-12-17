"""Database initialization and persistence helpers for the Threat Investigation Platform."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "investigation.db"

_DB_LOCK = threading.RLock()


def get_connection(db_path: Path | str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Create a configured SQLite connection with row access by column name."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


@contextmanager
def db_session(db_path: Path | str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    """Thread-safe transactional SQLite session context manager."""
    with _DB_LOCK:
        conn = get_connection(db_path)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """Create all tables and indexes required by Parts 1-4 if they do not exist."""
    with db_session(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS evidence_files (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                source_type TEXT NOT NULL,
                file_format TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                previous_audit_hash TEXT NOT NULL,
                audit_chain_hash TEXT NOT NULL,
                record_count INTEGER NOT NULL DEFAULT 0,
                uploaded_at TEXT NOT NULL,
                raw_content BLOB NOT NULL,
                integrity_status TEXT NOT NULL DEFAULT 'VERIFIED',
                last_verified_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_trail (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id TEXT,
                action TEXT NOT NULL,
                actor TEXT NOT NULL,
                details_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS normalized_events (
                id TEXT PRIMARY KEY,
                evidence_id TEXT NOT NULL,
                source_type TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                employee TEXT NOT NULL,
                src_ip TEXT,
                dest_ip TEXT,
                device_id TEXT,
                asset_name TEXT,
                asset_classification TEXT,
                action TEXT NOT NULL,
                status TEXT,
                bytes_transferred INTEGER DEFAULT 0,
                external_domain TEXT,
                email_subject TEXT,
                email_body TEXT,
                email_recipients TEXT,
                url_or_path TEXT,
                raw_json TEXT NOT NULL,
                rule_score REAL NOT NULL DEFAULT 0.0,
                ml_score REAL NOT NULL DEFAULT 0.0,
                nlp_score REAL NOT NULL DEFAULT 0.0,
                composite_score REAL NOT NULL DEFAULT 0.0,
                severity TEXT NOT NULL DEFAULT 'INFO',
                is_flagged INTEGER NOT NULL DEFAULT 0,
                rule_triggers_json TEXT NOT NULL DEFAULT '[]',
                ml_reasons_json TEXT NOT NULL DEFAULT '[]',
                nlp_reasons_json TEXT NOT NULL DEFAULT '[]',
                case_id TEXT,
                FOREIGN KEY (evidence_id) REFERENCES evidence_files(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON normalized_events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_employee ON normalized_events(employee);
            CREATE INDEX IF NOT EXISTS idx_events_source ON normalized_events(source_type);
            CREATE INDEX IF NOT EXISTS idx_events_flagged ON normalized_events(is_flagged);
            CREATE INDEX IF NOT EXISTS idx_events_case ON normalized_events(case_id);

            CREATE TABLE IF NOT EXISTS detection_jobs (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                stage TEXT NOT NULL,
                total_events INTEGER NOT NULL DEFAULT 0,
                processed_events INTEGER NOT NULL DEFAULT 0,
                flagged_events INTEGER NOT NULL DEFAULT 0,
                cases_built INTEGER NOT NULL DEFAULT 0,
                error_message TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS correlated_cases (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                primary_employee TEXT NOT NULL,
                risk_score REAL NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                focus_areas_json TEXT NOT NULL,
                entities_json TEXT NOT NULL,
                attack_chain_json TEXT NOT NULL,
                summary TEXT NOT NULL,
                event_count INTEGER NOT NULL,
                flagged_count INTEGER NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )


def reset_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """Clear all investigative records for a clean workspace reset."""
    with db_session(db_path) as conn:
        conn.executescript(
            """
            DELETE FROM normalized_events;
            DELETE FROM correlated_cases;
            DELETE FROM detection_jobs;
            DELETE FROM evidence_files;
            DELETE FROM audit_trail;
            """
        )


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    """Convert a sqlite3.Row to a plain dictionary, decoding *_json columns cleanly."""
    if row is None:
        return None
    data = dict(row)
    for key in list(data.keys()):
        if key.endswith("_json") and isinstance(data[key], str):
            try:
                data[key[:-5]] = json.loads(data[key])
            except json.JSONDecodeError:
                data[key[:-5]] = data[key]
    return data
