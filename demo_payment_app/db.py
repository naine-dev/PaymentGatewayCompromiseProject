"""SQLite helpers for the demo payment gateway."""
from __future__ import annotations

import sqlite3
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_DB = HERE / "payments.db"
SCHEMA = HERE / "schema.sql"

_COLS = ("txn_id", "created_at", "cardholder", "card_brand", "card_last4",
         "amount_cents", "currency", "status", "client_ip")


def get_conn(db_path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path=DEFAULT_DB):
    with get_conn(db_path) as conn:
        conn.executescript(SCHEMA.read_text(encoding="utf-8"))
    return db_path


def insert_txn(db_path, txn: dict) -> None:
    placeholders = ",".join("?" * len(_COLS))
    with get_conn(db_path) as conn:
        conn.execute(
            f"INSERT INTO transactions ({','.join(_COLS)}) VALUES ({placeholders})",
            tuple(txn[c] for c in _COLS),
        )


def recent_txns(db_path, limit: int = 50) -> list[dict]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT txn_id, created_at, cardholder, card_brand, card_last4, "
            "amount_cents, currency, status FROM transactions "
            "ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]
