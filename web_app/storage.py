"""Application-owned accounts and scan history, isolated by normalized account."""
import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import (
    Column, ForeignKey, Index, Integer, MetaData, String, Table, Text,
    create_engine, insert, select,
)
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

meta = MetaData()
users = Table(
    "accounts_v1", meta,
    Column("username", String(32), primary_key=True),
    Column("password_hash", Text, nullable=False),
)
scans = Table(
    "scans_v1", meta,
    Column("id", Integer, primary_key=True),
    Column("username", String(32), ForeignKey("accounts_v1.username"), nullable=False),
    Column("input_text", Text, nullable=False),
    Column("prediction", String(24), nullable=False),
    Column("risk", Integer, nullable=False),
    Column("confidence", Integer, nullable=False),
    Column("category", Text, nullable=False),
    Column("engine", Text, nullable=False),
    Column("source", String(24), nullable=False),
    Column("created_at", String(24), nullable=False),
)
Index("scans_v1_user_id", scans.c.username, scans.c.id)
feedback = Table(
    "feedback_v1", meta,
    Column("id", Integer, primary_key=True),
    Column("username", String(32), ForeignKey("accounts_v1.username"), nullable=False),
    Column("correction", String(24), nullable=False),
    Column("notes", Text, nullable=False),
    Column("created_at", String(24), nullable=False),
)
_engine = None
_DUMMY_HASH = generate_password_hash("never-a-valid-user-password")


def configure_storage(instance_path, production=False):
    global _engine
    url = os.environ.get("DATABASE_URL")
    if not url:
        if production:
            raise RuntimeError("DATABASE_URL must be configured for production.")
        path = Path(instance_path)
        path.mkdir(parents=True, exist_ok=True)
        url = f"sqlite:///{path / 'safe-recruit-local.sqlite3'}"
    if url.startswith(("postgres://", "postgresql://")):
        url = "postgresql+psycopg://" + url.split("://", 1)[1]
    _engine = create_engine(url, pool_pre_ping=True, hide_parameters=True)
    meta.create_all(_engine)


def _timestamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")


def _lookup(username):
    with _engine.connect() as conn:
        return conn.execute(select(users.c.password_hash).where(users.c.username == username)).scalar()


def user_exists(username):
    return _lookup(username) is not None


def register_user(username, password):
    try:
        with _engine.begin() as conn:
            conn.execute(insert(users).values(username=username, password_hash=generate_password_hash(password)))
    except IntegrityError:
        return False
    return True


def verify_user(username, password):
    stored = _lookup(username)
    valid = check_password_hash(stored or _DUMMY_HASH, password)
    return bool(stored and valid)


def save_scan(username, entry):
    with _engine.begin() as conn:
        conn.execute(insert(scans).values(
            username=username,
            input_text=str(entry.get("input_text", ""))[:120],
            prediction=str(entry.get("prediction", "UNKNOWN"))[:24],
            risk=int(entry.get("risk") or 0),
            confidence=int(entry.get("confidence") or 0),
            category=str(entry.get("category", ""))[:100],
            engine=str(entry.get("engine", ""))[:100],
            source=str(entry.get("source", "text"))[:24],
            created_at=_timestamp(),
        ))


def load_history(username, limit=50):
    with _engine.connect() as conn:
        rows = conn.execute(select(scans).where(scans.c.username == username)
                            .order_by(scans.c.id.desc()).limit(limit)).mappings()
        return [{**{k: v for k, v in row.items() if k not in {"username", "id"}},
                 "timestamp": row["created_at"]} for row in rows]


def save_feedback(username, correction, notes):
    with _engine.begin() as conn:
        conn.execute(insert(feedback).values(username=username, correction=correction,
                                             notes=notes[:1000], created_at=_timestamp()))


def check_database():
    with _engine.connect() as conn:
        return conn.execute(select(1)).scalar() == 1
