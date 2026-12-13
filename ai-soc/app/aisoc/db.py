import logging
import time
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .common import jsonable
from .config import settings

log = logging.getLogger("aisoc.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id BIGSERIAL PRIMARY KEY,
  ts TIMESTAMPTZ NOT NULL,
  ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  source TEXT, category TEXT, subtype TEXT, action TEXT, outcome TEXT,
  sev_num SMALLINT, srcip TEXT, dstip TEXT, dstport INT,
  user_name TEXT, devname TEXT, msg TEXT,
  uid TEXT UNIQUE,
  raw JSONB
);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS events_cat_ts ON events (category, ts);
CREATE INDEX IF NOT EXISTS events_src_ts ON events (srcip, ts);

CREATE TABLE IF NOT EXISTS alerts (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  rule_id TEXT NOT NULL, title TEXT NOT NULL,
  severity TEXT, sev_num SMALLINT, mitre JSONB,
  group_field TEXT, group_value TEXT,
  srcip TEXT, dstip TEXT, user_name TEXT,
  count INT NOT NULL DEFAULT 1,
  first_seen TIMESTAMPTZ, last_seen TIMESTAMPTZ,
  evidence JSONB, enrichment JSONB, ai JSONB,
  status TEXT NOT NULL DEFAULT 'new',
  feedback TEXT, note TEXT,
  dedup_key TEXT,
  notified BOOLEAN NOT NULL DEFAULT false
);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS processed_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS alerts_created ON alerts (created_at);
CREATE INDEX IF NOT EXISTS alerts_unprocessed ON alerts (id) WHERE processed_at IS NULL;
CREATE INDEX IF NOT EXISTS alerts_dedup ON alerts (dedup_key, created_at);

CREATE TABLE IF NOT EXISTS actions (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  alert_id BIGINT REFERENCES alerts(id) ON DELETE SET NULL,
  action_type TEXT NOT NULL, target TEXT NOT NULL,
  status TEXT NOT NULL,
  reason TEXT, decided_by TEXT,
  expires_at TIMESTAMPTZ,
  detail JSONB
);
CREATE INDEX IF NOT EXISTS actions_status ON actions (status);

CREATE TABLE IF NOT EXISTS reports (
  id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  period_start TIMESTAMPTZ, period_end TIMESTAMPTZ,
  title TEXT, html TEXT, summary JSONB
);

CREATE TABLE IF NOT EXISTS kv (
  key TEXT PRIMARY KEY,
  value JSONB,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""

EVENT_COLS = ["ts", "source", "category", "subtype", "action", "outcome", "sev_num", "srcip",
              "dstip", "dstport", "user_name", "devname", "msg", "uid", "raw"]


@contextmanager
def conn():
    c = psycopg.connect(settings.database_url, row_factory=dict_row, autocommit=True)
    try:
        yield c
    finally:
        c.close()


def query(sql: str, params=None) -> list[dict]:
    with conn() as c:
        return c.execute(sql, params).fetchall()


def one(sql: str, params=None):
    rows = query(sql, params)
    return rows[0] if rows else None


def execute(sql: str, params=None) -> int:
    with conn() as c:
        cur = c.execute(sql, params)
        return cur.rowcount


def J(obj):
    return Jsonb(jsonable(obj)) if obj is not None else None


def wait_for_db(timeout: int = 120) -> None:
    deadline = time.time() + timeout
    while True:
        try:
            with conn() as c:
                c.execute("SELECT 1")
            return
        except Exception as e:  # noqa: BLE001
            if time.time() > deadline:
                raise
            log.info("waiting for database: %s", e)
            time.sleep(2)


def init_schema() -> None:
    with conn() as c:
        c.execute("SELECT pg_advisory_lock(424242)")
        try:
            c.execute(SCHEMA)
        finally:
            c.execute("SELECT pg_advisory_unlock(424242)")


def kv_get(key: str, default=None):
    row = one("SELECT value FROM kv WHERE key=%s", (key,))
    return row["value"] if row else default


def kv_set(key: str, value) -> None:
    execute("INSERT INTO kv(key, value, updated_at) VALUES (%s,%s,now()) "
            "ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()", (key, J(value)))


def insert_events(rows: list[dict]) -> int:
    if not rows:
        return 0
    sql = (f"INSERT INTO events ({','.join(EVENT_COLS)}) VALUES ({','.join(['%s'] * len(EVENT_COLS))}) "
           "ON CONFLICT (uid) DO NOTHING")
    data = [tuple(J(r.get(c)) if c == "raw" else r.get(c) for c in EVENT_COLS) for r in rows]
    with conn() as c, c.cursor() as cur:
        cur.executemany(sql, data)
    return len(rows)
