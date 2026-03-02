from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Any, Dict, Optional, List
import json

SCHEMA = """
CREATE TABLE IF NOT EXISTS iocs (
  id TEXT PRIMARY KEY,
  created_at TEXT NOT NULL,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  source TEXT NOT NULL,
  context_json TEXT,
  enrichment_json TEXT,
  score INTEGER NOT NULL,
  verdict TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
  id TEXT PRIMARY KEY,
  created_at TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  ioc_ids_json TEXT NOT NULL,
  tags_json TEXT NOT NULL,
  bundle_json TEXT NOT NULL
);
"""


class SqliteRepo:
    def __init__(self, path: str) -> None:
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def upsert_ioc(self, rec: Dict[str, Any]) -> None:
        self.conn.execute(
            """
            INSERT INTO iocs(id, created_at, type, value, source, context_json, enrichment_json, score, verdict)
            VALUES(?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET
              enrichment_json=excluded.enrichment_json,
              score=excluded.score,
              verdict=excluded.verdict
            """,
            (
                rec["id"],
                rec["created_at"],
                rec["ioc"]["type"],
                rec["ioc"]["value"],
                rec["ioc"]["source"],
                json.dumps(rec["ioc"].get("context")),
                json.dumps(rec.get("enrichment") or {}),
                int(rec.get("score", 0)),
                str(rec.get("verdict", "unknown")),
            ),
        )
        self.conn.commit()

    def get_ioc(self, ioc_id: str) -> Optional[Dict[str, Any]]:
        cur = self.conn.execute("SELECT * FROM iocs WHERE id=?", (ioc_id,))
        row = cur.fetchone()
        if not row:
            return None
        cols = [d[0] for d in cur.description]
        d = dict(zip(cols, row))
        return {
            "id": d["id"],
            "created_at": d["created_at"],
            "ioc": {
                "type": d["type"],
                "value": d["value"],
                "source": d["source"],
                "context": json.loads(d["context_json"]) if d["context_json"] else None,
            },
            "enrichment": json.loads(d["enrichment_json"]) if d["enrichment_json"] else {},
            "score": d["score"],
            "verdict": d["verdict"],
        }

    def list_iocs(self, limit: int = 50) -> List[Dict[str, Any]]:
        cur = self.conn.execute("SELECT id FROM iocs ORDER BY created_at DESC LIMIT ?", (limit,))
        ids = [r[0] for r in cur.fetchall()]
        return [self.get_ioc(i) for i in ids if self.get_ioc(i)]

    def add_case(self, case: Dict[str, Any]) -> None:
        self.conn.execute(
            """
            INSERT INTO cases(id, created_at, title, description, ioc_ids_json, tags_json, bundle_json)
            VALUES(?,?,?,?,?,?,?)
            """,
            (
                case["id"],
                case["created_at"],
                case["title"],
                case["description"],
                json.dumps(case["ioc_ids"]),
                json.dumps(case["tags"]),
                json.dumps(case["bundle"]),
            ),
        )
        self.conn.commit()
