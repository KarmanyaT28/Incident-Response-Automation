from __future__ import annotations

import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict

import orjson
import structlog
from flask import Flask, request, Response

from .models import IOCIn, IOCRecord, CaseIn
from .storage import SqliteRepo
from .providers import ProviderClient
from .scoring import score_ioc


def _json(data: Any, status: int = 200) -> Response:
    return Response(orjson.dumps(data), status=status, mimetype="application/json")


def create_app() -> Flask:
    structlog.configure(processors=[structlog.processors.TimeStamper(fmt="iso"), structlog.processors.JSONRenderer()])
    log = structlog.get_logger("ioc-service")

    db_path = os.environ.get("DB_PATH", "/tmp/iocs.sqlite")
    repo = SqliteRepo(db_path)
    providers = ProviderClient()

    app = Flask(__name__)

    @app.get("/health")
    def health() -> Response:
        return _json({"ok": True, "ts": time.time()})

    @app.post("/v1/iocs")
    def create_ioc() -> Response:
        payload = request.get_json(silent=True) or {}
        ioc = IOCIn.model_validate(payload)
        rec = IOCRecord(
            id=str(uuid.uuid4()),
            created_at=datetime.now(timezone.utc),
            ioc=ioc,
            enrichment={},
            score=0,
            verdict="unknown",
        )
        repo.upsert_ioc({
            "id": rec.id,
            "created_at": rec.created_at.isoformat(),
            "ioc": rec.ioc.model_dump(),
            "enrichment": rec.enrichment,
            "score": rec.score,
            "verdict": rec.verdict,
        })
        log.info("ioc_created", id=rec.id, type=ioc.type, source=ioc.source)
        return _json({"id": rec.id})

    @app.get("/v1/iocs/<ioc_id>")
    def get_ioc(ioc_id: str) -> Response:
        rec = repo.get_ioc(ioc_id)
        if not rec:
            return _json({"error": "not_found"}, 404)
        return _json(rec)

    @app.post("/v1/enrich/<ioc_id>")
    def enrich(ioc_id: str) -> Response:
        rec = repo.get_ioc(ioc_id)
        if not rec:
            return _json({"error": "not_found"}, 404)

        ioc_type = rec["ioc"]["type"]
        value = rec["ioc"]["value"]

        enrichment: Dict[str, Any] = {}
        # Providers
        enrichment["virustotal"] = providers.vt_lookup(ioc_type, value)
        if ioc_type == "ip":
            enrichment["abuseipdb"] = providers.abuseipdb_lookup(value)

        score, verdict = score_ioc(ioc_type, enrichment)

        rec["enrichment"] = enrichment
        rec["score"] = score
        rec["verdict"] = verdict
        repo.upsert_ioc(rec)
        log.info("ioc_enriched", id=ioc_id, score=score, verdict=verdict)
        return _json({"id": ioc_id, "score": score, "verdict": verdict, "enrichment": enrichment})

    @app.post("/v1/cases")
    def create_case() -> Response:
        payload = request.get_json(silent=True) or {}
        c = CaseIn.model_validate(payload)
        # Build a lab-safe evidence bundle (JSON)
        iocs = []
        for ioc_id in c.ioc_ids:
            rec = repo.get_ioc(ioc_id)
            if rec:
                iocs.append(rec)
        bundle = {
            "schema": "lab-case-bundle/v1",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "title": c.title,
            "description": c.description,
            "tags": c.tags,
            "iocs": iocs,
            "recommendation": "Validate in SIEM + block/monitor as per org policy; open ticket if malicious.",
        }
        case_id = str(uuid.uuid4())
        repo.add_case({
            "id": case_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "title": c.title,
            "description": c.description,
            "ioc_ids": c.ioc_ids,
            "tags": c.tags,
            "bundle": bundle,
        })
        return _json({"case_id": case_id, "bundle": bundle})

    return app
