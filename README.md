# Security Automation & SOAR Integration Framework (Lab)

A **defensive automation framework** to ingest IOCs, enrich them via external reputation providers (VirusTotal / AbuseIPDB), score them, and produce a **case/evidence package** suitable for a SOAR workflow.

> **Scope & safety:** This project automates IOC triage and evidence packaging. It does **not** include exploit delivery, malware, or instructions to compromise systems.

## Components
- `ioc-service/` — Flask service with REST endpoints for IOC intake + enrichment + scoring
- `airflow/` — Apache Airflow DAG for scheduled IOC validation
- `docker-compose.yml` — local lab stack (Airflow + Postgres + Redis + service)
- `.github/workflows/ci.yml` — unit tests + lint (CI concept)
- `soar/` — example “playbook payloads” (generic JSON) for handoff to SOAR tools

## Quick start
```bash
docker compose up --build
```
- IOC service: http://localhost:8090/health
- Airflow UI: http://localhost:8081  (user/pass: airflow/airflow)

## API
- `POST /v1/iocs` — submit IOCs
- `GET /v1/iocs/<id>` — fetch IOC details
- `POST /v1/enrich/<id>` — enrich an IOC (providers + scoring)
- `POST /v1/cases` — create an evidence bundle

## Provider keys
Set these env vars (optional):
- `VT_API_KEY` = `VT_YOUR_KEY_HERE`
- `ABUSEIPDB_API_KEY` = `ABUSEIPDB_YOUR_KEY_HERE`

If keys are missing, the service runs in **mock mode** so the lab is still usable.

