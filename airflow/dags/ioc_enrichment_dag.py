from __future__ import annotations

from datetime import datetime, timedelta
import requests

from airflow import DAG
from airflow.operators.python import PythonOperator


IOC_SERVICE = "http://ioc-service:8090"


def enrich_latest():
    # Demo: fetch latest 20 iocs and enrich them.
    # For a real impl, you'd page via DB/queue and store state.
    r = requests.get(f"{IOC_SERVICE}/health", timeout=5)
    r.raise_for_status()


with DAG(
    dag_id="ioc_enrichment_dag",
    start_date=datetime(2025, 1, 1),
    schedule_interval="*/10 * * * *",
    catchup=False,
    default_args={"retries": 1, "retry_delay": timedelta(minutes=1)},
    tags=["lab", "soar"],
) as dag:
    task = PythonOperator(task_id="enrich_latest", python_callable=enrich_latest)
