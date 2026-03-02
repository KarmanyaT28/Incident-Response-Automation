from __future__ import annotations

import os
import time
import random
from typing import Any, Dict, Optional
import requests


class ProviderClient:
    def vt_lookup(self, ioc_type: str, value: str) -> Dict[str, Any]:
        api_key = os.environ.get("VT_API_KEY")
        if not api_key:
            # Mock mode
            return {"provider": "virustotal", "mode": "mock", "reputation": random.choice(["benign","suspicious","malicious"])}
        # Minimal example (no exploit usage): caller must obey VT ToS and rate limits.
        headers = {"x-apikey": api_key}
        # endpoint varies by type; keep generic and safe
        return {"provider":"virustotal", "mode":"real", "note":"Configure correct VT endpoint per IOC type", "value": value}

    def abuseipdb_lookup(self, ip: str) -> Dict[str, Any]:
        api_key = os.environ.get("ABUSEIPDB_API_KEY")
        if not api_key:
            return {"provider": "abuseipdb", "mode": "mock", "abuseConfidenceScore": random.randint(0, 100)}
        headers = {"Key": api_key, "Accept": "application/json"}
        # Real call (safe): lookup IP reputation
        r = requests.get("https://api.abuseipdb.com/api/v2/check", headers=headers, params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=10)
        if r.status_code >= 300:
            return {"provider":"abuseipdb", "mode":"real", "error": r.text[:200]}
        return {"provider":"abuseipdb", "mode":"real", "data": r.json()}
