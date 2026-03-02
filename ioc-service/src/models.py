from __future__ import annotations
from typing import Literal, Optional, Dict, Any, List
from pydantic import BaseModel, Field, ConfigDict
from datetime import datetime


IOCType = Literal["ip", "domain", "url", "hash"]


class IOCIn(BaseModel):
    type: IOCType
    value: str = Field(..., min_length=3, max_length=4096)
    source: str = Field("lab", max_length=128)
    context: Optional[Dict[str, Any]] = None


class IOCRecord(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str
    created_at: datetime
    ioc: IOCIn
    enrichment: Dict[str, Any] = {}
    score: int = 0
    verdict: str = "unknown"  # benign|suspicious|malicious|unknown


class CaseIn(BaseModel):
    title: str
    description: str
    ioc_ids: List[str] = Field(..., min_length=1, max_length=200)
    tags: List[str] = []
