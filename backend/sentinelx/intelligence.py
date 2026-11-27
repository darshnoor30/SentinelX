from datetime import datetime, timezone
from typing import Literal
from pydantic import BaseModel, Field, AwareDatetime, model_validator
from urllib.parse import urlparse
import ipaddress
import re


class Indicator(BaseModel):
    indicator_type: Literal["ip", "domain", "url", "sha256"]
    value: str = Field(min_length=1, max_length=2048)
    source: str = Field(min_length=3, max_length=500)
    reputation: Literal["malicious", "suspicious", "benign", "unknown"]
    confidence: int = Field(ge=0, le=100)
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    expires_at: AwareDatetime
    @model_validator(mode="after")
    def validate_indicator(self):
        if self.last_seen < self.first_seen or self.expires_at <= self.last_seen:
            raise ValueError("Invalid observation/expiry interval")
        if self.indicator_type == "ip":
            self.value = str(ipaddress.ip_address(self.value))
        elif self.indicator_type == "sha256":
            if not re.fullmatch(r"[a-fA-F0-9]{64}", self.value):
                raise ValueError("Invalid SHA-256")
            self.value = self.value.lower()
        elif self.indicator_type == "domain":
            if not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", self.value):
                raise ValueError("Invalid domain")
            self.value = self.value.lower()
        elif urlparse(self.value).scheme not in {"http", "https"} or not urlparse(self.value).hostname:
            raise ValueError("Invalid URL")
        return self


def enrich(incident, indicators):
    matches = []
    for indicator in indicators:
        refs = [e["evidence_id"] for e in incident["timeline"] if indicator["value"] in
                {str(e.get("source_ip", "")), str(e.get("destination_ip", "")), str(e.get("domain", ""))}]
        if refs:
            expired = datetime.fromisoformat(indicator["expires_at"]) <= datetime.now(timezone.utc)
            matches.append({**indicator, "expired": expired, "usable": not expired, "evidence": refs})
    incident["intelligence"] = matches
    return incident
