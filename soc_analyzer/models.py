"""Structures de données partagées par les parsers et les détecteurs."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


@dataclass(frozen=True)
class AuthEvent:
    """Un évènement d'authentification SSH extrait de auth.log."""

    timestamp: datetime
    host: str
    user: str
    src_ip: str
    success: bool
    invalid_user: bool = False


@dataclass(frozen=True)
class WebEvent:
    """Une requête HTTP extraite d'un access log Apache/Nginx (format combined)."""

    timestamp: datetime
    src_ip: str
    method: str
    path: str
    status: int
    user_agent: str


@dataclass
class Alert:
    """Une alerte produite par un détecteur."""

    rule_id: str
    title: str
    severity: Severity
    src_ip: str
    first_seen: datetime
    last_seen: datetime
    count: int
    mitre: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["first_seen"] = self.first_seen.isoformat()
        data["last_seen"] = self.last_seen.isoformat()
        return data
