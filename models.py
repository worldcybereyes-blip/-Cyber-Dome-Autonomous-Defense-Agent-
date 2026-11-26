"""Data models shared across the Cyber Dome pipeline."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


@dataclass
class Asset:
    id: str
    name: str
    sector: str
    kind: str
    ip: str
    zone: str = "IT"              # IT | OT | DMZ
    life_critical: bool = False   # loss may endanger life (ICU, dispatch)


@dataclass
class Alert:
    id: str
    ts: float
    detector: str
    threat_class: str
    incident_key: str
    sector: str
    asset: str
    phase: str
    confidence: float
    mitre: List[str]
    iocs: Dict[str, List[str]]
    evidence: str
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Action:
    id: str
    incident_id: str
    kind: str
    target: str
    description: str
    disruption: str                      # none | low | medium | high
    params: Dict[str, Any] = field(default_factory=dict)
    artifacts: Dict[str, str] = field(default_factory=dict)   # platform -> script text
    collateral: List[str] = field(default_factory=list)       # assets that lose service
    requires_hitl: bool = False
    hitl_reason: str = ""
    status: str = "PLANNED"
    ts_planned: float = 0.0
    ts_executed: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Incident:
    id: str
    threat_class: str
    key: str
    first_ts: float
    last_ts: float
    primary_asset: str
    assets: List[str] = field(default_factory=list)
    sectors: List[str] = field(default_factory=list)
    alerts: List[Alert] = field(default_factory=list)
    phase: str = "reconnaissance"
    confidence: float = 0.0
    mitre: List[str] = field(default_factory=list)
    iocs: Dict[str, List[str]] = field(default_factory=dict)
    severity: float = 0.0
    severity_detail: Dict[str, Any] = field(default_factory=dict)
    blast_radius: Dict[str, Any] = field(default_factory=dict)
    prediction: Dict[str, Any] = field(default_factory=dict)
    attribution: List[Dict[str, Any]] = field(default_factory=list)
    campaign_id: Optional[str] = None
    actions: List[Action] = field(default_factory=list)
    outcome: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d
