"""
Typed Data Models for PomoMonitor SOC Security Center
"""

from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any
from datetime import datetime


@dataclass
class SocEvent:
    timestamp: str
    channel: str
    event_id: int
    provider: Optional[str] = None
    level: str = "Information"
    computer: Optional[str] = None
    user_name: Optional[str] = None
    process_id: Optional[int] = None
    process_name: Optional[str] = None
    message: str = ""
    mitre_technique: Optional[str] = None
    raw_data: Optional[str] = None
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SocAlert:
    timestamp: str
    rule_id: str
    rule_name: str
    severity: str  # INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL
    category: str  # AUTH, PROCESS, NETWORK, PERSISTENCE, INTEGRITY, DEFENDER, VULNERABILITY
    title: str
    description: str
    evidence_json: str = "{}"
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    status: str = "NEW"  # NEW, ACKNOWLEDGED, INVESTIGATING, RESOLVED, DISMISSED
    resolution_notes: Optional[str] = None
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SocIncident:
    case_number: str
    title: str
    description: str
    severity: str
    category: str
    created_at: str
    updated_at: str
    status: str = "OPEN"  # OPEN, IN_PROGRESS, CONTAINED, CLOSED
    lead_analyst: str = "SOC Analyst"
    closed_at: Optional[str] = None
    root_cause: Optional[str] = None
    resolution_notes: Optional[str] = None
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SocEvidence:
    incident_id: int
    evidence_type: str  # EVENT_ID, FILE_HASH, IP_ADDRESS, PROCESS, LOG_ENTRY, NOTE
    identifier: str
    added_at: str
    description: Optional[str] = None
    sha256: Optional[str] = None
    chain_of_custody: Optional[str] = None
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SocIoc:
    ioc_type: str  # SHA256, MD5, IP, DOMAIN, URL
    value: str
    first_seen: str
    last_seen: str
    threat_type: str = "Malware"
    confidence: int = 80
    severity: str = "MEDIUM"
    source: str = "Local Detection Rules"
    description: str = ""
    mitre_technique: Optional[str] = None
    is_active: int = 1
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SocHuntingRule:
    rule_id: str
    name: str
    rule_type: str  # EVENT_LOG, PROCESS, NETWORK, SIGMA
    severity: str
    logic_json: str
    created_at: str
    description: str = ""
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    enabled: int = 1
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SocFimBaseline:
    file_path: str
    sha256: str
    baseline_time: str
    file_size: Optional[int] = None
    permissions: Optional[str] = None
    last_modified: Optional[str] = None
    status: str = "CLEAN"  # CLEAN, MODIFIED, DELETED, NEW
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SocVulnerability:
    software_name: str
    version: str
    cve_id: str
    cvss_score: float
    severity: str
    detected_at: str
    description: str = ""
    status: str = "OPEN"  # OPEN, PATCHED, IGNORED
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SocAuditLogEntry:
    timestamp: str
    action: str
    operator: str = "Analyst"
    target: Optional[str] = None
    details_json: str = "{}"
    result: str = "SUCCESS"
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PostureScore:
    total_score: int
    posture_label: str  # SECURE, ELEVATED_RISK, CRITICAL_RISK
    color_hex: str
    base_points: int
    deductions: int
    breakdown: Dict[str, Any]
    formula_explanation: str
    recommendations: List[str]
