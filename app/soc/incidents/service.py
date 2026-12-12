"""
Incident Response Case Management Service
Manages investigation cases, evidence inventory, chain-of-custody, and timeline notes.
"""

from datetime import datetime
from typing import Dict, Any, List, Optional


class IncidentResponseService:
    """Coordinates incident response case lifecycles."""

    @staticmethod
    def create_case(
        soc_db,
        title: str,
        description: str,
        severity: str,
        category: str,
        lead_analyst: str = "SOC Analyst"
    ) -> str:
        """Creates a new incident case with auto-generated case number (INC-YYYY-XXXX)."""
        now = datetime.now()
        timestamp = now.strftime("%Y%m%d%H%M%S")
        case_num = f"INC-{now.year}-{timestamp[-4:]}"

        soc_db.insert_incident({
            "case_number": case_num,
            "title": title,
            "description": description,
            "severity": severity,
            "status": "OPEN",
            "category": category,
            "lead_analyst": lead_analyst,
            "created_at": now.isoformat(),
            "updated_at": now.isoformat(),
            "closed_at": None,
            "root_cause": None,
            "resolution_notes": None
        })
        return case_num

    @staticmethod
    def attach_evidence(
        soc_db,
        incident_id: int,
        evidence_type: str,
        identifier: str,
        description: str = "",
        sha256: Optional[str] = None,
        operator: str = "Analyst"
    ) -> int:
        """Attaches evidence item to case and documents chain of custody."""
        now = datetime.now().isoformat()
        return soc_db.insert_evidence({
            "incident_id": incident_id,
            "evidence_type": evidence_type,
            "identifier": identifier,
            "description": description,
            "sha256": sha256,
            "added_at": now,
            "chain_of_custody": f"Acquired by {operator} on {now} via PomoMonitor SOC"
        })
