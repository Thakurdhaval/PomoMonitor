"""
Central SOC Alert Management Service
Coordinates alert ingestion, deduplication, severity grading, and lifecycle transitions.
"""

from datetime import datetime
from typing import Dict, Any, List, Optional
from app.soc.constants import SEVERITY_HIGH, SEVERITY_CRITICAL


class SocAlertService:
    """Manages triage lifecycle for central SOC alerts."""

    @staticmethod
    def dispatch_alert(
        soc_db,
        rule_id: str,
        rule_name: str,
        severity: str,
        category: str,
        title: str,
        description: str,
        evidence: Dict[str, Any] = None,
        mitre_tactic: Optional[str] = None,
        mitre_technique: Optional[str] = None,
    ) -> int:
        """Dispatches an alert into the SOC database with timestamp."""
        import json
        now = datetime.now().isoformat()
        return soc_db.insert_alert({
            "timestamp": now,
            "rule_id": rule_id,
            "rule_name": rule_name,
            "severity": severity,
            "category": category,
            "title": title,
            "description": description,
            "evidence_json": json.dumps(evidence or {}),
            "mitre_tactic": mitre_tactic,
            "mitre_technique": mitre_technique,
            "status": "NEW",
            "resolution_notes": None
        })

    @staticmethod
    def transition_status(soc_db, alert_id: int, new_status: str, notes: str = None) -> bool:
        """Updates alert status (NEW, ACKNOWLEDGED, INVESTIGATING, RESOLVED, DISMISSED)."""
        return soc_db.update_alert_status(alert_id, new_status, notes)
