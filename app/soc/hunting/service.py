"""
Threat Hunting & MITRE ATT&CK Matrix Service
Provides detection sweep queries across historical events, socket telemetry, and custom rules.
"""

from typing import List, Dict, Any
from app.soc.constants import MITRE_TACTICS, COMMON_EVENT_IDS


class ThreatHuntingService:
    """Executes proactive threat hunts and aggregates MITRE ATT&CK tactics."""

    @staticmethod
    def get_mitre_matrix_status(soc_db) -> List[Dict[str, Any]]:
        """Maps observed events and alerts to the standard 14 MITRE ATT&CK tactics."""
        summary = soc_db.get_mitre_summary() if soc_db else {}
        matrix = []
        for tactic in MITRE_TACTICS:
            count = summary.get(tactic, 0)
            matrix.append({
                "tactic": tactic,
                "count": count,
                "status": "DETECTED" if count > 0 else "BASELINE"
            })
        return matrix

    @staticmethod
    def run_hunt_query(soc_db, keyword: str, channel: str = None) -> List[Dict[str, Any]]:
        """Performs search across ingested Windows security events."""
        if not soc_db:
            return []
        events = soc_db.get_recent_events(limit=200, channel=channel)
        if not keyword:
            return events

        kw = keyword.lower()
        return [
            e for e in events
            if kw in str(e.get("message", "")).lower()
            or kw in str(e.get("user_name", "")).lower()
            or kw in str(e.get("event_id", ""))
            or kw in str(e.get("process_name", "")).lower()
        ]
