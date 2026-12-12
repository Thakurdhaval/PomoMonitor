"""
Local AI SOC Assistant & Threat Correlation Service
Provides explainable rule-based security reasoning, Event ID analysis,
MITRE ATT&CK mapping, and investigation playbooks completely offline.
Never invents evidence or declares malware without verified indicators.
"""

from typing import Dict, Any, List
from app.soc.constants import COMMON_EVENT_IDS


class AiSocAssistantService:
    """Local, explainable AI defensive advisor for SOC analysts."""

    @staticmethod
    def explain_event_id(event_id: int) -> Dict[str, Any]:
        """Provides technical explanation and security significance for Windows Event IDs."""
        meta = COMMON_EVENT_IDS.get(event_id)
        if meta:
            return {
                "event_id": event_id,
                "name": meta["name"],
                "category": meta["cat"],
                "tactic": meta["tactic"],
                "significance": (
                    f"Event ID {event_id} ({meta['name']}) is a high-fidelity indicator in the "
                    f"'{meta['cat']}' auditing subcategory. Used by defenders to detect {meta['tactic']} activity."
                ),
                "audit_recommendation": f"Ensure 'Audit {meta['cat']}' policy is set to Success and Failure."
            }
        return {
            "event_id": event_id,
            "name": f"Windows Event {event_id}",
            "category": "General Telemetry",
            "tactic": "Operational",
            "significance": f"Event {event_id} is recorded by the Windows Event subsystem.",
            "audit_recommendation": "Review standard Windows Event Viewer logs for full context."
        }

    @staticmethod
    def generate_incident_assessment(
        active_alerts: List[Dict[str, Any]],
        failed_logins: int,
        suspicious_procs: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Produces a structured threat assessment distinguishing confirmed facts from hypotheses."""
        confirmed_facts = []
        hypotheses = []
        action_plan = []

        # Analyze failed logins
        if failed_logins > 5:
            confirmed_facts.append(f"Recorded {failed_logins} failed logon events (Event ID 4625) in the past 24 hours.")
            hypotheses.append("Possible external or internal brute-force / password spraying attempt.")
            action_plan.append("Inspect target account names and originating workstation IP addresses in SIEM logs.")
        else:
            confirmed_facts.append("Logon failure rate is within standard operational baselines.")

        # Analyze alerts
        crit_alerts = [a for a in active_alerts if a.get("severity") == "CRITICAL"]
        if crit_alerts:
            confirmed_facts.append(f"Identified {len(crit_alerts)} active CRITICAL severity alert(s).")
            hypotheses.append("Potential unauthorized privilege execution or defensive evasion detected.")
            action_plan.append("Review alert details in Alert Inbox and isolate suspicious processes.")

        # Analyze processes
        if suspicious_procs:
            confirmed_facts.append(f"Found {len(suspicious_procs)} process(es) executing with elevated risk indicators.")
            action_plan.append("Inspect executable file paths and calculate SHA256 hashes in Threat Intel tool.")

        if not action_plan:
            action_plan.append("No immediate defensive containment required. Maintain routine endpoint monitoring.")

        return {
            "confirmed_facts": confirmed_facts,
            "hypotheses": hypotheses,
            "action_plan": action_plan,
            "mitre_alignment": "Defense Evasion & Credential Access (Monitored)",
        }
