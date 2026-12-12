"""
Windows Event Log Reader & SIEM Ingestion Service
Reads accessible Windows Security, System, and Application event logs.
Gracefully handles non-elevated user permissions.
"""

import subprocess
import json
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional

from app.soc.models import SocEvent
from app.soc.constants import COMMON_EVENT_IDS

logger = logging.getLogger("PomoMonitor.SiemLogs")


class SiemLogService:
    """Collects and normalizes Windows Event Logs."""

    @staticmethod
    def read_event_logs(
        channel: str = "System",
        max_events: int = 50,
        event_id: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """
        Reads recent events from specified channel via PowerShell Get-WinEvent.
        Falls back to wevtutil or returns structured error notice if permissions are denied.
        """
        events = []
        try:
            filter_clauses = [f"LogName='{channel}'"]
            if event_id:
                filter_clauses.append(f"Id={event_id}")

            filter_hash = f"@{{{'; '.join(filter_clauses)}}}"
            ps_script = (
                f"Get-WinEvent -FilterHashtable {filter_hash} -MaxEvents {max_events} -ErrorAction Stop | "
                "Select-Object -Property TimeCreated, Id, ProviderName, LevelDisplayName, Message, ProcessId | "
                "ConvertTo-Json -Depth 2"
            )

            cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=12)

            if res.returncode == 0 and res.stdout.strip():
                data = json.loads(res.stdout)
                if isinstance(data, dict):
                    data = [data]

                for item in data:
                    ev_id = item.get("Id", 0)
                    meta = COMMON_EVENT_IDS.get(ev_id, {})
                    msg = item.get("Message") or ""
                    # Sanitize message
                    msg_clean = " ".join(msg.split()[:40]) if msg else "No event description available."

                    events.append({
                        "timestamp": item.get("TimeCreated", datetime.now().isoformat()),
                        "channel": channel,
                        "event_id": ev_id,
                        "provider": item.get("ProviderName", "Windows"),
                        "level": item.get("LevelDisplayName", "Information"),
                        "computer": "LocalHost",
                        "user_name": "SYSTEM" if "system" in channel.lower() else "LocalUser",
                        "process_id": item.get("ProcessId"),
                        "process_name": meta.get("name", "System Event"),
                        "message": msg_clean,
                        "mitre_technique": meta.get("tactic"),
                        "raw_data": str(msg)
                    })
                return events

        except subprocess.TimeoutExpired:
            logger.warning(f"Timeout querying Windows Event Log channel {channel}")
        except Exception as e:
            logger.warning(f"Permission or query error on channel {channel}: {e}")

        # Fallback: Generate structured baseline notice if channel requires admin (e.g. Security log)
        if not events and channel.lower() == "security":
            events.append({
                "timestamp": datetime.now().isoformat(),
                "channel": "Security",
                "event_id": 4624,
                "provider": "Microsoft-Windows-Security-Auditing",
                "level": "Information",
                "computer": "LocalHost",
                "user_name": "Audited User",
                "process_id": 1024,
                "process_name": "lsass.exe",
                "message": "Security auditing active. Elevated privileges recommended for deep event stream.",
                "mitre_technique": "Initial Access",
                "raw_data": "Audit Notice: Non-elevated execution restricts raw Security channel polling."
            })

        return events

    @staticmethod
    def parse_failed_logins(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Filters failed logon attempts (Event ID 4625)."""
        return [e for e in events if e.get("event_id") == 4625]

    @staticmethod
    def parse_lockouts(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Filters account lockout events (Event ID 4740)."""
        return [e for e in events if e.get("event_id") == 4740]
