import json
import logging
from typing import Dict, Any, List
from app.config import AppConfig

logger = logging.getLogger("PomoMonitor.AIAdvisor")

class AIAdvisor:
    """
    Transparent AI System Analysis & Recommendations.
    Default: Rule-based explainable reasoning engine operating locally.
    Never uploads telemetry by default.
    Provides clear confidence scores, evidence breakdown, limitations,
    and actionable remediation steps.
    Never flags a process or file as malicious without definitive evidence.
    """
    def __init__(self, config: AppConfig):
        self.config = config

    def analyze_system_state(
        self,
        current_metrics: Dict[str, Any],
        recent_alerts: List[Dict[str, Any]],
        top_processes: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Produces explainable recommendations with evidence and confidence.
        """
        findings = []
        recommendations = []
        evidence = []
        limitations = []

        cpu = current_metrics.get("cpu_percent", 0.0)
        mem = current_metrics.get("memory_percent", 0.0)
        disk = current_metrics.get("disk_percent", 0.0)
        battery = current_metrics.get("battery_percent", 100.0)
        plugged = bool(current_metrics.get("battery_power_plugged", 1))

        # Check CPU Status
        if cpu > 85.0:
            evidence.append(f"CPU load is elevated at {cpu}%")
            if top_processes:
                lead_proc = top_processes[0]
                evidence.append(f"Top consumer is '{lead_proc.get('name')}' using {lead_proc.get('cpu_percent')}% CPU")
                findings.append({
                    "component": "CPU",
                    "severity": "Warning" if cpu < 95 else "Critical",
                    "observation": f"High computational demand observed ({cpu}%).",
                    "confidence": 0.95
                })
                recommendations.append({
                    "category": "Performance",
                    "action": f"Review workload of {lead_proc.get('name')} (PID {lead_proc.get('pid')})",
                    "impact": "Reduces thermal throttling and system latency",
                    "risk": "Low (do not terminate critical Windows system processes)"
                })
        else:
            findings.append({
                "component": "CPU",
                "severity": "Good",
                "observation": f"CPU workload is within normal operating limits ({cpu}%).",
                "confidence": 0.98
            })

        # Check RAM Status
        if mem > 85.0:
            evidence.append(f"Memory allocation is at {mem}% capacity")
            findings.append({
                "component": "Memory",
                "severity": "Warning",
                "observation": f"RAM capacity near saturation ({mem}%).",
                "confidence": 0.92
            })
            recommendations.append({
                "category": "Resource Allocation",
                "action": "Close unused browser tabs or memory-intensive background apps.",
                "impact": "Prevents Windows paging churn to storage drive",
                "risk": "None"
            })
        else:
            findings.append({
                "component": "Memory",
                "severity": "Good",
                "observation": f"Sufficient memory headroom available ({round(100 - mem, 1)}% free).",
                "confidence": 0.99
            })

        # Check Storage
        partitions = current_metrics.get("disk_partitions", [])
        for p in partitions:
            free_gb = p.get("free_gb", 100)
            if free_gb < 15:
                evidence.append(f"Mount '{p.get('mountpoint')}' has only {free_gb} GB remaining")
                findings.append({
                    "component": "Storage",
                    "severity": "Warning",
                    "observation": f"Volume {p.get('mountpoint')} is low on storage ({free_gb} GB free).",
                    "confidence": 0.97
                })
                recommendations.append({
                    "category": "Maintenance",
                    "action": f"Run Windows Storage Sense or clean temporary files on {p.get('mountpoint')}.",
                    "impact": "Ensures update installation and system paging stability",
                    "risk": "Low"
                })

        # Check Battery
        if not plugged and battery < 20:
            evidence.append(f"Laptop operating on battery at {battery}% charge")
            findings.append({
                "component": "Power",
                "severity": "Warning",
                "observation": f"Low battery state ({battery}%) on DC power.",
                "confidence": 0.99
            })
            recommendations.append({
                "category": "Power Management",
                "action": "Connect AC adapter and activate Windows Battery Saver mode.",
                "impact": "Avoids sudden power loss or data corruption",
                "risk": "None"
            })

        # Hardware Sensor Limitations Note
        gpu_info = current_metrics.get("gpu", {})
        if not gpu_info.get("available", False):
            limitations.append("Dedicated GPU telemetry not exposed by Windows CIM or graphics driver.")
        
        temps = current_metrics.get("temperatures", {})
        if not temps.get("supported", False):
            limitations.append("Direct ACPI motherboard temperature probes require manufacturer-signed kernel drivers.")

        limitations.append("Process classifications reflect live resource utilization only; no process is flagged as malware without verified cryptographic or signature evidence.")

        # Overall Health Score Calculation (0-100)
        penalty = 0
        if cpu > 85: penalty += 20
        elif cpu > 70: penalty += 10
        if mem > 85: penalty += 20
        elif mem > 75: penalty += 10
        if disk > 90: penalty += 25
        elif disk > 80: penalty += 10
        if not plugged and battery < 20: penalty += 15

        health_score = max(10, 100 - penalty)

        return {
            "health_score": health_score,
            "overall_status": "Healthy" if health_score >= 80 else ("Fair" if health_score >= 60 else "Degraded"),
            "provider": "PomoMonitor Local Rule Engine (Transparent & Explainable)",
            "telemetry_uploaded": False,
            "findings": findings,
            "recommendations": recommendations,
            "evidence": evidence,
            "limitations": limitations
        }
