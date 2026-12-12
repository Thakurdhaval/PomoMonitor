import logging
from datetime import datetime
from typing import Dict, Any, List, Optional

logger = logging.getLogger("PomoMonitor.RulesEngine")

class AnomalyRuleEngine:
    """
    Transparent local rule-based detection engine.
    Detects sustained high CPU, RAM depletion, low disk space, battery issues,
    and process hogging without any external network calls or telemetry upload.
    """
    def __init__(self, thresholds: Dict[str, float]):
        self.thresholds = thresholds
        self._cpu_high_streak = 0
        self._last_alert_times: Dict[str, datetime] = {}
        self.cooldown_seconds = 60  # prevent alert spamming

    def update_thresholds(self, thresholds: Dict[str, float]):
        self.thresholds = thresholds

    def evaluate(self, metrics: Dict[str, Any], top_processes: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
        """
        Evaluates metrics snapshot against deterministic rules.
        Returns a list of generated alert dictionaries.
        """
        alerts = []
        now = datetime.now()

        # 1. Sustained High CPU
        cpu_val = metrics.get("cpu_percent", 0.0)
        cpu_thresh = self.thresholds.get("cpu_high_percent", 90.0)
        if cpu_val >= cpu_thresh:
            self._cpu_high_streak += 1
            # 3 consecutive samples = ~6 seconds sustained
            if self._cpu_high_streak >= 3 and self._can_alert("cpu_high", now):
                alerts.append({
                    "timestamp": now.isoformat(),
                    "severity": "CRITICAL" if cpu_val >= 95.0 else "WARNING",
                    "category": "CPU",
                    "title": "Sustained High CPU Utilization",
                    "message": f"CPU utilization has remained at {cpu_val}% across multiple measurement intervals.",
                    "metric_value": cpu_val,
                    "threshold_value": cpu_thresh,
                    "acknowledged": 0
                })
                self._record_alert("cpu_high", now)
        else:
            self._cpu_high_streak = max(0, self._cpu_high_streak - 1)

        # 2. Memory Depletion
        mem_val = metrics.get("memory_percent", 0.0)
        mem_thresh = self.thresholds.get("memory_high_percent", 88.0)
        if mem_val >= mem_thresh and self._can_alert("memory_high", now):
            alerts.append({
                "timestamp": now.isoformat(),
                "severity": "CRITICAL" if mem_val >= 95.0 else "WARNING",
                "category": "Memory",
                "title": "High Memory Pressure",
                "message": f"Physical memory utilization reached {mem_val}%. Background applications may be swapped to pagefile.",
                "metric_value": mem_val,
                "threshold_value": mem_thresh,
                "acknowledged": 0
            })
            self._record_alert("memory_high", now)

        # 3. Disk Space Alert
        partitions = metrics.get("disk_partitions", [])
        for part in partitions:
            free_gb = part.get("free_gb", 100.0)
            percent = part.get("percent", 0.0)
            mount = part.get("mountpoint", "Disk")
            if free_gb < self.thresholds.get("disk_low_free_gb", 10.0) and self._can_alert(f"disk_low_{mount}", now):
                alerts.append({
                    "timestamp": now.isoformat(),
                    "severity": "WARNING",
                    "category": "Storage",
                    "title": f"Low Disk Space on {mount}",
                    "message": f"Drive {mount} has only {free_gb} GB free ({percent}% used). Windows updates and temporary files may fail.",
                    "metric_value": free_gb,
                    "threshold_value": self.thresholds.get("disk_low_free_gb", 10.0),
                    "acknowledged": 0
                })
                self._record_alert(f"disk_low_{mount}", now)

        # 4. Battery Low & Discharging
        batt_percent = metrics.get("battery_percent", 100.0)
        batt_plugged = bool(metrics.get("battery_power_plugged", 1))
        batt_thresh = self.thresholds.get("battery_low_percent", 15.0)
        if not batt_plugged and batt_percent <= batt_thresh and self._can_alert("battery_low", now):
            alerts.append({
                "timestamp": now.isoformat(),
                "severity": "WARNING",
                "category": "Battery",
                "title": "Battery Low While Unplugged",
                "message": f"Laptop battery has dropped to {batt_percent}%. Please connect your charger to avoid sudden shutdown.",
                "metric_value": batt_percent,
                "threshold_value": batt_thresh,
                "acknowledged": 0
            })
            self._record_alert("battery_low", now)

        # 5. Process Resource Anomaly
        if top_processes:
            proc_cpu_thresh = self.thresholds.get("process_cpu_percent", 75.0)
            for proc in top_processes[:3]:
                p_cpu = proc.get("cpu_percent", 0.0)
                p_name = proc.get("name", "Unknown")
                p_pid = proc.get("pid", 0)
                if p_cpu >= proc_cpu_thresh and self._can_alert(f"proc_high_{p_pid}", now):
                    alerts.append({
                        "timestamp": now.isoformat(),
                        "severity": "WARNING",
                        "category": "Process",
                        "title": f"High Process Load: {p_name}",
                        "message": f"Process '{p_name}' (PID: {p_pid}) is consuming {p_cpu}% CPU.",
                        "metric_value": p_cpu,
                        "threshold_value": proc_cpu_thresh,
                        "acknowledged": 0
                    })
                    self._record_alert(f"proc_high_{p_pid}", now)

        return alerts

    def _can_alert(self, key: str, now: datetime) -> bool:
        if key not in self._last_alert_times:
            return True
        elapsed = (now - self._last_alert_times[key]).total_seconds()
        return elapsed >= self.cooldown_seconds

    def _record_alert(self, key: str, now: datetime):
        self._last_alert_times[key] = now
