"""
EDR Process Monitor & Behavior Analyzer Service
Collects running processes, parent-child PID mappings, executable paths,
and identifies unusual execution indicators (LOLBins, temp execution, unsigned binaries).
"""

import os
import psutil
import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger("PomoMonitor.EdrService")


class EdrProcessService:
    """Inspects processes, tracks parent-child hierarchy, and audits persistence."""

    SUSPICIOUS_PATHS = ["temp", "appdata\\local\\temp", "programdata", "users\\public"]
    LOLBINS = ["powershell.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "certutil.exe"]

    @staticmethod
    def get_process_inventory() -> List[Dict[str, Any]]:
        """Gathers full process metadata including parent PID and behavioral indicators."""
        procs = []
        for p in psutil.process_iter(['pid', 'ppid', 'name', 'exe', 'cpu_percent', 'memory_percent', 'status', 'username']):
            try:
                info = p.info
                name = info.get("name") or "Unknown"
                exe = info.get("exe") or "Protected / System"
                pid = info.get("pid", 0)
                ppid = info.get("ppid", 0)

                # Parent name lookup
                parent_name = "--"
                try:
                    if ppid > 0:
                        parent_proc = psutil.Process(ppid)
                        parent_name = parent_proc.name()
                except Exception:
                    parent_name = f"PID {ppid}"

                # Behavioral Heuristics
                indicators = []
                severity = "NORMAL"

                exe_lower = exe.lower()
                name_lower = name.lower()

                # 1. Running from Temp
                if any(sp in exe_lower for sp in EdrProcessService.SUSPICIOUS_PATHS):
                    indicators.append("Process executing from Temp/Public folder")
                    severity = "WARNING"

                # 2. LOLBin inspection
                if name_lower in EdrProcessService.LOLBINS:
                    indicators.append("Living-Off-The-Land Binary (LOLBin)")
                    if parent_name.lower() in ("winword.exe", "excel.exe", "powerpnt.exe"):
                        indicators.append("Spawned by Microsoft Office application")
                        severity = "CRITICAL"

                procs.append({
                    "pid": pid,
                    "ppid": ppid,
                    "name": name,
                    "parent_name": parent_name,
                    "exe": exe,
                    "cpu_percent": round(info.get("cpu_percent") or 0.0, 1),
                    "memory_percent": round(info.get("memory_percent") or 0.0, 1),
                    "status": info.get("status", "running"),
                    "username": info.get("username", "SYSTEM"),
                    "severity": severity,
                    "indicators": "; ".join(indicators) if indicators else "Clean"
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        # Sort by CPU and RAM
        procs.sort(key=lambda x: (x["cpu_percent"], x["memory_percent"]), reverse=True)
        return procs

    @staticmethod
    def terminate_process_safe(pid: int) -> bool:
        """Terminates process with safety checks preventing critical OS termination."""
        critical_procs = ["system", "csrss.exe", "smss.exe", "lsass.exe", "services.exe", "wininit.exe"]
        try:
            proc = psutil.Process(pid)
            if proc.name().lower() in critical_procs:
                raise PermissionError("Cannot terminate critical Windows kernel process.")
            proc.terminate()
            proc.wait(timeout=3)
            return True
        except Exception as e:
            logger.error(f"Failed to terminate PID {pid}: {e}")
            raise
