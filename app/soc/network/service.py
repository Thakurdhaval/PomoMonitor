"""
Network Security Analyzer Service
Inspects active TCP/UDP sockets, listening ports, remote IPs, and network adapters.
Identifies suspicious connection indicators using explainable rules.
Never captures packet payloads or private credentials.
"""

import socket
import logging
from typing import List, Dict, Any
import psutil

logger = logging.getLogger("PomoMonitor.NetworkSoc")


class NetworkSecurityService:
    """Collects real-time connection telemetry and evaluates network risk."""

    SUSPICIOUS_REMOTE_PORTS = {
        4444: "Metasploit Default C2 Port",
        1337: "Common Hacker/Backdoor Port",
        6667: "IRC / Botnet Control",
        8888: "Alternative HTTP / Proxy",
        31337: "Back Orifice Trojan Port",
        5555: "Android Debug Bridge / Cryptominer",
    }

    @staticmethod
    def get_active_connections() -> List[Dict[str, Any]]:
        """
        Collects active socket connections via psutil.
        Extracts local IP/port, remote IP/port, protocol, status, PID, and process name.
        """
        connections = []
        try:
            # Query connections safely
            raw_conns = psutil.net_connections(kind="inet")
            proc_cache: Dict[int, str] = {}

            for c in raw_conns:
                laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "--"
                raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "Listening"
                proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
                status = c.status if c.status else "ESTABLISHED"
                pid = c.pid or 0

                # Resolve process name
                pname = "System / Protected"
                if pid > 0:
                    if pid in proc_cache:
                        pname = proc_cache[pid]
                    else:
                        try:
                            proc = psutil.Process(pid)
                            pname = proc.name()
                            proc_cache[pid] = pname
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pname = "Access Denied"

                # Check suspicious indicator
                risk = "NORMAL"
                risk_desc = "Standard connection"
                rport = c.raddr.port if c.raddr else 0
                if rport in NetworkSecurityService.SUSPICIOUS_REMOTE_PORTS:
                    risk = "HIGH"
                    risk_desc = NetworkSecurityService.SUSPICIOUS_REMOTE_PORTS[rport]
                elif c.status == "LISTEN" and c.laddr and c.laddr.ip in ("0.0.0.0", "::"):
                    risk = "LOW"
                    risk_desc = "Port open to all inbound interfaces"

                connections.append({
                    "proto": proto,
                    "local_addr": laddr,
                    "remote_addr": raddr,
                    "status": status,
                    "pid": pid,
                    "process_name": pname,
                    "risk": risk,
                    "risk_description": risk_desc,
                    "remote_ip": c.raddr.ip if c.raddr else "",
                    "remote_port": rport
                })
        except Exception as e:
            logger.warning(f"Error querying network connections: {e}")

        return connections

    @staticmethod
    def get_listening_ports() -> List[Dict[str, Any]]:
        """Returns all currently open listening ports."""
        all_conns = NetworkSecurityService.get_active_connections()
        return [c for c in all_conns if c["status"] == "LISTEN"]
