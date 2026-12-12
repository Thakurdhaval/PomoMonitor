"""
Vulnerability & Configuration Hardening Service
Audits installed Windows software via registry uninstall keys, inspects Defender & Firewall settings.
"""

import winreg
import logging
from typing import List, Dict, Any

logger = logging.getLogger("PomoMonitor.VulnService")


class VulnerabilityConfigService:
    """Audits local software inventory and system hardening posture."""

    @staticmethod
    def get_installed_software() -> List[Dict[str, str]]:
        """Reads installed applications from Windows Registry."""
        software_list = []
        reg_paths = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        ]

        seen = set()
        for root_key, subkey in reg_paths:
            try:
                with winreg.OpenKey(root_key, subkey) as key:
                    num_subkeys = winreg.QueryInfoKey(key)[0]
                    for i in range(num_subkeys):
                        try:
                            app_key_name = winreg.EnumKey(key, i)
                            with winreg.OpenKey(key, app_key_name) as app_key:
                                try:
                                    name, _ = winreg.QueryValueEx(app_key, "DisplayName")
                                except OSError:
                                    continue

                                if not name or name in seen:
                                    continue
                                seen.add(name)

                                try:
                                    ver, _ = winreg.QueryValueEx(app_key, "DisplayVersion")
                                except OSError:
                                    ver = "Unknown"

                                try:
                                    pub, _ = winreg.QueryValueEx(app_key, "Publisher")
                                except OSError:
                                    pub = "Standard"

                                software_list.append({
                                    "name": str(name),
                                    "version": str(ver),
                                    "publisher": str(pub),
                                    "status": "Audited"
                                })
                        except Exception:
                            continue
            except Exception as e:
                logger.warning(f"Could not read registry path {subkey}: {e}")

        software_list.sort(key=lambda x: x["name"].lower())
        return software_list
