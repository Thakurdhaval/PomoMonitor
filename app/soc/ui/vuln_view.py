"""
Enterprise Vulnerability & Configuration Analyzer View
Installed software inventory via Windows Registry, version checks, and endpoint hardening audit.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QFrame, QGridLayout
)
from app.ui.components.cyber_table import CyberTableWidget
from app.ui.components.cyber_card import CyberCard
from app.soc.vulnerabilities.service import VulnerabilityConfigService
from app.core.security_audit import WindowsSecurityAuditor


class VulnerabilityConfigView(QWidget):
    """Audits local software inventory and system hardening posture."""

    def __init__(self, db, parent=None):
        super().__init__(parent)
        self.db = db

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        # Header Bar
        head_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        h_title = QLabel("🛡️ Vulnerability & Configuration Hardening")
        h_title.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        h_sub = QLabel("Installed software inventory, version audit, Defender/Firewall security baseline.")
        h_sub.setStyleSheet("font-size: 12px; color: #94A3B8;")
        title_box.addWidget(h_title)
        title_box.addWidget(h_sub)
        head_row.addLayout(title_box)
        head_row.addStretch()

        self.btn_refresh = QPushButton("🔄 Audit Installed Apps")
        self.btn_refresh.setProperty("class", "ActionButton")
        self.btn_refresh.clicked.connect(self.load_audit)
        head_row.addWidget(self.btn_refresh)
        layout.addLayout(head_row)

        # Cards
        card_row = QHBoxLayout()
        card_row.setSpacing(10)
        self.c_total = CyberCard("Installed Software", "0", "Discovered in registry", badge_text="INVENTORY", badge_color="#0284C7")
        self.c_defender = CyberCard("Antivirus Status", "Protected", "Windows Defender Real-time", badge_text="EDR", badge_color="#10B981")
        self.c_firewall = CyberCard("Firewall Status", "Active", "All network profiles", badge_text="FIREWALL", badge_color="#10B981")
        card_row.addWidget(self.c_total)
        card_row.addWidget(self.c_defender)
        card_row.addWidget(self.c_firewall)
        layout.addLayout(card_row)

        # Software Table
        layout.addWidget(QLabel("Installed Software Inventory & Version Baseline"))
        self.cyber_table = CyberTableWidget(
            headers=["Application Name", "Installed Version", "Software Publisher", "Audit Status"]
        )
        layout.addWidget(self.cyber_table, 1)

        self.load_audit()

    def load_audit(self):
        apps = VulnerabilityConfigService.get_installed_software()
        self.c_total.set_value(str(len(apps)))

        posture = WindowsSecurityAuditor.get_security_posture()
        def_status = posture.get("defender", {}).get("status_label", "Protected")
        fw_status = posture.get("firewall", {}).get("status_label", "Active")
        self.c_defender.set_value(def_status)
        self.c_firewall.set_value(fw_status)

        table_rows = []
        for a in apps:
            table_rows.append([
                a.get("name", "Unknown"),
                a.get("version", "N/A"),
                a.get("publisher", "Standard"),
                a.get("status", "Audited")
            ])
        self.cyber_table.set_data(table_rows)
