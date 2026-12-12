"""
Enterprise Threat Hunting & MITRE ATT&CK Matrix View
Visual MITRE ATT&CK Tactic Navigator and proactive telemetry hunting sweeps.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QGridLayout,
    QFrame, QLineEdit, QComboBox
)
from PySide6.QtCore import Qt
from app.ui.components.cyber_table import CyberTableWidget
from app.ui.components.cyber_card import CyberCard
from app.soc.hunting.service import ThreatHuntingService


class ThreatHuntingView(QWidget):
    """Visual MITRE ATT&CK navigator and proactive telemetry hunting query sweeps."""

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
        h_title = QLabel("🏹 Threat Hunting & MITRE ATT&CK Matrix")
        h_title.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        h_sub = QLabel("Proactive telemetry sweeps, hypothesis-driven hunting, and enterprise ATT&CK mapping.")
        h_sub.setStyleSheet("font-size: 12px; color: #94A3B8;")
        title_box.addWidget(h_title)
        title_box.addWidget(h_sub)
        head_row.addLayout(title_box)
        head_row.addStretch()

        self.btn_refresh = QPushButton("🔄 Refresh Matrix")
        self.btn_refresh.setProperty("class", "ActionButton")
        self.btn_refresh.clicked.connect(self.load_hunting_data)
        head_row.addWidget(self.btn_refresh)
        layout.addLayout(head_row)

        # Top MITRE Tactic Matrix Frame (14 tactics mini grid)
        self.matrix_frame = QFrame()
        self.matrix_frame.setObjectName("Card")
        mf_layout = QVBoxLayout(self.matrix_frame)
        mf_layout.setContentsMargins(12, 10, 12, 10)
        mf_layout.setSpacing(8)

        lbl_m = QLabel("ENTERPRISE MITRE ATT&CK TACTICS STATUS")
        lbl_m.setStyleSheet("font-size: 11px; font-weight: 700; color: #38BDF8; letter-spacing: 0.6px;")
        mf_layout.addWidget(lbl_m)

        self.grid_tactics = QGridLayout()
        self.grid_tactics.setSpacing(6)
        self.tactic_pills = {}

        # 14 standard tactics in 2 rows of 7
        tactics = [
            "Reconnaissance", "Resource Dev", "Initial Access", "Execution",
            "Persistence", "Privilege Esc", "Defense Evasion", "Credential Access",
            "Discovery", "Lateral Movement", "Collection", "Command & Control",
            "Exfiltration", "Impact"
        ]

        for i, t in enumerate(tactics):
            pill = QLabel(f"{t}\n[ 0 ]")
            pill.setAlignment(Qt.AlignCenter)
            pill.setStyleSheet(
                "background-color: #0E1524; color: #94A3B8; font-size: 10px; font-weight: 600; "
                "border: 1px solid #22314E; border-radius: 4px; padding: 6px 4px;"
            )
            self.grid_tactics.addWidget(pill, i // 7, i % 7)
            self.tactic_pills[t] = pill

        mf_layout.addLayout(self.grid_tactics)
        layout.addWidget(self.matrix_frame)

        # Search / Hunt Bar
        hunt_row = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Enter hunt query (e.g., powershell -enc, event 4688, backdoor, mimikatz)...")
        self.search_input.returnPressed.connect(self.execute_hunt)
        hunt_row.addWidget(self.search_input, 4)

        self.btn_hunt = QPushButton("🎯 Sweep Telemetry")
        self.btn_hunt.setProperty("class", "ActionButton")
        self.btn_hunt.clicked.connect(self.execute_hunt)
        hunt_row.addWidget(self.btn_hunt, 1)
        layout.addLayout(hunt_row)

        # Results Table
        self.cyber_table = CyberTableWidget(
            headers=["Timestamp", "Channel", "Event ID", "Severity", "Target User / Host", "Finding Details"]
        )
        layout.addWidget(self.cyber_table, 1)

        self.load_hunting_data()

    def load_hunting_data(self):
        soc_db = getattr(self.db, "soc", None)
        matrix = ThreatHuntingService.get_mitre_matrix_status(soc_db)

        # Update tactic pills
        for item in matrix:
            t_name = item["tactic"]
            for key, pill in self.tactic_pills.items():
                if key.lower().replace(" ", "") in t_name.lower().replace(" ", ""):
                    cnt = item["count"]
                    pill.setText(f"{key}\n[ {cnt} ]")
                    if cnt > 0:
                        pill.setStyleSheet(
                            "background-color: #78350F; color: #FBBF24; font-size: 10px; font-weight: 700; "
                            "border: 1px solid #D97706; border-radius: 4px; padding: 6px 4px;"
                        )
                    else:
                        pill.setStyleSheet(
                            "background-color: #0E1524; color: #94A3B8; font-size: 10px; font-weight: 600; "
                            "border: 1px solid #22314E; border-radius: 4px; padding: 6px 4px;"
                        )

        self.execute_hunt()

    def execute_hunt(self):
        query = self.search_input.text().strip()
        soc_db = getattr(self.db, "soc", None)
        events = ThreatHuntingService.run_hunt_query(soc_db, query)

        table_rows = []
        for e in events:
            table_rows.append([
                str(e.get("timestamp", ""))[:19],
                e.get("channel", ""),
                str(e.get("event_id", "")),
                e.get("level", "Info"),
                e.get("user_name", "SYSTEM"),
                e.get("message", "")
            ])
        self.cyber_table.set_data(table_rows)
