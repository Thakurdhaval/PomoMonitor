"""
Enterprise SOC Alert Management View
Central alert triage inbox, severity filtering, status transitions, and root-cause resolution.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QMessageBox, QSplitter, QTextEdit, QFrame
)
from PySide6.QtCore import Qt
from app.ui.components.cyber_table import CyberTableWidget
from app.ui.components.cyber_card import CyberCard
from app.ui.components.toast import ToastNotification
from app.soc.alerts.service import SocAlertService


class SocAlertsView(QWidget):
    """Central defensive alert triage and lifecycle management inbox."""

    def __init__(self, db, parent=None):
        super().__init__(parent)
        self.db = db
        self.current_alerts = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        # Header Bar
        head_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        h_title = QLabel("🔔 Central SOC Alert Inbox & Triage")
        h_title.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        h_sub = QLabel("Real-time defensive detection inbox, analyst acknowledgment, investigation, and root cause resolution.")
        h_sub.setStyleSheet("font-size: 12px; color: #94A3B8;")
        title_box.addWidget(h_title)
        title_box.addWidget(h_sub)
        head_row.addLayout(title_box)
        head_row.addStretch()

        self.btn_ack = QPushButton("✓ Acknowledge")
        self.btn_ack.setProperty("class", "SecondaryButton")
        self.btn_ack.clicked.connect(lambda: self.update_selected_status("ACKNOWLEDGED"))
        head_row.addWidget(self.btn_ack)

        self.btn_resolve = QPushButton("✔ Resolve Alert")
        self.btn_resolve.setProperty("class", "ActionButton")
        self.btn_resolve.clicked.connect(lambda: self.update_selected_status("RESOLVED"))
        head_row.addWidget(self.btn_resolve)

        self.btn_refresh = QPushButton("🔄 Refresh")
        self.btn_refresh.setProperty("class", "SecondaryButton")
        self.btn_refresh.clicked.connect(self.load_alerts)
        head_row.addWidget(self.btn_refresh)
        layout.addLayout(head_row)

        # Cards
        card_row = QHBoxLayout()
        card_row.setSpacing(10)
        self.c_crit = CyberCard("Critical Alerts", "0", "Immediate triage", badge_text="CRITICAL", badge_color="#EF4444")
        self.c_high = CyberCard("High Severity", "0", "Elevated risk", badge_text="HIGH", badge_color="#F97316")
        self.c_total = CyberCard("Active Inbox", "0", "Unresolved alerts", badge_text="INBOX", badge_color="#0284C7")
        card_row.addWidget(self.c_crit)
        card_row.addWidget(self.c_high)
        card_row.addWidget(self.c_total)
        layout.addLayout(card_row)

        # Splitter: Alerts Table (Top) + Detail Drawer (Bottom)
        splitter = QSplitter(Qt.Vertical)
        splitter.setStyleSheet("QSplitter::handle { background-color: #22314E; height: 4px; }")

        self.cyber_table = CyberTableWidget(
            headers=["ID", "Timestamp", "Severity", "Rule ID", "Category", "Title", "Status", "MITRE Tactic"]
        )
        self.cyber_table.row_double_clicked.connect(self._on_alert_selected)
        splitter.addWidget(self.cyber_table)

        # Detail Panel
        detail_frame = QFrame()
        detail_frame.setObjectName("Card")
        d_layout = QVBoxLayout(detail_frame)
        d_layout.setContentsMargins(12, 10, 12, 10)
        d_layout.setSpacing(4)
        lbl_dt = QLabel("ALERT EVIDENCE & RULE DETAILS (Double-click any row above)")
        lbl_dt.setStyleSheet("font-size: 11px; font-weight: 700; color: #38BDF8; letter-spacing: 0.5px;")
        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setStyleSheet(
            "background-color: #0E1524; color: #F8FAFC; font-family: 'Consolas', monospace; "
            "font-size: 11px; border: 1px solid #22314E; border-radius: 4px;"
        )
        self.detail_text.setPlaceholderText("Select an alert above to inspect rule logic, evidence JSON, and remediation recommendations...")
        d_layout.addWidget(lbl_dt)
        d_layout.addWidget(self.detail_text)
        splitter.addWidget(detail_frame)
        splitter.setSizes([320, 140])

        layout.addWidget(splitter, 1)
        self.load_alerts()

    def load_alerts(self):
        soc_db = getattr(self.db, "soc", None)
        if not soc_db:
            return

        alerts = soc_db.get_active_alerts(limit=100)
        counts = soc_db.get_alert_counts_by_severity()
        self.current_alerts = alerts

        self.c_crit.set_value(str(counts.get("CRITICAL", 0)))
        self.c_high.set_value(str(counts.get("HIGH", 0)))
        self.c_total.set_value(str(sum(counts.values())))

        table_rows = []
        for a in alerts:
            table_rows.append([
                str(a.get("id", "")),
                str(a.get("timestamp", ""))[:19],
                a.get("severity", "MEDIUM"),
                a.get("rule_id", "SOC-RULE"),
                a.get("category", "General"),
                a.get("title", ""),
                a.get("status", "NEW"),
                a.get("mitre_tactic", "Execution")
            ])
        self.cyber_table.set_data(table_rows)

    def _on_alert_selected(self, row_idx: int):
        if row_idx < len(self.current_alerts):
            a = self.current_alerts[row_idx]
            txt = (
                f"=== ALERT DETECTION DETAILS ===\n"
                f"Alert ID    : {a.get('id')}\n"
                f"Rule ID     : {a.get('rule_id')} ({a.get('rule_name')})\n"
                f"Severity    : {a.get('severity')}\n"
                f"Category    : {a.get('category')}\n"
                f"Timestamp   : {a.get('timestamp')}\n"
                f"MITRE Tactic: {a.get('mitre_tactic', 'N/A')}\n"
                f"Status      : {a.get('status')}\n\n"
                f"=== DESCRIPTION ===\n"
                f"{a.get('description', '')}\n\n"
                f"=== EVIDENCE JSON PAYLOAD ===\n"
                f"{a.get('evidence_json', '{}')}"
            )
            self.detail_text.setText(txt)

    def update_selected_status(self, new_status: str):
        selected = self.cyber_table.table.selectedItems()
        if not selected:
            QMessageBox.information(self, "No Selection", "Please select an alert row to update.")
            return

        row = selected[0].row()
        alert_id_str = self.cyber_table.table.item(row, 0).text()
        try:
            alert_id = int(alert_id_str)
        except ValueError:
            return

        soc_db = getattr(self.db, "soc", None)
        if soc_db:
            SocAlertService.transition_status(soc_db, alert_id, new_status, f"Updated by Analyst to {new_status}")
            ToastNotification.show_toast(self, f"Alert #{alert_id} marked as {new_status}.", "success")
            self.load_alerts()
