"""
Enterprise Incident Response Center View
Case creation, status lifecycle, evidence attachments, chain-of-custody, and incident reports.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QDialog, QDialogButtonBox, QLineEdit, QTextEdit, QMessageBox, QFrame, QSplitter
)
from PySide6.QtCore import Qt
from app.ui.components.cyber_table import CyberTableWidget
from app.ui.components.cyber_card import CyberCard
from app.ui.components.toast import ToastNotification
from app.soc.incidents.service import IncidentResponseService


class IncidentResponseView(QWidget):
    """Case management and evidence locker for security incidents."""

    def __init__(self, db, parent=None):
        super().__init__(parent)
        self.db = db
        self.current_incidents = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        # Header Bar
        head_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        h_title = QLabel("🚨 Incident Response & Investigation Cases")
        h_title.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        h_sub = QLabel("Security incident lifecycle, evidence inventory, chain-of-custody, and containment playbooks.")
        h_sub.setStyleSheet("font-size: 12px; color: #94A3B8;")
        title_box.addWidget(h_title)
        title_box.addWidget(h_sub)
        head_row.addLayout(title_box)
        head_row.addStretch()

        self.btn_new_case = QPushButton("➕ Create Incident Case")
        self.btn_new_case.setProperty("class", "ActionButton")
        self.btn_new_case.clicked.connect(self.open_create_case_dialog)
        head_row.addWidget(self.btn_new_case)

        self.btn_refresh = QPushButton("🔄 Refresh")
        self.btn_refresh.setProperty("class", "SecondaryButton")
        self.btn_refresh.clicked.connect(self.load_cases)
        head_row.addWidget(self.btn_refresh)
        layout.addLayout(head_row)

        # Cards
        card_row = QHBoxLayout()
        card_row.setSpacing(10)
        self.c_open = CyberCard("Open Incidents", "0", "Active investigations", badge_text="ACTIVE", badge_color="#EF4444")
        self.c_total = CyberCard("Total Cases", "0", "All historical incidents", badge_text="CASES", badge_color="#0284C7")
        self.c_status = CyberCard("Containment SLA", "Normal", "Defensive response readiness", badge_text="READY", badge_color="#10B981")
        card_row.addWidget(self.c_open)
        card_row.addWidget(self.c_total)
        card_row.addWidget(self.c_status)
        layout.addLayout(card_row)

        # Splitter: Incident Cases Table (Top) + Evidence/Notes (Bottom)
        splitter = QSplitter(Qt.Vertical)
        splitter.setStyleSheet("QSplitter::handle { background-color: #22314E; height: 4px; }")

        self.cyber_table = CyberTableWidget(
            headers=["Case #", "Title", "Severity", "Status", "Category", "Lead Analyst", "Created Date"]
        )
        self.cyber_table.row_double_clicked.connect(self._on_case_selected)
        splitter.addWidget(self.cyber_table)

        # Detail Panel
        detail_frame = QFrame()
        detail_frame.setObjectName("Card")
        d_layout = QVBoxLayout(detail_frame)
        d_layout.setContentsMargins(12, 10, 12, 10)
        d_layout.setSpacing(4)
        lbl_dt = QLabel("CASE EVIDENCE & TIMELINE NOTES (Double-click any case above)")
        lbl_dt.setStyleSheet("font-size: 11px; font-weight: 700; color: #38BDF8; letter-spacing: 0.5px;")
        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setStyleSheet(
            "background-color: #0E1524; color: #F8FAFC; font-family: 'Consolas', monospace; "
            "font-size: 11px; border: 1px solid #22314E; border-radius: 4px;"
        )
        self.detail_text.setPlaceholderText("Select an incident case to review chain of custody, attached hashes, and response playbooks...")
        d_layout.addWidget(lbl_dt)
        d_layout.addWidget(self.detail_text)
        splitter.addWidget(detail_frame)
        splitter.setSizes([300, 160])

        layout.addWidget(splitter, 1)
        self.load_cases()

    def load_cases(self):
        soc_db = getattr(self.db, "soc", None)
        if not soc_db:
            return

        cases = soc_db.get_incidents(limit=100)
        self.current_incidents = cases
        open_cases = [c for c in cases if c.get("status") != "CLOSED"]

        self.c_open.set_value(str(len(open_cases)))
        self.c_total.set_value(str(len(cases)))

        table_rows = []
        for c in cases:
            table_rows.append([
                c.get("case_number", "INC-000"),
                c.get("title", ""),
                c.get("severity", "MEDIUM"),
                c.get("status", "OPEN"),
                c.get("category", "General"),
                c.get("lead_analyst", "Analyst"),
                str(c.get("created_at", ""))[:19]
            ])
        self.cyber_table.set_data(table_rows)

    def _on_case_selected(self, row_idx: int):
        if row_idx < len(self.current_incidents):
            c = self.current_incidents[row_idx]
            soc_db = getattr(self.db, "soc", None)
            ev_list = soc_db.get_incident_evidence(c["id"]) if soc_db and "id" in c else []

            ev_str = "\n".join(
                f"- [{e['evidence_type']}] {e['identifier']} | Added: {e['added_at'][:19]} | {e.get('chain_of_custody', '')}"
                for e in ev_list
            ) if ev_list else "No evidence attached to this case yet."

            txt = (
                f"=== INCIDENT CASE RECORD ===\n"
                f"Case Number : {c.get('case_number')}\n"
                f"Title       : {c.get('title')}\n"
                f"Severity    : {c.get('severity')}\n"
                f"Status      : {c.get('status')}\n"
                f"Category    : {c.get('category')}\n"
                f"Lead Analyst: {c.get('lead_analyst')}\n"
                f"Created     : {c.get('created_at')}\n\n"
                f"=== DESCRIPTION & INVESTIGATION NOTES ===\n"
                f"{c.get('description', 'No details recorded.')}\n\n"
                f"=== EVIDENCE LOCKER & CHAIN OF CUSTODY ===\n"
                f"{ev_str}"
            )
            self.detail_text.setText(txt)

    def open_create_case_dialog(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Create New Security Incident Case")
        dialog.setFixedWidth(450)
        d_layout = QVBoxLayout(dialog)

        d_layout.addWidget(QLabel("Incident Title:"))
        title_in = QLineEdit()
        d_layout.addWidget(title_in)

        d_layout.addWidget(QLabel("Severity:"))
        cb_sev = QComboBox()
        cb_sev.addItems(["HIGH", "CRITICAL", "MEDIUM", "LOW"])
        d_layout.addWidget(cb_sev)

        d_layout.addWidget(QLabel("Category:"))
        cb_cat = QComboBox()
        cb_cat.addItems(["Privilege Escalation", "Malware Outbreak", "Brute Force", "Data Exfiltration", "Phishing Incident"])
        d_layout.addWidget(cb_cat)

        d_layout.addWidget(QLabel("Description & Initial Observations:"))
        desc_in = QTextEdit()
        desc_in.setMaximumHeight(90)
        d_layout.addWidget(desc_in)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        d_layout.addWidget(buttons)

        if dialog.exec() == QDialog.Accepted and title_in.text().strip():
            soc_db = getattr(self.db, "soc", None)
            if soc_db:
                case_no = IncidentResponseService.create_case(
                    soc_db=soc_db,
                    title=title_in.text().strip(),
                    description=desc_in.toPlainText().strip(),
                    severity=cb_sev.currentText(),
                    category=cb_cat.currentText(),
                )
                self.load_cases()
                ToastNotification.show_toast(self, f"Incident case {case_no} opened.", "success")
