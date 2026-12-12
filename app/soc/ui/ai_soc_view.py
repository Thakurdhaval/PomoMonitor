"""
Enterprise AI SOC Assistant View
Explainable local security analysis, Event ID dictionary lookup,
and automated defensive investigation playbooks.
Operates 100% locally with zero external telemetry uploads.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QLineEdit,
    QTextEdit, QFrame, QGridLayout
)
from app.ui.components.cyber_card import CyberCard
from app.soc.ai.service import AiSocAssistantService


class AiSocAssistantView(QWidget):
    """Local AI SOC Analyst and threat advisory assistant."""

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
        h_title = QLabel("🤖 AI SOC Assistant & Threat Explainer")
        h_title.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        h_sub = QLabel("Explainable rule-based security reasoning, Windows Event ID dictionary, and defensive playbooks.")
        h_sub.setStyleSheet("font-size: 12px; color: #94A3B8;")
        title_box.addWidget(h_title)
        title_box.addWidget(h_sub)
        head_row.addLayout(title_box)
        head_row.addStretch()

        self.btn_run_audit = QPushButton("⚡ Generate Threat Assessment")
        self.btn_run_audit.setProperty("class", "ActionButton")
        self.btn_run_audit.clicked.connect(self.generate_threat_assessment)
        head_row.addWidget(self.btn_run_audit)
        layout.addLayout(head_row)

        # Cards
        card_row = QHBoxLayout()
        card_row.setSpacing(10)
        self.c_mode = CyberCard("Reasoning Engine", "Local Rules", "Zero cloud telemetry", badge_text="OFFLINE", badge_color="#10B981")
        self.c_model = CyberCard("Privacy Mode", "Strict Enforced", "No credentials or payloads", badge_text="PRIVATE", badge_color="#0284C7")
        self.c_findings = CyberCard("Assessed Factors", "Ready", "Click generate above", badge_text="DEFENSE", badge_color="#38BDF8")
        card_row.addWidget(self.c_mode)
        card_row.addWidget(self.c_model)
        card_row.addWidget(self.c_findings)
        layout.addLayout(card_row)

        # Interactive Event ID Lookup Bar
        lookup_card = QFrame()
        lookup_card.setObjectName("Card")
        lc_layout = QHBoxLayout(lookup_card)
        lc_layout.setContentsMargins(12, 8, 12, 8)
        lc_layout.setSpacing(8)

        lc_layout.addWidget(QLabel("🔍 Windows Event ID Dictionary Lookup:"))
        self.event_id_input = QLineEdit()
        self.event_id_input.setPlaceholderText("Enter Event ID (e.g. 4624, 4625, 4740, 4688, 7045)...")
        self.event_id_input.returnPressed.connect(self.lookup_event_id)
        lc_layout.addWidget(self.event_id_input)

        self.btn_lookup = QPushButton("Lookup Definition")
        self.btn_lookup.setProperty("class", "SecondaryButton")
        self.btn_lookup.clicked.connect(self.lookup_event_id)
        lc_layout.addWidget(self.btn_lookup)
        layout.addWidget(lookup_card)

        # Output Text
        layout.addWidget(QLabel("Analyst Assessment & Defensive Playbook Output"))
        self.output_text = QTextEdit()
        self.output_text.setReadOnly(True)
        self.output_text.setStyleSheet(
            "background-color: #0E1524; color: #F8FAFC; font-family: 'Consolas', monospace; "
            "font-size: 11px; border: 1px solid #22314E; border-radius: 6px; padding: 10px;"
        )
        self.output_text.setText(
            "=== AI SOC ASSISTANT READY ===\n"
            "This engine operates 100% locally to maintain endpoint confidentiality.\n\n"
            "• Click 'Generate Threat Assessment' to analyze active alerts, logon failure rates, and running processes.\n"
            "• Enter any Windows Event ID above to inspect technical auditing significance, MITRE mapping, and defender recommendations."
        )
        layout.addWidget(self.output_text, 1)

    def lookup_event_id(self):
        text = self.event_id_input.text().strip()
        try:
            ev_id = int(text)
        except ValueError:
            self.output_text.setText("Error: Please enter a valid numeric Event ID (e.g., 4624, 4625, 4740).")
            return

        res = AiSocAssistantService.explain_event_id(ev_id)
        txt = (
            f"=== WINDOWS EVENT ID AUDIT DEFINITION ===\n"
            f"Event ID       : {res['event_id']}\n"
            f"Event Name     : {res['name']}\n"
            f"Audit Category : {res['category']}\n"
            f"MITRE Tactic   : {res['tactic']}\n\n"
            f"=== SECURITY SIGNIFICANCE ===\n"
            f"{res['significance']}\n\n"
            f"=== AUDITING RECOMMENDATION ===\n"
            f"{res['audit_recommendation']}"
        )
        self.output_text.setText(txt)

    def generate_threat_assessment(self):
        soc_db = getattr(self.db, "soc", None)
        active_alerts = soc_db.get_active_alerts(limit=50) if soc_db else []
        failed_logins = soc_db.get_failed_logon_count(hours=24) if soc_db else 0

        from app.soc.edr.service import EdrProcessService
        procs = EdrProcessService.get_process_inventory()
        suspicious_procs = [p for p in procs if p.get("severity") != "NORMAL"]

        assessment = AiSocAssistantService.generate_incident_assessment(
            active_alerts=active_alerts,
            failed_logins=failed_logins,
            suspicious_procs=suspicious_procs
        )

        facts_str = "\n".join(f"  • {f}" for f in assessment["confirmed_facts"])
        hypo_str = "\n".join(f"  • {h}" for h in assessment["hypotheses"]) if assessment["hypotheses"] else "  • No adverse threat hypotheses indicated by telemetry."
        plan_str = "\n".join(f"  [{i+1}] {a}" for i, a in enumerate(assessment["action_plan"]))

        txt = (
            f"=== AUTOMATED SOC THREAT ASSESSMENT ===\n"
            f"MITRE ATT&CK Alignment: {assessment['mitre_alignment']}\n\n"
            f"[1] CONFIRMED EVIDENCE & FACTS:\n{facts_str}\n\n"
            f"[2] THREAT HYPOTHESES (To be verified by Analyst):\n{hypo_str}\n\n"
            f"[3] RECOMMENDED DEFENSIVE PLAYBOOK:\n{plan_str}\n\n"
            f"=== END OF ASSESSMENT ==="
        )
        self.output_text.setText(txt)
        self.c_findings.set_value("Assessment Complete")
        self.c_findings.set_badge("VERIFIED", "#10B981")
