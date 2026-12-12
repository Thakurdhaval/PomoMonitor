"""
Enterprise Phishing Analyzer View
Raw email header parsing, SPF/DKIM/DMARC validation, sender mismatch detection,
and safe link extractor.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTextEdit,
    QFrame, QGridLayout, QListWidget
)
from app.ui.components.cyber_card import CyberCard
from app.soc.phishing.service import PhishingAnalyzerService


class PhishingAnalyzerView(QWidget):
    """Email header forensics, authentication verification, and URL extraction."""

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
        h_title = QLabel("🎣 Phishing & Email Header Analyzer")
        h_title.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        h_sub = QLabel("Analyze raw email headers, verify SPF/DKIM/DMARC authentication, and extract safe URLs.")
        h_sub.setStyleSheet("font-size: 12px; color: #94A3B8;")
        title_box.addWidget(h_title)
        title_box.addWidget(h_sub)
        head_row.addLayout(title_box)
        head_row.addStretch()

        self.btn_analyze = QPushButton("🔍 Analyze Header")
        self.btn_analyze.setProperty("class", "ActionButton")
        self.btn_analyze.clicked.connect(self.run_analysis)
        head_row.addWidget(self.btn_analyze)
        layout.addLayout(head_row)

        # Result Cards
        card_row = QHBoxLayout()
        card_row.setSpacing(10)
        self.c_verdict = CyberCard("Phishing Verdict", "AWAITING INPUT", "SPF / DKIM / DMARC check", badge_text="STATUS", badge_color="#0284C7")
        self.c_score = CyberCard("Risk Score", "0 / 100", "Heuristic calculation", badge_text="SCORE", badge_color="#38BDF8")
        self.c_spf = CyberCard("SPF / DKIM", "Checking...", "Domain key authentication", badge_text="AUTH", badge_color="#F59E0B")
        card_row.addWidget(self.c_verdict)
        card_row.addWidget(self.c_score)
        card_row.addWidget(self.c_spf)
        layout.addLayout(card_row)

        # Input Area
        layout.addWidget(QLabel("Paste Raw RFC-822 Email Header Below:"))
        self.header_input = QTextEdit()
        self.header_input.setPlaceholderText(
            "Received: from mail.example.com...\n"
            "From: security-alert@bank-verify.com\n"
            "Return-Path: <spoofed@attacker.org>\n"
            "Authentication-Results: spf=fail dkim=fail dmarc=fail\n"
            "Subject: Urgent: Verify Your Account Credentials Now"
        )
        self.header_input.setMaximumHeight(130)
        self.header_input.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        layout.addWidget(self.header_input)

        # Extracted URLs & Findings
        layout.addWidget(QLabel("Extracted Safe URLs & Domain Findings (Never automatically visited)"))
        self.url_list = QListWidget()
        self.url_list.setStyleSheet(
            "background-color: #0E1524; color: #38BDF8; font-family: 'Consolas', monospace; "
            "font-size: 11px; border: 1px solid #22314E; border-radius: 6px; padding: 6px;"
        )
        layout.addWidget(self.url_list, 1)

    def run_analysis(self):
        text = self.header_input.toPlainText().strip()
        if not text:
            return

        res = PhishingAnalyzerService.analyze_email_header(text)
        urls = PhishingAnalyzerService.extract_safe_urls(text)

        self.c_verdict.set_value(res["verdict"])
        if res["verdict"] == "LEGITIMATE":
            self.c_verdict.set_badge("SAFE", "#10B981")
        elif res["verdict"] == "SUSPICIOUS":
            self.c_verdict.set_badge("WARNING", "#F59E0B")
        else:
            self.c_verdict.set_badge("DANGER", "#EF4444")

        self.c_score.set_value(f"{res['risk_score']} / 100")
        self.c_spf.set_value(f"SPF:{res['spf']} | DKIM:{res['dkim']}")

        self.url_list.clear()
        if res["mismatches"]:
            for m in res["mismatches"]:
                self.url_list.addItem(f"⚠️ MISMATCH: {m}")

        if urls:
            for u in urls:
                self.url_list.addItem(f"🔗 EXTRACTED URL: {u}")
        else:
            self.url_list.addItem("No URLs detected in header.")
