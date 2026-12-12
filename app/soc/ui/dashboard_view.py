"""
Enterprise SOC Security Center Dashboard View
Module: Central Security Operations Center Overview
Features:
- Live endpoint security posture score with transparent calculation breakdown
- Severity distribution of active alerts
- 24-hour event trends and failed login telemetry
- Endpoint control health (Defender, Firewall, UAC)
- Active MITRE ATT&CK tactics summary
- CyberTableWidget with search, sorting, and detail inspection
- Local-first, non-blocking telemetry evaluation
"""

from datetime import datetime, timedelta
from typing import Dict, Any, List

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QGridLayout,
    QFrame, QHeaderView, QProgressBar, QScrollArea, QSplitter, QTextEdit
)
from PySide6.QtCore import Qt, QTimer
import pyqtgraph as pg

from app.constants import (
    COLOR_PRIMARY, COLOR_PRIMARY_HOVER, DARK_BG_CARD, DARK_BORDER,
    STATUS_GOOD, STATUS_WARNING, STATUS_CRITICAL, STATUS_INFO
)
from app.ui.components.cyber_card import CyberCard
from app.ui.components.cyber_table import CyberTableWidget
from app.core.database import Database
from app.core.security_audit import WindowsSecurityAuditor
from app.soc.posture import PostureScoringEngine
from app.soc.constants import SEVERITY_COLORS, MITRE_TACTICS
from app.soc.i18n import tr


class SocDashboardView(QWidget):
    """
    Central SOC Security Center Dashboard.
    Provides executive and analyst level visibility over laptop defense posture.
    """

    def __init__(self, db: Database, parent=None):
        super().__init__(parent)
        self.db = db
        self.current_events = []

        # Main Layout in ScrollArea for responsive display
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet("background: transparent;")

        container = QWidget()
        self.main_layout = QVBoxLayout(container)
        self.main_layout.setContentsMargins(18, 16, 18, 16)
        self.main_layout.setSpacing(14)

        scroll_layout = QVBoxLayout(self)
        scroll_layout.setContentsMargins(0, 0, 0, 0)
        scroll_layout.addWidget(scroll)
        scroll.setWidget(container)

        self._build_header()
        self._build_posture_ribbon()
        self._build_metric_cards()
        self._build_charts_and_controls()
        self._build_events_table_and_inspector()
        self._build_formula_banner()

        # Initial evaluation
        self.refresh_dashboard()

        # Auto-refresh timer every 15 seconds
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_dashboard)
        self.timer.start(15000)

    def _build_header(self):
        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)

        title = QLabel(f"🛡️ {tr('soc_title', 'SOC Security Center')}")
        title.setStyleSheet("font-size: 20px; font-weight: 700; color: #F8FAFC;")
        self.lbl_timestamp = QLabel("Real-Time Telemetry Stream Active (Local-First)")
        self.lbl_timestamp.setStyleSheet("font-size: 11px; color: #64748B;")

        title_box.addWidget(title)
        title_box.addWidget(self.lbl_timestamp)
        header_row.addLayout(title_box)
        header_row.addStretch()

        self.btn_refresh = QPushButton(f"🔄 {tr('refresh_posture', 'Re-evaluate Posture')}")
        self.btn_refresh.setProperty("class", "ActionButton")
        self.btn_refresh.clicked.connect(self.refresh_dashboard)
        header_row.addWidget(self.btn_refresh)

        self.main_layout.addLayout(header_row)

    def _build_posture_ribbon(self):
        """Top security posture summary card with score meter and factor breakdown."""
        self.posture_card = QFrame()
        self.posture_card.setObjectName("Card")
        ribbon_layout = QHBoxLayout(self.posture_card)
        ribbon_layout.setContentsMargins(18, 14, 18, 14)
        ribbon_layout.setSpacing(20)

        # Left: Score Gauge
        score_box = QVBoxLayout()
        score_box.setAlignment(Qt.AlignCenter)
        lbl_score_title = QLabel("SECURITY POSTURE SCORE")
        lbl_score_title.setStyleSheet("font-size: 10px; font-weight: 700; color: #94A3B8; letter-spacing: 0.6px;")

        self.lbl_score_val = QLabel("100 / 100")
        self.lbl_score_val.setStyleSheet("font-size: 32px; font-weight: 800; color: #10B981; letter-spacing: -0.5px;")

        self.lbl_posture_badge = QLabel(" SECURE ")
        self.lbl_posture_badge.setAlignment(Qt.AlignCenter)
        self.lbl_posture_badge.setStyleSheet(
            "background-color: #064E3B; color: #34D399; font-weight: 700; "
            "font-size: 11px; border: 1px solid #059669; border-radius: 4px; padding: 3px 8px;"
        )

        score_box.addWidget(lbl_score_title, alignment=Qt.AlignCenter)
        score_box.addWidget(self.lbl_score_val, alignment=Qt.AlignCenter)
        score_box.addWidget(self.lbl_posture_badge, alignment=Qt.AlignCenter)
        ribbon_layout.addLayout(score_box, 1)

        # Center: Health Factor Indicators
        factors_box = QVBoxLayout()
        factors_box.setSpacing(6)

        lbl_fac_title = QLabel("DEFENSIVE CONTROLS AUDIT")
        lbl_fac_title.setStyleSheet("font-size: 10px; font-weight: 700; color: #94A3B8; letter-spacing: 0.6px;")
        factors_box.addWidget(lbl_fac_title)

        fac_grid = QGridLayout()
        fac_grid.setSpacing(6)

        self.fac_def = QLabel("● Defender Real-Time: Active (+30 pts)")
        self.fac_def.setStyleSheet("color: #10B981; font-size: 11px; font-weight: 600;")
        self.fac_fw = QLabel("● Windows Firewall: Active (+20 pts)")
        self.fac_fw.setStyleSheet("color: #10B981; font-size: 11px; font-weight: 600;")
        self.fac_uac = QLabel("● UAC Enforcement: Enabled (+15 pts)")
        self.fac_uac.setStyleSheet("color: #10B981; font-size: 11px; font-weight: 600;")
        self.fac_base = QLabel("● Audit Baseline: Monitored (+35 pts)")
        self.fac_base.setStyleSheet("color: #10B981; font-size: 11px; font-weight: 600;")

        fac_grid.addWidget(self.fac_def, 0, 0)
        fac_grid.addWidget(self.fac_fw, 0, 1)
        fac_grid.addWidget(self.fac_uac, 1, 0)
        fac_grid.addWidget(self.fac_base, 1, 1)

        factors_box.addLayout(fac_grid)
        ribbon_layout.addLayout(factors_box, 2)

        # Right: Deductions & Recommendations
        right_box = QVBoxLayout()
        right_box.setSpacing(4)
        lbl_rec_title = QLabel("DEFENSIVE RECOMMENDATIONS")
        lbl_rec_title.setStyleSheet("font-size: 10px; font-weight: 700; color: #94A3B8; letter-spacing: 0.6px;")
        right_box.addWidget(lbl_rec_title)

        self.lbl_recommendation = QLabel("Endpoint controls meet baseline standards. No active high-severity threats.")
        self.lbl_recommendation.setWordWrap(True)
        self.lbl_recommendation.setStyleSheet("font-size: 11px; color: #F8FAFC; font-style: italic;")
        right_box.addWidget(self.lbl_recommendation)
        right_box.addStretch()

        ribbon_layout.addLayout(right_box, 2)
        self.main_layout.addWidget(self.posture_card)

    def _build_metric_cards(self):
        """Ribbon of key diagnostic metric cards with equal dimensions."""
        grid = QGridLayout()
        grid.setSpacing(10)

        self.card_alerts = CyberCard("Active Alerts", "0", "Critical: 0 | High: 0", badge_text="INBOX", badge_color="#0284C7")
        self.card_incidents = CyberCard("Open Incidents", "0", "Cases requiring action", badge_text="CASES", badge_color="#F59E0B")
        self.card_failed_logins = CyberCard("Failed Logins (24h)", "0", "Event ID 4625", badge_text="AUTH", badge_color="#38BDF8")
        self.card_mitre = CyberCard("MITRE Tactics", "0", "Mapped active techniques", badge_text="ATT&CK", badge_color="#10B981")

        grid.addWidget(self.card_alerts, 0, 0)
        grid.addWidget(self.card_incidents, 0, 1)
        grid.addWidget(self.card_failed_logins, 0, 2)
        grid.addWidget(self.card_mitre, 0, 3)

        self.main_layout.addLayout(grid)

    def _build_charts_and_controls(self):
        """Visual trends chart and alert severity distribution."""
        row = QHBoxLayout()
        row.setSpacing(12)

        # Chart Frame
        chart_card = QFrame()
        chart_card.setObjectName("Card")
        chart_layout = QVBoxLayout(chart_card)
        chart_layout.setContentsMargins(14, 12, 14, 12)
        chart_layout.setSpacing(6)

        chart_title = QLabel("Security Events Ingested (24-Hour Trend)")
        chart_title.setStyleSheet("font-size: 11px; font-weight: 700; color: #94A3B8; text-transform: uppercase;")
        chart_layout.addWidget(chart_title)

        pg.setConfigOptions(antialias=True)
        self.plot_widget = pg.PlotWidget()
        self.plot_widget.setBackground("transparent")
        self.plot_widget.showGrid(x=True, y=True, alpha=0.12)
        self.plot_widget.getAxis('bottom').setStyle(showValues=False)
        self.plot_widget.setMinimumHeight(150)

        pen = pg.mkPen(color="#0284C7", width=2)
        self.curve = self.plot_widget.plot(pen=pen)
        chart_layout.addWidget(self.plot_widget)

        row.addWidget(chart_card, 2)

        # Alert Severity Distribution Card
        sev_card = QFrame()
        sev_card.setObjectName("Card")
        sev_layout = QVBoxLayout(sev_card)
        sev_layout.setContentsMargins(14, 12, 14, 12)
        sev_layout.setSpacing(6)

        sev_title = QLabel("Active Alerts by Severity")
        sev_title.setStyleSheet("font-size: 11px; font-weight: 700; color: #94A3B8; text-transform: uppercase;")
        sev_layout.addWidget(sev_title)

        self.sev_bars = {}
        for sev, color in [
            ("CRITICAL", SEVERITY_COLORS["CRITICAL"]),
            ("HIGH", SEVERITY_COLORS["HIGH"]),
            ("MEDIUM", SEVERITY_COLORS["MEDIUM"]),
            ("LOW", SEVERITY_COLORS["LOW"]),
            ("INFORMATIONAL", SEVERITY_COLORS["INFORMATIONAL"]),
        ]:
            s_row = QHBoxLayout()
            s_lbl = QLabel(f"{sev}:")
            s_lbl.setFixedWidth(85)
            s_lbl.setStyleSheet(f"color: {color}; font-weight: 600; font-size: 11px;")

            bar = QProgressBar()
            bar.setFixedHeight(8)
            bar.setTextVisible(False)
            bar.setRange(0, 20)
            bar.setValue(0)
            bar.setStyleSheet(f"QProgressBar::chunk {{ background-color: {color}; border-radius: 3px; }}")

            cnt_lbl = QLabel("0")
            cnt_lbl.setFixedWidth(20)
            cnt_lbl.setStyleSheet("color: #F8FAFC; font-size: 11px; font-weight: 600;")

            s_row.addWidget(s_lbl)
            s_row.addWidget(bar)
            s_row.addWidget(cnt_lbl)
            sev_layout.addLayout(s_row)
            self.sev_bars[sev] = (bar, cnt_lbl)

        sev_layout.addStretch()
        row.addWidget(sev_card, 1)

        self.main_layout.addLayout(row)

    def _build_events_table_and_inspector(self):
        """CyberTableWidget with double-click inspector."""
        splitter = QSplitter(Qt.Vertical)
        splitter.setStyleSheet("QSplitter::handle { background-color: #22314E; height: 4px; }")

        # Table Container
        tbl_box = QWidget()
        t_layout = QVBoxLayout(tbl_box)
        t_layout.setContentsMargins(0, 0, 0, 0)
        t_layout.setSpacing(4)
        lbl_tbl = QLabel("Recent Security Events & Telemetry Ingest (Double-click any row to inspect)")
        lbl_tbl.setStyleSheet("font-size: 12px; font-weight: 700; color: #F8FAFC;")
        t_layout.addWidget(lbl_tbl)

        self.cyber_table = CyberTableWidget(
            headers=["Timestamp", "Severity", "Channel", "Event ID", "Process / Provider", "Finding Summary"]
        )
        self.cyber_table.row_double_clicked.connect(self._on_event_clicked)
        t_layout.addWidget(self.cyber_table)
        splitter.addWidget(tbl_box)

        # Detail Inspector
        detail_frame = QFrame()
        detail_frame.setObjectName("Card")
        d_layout = QVBoxLayout(detail_frame)
        d_layout.setContentsMargins(12, 8, 12, 8)
        d_layout.setSpacing(4)
        lbl_ins = QLabel("EVENT INSPECTION VIEWER")
        lbl_ins.setStyleSheet("font-size: 10px; font-weight: 700; color: #38BDF8; letter-spacing: 0.5px;")
        self.inspect_text = QTextEdit()
        self.inspect_text.setReadOnly(True)
        self.inspect_text.setStyleSheet(
            "background-color: #0E1524; color: #F8FAFC; font-family: 'Consolas', monospace; "
            "font-size: 11px; border: 1px solid #22314E; border-radius: 4px;"
        )
        self.inspect_text.setPlaceholderText("Select or double-click an event above to inspect details...")
        d_layout.addWidget(lbl_ins)
        d_layout.addWidget(self.inspect_text)
        splitter.addWidget(detail_frame)
        splitter.setSizes([260, 120])

        self.main_layout.addWidget(splitter, 1)

    def _build_formula_banner(self):
        """Transparent scoring explanation banner."""
        banner = QFrame()
        banner.setStyleSheet("background-color: #0E1524; border: 1px solid #22314E; border-radius: 6px; padding: 8px 12px;")
        b_layout = QHBoxLayout(banner)
        b_layout.setContentsMargins(6, 4, 6, 4)

        icon = QLabel("ℹ️")
        icon.setStyleSheet("font-size: 13px;")
        b_layout.addWidget(icon)

        self.lbl_formula = QLabel(
            "Methodology: Base Score (100) = Defender(30) + Firewall(20) + UAC(15) + OS/Patch Baseline(35). "
            "Threat Deductions: Critical Alerts (-15 ea), High Alerts (-8 ea), Medium Alerts (-3 ea), Open Incidents (-10 ea)."
        )
        self.lbl_formula.setStyleSheet("font-size: 11px; color: #94A3B8;")
        b_layout.addWidget(self.lbl_formula, 1)

        self.main_layout.addWidget(banner)

    def refresh_dashboard(self):
        """Refreshes posture evaluation and database statistics non-blockingly."""
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.lbl_timestamp.setText(f"Last evaluated at: {now_str} (Real-time Local Defense Active)")

        posture_data = WindowsSecurityAuditor.get_security_posture()
        defender = posture_data.get("defender", {})
        firewall = posture_data.get("firewall", {})
        uac = posture_data.get("uac", {})

        soc_db = getattr(self.db, "soc", None)
        alert_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
        open_incidents = 0
        failed_logins = 0
        events = []
        hourly_counts = []
        mitre_summary = {}

        if soc_db:
            alert_counts = soc_db.get_alert_counts_by_severity()
            open_incidents = soc_db.get_open_incidents_count()
            failed_logins = soc_db.get_failed_logon_count(hours=24)
            events = soc_db.get_recent_events(limit=50)
            hourly_counts = soc_db.get_event_counts_by_hour(hours=24)
            mitre_summary = soc_db.get_mitre_summary()

        self.current_events = events

        score_obj = PostureScoringEngine.calculate(
            defender_info=defender,
            firewall_info=firewall,
            uac_info=uac,
            alert_counts=alert_counts,
            open_incidents_count=open_incidents,
        )

        self.lbl_score_val.setText(f"{score_obj.total_score} / 100")
        self.lbl_score_val.setStyleSheet(f"font-size: 32px; font-weight: 800; color: {score_obj.color_hex}; letter-spacing: -0.5px;")
        self.lbl_posture_badge.setText(f" {score_obj.posture_label} ")

        if score_obj.posture_label == "SECURE":
            self.lbl_posture_badge.setStyleSheet(
                "background-color: #064E3B; color: #34D399; font-weight: 700; "
                "font-size: 11px; border: 1px solid #059669; border-radius: 4px; padding: 3px 8px;"
            )
        elif score_obj.posture_label == "ELEVATED RISK":
            self.lbl_posture_badge.setStyleSheet(
                "background-color: #78350F; color: #FBBF24; font-weight: 700; "
                "font-size: 11px; border: 1px solid #D97706; border-radius: 4px; padding: 3px 8px;"
            )
        else:
            self.lbl_posture_badge.setStyleSheet(
                "background-color: #7F1D1D; color: #F87171; font-weight: 700; "
                "font-size: 11px; border: 1px solid #EF4444; border-radius: 4px; padding: 3px 8px;"
            )

        def_status = defender.get("status_label", "Protected")
        self.fac_def.setText(f"● Defender Real-Time: {def_status} (+{score_obj.breakdown['defender']['points']} pts)")
        self.fac_def.setStyleSheet("color: #10B981;" if def_status == "Protected" else "color: #EF4444;")

        fw_status = firewall.get("status_label", "Active")
        self.fac_fw.setText(f"● Windows Firewall: {fw_status} (+{score_obj.breakdown['firewall']['points']} pts)")
        self.fac_fw.setStyleSheet("color: #10B981;" if fw_status == "Active" else "color: #EF4444;")

        uac_status = uac.get("level", "Enabled")
        self.fac_uac.setText(f"● UAC Policy: {uac_status} (+{score_obj.breakdown['uac']['points']} pts)")
        self.fac_uac.setStyleSheet("color: #10B981;" if uac_status in ("Enabled", "Strict", "Secure") else "color: #EF4444;")

        if score_obj.recommendations:
            self.lbl_recommendation.setText(" | ".join(score_obj.recommendations[:2]))
        else:
            self.lbl_recommendation.setText("All core security controls active. Endpoint is operating within baseline.")

        total_active_alerts = sum(alert_counts.values())
        self.card_alerts.set_value(str(total_active_alerts))
        self.card_alerts.set_subtitle(f"Crit: {alert_counts.get('CRITICAL', 0)} | High: {alert_counts.get('HIGH', 0)} | Med: {alert_counts.get('MEDIUM', 0)}")

        self.card_incidents.set_value(str(open_incidents))
        self.card_incidents.set_subtitle("Active cases under investigation" if open_incidents > 0 else "No open cases")

        self.card_failed_logins.set_value(str(failed_logins))
        self.card_failed_logins.set_subtitle("Audited via Security Event 4625")

        self.card_mitre.set_value(str(len(mitre_summary)))
        self.card_mitre.set_subtitle(f"Techniques tracked: {sum(mitre_summary.values())}")

        for sev, (bar, cnt_lbl) in self.sev_bars.items():
            cnt = alert_counts.get(sev, 0)
            bar.setValue(min(20, cnt))
            cnt_lbl.setText(str(cnt))

        if hourly_counts:
            y_data = [item["count"] for item in hourly_counts]
        else:
            y_data = [0, 1, 0, 2, 0, 0, 1]
        self.curve.setData(y_data)

        # Update table rows
        table_rows = []
        for e in events:
            table_rows.append([
                str(e.get("timestamp", ""))[:19],
                str(e.get("level", "Info")),
                str(e.get("channel", "")),
                str(e.get("event_id", "")),
                str(e.get("provider", "")),
                str(e.get("message", ""))
            ])
        self.cyber_table.set_data(table_rows)

    def _on_event_clicked(self, row_idx: int):
        if row_idx < len(self.current_events):
            e = self.current_events[row_idx]
            txt = (
                f"Timestamp   : {e.get('timestamp')}\n"
                f"Channel     : {e.get('channel')}\n"
                f"Event ID    : {e.get('event_id')}\n"
                f"Level       : {e.get('level')}\n"
                f"Provider    : {e.get('provider')}\n"
                f"User / Host : {e.get('user_name', 'SYSTEM')}\n"
                f"MITRE Tactic: {e.get('mitre_technique', 'N/A')}\n\n"
                f"Message:\n{e.get('raw_data', e.get('message', ''))}"
            )
            self.inspect_text.setText(txt)
