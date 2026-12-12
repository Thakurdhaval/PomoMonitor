"""
Reusable SOC Submodule Placeholder View
Displays structured module capabilities, defensive scope, and implementation phase status.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QGridLayout, QPushButton
)
from PySide6.QtCore import Qt
from app.constants import COLOR_PRIMARY, DARK_BORDER


class SocPlaceholderView(QWidget):
    """Modern placeholder view for SOC submodules pending phase activation."""

    def __init__(self, module_info: dict, parent=None):
        super().__init__(parent)
        self.module_info = module_info
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(20)

        # Header Block
        header_row = QHBoxLayout()
        icon_lbl = QLabel(module_info.get("icon", "🛡️"))
        icon_lbl.setStyleSheet("font-size: 28px;")
        header_row.addWidget(icon_lbl)

        title_col = QVBoxLayout()
        title_col.setSpacing(4)
        title_lbl = QLabel(module_info.get("name", "SOC Submodule"))
        title_lbl.setStyleSheet("font-size: 22px; font-weight: 700; color: #F0F3F6;")
        sub_lbl = QLabel(module_info.get("desc", ""))
        sub_lbl.setStyleSheet("font-size: 13px; color: #9DA7B3;")
        title_col.addWidget(title_lbl)
        title_col.addWidget(sub_lbl)
        header_row.addLayout(title_col)
        header_row.addStretch()

        # Phase Badge
        phase_badge = QLabel(f" PHASE {module_info.get('phase', 3)}: SCHEDULED ")
        phase_badge.setStyleSheet(
            "background-color: #21262D; color: #3B82F6; font-size: 11px; "
            "font-weight: 700; border: 1px solid #333A44; border-radius: 4px; padding: 6px 12px;"
        )
        header_row.addWidget(phase_badge)
        layout.addLayout(header_row)

        # Overview Card
        card = QFrame()
        card.setObjectName("Card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(20, 20, 20, 20)
        card_layout.setSpacing(14)

        sec_title = QLabel("Architecture & Planned Capabilities")
        sec_title.setStyleSheet("font-size: 15px; font-weight: 600; color: #F0F3F6;")
        card_layout.addWidget(sec_title)

        grid = QGridLayout()
        grid.setSpacing(12)

        items = [
            ("Local-First & Non-Destructive", "All analysis runs strictly on the local machine without modifying system integrity."),
            ("Documented APIs & Schema", "Integrated with PomoMonitor SQLite backend and standardized normalized event schema."),
            ("Evidence-Based Findings", "Findings reference explicit Event IDs, process hashes, and verified security baselines."),
            ("Transparent MITRE Mapping", "Detections and alerts map to MITRE ATT&CK tactics and techniques."),
        ]

        for i, (heading, detail) in enumerate(items):
            box = QFrame()
            box.setStyleSheet("background-color: #1A1D23; border: 1px solid #333A44; border-radius: 6px; padding: 10px;")
            b_layout = QVBoxLayout(box)
            b_layout.setContentsMargins(8, 8, 8, 8)
            b_layout.setSpacing(4)
            h = QLabel(heading)
            h.setStyleSheet("font-size: 12px; font-weight: 700; color: #E11D48;")
            d = QLabel(detail)
            d.setWordWrap(True)
            d.setStyleSheet("font-size: 11px; color: #9DA7B3;")
            b_layout.addWidget(h)
            b_layout.addWidget(d)
            grid.addWidget(box, i // 2, i % 2)

        card_layout.addLayout(grid)
        layout.addWidget(card)

        # Status / Scope Banner
        banner = QFrame()
        banner.setStyleSheet("background-color: #161920; border-left: 4px solid #10B981; border-radius: 4px; padding: 12px;")
        banner_layout = QVBoxLayout(banner)
        banner_layout.setContentsMargins(8, 4, 8, 4)
        b_text = QLabel(
            "● Database Schema Initialized: Tables and indexes for this module are active in the local database. "
            "Full collection and analysis workers will activate in the designated implementation phase."
        )
        b_text.setStyleSheet("color: #10B981; font-size: 12px; font-weight: 500;")
        banner_layout.addWidget(b_text)
        layout.addWidget(banner)

        layout.addStretch()
