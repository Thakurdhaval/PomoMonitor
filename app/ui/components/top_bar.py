"""
PomoMonitor Enterprise Top Navigation Bar
Displays application breadcrumb, live telemetry status pill, notification bell,
theme switcher, and settings shortcut.
"""

from PySide6.QtWidgets import (
    QWidget, QHBoxLayout, QLabel, QPushButton, QFrame, QMenu
)
from PySide6.QtGui import QAction
from PySide6.QtCore import Qt, Signal


class TopNavigationBar(QWidget):
    """Global top navigation bar for PomoMonitor enterprise shell."""
    theme_toggled = Signal()
    settings_requested = Signal()
    notifications_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("TopBar")
        self.setFixedHeight(52)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 0, 16, 0)
        layout.setSpacing(14)

        # Left: Breadcrumbs & Page Title
        title_box = QHBoxLayout()
        title_box.setSpacing(8)

        self.lbl_category = QLabel("LAPTOP HEALTH")
        self.lbl_category.setObjectName("TopBarBreadcrumb")
        self.lbl_sep = QLabel("/")
        self.lbl_sep.setStyleSheet("color: #64748B; font-size: 11px;")
        self.lbl_title = QLabel("System Overview")
        self.lbl_title.setObjectName("TopBarTitle")

        title_box.addWidget(self.lbl_category)
        title_box.addWidget(self.lbl_sep)
        title_box.addWidget(self.lbl_title)
        layout.addLayout(title_box)

        layout.addStretch()

        # Center-Right: Heartbeat Status Pill
        self.status_pill = QLabel("● Active (Local-First)")
        self.status_pill.setObjectName("StatusPill")
        layout.addWidget(self.status_pill)

        # Right: Quick Action Buttons
        self.btn_notif = QPushButton("🔔 Alerts (0)")
        self.btn_notif.setObjectName("TopBarIconButton")
        self.btn_notif.setToolTip("Active Alerts & Notifications")
        self.btn_notif.clicked.connect(self.notifications_requested.emit)
        layout.addWidget(self.btn_notif)

        self.btn_theme = QPushButton("🌙 Theme")
        self.btn_theme.setObjectName("TopBarIconButton")
        self.btn_theme.setToolTip("Toggle Dark/Light Mode")
        self.btn_theme.clicked.connect(self.theme_toggled.emit)
        layout.addWidget(self.btn_theme)

        self.btn_settings = QPushButton("⚙️ Settings")
        self.btn_settings.setObjectName("TopBarIconButton")
        self.btn_settings.setToolTip("Application Preferences")
        self.btn_settings.clicked.connect(self.settings_requested.emit)
        layout.addWidget(self.btn_settings)

    def set_breadcrumb(self, category: str, page_title: str):
        self.lbl_category.setText(category.upper())
        self.lbl_title.setText(page_title)

    def set_alert_count(self, count: int):
        if count > 0:
            self.btn_notif.setText(f"🔔 Alerts ({count})")
            self.btn_notif.setStyleSheet(
                "background-color: #7F1D1D; color: #FCA5A5; border: 1px solid #DC2626; "
                "font-weight: 700; border-radius: 6px; padding: 5px 10px;"
            )
        else:
            self.btn_notif.setText("🔔 Alerts (0)")
            self.btn_notif.setStyleSheet("")

    def set_status(self, text: str, is_healthy: bool = True):
        self.status_pill.setText(f"● {text}")
        if is_healthy:
            self.status_pill.setStyleSheet(
                "background-color: #064E3B; color: #34D399; font-size: 11px; "
                "font-weight: 600; border: 1px solid #059669; border-radius: 12px; padding: 3px 10px;"
            )
        else:
            self.status_pill.setStyleSheet(
                "background-color: #78350F; color: #FBBF24; font-size: 11px; "
                "font-weight: 600; border: 1px solid #D97706; border-radius: 12px; padding: 3px 10px;"
            )
