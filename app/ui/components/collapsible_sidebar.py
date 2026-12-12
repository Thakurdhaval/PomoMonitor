"""
PomoMonitor Collapsible Enterprise Sidebar
Supports smooth expansion (220px) and icon-only compact collapse (64px).
Maintains both Laptop Health and SOC Security Center categories with clear tooltips.
"""

from typing import List, Tuple
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QScrollArea, QFrame, QButtonGroup
)
from PySide6.QtCore import Qt, Signal, QPropertyAnimation, QEasingCurve
from app.constants import APP_NAME, APP_TAGLINE, COLOR_BRAND, COLOR_ACCENT


class CollapsibleSidebar(QWidget):
    """Enterprise collapsible sidebar with expandable/compact states."""
    view_selected = Signal(int, str, str)  # (view_index, category_name, view_title)
    collapse_toggled = Signal(bool)       # True if collapsed

    EXPANDED_WIDTH = 224
    COLLAPSED_WIDTH = 64

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self.is_collapsed = False
        self.setFixedWidth(self.EXPANDED_WIDTH)

        self.root_layout = QVBoxLayout(self)
        self.root_layout.setContentsMargins(8, 12, 8, 12)
        self.root_layout.setSpacing(6)

        # 1. Branding Header
        self.header_frame = QFrame()
        self.header_frame.setObjectName("BrandLogoArea")
        header_layout = QHBoxLayout(self.header_frame)
        header_layout.setContentsMargins(6, 4, 6, 8)
        header_layout.setSpacing(10)

        self.lbl_logo = QLabel("🛡️")
        self.lbl_logo.setStyleSheet("font-size: 20px;")
        header_layout.addWidget(self.lbl_logo)

        self.brand_text_box = QVBoxLayout()
        self.brand_text_box.setSpacing(0)
        self.lbl_brand = QLabel(APP_NAME)
        self.lbl_brand.setObjectName("BrandTitle")
        self.lbl_tagline = QLabel("SOC & HEALTH")
        self.lbl_tagline.setObjectName("BrandTagline")
        self.brand_text_box.addWidget(self.lbl_brand)
        self.brand_text_box.addWidget(self.lbl_tagline)
        header_layout.addLayout(self.brand_text_box)
        header_layout.addStretch()

        self.root_layout.addWidget(self.header_frame)

        # 2. Category Switcher (Health vs SOC)
        self.cat_frame = QFrame()
        cat_layout = QHBoxLayout(self.cat_frame)
        cat_layout.setContentsMargins(0, 0, 0, 4)
        cat_layout.setSpacing(4)

        self.btn_tab_health = QPushButton("💻 Health")
        self.btn_tab_health.setObjectName("CategorySwitchBtn")
        self.btn_tab_health.setCheckable(True)
        self.btn_tab_health.setChecked(True)

        self.btn_tab_soc = QPushButton("🛡️ SOC")
        self.btn_tab_soc.setObjectName("CategorySwitchBtn")
        self.btn_tab_soc.setCheckable(True)

        self.btn_tab_health.clicked.connect(self._show_health_section)
        self.btn_tab_soc.clicked.connect(self._show_soc_section)

        cat_layout.addWidget(self.btn_tab_health)
        cat_layout.addWidget(self.btn_tab_soc)
        self.root_layout.addWidget(self.cat_frame)

        # 3. Scrollable Navigation List
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.NoFrame)
        self.scroll.setStyleSheet("background: transparent; border: none;")

        self.scroll_widget = QWidget()
        self.nav_layout = QVBoxLayout(self.scroll_widget)
        self.nav_layout.setContentsMargins(0, 0, 0, 0)
        self.nav_layout.setSpacing(2)
        self.scroll.setWidget(self.scroll_widget)
        self.root_layout.addWidget(self.scroll, 1)

        # 4. Collapse Toggle Bar at Bottom
        self.btn_toggle = QPushButton("◀ Collapse")
        self.btn_toggle.setObjectName("TopBarIconButton")
        self.btn_toggle.setToolTip("Toggle Compact / Expanded Sidebar")
        self.btn_toggle.clicked.connect(self.toggle_collapse)
        self.root_layout.addWidget(self.btn_toggle)

        # Navigation Buttons storage
        self.nav_buttons: List[QPushButton] = []
        self.nav_metadata: List[Tuple[int, str, str, str]] = []  # (index, icon, title, category)
        self._build_navigation_items()

    def _build_navigation_items(self):
        laptop_items = [
            (0, "📊", "Overview", "Laptop Health"),
            (1, "⚡", "CPU Diagnostics", "Laptop Health"),
            (2, "🧠", "Memory / RAM", "Laptop Health"),
            (3, "💾", "Storage & Disk", "Laptop Health"),
            (4, "🔋", "Battery Health", "Laptop Health"),
            (5, "🌐", "Network I/O", "Laptop Health"),
            (6, "⚙️", "Process Monitor", "Laptop Health"),
            (7, "🚀", "Startup Apps", "Laptop Health"),
            (8, "🛡️", "Security Posture", "Laptop Health"),
            (9, "🔔", "System Alerts", "Laptop Health"),
            (10, "📑", "Health Reports", "Laptop Health"),
            (11, "🔧", "Settings", "Laptop Health"),
        ]

        soc_items = [
            (12, "🛡️", "SOC Dashboard", "SOC Security Center"),
            (13, "📜", "SIEM Event Logs", "SOC Security Center"),
            (14, "🌐", "Network Security", "SOC Security Center"),
            (15, "🔍", "EDR & Processes", "SOC Security Center"),
            (16, "🎯", "Threat Intel / IOC", "SOC Security Center"),
            (17, "🚨", "Incident Response", "SOC Security Center"),
            (18, "🏹", "Threat Hunting", "SOC Security Center"),
            (19, "🛡️", "Vuln & Config", "SOC Security Center"),
            (20, "🎣", "Phishing Analyzer", "SOC Security Center"),
            (21, "🔬", "Forensics Toolkit", "SOC Security Center"),
            (22, "🔔", "Alert Inbox", "SOC Security Center"),
            (23, "🤖", "AI SOC Assistant", "SOC Security Center"),
        ]

        # 1. Health Header
        self.lbl_head_health = QLabel("── LAPTOP MONITORING ──")
        self.lbl_head_health.setObjectName("CategoryHeader")
        self.nav_layout.addWidget(self.lbl_head_health)

        for idx, icon, title, cat in laptop_items:
            btn = self._create_nav_button(idx, icon, title, cat)
            self.nav_layout.addWidget(btn)
            self.nav_buttons.append(btn)
            self.nav_metadata.append((idx, icon, title, cat))

        self.nav_layout.addSpacing(10)

        # 2. SOC Header
        self.lbl_head_soc = QLabel("── SOC SECURITY CENTER ──")
        self.lbl_head_soc.setObjectName("CategoryHeader")
        self.nav_layout.addWidget(self.lbl_head_soc)

        for idx, icon, title, cat in soc_items:
            btn = self._create_nav_button(idx, icon, title, cat)
            self.nav_layout.addWidget(btn)
            self.nav_buttons.append(btn)
            self.nav_metadata.append((idx, icon, title, cat))

        self.nav_layout.addStretch()

    def _create_nav_button(self, idx: int, icon: str, title: str, category: str) -> QPushButton:
        btn = QPushButton(f"{icon}  {title}")
        btn.setObjectName("NavButton")
        btn.setCheckable(True)
        btn.setToolTip(f"{title} ({category})")
        btn.clicked.connect(lambda checked, i=idx, c=category, t=title: self._on_btn_clicked(i, c, t))
        return btn

    def _on_btn_clicked(self, index: int, category: str, title: str):
        self.set_active_index(index)
        self.view_selected.emit(index, category, title)

    def set_active_index(self, index: int):
        for i, btn in enumerate(self.nav_buttons):
            btn.setChecked(i == index)
        is_soc = (index >= 12)
        self.btn_tab_soc.setChecked(is_soc)
        self.btn_tab_health.setChecked(not is_soc)

    def _show_health_section(self):
        self.btn_tab_health.setChecked(True)
        self.btn_tab_soc.setChecked(False)
        self.scroll.verticalScrollBar().setValue(0)
        self._on_btn_clicked(0, "Laptop Health", "Overview")

    def _show_soc_section(self):
        self.btn_tab_soc.setChecked(True)
        self.btn_tab_health.setChecked(False)
        self.scroll.verticalScrollBar().setValue(self.lbl_head_soc.y() if hasattr(self, 'lbl_head_soc') else 380)
        self._on_btn_clicked(12, "SOC Security Center", "SOC Dashboard")

    def toggle_collapse(self):
        self.is_collapsed = not self.is_collapsed
        if self.is_collapsed:
            self.setFixedWidth(self.COLLAPSED_WIDTH)
            self.brand_text_box.parentWidget().hide() if self.brand_text_box.parentWidget() else None
            self.lbl_brand.hide()
            self.lbl_tagline.hide()
            self.cat_frame.hide()
            self.lbl_head_health.hide()
            self.lbl_head_soc.hide()
            self.btn_toggle.setText("▶")
            for i, btn in enumerate(self.nav_buttons):
                idx, icon, title, _ = self.nav_metadata[i]
                btn.setText(icon)
                btn.setObjectName("NavButtonIconOnly")
                btn.setStyleSheet("font-size: 14px; text-align: center; padding: 8px 0;")
        else:
            self.setFixedWidth(self.EXPANDED_WIDTH)
            self.lbl_brand.show()
            self.lbl_tagline.show()
            self.cat_frame.show()
            self.lbl_head_health.show()
            self.lbl_head_soc.show()
            self.btn_toggle.setText("◀ Collapse")
            for i, btn in enumerate(self.nav_buttons):
                idx, icon, title, _ = self.nav_metadata[i]
                btn.setText(f"{icon}  {title}")
                btn.setObjectName("NavButton")
                btn.setStyleSheet("")

        self.collapse_toggled.emit(self.is_collapsed)
