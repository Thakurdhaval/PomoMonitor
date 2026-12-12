from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QSpinBox,
    QCheckBox, QComboBox, QLineEdit, QGroupBox, QGridLayout, QMessageBox
)
from app.config import ConfigManager
from app.utils.win_startup import set_windows_startup, is_windows_startup_enabled

class SettingsView(QWidget):
    """
    Module 12: Application Settings.
    Sampling interval, retention, theme, Windows startup, privacy & AI controls.
    """
    def __init__(self, config_mgr: ConfigManager, on_theme_change=None, parent=None):
        super().__init__(parent)
        self.config_mgr = config_mgr
        self.on_theme_change = on_theme_change

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        header = QLabel("Application Settings & Preferences")
        header.setStyleSheet("font-size: 20px; font-weight: 700; color: #F0F3F6;")
        layout.addWidget(header)

        # Group 1: General & Monitoring Engine
        g1 = QGroupBox("Monitoring Engine & Windows Behavior")
        l1 = QGridLayout(g1)

        l1.addWidget(QLabel("Sampling Interval (seconds):"), 0, 0)
        self.spin_interval = QSpinBox()
        self.spin_interval.setRange(1, 60)
        self.spin_interval.setValue(self.config_mgr.config.sample_interval_sec)
        l1.addWidget(self.spin_interval, 0, 1)

        l1.addWidget(QLabel("Metrics Data Retention (days):"), 1, 0)
        self.spin_retention = QSpinBox()
        self.spin_retention.setRange(1, 365)
        self.spin_retention.setValue(self.config_mgr.config.retention_days)
        l1.addWidget(self.spin_retention, 1, 1)

        self.chk_startup = QCheckBox("Start PomoMonitor automatically with Windows")
        self.chk_startup.setChecked(is_windows_startup_enabled())
        l1.addWidget(self.chk_startup, 2, 0, 1, 2)

        self.chk_tray_close = QCheckBox("Minimize to system tray on window close (Background Mode)")
        self.chk_tray_close.setChecked(self.config_mgr.config.close_to_tray)
        l1.addWidget(self.chk_tray_close, 3, 0, 1, 2)
        layout.addWidget(g1)

        # Group 2: Appearance
        g2 = QGroupBox("Interface Appearance")
        l2 = QHBoxLayout(g2)
        l2.addWidget(QLabel("Color Theme:"))
        self.cb_theme = QComboBox()
        self.cb_theme.addItems(["Dark (Fluent)", "Light"])
        self.cb_theme.setCurrentIndex(0 if self.config_mgr.config.theme == "dark" else 1)
        l2.addWidget(self.cb_theme)
        l2.addStretch()
        layout.addWidget(g2)

        # Group 3: Privacy & AI System Analysis
        g3 = QGroupBox("Privacy & AI Analysis Options")
        l3 = QVBoxLayout(g3)

        self.chk_ai_optin = QCheckBox("Enable AI-Assisted System Explanations & Advice")
        self.chk_ai_optin.setChecked(self.config_mgr.config.opt_in_ai_explanations)
        l3.addWidget(self.chk_ai_optin)

        privacy_notice = QLabel(
            "Privacy Guarantee: PomoMonitor operates 100% locally by default with zero external telemetry. "
            "Transparent rule-based detection requires no cloud connection. If an external provider is selected, "
            "data transmission only occurs upon explicit request."
        )
        privacy_notice.setWordWrap(True)
        privacy_notice.setStyleSheet("color: #9DA7B3; font-size: 11px;")
        l3.addWidget(privacy_notice)
        layout.addWidget(g3)

        # Save Button
        self.btn_save = QPushButton("Save Settings")
        self.btn_save.setProperty("class", "ActionButton")
        self.btn_save.setStyleSheet("background-color: #C02543; color: white; padding: 9px 18px; border-radius: 5px; font-weight: 600;")
        self.btn_save.clicked.connect(self.save_settings)
        layout.addWidget(self.btn_save)
        layout.addStretch()

    def save_settings(self):
        c = self.config_mgr.config
        c.sample_interval_sec = self.spin_interval.value()
        c.retention_days = self.spin_retention.value()
        c.theme = "dark" if self.cb_theme.currentIndex() == 0 else "light"
        c.close_to_tray = self.chk_tray_close.isChecked()
        c.opt_in_ai_explanations = self.chk_ai_optin.isChecked()

        # Handle Windows startup registry
        want_startup = self.chk_startup.isChecked()
        if want_startup != is_windows_startup_enabled():
            set_windows_startup(want_startup)

        self.config_mgr.save()
        if self.on_theme_change:
            self.on_theme_change(c.theme)

        QMessageBox.information(self, "Saved", "Settings updated successfully.")
