"""
PomoMonitor Main Window Application Shell
Enterprise Cybersecurity Desktop Architecture:
- Fixed collapsible left sidebar with compact/expanded states
- Top navigation bar with breadcrumbs, live status pill, notifications, theme toggle, and settings
- Integrated 12 Laptop Health views + 12 Enterprise SOC Security Center views
- Responsive layout supporting 1366x768 up to 1080p+ with Windows DPI scaling
"""

import sys
import logging
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QHBoxLayout, QVBoxLayout,
    QStackedWidget, QLabel, QSystemTrayIcon, QMenu, QMessageBox
)
from PySide6.QtGui import QIcon, QAction
from PySide6.QtCore import Qt

from app.constants import APP_NAME, APP_TAGLINE, APP_COMPANY
from app.config import ConfigManager
from app.core.database import Database
from app.core.collector import MetricsCollectorWorker
from app.core.rules_engine import AnomalyRuleEngine
from app.ui.theme import get_stylesheet

# Enterprise Shell Components
from app.ui.components.top_bar import TopNavigationBar
from app.ui.components.collapsible_sidebar import CollapsibleSidebar
from app.ui.components.toast import ToastNotification

# Laptop Health Views (0-11)
from app.ui.views.overview_view import OverviewView
from app.ui.views.cpu_view import CpuView
from app.ui.views.memory_view import MemoryView
from app.ui.views.storage_view import StorageView
from app.ui.views.battery_view import BatteryView
from app.ui.views.network_view import NetworkView
from app.ui.views.processes_view import ProcessesView
from app.ui.views.startup_view import StartupAppsView
from app.ui.views.security_view import SecurityView
from app.ui.views.alerts_view import AlertsView
from app.ui.views.reports_view import ReportsView
from app.ui.views.settings_view import SettingsView

# Enterprise SOC Security Center Views (12-23)
from app.soc.ui.dashboard_view import SocDashboardView
from app.soc.ui.siem_view import SiemLogsView
from app.soc.ui.network_soc_view import NetworkSecurityView
from app.soc.ui.edr_view import EdrProcessView
from app.soc.ui.threat_intel_view import ThreatIntelView
from app.soc.ui.incidents_view import IncidentResponseView
from app.soc.ui.threat_hunting_view import ThreatHuntingView
from app.soc.ui.vuln_view import VulnerabilityConfigView
from app.soc.ui.phishing_view import PhishingAnalyzerView
from app.soc.ui.forensics_view import ForensicsToolkitView
from app.soc.ui.alerts_soc_view import SocAlertsView
from app.soc.ui.ai_soc_view import AiSocAssistantView

logger = logging.getLogger("PomoMonitor.MainWindow")


class MainWindow(QMainWindow):
    """
    Main application shell for PomoMonitor.
    Features responsive collapsible sidebar, top navigation bar,
    24 functional health and SOC views, worker thread telemetry integration,
    rule engine alert dispatch, and background tray support.
    """

    def __init__(self, config_mgr: ConfigManager, db: Database):
        super().__init__()
        self.config_mgr = config_mgr
        self.db = db
        self.rule_engine = AnomalyRuleEngine(self.config_mgr.config.thresholds)
        self.last_metrics = {}

        self.setWindowTitle(f"{APP_NAME} - {APP_TAGLINE}")
        self.resize(1200, 760)
        self.setMinimumSize(960, 620)

        # Apply Theme
        self.apply_theme(self.config_mgr.config.theme)

        # Main Root Layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        root_layout = QHBoxLayout(central_widget)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # 1. Left Collapsible Sidebar
        self.sidebar = CollapsibleSidebar(self)
        self.sidebar.view_selected.connect(self._on_sidebar_view_selected)
        root_layout.addWidget(self.sidebar)

        # 2. Right Content Column (TopBar + QStackedWidget)
        content_column = QWidget()
        content_layout = QVBoxLayout(content_column)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)

        self.top_bar = TopNavigationBar(self)
        self.top_bar.theme_toggled.connect(self._toggle_theme)
        self.top_bar.settings_requested.connect(lambda: self.switch_view(11))
        self.top_bar.notifications_requested.connect(lambda: self.switch_view(22))
        content_layout.addWidget(self.top_bar)

        self.stack = QStackedWidget()
        content_layout.addWidget(self.stack, 1)

        root_layout.addWidget(content_column, 1)

        self._init_views()
        self._init_tray()
        self._start_collector()

    @property
    def nav_buttons(self):
        return self.sidebar.nav_buttons

    def _on_sidebar_view_selected(self, index: int, category: str, title: str):
        self.switch_view(index)

    def _init_views(self):
        # 1. Laptop Health Views (0-11)
        self.v_overview = OverviewView()
        self.v_cpu = CpuView()
        self.v_memory = MemoryView()
        self.v_storage = StorageView()
        self.v_battery = BatteryView()
        self.v_network = NetworkView()
        self.v_processes = ProcessesView()
        self.v_startup = StartupAppsView()
        self.v_security = SecurityView()
        self.v_alerts = AlertsView(self.db)
        self.v_reports = ReportsView(self.db, self.config_mgr)
        self.v_settings = SettingsView(self.config_mgr, on_theme_change=self.apply_theme)

        # 2. SOC Security Center Views (12-23)
        self.v_soc_dashboard = SocDashboardView(self.db)
        self.v_siem = SiemLogsView(self.db)
        self.v_net_soc = NetworkSecurityView(self.db)
        self.v_edr = EdrProcessView(self.db)
        self.v_threat_intel = ThreatIntelView(self.db)
        self.v_incidents = IncidentResponseView(self.db)
        self.v_hunting = ThreatHuntingView(self.db)
        self.v_vuln = VulnerabilityConfigView(self.db)
        self.v_phishing = PhishingAnalyzerView(self.db)
        self.v_forensics = ForensicsToolkitView(self.db)
        self.v_soc_alerts = SocAlertsView(self.db)
        self.v_ai_soc = AiSocAssistantView(self.db)

        views = [
            # Laptop Health (0-11)
            self.v_overview, self.v_cpu, self.v_memory, self.v_storage,
            self.v_battery, self.v_network, self.v_processes, self.v_startup,
            self.v_security, self.v_alerts, self.v_reports, self.v_settings,
            # SOC Security Center (12-23)
            self.v_soc_dashboard, self.v_siem, self.v_net_soc, self.v_edr,
            self.v_threat_intel, self.v_incidents, self.v_hunting, self.v_vuln,
            self.v_phishing, self.v_forensics, self.v_soc_alerts, self.v_ai_soc
        ]

        for v in views:
            self.stack.addWidget(v)

        # Default to Overview
        self.switch_view(0)

    def switch_view(self, index: int):
        self.stack.setCurrentIndex(index)
        self.sidebar.set_active_index(index)
        if index < len(self.sidebar.nav_metadata):
            _, _, title, category = self.sidebar.nav_metadata[index]
            self.top_bar.set_breadcrumb(category, title)

    def _toggle_theme(self):
        current = getattr(self.config_mgr.config, "theme", "dark")
        new_theme = "light" if current == "dark" else "dark"
        self.config_mgr.config.theme = new_theme
        self.config_mgr.save()
        self.apply_theme(new_theme)
        ToastNotification.show_toast(self, f"Switched to {new_theme.capitalize()} Theme", "info")

    def _init_tray(self):
        """Initializes system tray icon for background monitoring."""
        self.tray = QSystemTrayIcon(self)
        self.tray.setIcon(self.windowIcon())
        tray_menu = QMenu()

        act_show = QAction("Open PomoMonitor", self)
        act_show.triggered.connect(self.show_normal)
        tray_menu.addAction(act_show)

        act_exit = QAction("Exit Application", self)
        act_exit.triggered.connect(self.exit_application)
        tray_menu.addAction(act_exit)

        self.tray.setContextMenu(tray_menu)
        self.tray.activated.connect(self.on_tray_activated)
        self.tray.show()

    def on_tray_activated(self, reason):
        if reason == QSystemTrayIcon.Trigger:
            self.show_normal()

    def show_normal(self):
        self.show()
        self.activateWindow()

    def closeEvent(self, event):
        """Minimize to tray if enabled, otherwise clean exit."""
        if self.config_mgr.config.close_to_tray and self.tray.isVisible():
            self.hide()
            self.tray.showMessage(
                APP_NAME,
                "PomoMonitor is continuing to monitor hardware in the background.",
                QSystemTrayIcon.Information,
                2000
            )
            event.ignore()
        else:
            self.exit_application()

    def exit_application(self):
        if hasattr(self, 'collector_thread') and self.collector_thread.isRunning():
            self.collector_thread.stop()
            self.collector_thread.wait(3000)
        self.tray.hide()
        self.destroy()
        sys.exit(0)

    def apply_theme(self, theme_name: str):
        self.setStyleSheet(get_stylesheet(theme_name))

    def _start_collector(self):
        self.collector_thread = MetricsCollectorWorker(
            self.db, sample_interval_sec=self.config_mgr.config.sample_interval_sec
        )
        self.collector_thread.metrics_updated.connect(self.on_metrics_received)
        self.collector_thread.processes_updated.connect(self.on_processes_received)
        self.collector_thread.start()

    def on_metrics_received(self, metrics: dict):
        self.last_metrics = metrics
        # Update active views
        self.v_overview.update_metrics(metrics)
        self.v_cpu.update_metrics(metrics)
        self.v_memory.update_metrics(metrics)
        self.v_storage.update_metrics(metrics)
        self.v_battery.update_metrics(metrics)
        self.v_network.update_metrics(metrics)
        self.v_reports.update_context(metrics=metrics, procs=self.v_processes.raw_processes)

        # Update TopBar notification badge
        if hasattr(self, 'db') and hasattr(self.db, 'soc'):
            active_alerts = self.db.soc.get_active_alerts(limit=50)
            self.top_bar.set_alert_count(len(active_alerts))

        # Anomaly Detection & Alert Dispatch
        alerts = self.rule_engine.evaluate(metrics, self.v_processes.raw_processes)
        for a in alerts:
            self.db.insert_alert(a)
            if self.tray.isVisible():
                self.tray.showMessage(
                    f"{a.get('category')} Alert - {a.get('severity')}",
                    a.get('message'),
                    QSystemTrayIcon.Warning if a.get('severity') == "WARNING" else QSystemTrayIcon.Critical,
                    4000
                )
            self.v_alerts.load_alerts()

    def on_processes_received(self, procs: list):
        self.v_processes.update_processes(procs)
        self.v_reports.update_context(metrics=self.last_metrics, procs=procs)
