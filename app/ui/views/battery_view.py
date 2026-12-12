from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QProgressBar
)
from app.ui.components.metric_card import MetricCard

class BatteryView(QWidget):
    """Module 5: Battery, Wear & Power Source Diagnostics."""
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        header = QLabel("Battery Health & Power Diagnostics")
        header.setStyleSheet("font-size: 20px; font-weight: 700; color: #F0F3F6;")
        layout.addWidget(header)

        grid = QGridLayout()
        self.card_pct = MetricCard("Current Charge", "--%", "State of Charge")
        self.card_source = MetricCard("Power Source", "Checking...", "AC / Battery")
        self.card_time = MetricCard("Estimated Runtime", "--", "Remaining")

        grid.addWidget(self.card_pct, 0, 0)
        grid.addWidget(self.card_source, 0, 1)
        grid.addWidget(self.card_time, 0, 2)
        layout.addLayout(grid)

        # Battery Bar
        layout.addWidget(QLabel("Battery Level"))
        self.battery_bar = QProgressBar()
        self.battery_bar.setRange(0, 100)
        self.battery_bar.setFixedHeight(24)
        layout.addWidget(self.battery_bar)

        # Guidance Box
        self.info_lbl = QLabel(
            "Note: Battery wear estimation requires administrative powercfg /batteryreport queries. "
            "PomoMonitor reads live power telemetry via standard Windows APIs without invasive drivers."
        )
        self.info_lbl.setWordWrap(True)
        self.info_lbl.setStyleSheet("color: #9DA7B3; font-style: italic; padding: 10px; background-color: #1A1D23; border-radius: 6px;")
        layout.addWidget(self.info_lbl)
        layout.addStretch()

    def update_metrics(self, m: dict):
        batt = m.get("battery_percent", 100.0)
        plugged = bool(m.get("battery_power_plugged", 1))
        secs = m.get("battery_secs_left", -1)

        self.card_pct.set_value(f"{batt}%")
        self.battery_bar.setValue(int(batt))

        if plugged:
            self.card_source.set_value("AC Power")
            self.card_source.set_subtitle("Battery is charging / full")
            self.card_time.set_value("Connected")
        else:
            self.card_source.set_value("Battery Power")
            self.card_source.set_subtitle("Discharging")
            if secs > 0:
                h = secs // 3600
                m_rem = (secs % 3600) // 60
                self.card_time.set_value(f"{h}h {m_rem}m")
            else:
                self.card_time.set_value("Calculating...")
