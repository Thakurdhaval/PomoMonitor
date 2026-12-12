"""
Enterprise Real-time Data Visualization Widget
Powered by PyQtGraph with smooth anti-aliased curves, transparent dark canvas,
semi-transparent fill, explicit font metrics to prevent Qt warnings, and subtle grid.
"""

from collections import deque
import pyqtgraph as pg
from PySide6.QtWidgets import QWidget, QVBoxLayout, QLabel
from PySide6.QtGui import QFont, QColor
from PySide6.QtCore import Qt

from app.constants import COLOR_PRIMARY, COLOR_ACCENT


class RealtimePlotWidget(QWidget):
    """High-performance real-time telemetry line chart."""
    def __init__(
        self,
        title: str = "",
        y_min: float = 0,
        y_max: float = 100,
        max_points: int = 60,
        unit: str = "%",
        color_hex: str = "#0284C7",
        parent=None
    ):
        super().__init__(parent)
        self.max_points = max_points
        self.unit = unit
        self.data_history = deque(maxlen=max_points)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)

        if title:
            lbl = QLabel(title)
            lbl.setStyleSheet("font-weight: 700; font-size: 11px; color: #94A3B8; text-transform: uppercase; letter-spacing: 0.5px;")
            layout.addWidget(lbl)

        # Configure PyQtGraph options
        pg.setConfigOptions(antialias=True)
        self.plot_widget = pg.PlotWidget()
        self.plot_widget.setBackground("transparent")
        self.plot_widget.showGrid(x=True, y=True, alpha=0.12)
        self.plot_widget.setYRange(y_min, y_max)
        self.plot_widget.setMinimumHeight(140)

        # Configure Axes Fonts explicitly to prevent pointSize <= 0 warnings
        axis_font = QFont("Segoe UI", 9)
        axis_font.setPointSize(9)
        axis_pen = pg.mkPen(color="#334155", width=1)

        left_axis = self.plot_widget.getAxis('left')
        left_axis.tickFont = axis_font
        left_axis.setTextPen(pg.mkPen(color="#64748B"))
        left_axis.setPen(axis_pen)

        bottom_axis = self.plot_widget.getAxis('bottom')
        bottom_axis.tickFont = axis_font
        bottom_axis.setTextPen(pg.mkPen(color="#64748B"))
        bottom_axis.setPen(axis_pen)
        bottom_axis.setStyle(showValues=False)

        # Pen & Gradient Fill
        pen = pg.mkPen(color=color_hex, width=2)
        c = QColor(color_hex)
        fill_brush = QColor(c.red(), c.green(), c.blue(), 30)
        self.curve = self.plot_widget.plot(pen=pen, brush=fill_brush, fillLevel=y_min)

        layout.addWidget(self.plot_widget)

    def add_point(self, value: float):
        self.data_history.append(value)
        self.curve.setData(list(self.data_history))

    def set_data(self, values: list):
        self.data_history.clear()
        for v in values:
            self.data_history.append(v)
        self.curve.setData(list(self.data_history))

    def clear(self):
        self.data_history.clear()
        self.curve.setData([])
