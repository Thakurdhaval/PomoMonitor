from PySide6.QtWidgets import QFrame, QVBoxLayout, QLabel, QHBoxLayout
from PySide6.QtCore import Qt

class MetricCard(QFrame):
    """Modern enterprise reusable card showing a title, large metric value, and subtitle."""
    def __init__(self, title: str, initial_value: str = "--", subtitle: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setMinimumHeight(102)
        self.setMaximumHeight(115)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(4)

        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        self.title_lbl = QLabel(title)
        self.title_lbl.setObjectName("CardTitle")
        header_row.addWidget(self.title_lbl)
        header_row.addStretch()

        self.badge_lbl = QLabel("")
        self.badge_lbl.setObjectName("CardBadge")
        self.badge_lbl.hide()
        header_row.addWidget(self.badge_lbl)
        layout.addLayout(header_row)

        self.value_lbl = QLabel(initial_value)
        self.value_lbl.setObjectName("CardValue")

        self.sub_lbl = QLabel(subtitle)
        self.sub_lbl.setObjectName("CardSub")
        self.sub_lbl.setWordWrap(True)

        layout.addWidget(self.value_lbl)
        layout.addWidget(self.sub_lbl)

    def set_badge(self, text: str, color_hex: str = "#0284C7"):
        if text:
            self.badge_lbl.setText(f" {text} ")
            self.badge_lbl.setStyleSheet(
                f"background-color: {color_hex}22; color: {color_hex}; "
                f"border: 1px solid {color_hex}; border-radius: 4px; font-size: 10px; font-weight: 700; padding: 2px 4px;"
            )
            self.badge_lbl.show()
        else:
            self.badge_lbl.hide()

    def set_value(self, val: str):
        self.value_lbl.setText(val)

    def text(self) -> str:
        return self.value_lbl.text()

    def value(self) -> str:
        return self.value_lbl.text()

    def set_subtitle(self, sub: str):
        self.sub_lbl.setText(sub)

    def set_value_color(self, hex_color: str):
        self.value_lbl.setStyleSheet(f"color: {hex_color};")
