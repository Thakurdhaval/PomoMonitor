"""
Enterprise Cyber Metric Card
Uniform sizing, subtle borders, trend indicator badge, and crisp typography.
Guarantees consistent grid height and alignment across all resolutions.
"""

from typing import Optional
from PySide6.QtWidgets import (
    QFrame, QVBoxLayout, QHBoxLayout, QLabel
)
from PySide6.QtCore import Qt


class CyberCard(QFrame):
    """Modern enterprise metric card with uniform height and badge support."""
    def __init__(
        self,
        title: str,
        initial_value: str = "--",
        subtitle: str = "",
        badge_text: Optional[str] = None,
        badge_color: Optional[str] = None,
        parent=None
    ):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setMinimumHeight(102)
        self.setMaximumHeight(115)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(4)

        # Header: Title + Badge
        header_row = QHBoxLayout()
        header_row.setObjectName("CardHeaderRow")
        self.title_lbl = QLabel(title)
        self.title_lbl.setObjectName("CardTitle")
        header_row.addWidget(self.title_lbl)
        header_row.addStretch()

        self.badge_lbl = QLabel(badge_text or "")
        self.badge_lbl.setObjectName("CardBadge")
        if badge_text:
            self.set_badge(badge_text, badge_color or "#0284C7")
        else:
            self.badge_lbl.hide()
        header_row.addWidget(self.badge_lbl)
        layout.addLayout(header_row)

        # Value
        self.value_lbl = QLabel(initial_value)
        self.value_lbl.setObjectName("CardValue")
        layout.addWidget(self.value_lbl)

        # Subtitle
        self.sub_lbl = QLabel(subtitle)
        self.sub_lbl.setObjectName("CardSub")
        self.sub_lbl.setWordWrap(True)
        layout.addWidget(self.sub_lbl)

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

    def set_badge(self, text: str, color_hex: str = "#0284C7"):
        self.badge_lbl.setText(f" {text} ")
        self.badge_lbl.setStyleSheet(
            f"background-color: {color_hex}22; color: {color_hex}; "
            f"border: 1px solid {color_hex}; border-radius: 4px; font-size: 10px; font-weight: 700; padding: 2px 4px;"
        )
        self.badge_lbl.show()
