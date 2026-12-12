"""
PomoMonitor Non-Intrusive Toast Notification
Provides sleek, floating feedback for analyst actions (e.g., alert acknowledged, scan initiated).
"""

from PySide6.QtWidgets import QWidget, QLabel, QHBoxLayout, QGraphicsOpacityEffect
from PySide6.QtCore import Qt, QTimer, QPropertyAnimation, QEasingCurve


class ToastNotification(QWidget):
    """Floating notification toast with automatic timed fade-out."""
    def __init__(self, text: str, toast_type: str = "info", parent=None):
        super().__init__(parent)
        self.setWindowFlags(Qt.SubWindow | Qt.FramelessWindowHint)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 8, 14, 8)
        layout.setSpacing(8)

        colors = {
            "success": ("#064E3B", "#34D399", "✓"),
            "warning": ("#78350F", "#FBBF24", "⚠"),
            "danger": ("#7F1D1D", "#F87171", "✕"),
            "info": ("#0E1524", "#38BDF8", "ℹ"),
        }
        bg, fg, icon = colors.get(toast_type, colors["info"])

        self.setStyleSheet(
            f"background-color: {bg}; border: 1px solid {fg}; border-radius: 6px; padding: 4px;"
        )

        icon_lbl = QLabel(icon)
        icon_lbl.setStyleSheet(f"color: {fg}; font-weight: 800; font-size: 13px;")
        msg_lbl = QLabel(text)
        msg_lbl.setStyleSheet("color: #F8FAFC; font-size: 12px; font-weight: 600;")

        layout.addWidget(icon_lbl)
        layout.addWidget(msg_lbl)

        # Opacity animation
        self.opacity = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self.opacity)
        self.anim = QPropertyAnimation(self.opacity, b"opacity")
        self.anim.setDuration(400)

        # Auto dismiss timer
        QTimer.singleShot(3500, self.fade_out)

    def fade_out(self):
        self.anim.setStartValue(1.0)
        self.anim.setEndValue(0.0)
        self.anim.finished.connect(self.close)
        self.anim.start()

    @classmethod
    def show_toast(cls, parent: QWidget, message: str, toast_type: str = "info"):
        toast = cls(message, toast_type, parent)
        toast.show()
        # Position at bottom right of parent
        parent_rect = parent.rect()
        toast.move(
            parent_rect.right() - toast.width() - 24,
            parent_rect.bottom() - toast.height() - 24
        )
