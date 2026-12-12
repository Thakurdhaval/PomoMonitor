import sys
import argparse
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from PySide6.QtWidgets import QApplication
from PySide6.QtGui import QIcon, QPixmap, QPainter, QColor, QFont
from PySide6.QtCore import Qt

from app.constants import APP_NAME, COLOR_PRIMARY
from app.config import ConfigManager
from app.core.database import Database
from app.utils.logger import setup_logger
from app.ui.main_window import MainWindow

def create_app_icon() -> QIcon:
    """Generates an in-memory high-res branded pomegranate icon."""
    pix = QPixmap(64, 64)
    pix.fill(Qt.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.Antialiasing)

    # Circle background
    painter.setBrush(QColor(COLOR_PRIMARY))
    painter.setPen(Qt.NoPen)
    painter.drawEllipse(2, 2, 60, 60)

    # Inner letter 'P'
    painter.setPen(QColor("#FFFFFF"))
    font = QFont("Segoe UI", 28, QFont.Bold)
    painter.setFont(font)
    painter.drawText(pix.rect(), Qt.AlignCenter, "P")
    painter.end()

    return QIcon(pix)

def main():
    parser = argparse.ArgumentParser(description=f"{APP_NAME} Desktop Monitor")
    parser.add_argument("--minimized", action="store_true", help="Start directly in system tray")
    args = parser.parse_args()

    logger = setup_logger()
    logger.info("Initializing PomoMonitor application...")

    # High DPI scaling
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    icon = create_app_icon()
    app.setWindowIcon(icon)

    config_mgr = ConfigManager()
    db = Database()

    # Prune old records on launch based on configured retention policy
    db.prune_old_records(config_mgr.config.retention_days)

    window = MainWindow(config_mgr, db)
    window.setWindowIcon(icon)

    if args.minimized or config_mgr.config.start_minimized_to_tray:
        window.hide()
    else:
        window.show()

    sys.exit(app.exec())

if __name__ == "__main__":
    main()
