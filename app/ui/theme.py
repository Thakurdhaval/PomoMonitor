"""
PomoMonitor Enterprise Cybersecurity Design System
Brand: Pomegranate Technology
Palette: Deep Navy & Charcoal, Electric Blue / Cyan accents, Emerald, Amber, Soft Red.
"""

from app.constants import (
    COLOR_PRIMARY, COLOR_PRIMARY_HOVER, COLOR_PRIMARY_DARK, COLOR_ACCENT, COLOR_BRAND,
    DARK_BG_ROOT, DARK_BG_SIDEBAR, DARK_BG_TOPBAR, DARK_BG_CARD, DARK_BG_CARD_HOVER, DARK_BORDER, DARK_BORDER_ACCENT,
    DARK_TEXT_PRIMARY, DARK_TEXT_SECONDARY, DARK_TEXT_MUTED,
    LIGHT_BG_ROOT, LIGHT_BG_SIDEBAR, LIGHT_BG_TOPBAR, LIGHT_BG_CARD, LIGHT_BG_CARD_HOVER, LIGHT_BORDER, LIGHT_BORDER_ACCENT,
    LIGHT_TEXT_PRIMARY, LIGHT_TEXT_SECONDARY, LIGHT_TEXT_MUTED,
    STATUS_GOOD, STATUS_WARNING, STATUS_CRITICAL, STATUS_INFO
)


def get_stylesheet(theme: str = "dark") -> str:
    is_dark = (theme.lower() == "dark")

    bg_root = DARK_BG_ROOT if is_dark else LIGHT_BG_ROOT
    bg_sidebar = DARK_BG_SIDEBAR if is_dark else LIGHT_BG_SIDEBAR
    bg_topbar = DARK_BG_TOPBAR if is_dark else LIGHT_BG_TOPBAR
    bg_card = DARK_BG_CARD if is_dark else LIGHT_BG_CARD
    bg_card_hover = DARK_BG_CARD_HOVER if is_dark else LIGHT_BG_CARD_HOVER
    border = DARK_BORDER if is_dark else LIGHT_BORDER
    border_accent = DARK_BORDER_ACCENT if is_dark else LIGHT_BORDER_ACCENT
    text_primary = DARK_TEXT_PRIMARY if is_dark else LIGHT_TEXT_PRIMARY
    text_secondary = DARK_TEXT_SECONDARY if is_dark else LIGHT_TEXT_SECONDARY
    text_muted = DARK_TEXT_MUTED if is_dark else LIGHT_TEXT_MUTED
    table_alt = "#101828" if is_dark else "#F1F5F9"

    return f"""
    /* Global Application Reset & Typography */
    QMainWindow {{
        background-color: {bg_root};
    }}
    QWidget {{
        color: {text_primary};
        font-family: 'Segoe UI', 'Segoe UI Variable Display', Inter, Arial, sans-serif;
        font-size: 13px;
        outline: none;
    }}

    /* Top Navigation Bar */
    #TopBar {{
        background-color: {bg_topbar};
        border-bottom: 1px solid {border};
        min-height: 52px;
        max-height: 52px;
    }}
    #TopBarTitle {{
        font-size: 15px;
        font-weight: 700;
        color: {text_primary};
        letter-spacing: 0.3px;
    }}
    #TopBarBreadcrumb {{
        font-size: 12px;
        color: {text_muted};
    }}
    #StatusPill {{
        background-color: #064E3B;
        color: #34D399;
        font-size: 11px;
        font-weight: 600;
        border: 1px solid #059669;
        border-radius: 12px;
        padding: 3px 10px;
    }}
    #TopBarIconButton {{
        background-color: transparent;
        border: 1px solid {border};
        border-radius: 6px;
        padding: 5px 8px;
        color: {text_secondary};
        font-weight: 600;
    }}
    #TopBarIconButton:hover {{
        background-color: {bg_card_hover};
        border: 1px solid {border_accent};
        color: {text_primary};
    }}

    /* Sidebar Navigation */
    #Sidebar {{
        background-color: {bg_sidebar};
        border-right: 1px solid {border};
    }}
    #BrandLogoArea {{
        padding: 4px 0 8px 0;
    }}
    #BrandTitle {{
        font-size: 16px;
        font-weight: 800;
        color: {text_primary};
        letter-spacing: 0.5px;
    }}
    #BrandTagline {{
        font-size: 10px;
        font-weight: 600;
        color: {COLOR_ACCENT};
        text-transform: uppercase;
        letter-spacing: 0.8px;
    }}
    #CategoryHeader {{
        font-size: 10px;
        font-weight: 700;
        color: {text_muted};
        letter-spacing: 1px;
        padding: 12px 8px 4px 8px;
        text-transform: uppercase;
    }}
    #NavButton, #SocNavButton {{
        text-align: left;
        padding: 8px 12px;
        border: 1px solid transparent;
        border-radius: 6px;
        background-color: transparent;
        color: {text_secondary};
        font-size: 12px;
        font-weight: 500;
        margin: 1px 4px;
    }}
    #NavButton:hover, #SocNavButton:hover {{
        background-color: {bg_card_hover};
        color: {text_primary};
        border: 1px solid {border};
    }}
    #NavButton:checked, #SocNavButton:checked {{
        background-color: #0369A1;
        color: #FFFFFF;
        font-weight: 600;
        border: 1px solid {COLOR_ACCENT};
    }}
    #NavButtonIconOnly {{
        text-align: center;
        padding: 8px;
        border: 1px solid transparent;
        border-radius: 6px;
        background-color: transparent;
        color: {text_secondary};
        font-size: 14px;
        margin: 2px 4px;
    }}
    #NavButtonIconOnly:hover {{
        background-color: {bg_card_hover};
        color: {text_primary};
        border: 1px solid {border};
    }}
    #NavButtonIconOnly:checked {{
        background-color: #0369A1;
        color: #FFFFFF;
        border: 1px solid {COLOR_ACCENT};
    }}

    /* Cards & Containers */
    QFrame#Card, QFrame.Card {{
        background-color: {bg_card};
        border: 1px solid {border};
        border-radius: 8px;
        padding: 14px;
    }}
    QFrame#Card:hover, QFrame.Card:hover {{
        border: 1px solid {border_accent};
    }}
    #CardHeaderRow {{
        min-height: 20px;
    }}
    #CardTitle {{
        font-size: 11px;
        font-weight: 700;
        color: {text_muted};
        text-transform: uppercase;
        letter-spacing: 0.6px;
    }}
    #CardValue {{
        font-size: 26px;
        font-weight: 800;
        color: {text_primary};
        letter-spacing: -0.5px;
    }}
    #CardSub {{
        font-size: 11px;
        color: {text_secondary};
    }}
    #CardBadge {{
        font-size: 10px;
        font-weight: 700;
        padding: 2px 6px;
        border-radius: 4px;
    }}

    /* Buttons */
    QPushButton.ActionButton {{
        background-color: {COLOR_PRIMARY};
        color: #FFFFFF;
        border: 1px solid {COLOR_PRIMARY_HOVER};
        border-radius: 6px;
        padding: 7px 16px;
        font-weight: 600;
        font-size: 12px;
    }}
    QPushButton.ActionButton:hover {{
        background-color: {COLOR_PRIMARY_HOVER};
    }}
    QPushButton.ActionButton:pressed {{
        background-color: {COLOR_PRIMARY_DARK};
    }}
    QPushButton.SecondaryButton {{
        background-color: transparent;
        color: {text_primary};
        border: 1px solid {border};
        border-radius: 6px;
        padding: 6px 14px;
        font-weight: 500;
        font-size: 12px;
    }}
    QPushButton.SecondaryButton:hover {{
        background-color: {bg_card_hover};
        border: 1px solid {border_accent};
    }}
    QPushButton.DangerButton {{
        background-color: #DC2626;
        color: #FFFFFF;
        border: 1px solid #EF4444;
        border-radius: 6px;
        padding: 6px 14px;
        font-weight: 600;
        font-size: 12px;
    }}
    QPushButton.DangerButton:hover {{
        background-color: #EF4444;
    }}

    /* Tables */
    QTableWidget {{
        background-color: {bg_card};
        border: 1px solid {border};
        border-radius: 6px;
        gridline-color: {border};
        selection-background-color: #0369A1;
        selection-color: #FFFFFF;
        alternate-background-color: {table_alt};
    }}
    QTableWidget::item {{
        padding: 6px 8px;
        border-bottom: 1px solid {border};
    }}
    QTableWidget::item:selected {{
        background-color: #0369A1;
        color: #FFFFFF;
    }}
    QHeaderView::section {{
        background-color: {bg_sidebar};
        color: {text_secondary};
        padding: 7px 8px;
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        border: none;
        border-bottom: 1px solid {border};
        border-right: 1px solid {border};
    }}
    QHeaderView::section:hover {{
        background-color: {bg_card_hover};
        color: {text_primary};
    }}

    /* Form Controls & Inputs */
    QLineEdit, QComboBox, QSpinBox, QDateEdit {{
        background-color: {bg_sidebar};
        border: 1px solid {border};
        border-radius: 6px;
        padding: 6px 10px;
        color: {text_primary};
        font-size: 12px;
    }}
    QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDateEdit:focus {{
        border: 1px solid {COLOR_ACCENT};
        background-color: {bg_card};
    }}
    QComboBox QAbstractItemView {{
        background-color: {bg_sidebar};
        border: 1px solid {border};
        selection-background-color: #0369A1;
        selection-color: #FFFFFF;
        color: {text_primary};
    }}

    /* Badges & Severity Indicators */
    .SeverityCritical {{
        background-color: #7F1D1D;
        color: #F87171;
        font-size: 10px;
        font-weight: 700;
        padding: 2px 6px;
        border-radius: 4px;
        border: 1px solid #B91C1C;
    }}
    .SeverityHigh {{
        background-color: #7C2D12;
        color: #FB923C;
        font-size: 10px;
        font-weight: 700;
        padding: 2px 6px;
        border-radius: 4px;
        border: 1px solid #C2410C;
    }}
    .SeverityMedium {{
        background-color: #78350F;
        color: #FBBF24;
        font-size: 10px;
        font-weight: 700;
        padding: 2px 6px;
        border-radius: 4px;
        border: 1px solid #D97706;
    }}
    .SeverityLow {{
        background-color: #1E3A8A;
        color: #60A5FA;
        font-size: 10px;
        font-weight: 700;
        padding: 2px 6px;
        border-radius: 4px;
        border: 1px solid #2563EB;
    }}
    .SeverityInfo {{
        background-color: #064E3B;
        color: #34D399;
        font-size: 10px;
        font-weight: 700;
        padding: 2px 6px;
        border-radius: 4px;
        border: 1px solid #059669;
    }}

    /* Progress Bars */
    QProgressBar {{
        border: 1px solid {border};
        border-radius: 4px;
        text-align: center;
        background-color: {bg_sidebar};
        color: {text_primary};
        font-size: 11px;
        font-weight: 600;
        max-height: 12px;
    }}
    QProgressBar::chunk {{
        background-color: {COLOR_PRIMARY};
        border-radius: 3px;
    }}

    /* Scrollbars */
    QScrollBar:vertical {{
        background: {bg_root};
        width: 8px;
        border-radius: 4px;
        margin: 0;
    }}
    QScrollBar::handle:vertical {{
        background: {border};
        border-radius: 4px;
        min-height: 24px;
    }}
    QScrollBar::handle:vertical:hover {{
        background: {COLOR_PRIMARY};
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}
    QScrollBar:horizontal {{
        background: {bg_root};
        height: 8px;
        border-radius: 4px;
        margin: 0;
    }}
    QScrollBar::handle:horizontal {{
        background: {border};
        border-radius: 4px;
        min-width: 24px;
    }}
    QScrollBar::handle:horizontal:hover {{
        background: {COLOR_PRIMARY};
    }}
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
        width: 0px;
    }}

    /* Tooltips */
    QToolTip {{
        background-color: #0E1524;
        color: #F8FAFC;
        border: 1px solid {border_accent};
        padding: 6px 10px;
        border-radius: 5px;
        font-size: 11px;
    }}

    /* GroupBoxes */
    QGroupBox {{
        font-size: 12px;
        font-weight: 700;
        color: {text_secondary};
        border: 1px solid {border};
        border-radius: 6px;
        margin-top: 10px;
        padding-top: 14px;
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        subcontrol-position: top left;
        padding: 0 6px;
        color: {COLOR_ACCENT};
    }}
    """
