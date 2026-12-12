"""
PomoMonitor Constants and Configuration Defaults
Brand: Pomegranate Technology
Product: PomoMonitor
Tagline: Smart Laptop Health & Monitoring
"""

APP_NAME = "PomoMonitor"
APP_COMPANY = "Pomegranate Technology"
APP_TAGLINE = "Smart Laptop Health & Monitoring"
APP_VERSION = "1.0.0"

# Monitoring Defaults
DEFAULT_SAMPLE_INTERVAL_SECONDS = 2
MIN_SAMPLE_INTERVAL_SECONDS = 1
MAX_SAMPLE_INTERVAL_SECONDS = 60
DEFAULT_RETENTION_DAYS = 30
DB_BATCH_SIZE = 10  # write every N samples to reduce SQLite I/O

# Alert Defaults
DEFAULT_ALERT_THRESHOLDS = {
    "cpu_high_percent": 90.0,
    "cpu_high_duration_seconds": 15,
    "memory_high_percent": 88.0,
    "disk_low_free_gb": 10.0,
    "disk_usage_percent": 92.0,
    "battery_low_percent": 15.0,
    "battery_temp_celsius": 45.0,
    "process_cpu_percent": 75.0,
}

# Theme Colors (Enterprise Cybersecurity SOC & Windows 11 Fluent aesthetic)
COLOR_PRIMARY = "#0284C7"        # Electric Blue
COLOR_PRIMARY_HOVER = "#0EA5E9"  # Cyan Hover
COLOR_PRIMARY_DARK = "#0369A1"
COLOR_ACCENT = "#38BDF8"         # Electric Cyan Accent
COLOR_BRAND = "#C02543"          # Pomegranate Red brand mark

# Dark Enterprise SOC Palette (Deep Navy / Charcoal)
DARK_BG_ROOT = "#0B0F19"
DARK_BG_SIDEBAR = "#0E1524"
DARK_BG_TOPBAR = "#111A2E"
DARK_BG_CARD = "#151F33"
DARK_BG_CARD_HOVER = "#1C2842"
DARK_BORDER = "#22314E"
DARK_BORDER_ACCENT = "#0284C7"
DARK_TEXT_PRIMARY = "#F8FAFC"
DARK_TEXT_SECONDARY = "#94A3B8"
DARK_TEXT_MUTED = "#64748B"

# Light Theme Palette
LIGHT_BG_ROOT = "#F8FAFC"
LIGHT_BG_SIDEBAR = "#F1F5F9"
LIGHT_BG_TOPBAR = "#FFFFFF"
LIGHT_BG_CARD = "#FFFFFF"
LIGHT_BG_CARD_HOVER = "#F8FAFC"
LIGHT_BORDER = "#CBD5E1"
LIGHT_BORDER_ACCENT = "#0284C7"
LIGHT_TEXT_PRIMARY = "#0F172A"
LIGHT_TEXT_SECONDARY = "#475569"
LIGHT_TEXT_MUTED = "#94A3B8"

# Status Colors
STATUS_GOOD = "#10B981"         # Emerald Green
STATUS_WARNING = "#F59E0B"      # Amber
STATUS_CRITICAL = "#EF4444"     # Soft Red
STATUS_INFO = "#38BDF8"         # Cyan
