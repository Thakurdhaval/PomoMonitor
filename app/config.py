import os
import json
import logging
from pathlib import Path
from dataclasses import dataclass, asdict, field
from typing import Dict, Any

from app.constants import (
    APP_NAME,
    DEFAULT_SAMPLE_INTERVAL_SECONDS,
    DEFAULT_RETENTION_DAYS,
    DEFAULT_ALERT_THRESHOLDS,
)

logger = logging.getLogger("PomoMonitor.Config")


def get_app_data_dir() -> Path:
    """Returns local app data directory with safe sandbox fallback."""
    # Try LOCALAPPDATA first
    candidates = []
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        candidates.append(Path(local_app_data) / APP_NAME)
    candidates.append(Path.home() / f".{APP_NAME.lower()}")
    # Workspace fallback for sandboxed execution
    candidates.append(Path(__file__).resolve().parent.parent / "data")

    for cand in candidates:
        try:
            cand.mkdir(parents=True, exist_ok=True)
            return cand
        except (PermissionError, OSError):
            continue

    # Ultimate fallback to current working directory
    fallback = Path.cwd() / "data"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


@dataclass
class AppConfig:
    sample_interval_sec: int = DEFAULT_SAMPLE_INTERVAL_SECONDS
    retention_days: int = DEFAULT_RETENTION_DAYS
    theme: str = "dark"  # "dark" or "light"
    start_with_windows: bool = False
    start_minimized_to_tray: bool = False
    close_to_tray: bool = True
    opt_in_ai_explanations: bool = False
    ai_provider: str = "local_rules"
    ai_api_key: str = ""
    ai_endpoint: str = ""
    thresholds: Dict[str, float] = field(default_factory=lambda: dict(DEFAULT_ALERT_THRESHOLDS))
    sound_alerts_enabled: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AppConfig":
        valid_keys = cls.__dataclass_fields__.keys()
        filtered = {k: v for k, v in data.items() if k in valid_keys}
        return cls(**filtered)


class ConfigManager:
    """Manages loading and saving application configuration from JSON."""
    def __init__(self, config_path: Path = None):
        if config_path is None:
            self.config_path = get_app_data_dir() / "config.json"
        else:
            self.config_path = config_path
        self.config: AppConfig = self.load()

    def load(self) -> AppConfig:
        if self.config_path.exists():
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    return AppConfig.from_dict(data)
            except Exception as e:
                logger.error(f"Error loading config from {self.config_path}: {e}")
        return AppConfig()

    def save(self) -> bool:
        try:
            with open(self.config_path, "w", encoding="utf-8") as f:
                json.dump(self.config.to_dict(), f, indent=4)
            return True
        except Exception as e:
            logger.error(f"Error saving config to {self.config_path}: {e}")
            return False
