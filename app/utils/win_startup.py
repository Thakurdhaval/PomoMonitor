import sys
import os
import winreg
from pathlib import Path
from app.constants import APP_NAME

def get_executable_path() -> str:
    """Returns the executable or script path to launch PomoMonitor."""
    if getattr(sys, 'frozen', False):
        return f'"{sys.executable}" --minimized'
    else:
        run_script = Path(__file__).resolve().parent.parent.parent / "run.py"
        return f'"{sys.executable}" "{run_script}" --minimized'

def set_windows_startup(enable: bool) -> bool:
    """Configures application to start with Windows via HKCU Run registry."""
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE | winreg.KEY_READ)
        if enable:
            cmd = get_executable_path()
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, cmd)
        else:
            try:
                winreg.DeleteValue(key, APP_NAME)
            except FileNotFoundError:
                pass
        winreg.CloseKey(key)
        return True
    except Exception:
        return False

def is_windows_startup_enabled() -> bool:
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ)
        try:
            val, _ = winreg.QueryValueEx(key, APP_NAME)
            winreg.CloseKey(key)
            return bool(val)
        except FileNotFoundError:
            winreg.CloseKey(key)
            return False
    except Exception:
        return False
