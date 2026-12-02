import os
import sys


def alarm_available():
    """Return whether automatic system alert sound is enabled here."""

    disabled = os.getenv("NID_HIGH_ALERT_SOUND", "1").strip().lower()
    return sys.platform == "win32" and disabled not in {"0", "false", "off", "no"}


def play_high_alert(severity, message=""):
    """Play a Windows system alarm for a new HIGH or CRITICAL detection."""

    if str(severity or "").upper() not in {"HIGH", "CRITICAL"}:
        return False
    if "test" in str(message or "").lower() or not alarm_available():
        return False

    try:
        import winsound
        winsound.MessageBeep(winsound.MB_ICONHAND)
        return True
    except (ImportError, RuntimeError, OSError):
        return False