
from pathlib import Path
import os


# Project root directory
BASE_DIR = Path(__file__).resolve().parent.parent


# Database
DATABASE_FILE = BASE_DIR / "database" / "nid_tms.db"


# Alert log
ALERT_FILE = BASE_DIR / "alerts" / "security_alerts.log"


# Monitoring
CAPTURE_TIMEOUT = 10

# Network interface used for packet capture
NETWORK_INTERFACE = os.getenv(
    "NID_NETWORK_INTERFACE",
    "MediaTek Wi-Fi 6 MT7921 Wireless LAN Card",
)


# Detection thresholds
PORT_SCAN_THRESHOLD = 10
ICMP_THRESHOLD = 20
SYN_THRESHOLD = 10
SUSPICIOUS_CONNECTION_THRESHOLD = 10

PORT_SCAN_WINDOW_SECONDS = 10
ICMP_WINDOW_SECONDS = 10
SYN_WINDOW_SECONDS = 10


# IP Behaviour Analysis
IP_BEHAVIOR_WINDOW_SECONDS = 10
IP_PACKET_RATE_THRESHOLD = 100
IP_UNIQUE_PORT_THRESHOLD = 15
IP_UNIQUE_DESTINATION_THRESHOLD = 10
IP_BEHAVIOR_ALERT_COOLDOWN_SECONDS = 30
