
from scapy.all import sniff
from datetime import datetime
from pathlib import Path
import sys
import time
import msvcrt

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.append(str(PROJECT_ROOT))

from config.settings import NETWORK_INTERFACE
from analyzer.traffic_stats import process_packet, save_stats

from analyzer.intrusion_detector import (
    detect_suspicious,
    analyze_syn_anomalies,
    cleanup_expired_detection_state,
    finalize_detection,
)

from analyzer.ip_behavior import IPBehaviorAnalyzer
from database.traffic_store import initialize_traffic_table, save_packet


# ============================================================
# Configuration
# ============================================================

SAVE_INTERVAL = 5
SYN_ANALYSIS_INTERVAL = 1
DETECTION_CLEANUP_INTERVAL = 10

last_save_time = time.time()
last_detection_cleanup_time = time.time()


# ============================================================
# Initialize IP behaviour analyzer
# ============================================================

ip_behavior_analyzer = IPBehaviorAnalyzer()


# ============================================================
# Packet processing callback
# ============================================================

def show_packet(packet):
    global last_save_time

    # 1. Update aggregate traffic statistics.
    try:
        process_packet(packet)

    except Exception as error:
        print(f"Traffic statistics processing error: {error}")

    # 2. Save packet metadata for the dashboard.
    try:
        save_packet(packet)

    except Exception as error:
        print(f"Traffic record save error: {error}")

    # 3. Run existing intrusion detection.
    try:
        detect_suspicious(packet)

    except Exception as error:
        print(f"Intrusion detection error: {error}")

    # 4. Run IP-based behaviour analysis.
    try:
        new_alerts = ip_behavior_analyzer.process_packet(packet)

        for alert in new_alerts:
            print(
                f"[IP BEHAVIOUR ALERT] "
                f"[{alert['severity']}] "
                f"{alert['alert_type']} | "
                f"Source: {alert['source_ip']} | "
                f"{alert['description']}"
            )

    except Exception as error:
        print(f"IP behaviour analysis error: {error}")

    # 5. Display captured packet information.
    try:
        timestamp = datetime.now().strftime("%H:%M:%S")

        print(
            f"[{timestamp}] "
            f"{packet.summary()} "
            f"| Size: {len(packet)} bytes"
        )

    except Exception as error:
        print(f"Packet display error: {error}")
        timestamp = datetime.now().strftime("%H:%M:%S")

    # 6. Save traffic statistics every 5 seconds.
    try:
        current_time = time.time()

        if current_time - last_save_time >= SAVE_INTERVAL:
            save_stats()
            last_save_time = current_time

            print(
                f"[{timestamp}] "
                "Traffic statistics updated."
            )

    except Exception as error:
        print(f"Traffic statistics save error: {error}")


# ============================================================
# Main monitoring application
# ============================================================

def main():
    global last_save_time
    global last_detection_cleanup_time

    last_save_time = time.time()
    last_syn_analysis_time = time.time()
    last_detection_cleanup_time = time.time()

    print("=" * 80)
    print("NID-TMS - REAL-TIME NETWORK MONITOR")
    print("=" * 80)

    # Initialize database.
    try:
        initialize_traffic_table()

        print("Traffic record storage: enabled")

    except Exception as error:
        print("Traffic storage initialization error:", error)
        raise

    # Monitoring information.
    print("Starting continuous network monitoring...")
    print(f"Network interface: {NETWORK_INTERFACE}")
    print("Traffic statistics: every 5 seconds")
    print("Intrusion detection: enabled")
    print("IP behaviour analysis: enabled")
    print("SYN anomaly analysis: approximately every 1 second")
    print("Expired detection-state cleanup: every 10 seconds")
    print("Press Q to stop monitoring.")
    print()

    # Main monitoring loop.
    try:
        while True:

            # Capture packets for one second.
            sniff(
                iface=NETWORK_INTERFACE,
                prn=show_packet,
                timeout=1
            )

            current_time = time.time()

            # 1. Evaluate SYN anomalies periodically.
            if (
                current_time - last_syn_analysis_time
                >= SYN_ANALYSIS_INTERVAL
            ):
                analyze_syn_anomalies()
                last_syn_analysis_time = current_time

            # 2. Clean expired port-scan and ICMP tracking data.
            if (
                current_time - last_detection_cleanup_time
                >= DETECTION_CLEANUP_INTERVAL
            ):
                cleanup_expired_detection_state()
                last_detection_cleanup_time = current_time

            # 3. Check whether the user pressed Q.
            if msvcrt.kbhit():
                key = msvcrt.getwch()

                if key.lower() == "q":
                    print()
                    print("Stop requested by user.")
                    break

    # Keyboard interruption.
    except KeyboardInterrupt:
        print()
        print("Ctrl+C received.")

    # Monitoring error handling.
    except Exception as error:
        print()
        print("Monitoring error:", error)

    # Final cleanup.
    finally:

        # Perform final detection analysis and cleanup.
        try:
            finalize_detection()
        except Exception as error:
            print("Final detection cleanup error:", error)

        # Save final traffic statistics.
        try:
            save_stats()
        except Exception as error:
            print("Final traffic statistics save error:", error)

        print()
        print("=" * 80)
        print("Network monitoring stopped.")
        print("=" * 80)


# ============================================================
# Execute monitoring only when run directly.
# Importing this module will NOT start packet capture.
# ============================================================

if __name__ == "__main__":
    main()
