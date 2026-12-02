from datetime import datetime
from threading import Event, Lock, Thread
import time

from scapy.all import sniff

from analyzer.intrusion_detector import (
    analyze_syn_anomalies,
    cleanup_expired_detection_state,
    finalize_detection,
)
from analyzer.traffic_stats import save_stats
from capture.packet_capture import show_packet
from config.settings import NETWORK_INTERFACE
from database.traffic_store import initialize_traffic_table


class PacketMonitor:
    """Run continuous packet capture for the FastAPI application."""

    def __init__(self, interface=NETWORK_INTERFACE):
        self.interface = interface
        self._stop_event = Event()
        self._lock = Lock()
        self._thread = None
        self._state = {
            "status": "stopped",
            "interface": interface,
            "packets_seen": 0,
            "last_packet_at": None,
            "last_error": None,
            "started_at": None,
        }

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        with self._lock:
            self._state.update({
                "status": "starting",
                "interface": self.interface,
                "packets_seen": 0,
                "last_packet_at": None,
                "last_error": None,
                "started_at": datetime.now().isoformat(timespec="seconds"),
            })
        self._thread = Thread(
            target=self._run,
            name="nid-tms-packet-monitor",
            daemon=True,
        )
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=4)

    def snapshot(self):
        with self._lock:
            return dict(self._state)

    def _handle_packet(self, packet):
        show_packet(packet, verbose=False)
        with self._lock:
            self._state["packets_seen"] += 1
            self._state["last_packet_at"] = datetime.now().isoformat(timespec="seconds")

    def _set_status(self, status, error=None):
        with self._lock:
            self._state["status"] = status
            self._state["last_error"] = str(error)[:500] if error else None

    def _run(self):
        last_syn_analysis = time.monotonic()
        last_cleanup = last_syn_analysis
        last_stats_save = last_syn_analysis
        try:
            initialize_traffic_table()
            self._set_status("monitoring")
            while not self._stop_event.is_set():
                try:
                    # Scapy listens throughout this one-second interval; the
                    # timeout lets us run detection maintenance and stop cleanly.
                    sniff(
                        iface=self.interface,
                        prn=self._handle_packet,
                        timeout=1,
                        store=False,
                    )
                    self._set_status("monitoring")
                except Exception as error:
                    self._set_status("error", error)
                    if self._stop_event.wait(5):
                        break
                    self._set_status("retrying", error)
                    continue

                now = time.monotonic()
                if now - last_syn_analysis >= 1:
                    analyze_syn_anomalies()
                    last_syn_analysis = now
                if now - last_cleanup >= 10:
                    cleanup_expired_detection_state()
                    last_cleanup = now
                if now - last_stats_save >= 5:
                    save_stats()
                    last_stats_save = now
        except Exception as error:
            self._set_status("error", error)
        finally:
            try:
                finalize_detection()
            except Exception:
                pass
            try:
                save_stats()
            except Exception:
                pass
            if self.snapshot()["status"] != "error":
                self._set_status("stopped")


packet_monitor = PacketMonitor()