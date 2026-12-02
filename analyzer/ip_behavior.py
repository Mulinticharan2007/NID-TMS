
from collections import defaultdict, deque
from datetime import datetime, timedelta

from scapy.all import IP, TCP

from config.settings import (
    IP_BEHAVIOR_WINDOW_SECONDS,
    IP_PACKET_RATE_THRESHOLD,
    IP_UNIQUE_PORT_THRESHOLD,
    IP_UNIQUE_DESTINATION_THRESHOLD,
    IP_BEHAVIOR_ALERT_COOLDOWN_SECONDS,
)

from alerts.alert_manager import save_alert as save_log_alert
from database.database_manager import save_alert as save_database_alert
from analyzer.risk_scoring import calculate_risk_score


class IPBehaviorAnalyzer:
    """Detect unusual packet rates, TCP port scans and host scans by source IP."""

    def __init__(
        self,
        window_seconds=IP_BEHAVIOR_WINDOW_SECONDS,
        packet_rate_threshold=IP_PACKET_RATE_THRESHOLD,
        unique_port_threshold=IP_UNIQUE_PORT_THRESHOLD,
        unique_destination_threshold=IP_UNIQUE_DESTINATION_THRESHOLD,
        cooldown_seconds=IP_BEHAVIOR_ALERT_COOLDOWN_SECONDS,
        cleanup_interval_seconds=60,
    ):
        self.window_seconds = window_seconds
        self.packet_rate_threshold = packet_rate_threshold
        self.unique_port_threshold = unique_port_threshold
        self.unique_destination_threshold = unique_destination_threshold
        self.cooldown_seconds = cooldown_seconds

        self.cleanup_interval_seconds = cleanup_interval_seconds
        self.last_observation_cleanup = None
        self.last_cooldown_cleanup = None

        self.observations = defaultdict(deque)
        self.last_alert_times = {}

        # Keep only the 1,000 most recently generated alerts in memory.
        self.generated_alerts = deque(maxlen=1000)

    def _remove_expired(self, source_ip, current_time):
        """Remove expired observations for one source IP."""

        cutoff = current_time - timedelta(seconds=self.window_seconds)
        events = self.observations[source_ip]

        while events and events[0][0] < cutoff:
            events.popleft()

        if not events:
            self.observations.pop(source_ip, None)

    def _remove_expired_observations(self, current_time):
        """Remove expired observations for all source IPs."""

        # Use a snapshot because _remove_expired may delete dictionary entries.
        for source_ip in list(self.observations):
            self._remove_expired(source_ip, current_time)

    def _remove_expired_cooldowns(self, current_time):
        """Remove cooldown entries whose cooldown period has expired."""

        expired_keys = []

        for key, last_alert_time in self.last_alert_times.items():
            elapsed = (current_time - last_alert_time).total_seconds()

            if elapsed >= self.cooldown_seconds:
                expired_keys.append(key)

        for key in expired_keys:
            self.last_alert_times.pop(key, None)

    def _get_destination_port(self, packet):
        """Return the destination port only for initial TCP SYN packets."""

        if TCP in packet:
            flags = int(packet[TCP].flags)

            is_syn = bool(flags & 0x02)
            is_ack = bool(flags & 0x10)

            if is_syn and not is_ack:
                return int(packet[TCP].dport)

        return None

    def _send_alert(
        self,
        severity,
        alert_type,
        source_ip,
        destination_ip,
        description,
        current_time,
    ):
        """Generate an alert using the central risk-scoring function."""

        key = (source_ip, alert_type)
        last_alert = self.last_alert_times.get(key)

        if last_alert is not None:
            elapsed = (current_time - last_alert).total_seconds()

            if elapsed < self.cooldown_seconds:
                return None

        self.last_alert_times[key] = current_time

        # Calculate risk consistently across all detection modules.
        risk_score = calculate_risk_score(
            severity,
            alert_type,
            description,
        )

        alert_data = {
            "severity": severity,
            "alert_type": alert_type,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "description": description,
            "risk_score": risk_score,
        }

        # Store the alert in bounded historical memory.
        self.generated_alerts.append(alert_data)

        save_log_alert(severity, description)

        save_database_alert(
            severity,
            alert_type,
            source_ip,
            destination_ip,
            description,
            risk_score,
            f"{alert_type}:{source_ip}",
        )

        return alert_data

    def process_packet(self, packet, current_time=None):
        """Analyse one Scapy packet and return alerts generated for it."""

        # Collect alerts generated during this packet only.
        new_alerts = []

        # Ignore missing packets safely.
        if packet is None:
            return new_alerts

        # Ignore packets without an IPv4 layer.
        if IP not in packet:
            return new_alerts

        if current_time is None:
            current_time = datetime.now()

        # Periodically clean observations belonging to inactive source IPs.
        if (
            self.last_observation_cleanup is None
            or (
                current_time - self.last_observation_cleanup
            ).total_seconds() >= self.cleanup_interval_seconds
        ):
            self._remove_expired_observations(current_time)
            self.last_observation_cleanup = current_time

        # Periodically clean expired alert cooldown entries.
        if (
            self.last_cooldown_cleanup is None
            or (
                current_time - self.last_cooldown_cleanup
            ).total_seconds() >= self.cleanup_interval_seconds
        ):
            self._remove_expired_cooldowns(current_time)
            self.last_cooldown_cleanup = current_time

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        destination_port = self._get_destination_port(packet)

        # Always clean the current source IP before recording its packet.
        self._remove_expired(source_ip, current_time)

        self.observations[source_ip].append(
            (current_time, destination_ip, destination_port)
        )

        events = self.observations[source_ip]

        packet_count = len(events)

        unique_ports = {
            port for _, _, port in events if port is not None
        }

        unique_destinations = {
            destination for _, destination, _ in events
        }

        # 1. High packet-rate detection.
        if packet_count >= self.packet_rate_threshold:
            alert = self._send_alert(
                "HIGH",
                "High Packet Rate",
                source_ip,
                destination_ip,
                (
                    f"High packet rate detected from {source_ip}: "
                    f"{packet_count} packets within "
                    f"{self.window_seconds} seconds"
                ),
                current_time,
            )

            if alert is not None:
                new_alerts.append(alert)

        # 2. TCP SYN-based destination-port detection.
        if len(unique_ports) >= self.unique_port_threshold:
            alert = self._send_alert(
                "HIGH",
                "Port Scan Behaviour",
                source_ip,
                destination_ip,
                (
                    f"Possible TCP port scanning detected from {source_ip}: "
                    f"{len(unique_ports)} unique destination ports "
                    f"within {self.window_seconds} seconds"
                ),
                current_time,
            )

            if alert is not None:
                new_alerts.append(alert)

        # 3. Unique destination-IP detection.
        if len(unique_destinations) >= self.unique_destination_threshold:
            alert = self._send_alert(
                "MEDIUM",
                "Host Scan Behaviour",
                source_ip,
                destination_ip,
                (
                    f"Possible host scanning detected from {source_ip}: "
                    f"{len(unique_destinations)} unique destination IPs "
                    f"within {self.window_seconds} seconds"
                ),
                current_time,
            )

            if alert is not None:
                new_alerts.append(alert)

        return new_alerts

    def get_source_statistics(self, source_ip):
        """Return current statistics for a source IP."""

        events = self.observations.get(source_ip, deque())

        return {
            "source_ip": source_ip,
            "packet_count": len(events),
            "unique_destination_ports": len({
                port for _, _, port in events if port is not None
            }),
            "unique_destination_ips": len({
                destination for _, destination, _ in events
            }),
        }
