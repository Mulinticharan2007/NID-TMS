
from collections import defaultdict, deque
from datetime import datetime, timedelta

from analyzer import intrusion_detector as detector


def test_icmp_observations_expire_after_window(monkeypatch):
    fake_time = [datetime(2026, 1, 1, 12, 0, 0)]

    class FakeDateTime:
        @staticmethod
        def now():
            return fake_time[0]

    monkeypatch.setattr(detector, "datetime", FakeDateTime)
    monkeypatch.setattr(detector, "icmp_packets", defaultdict(deque))

    observations = detector.icmp_packets["192.0.2.10"]
    observations.append(fake_time[0] - timedelta(seconds=11))
    observations.append(fake_time[0])

    detector.remove_expired(
        observations,
        fake_time[0] - timedelta(seconds=detector.ICMP_WINDOW_SECONDS),
    )

    assert len(observations) == 1


def test_syn_observations_expire_after_window(monkeypatch):
    fake_time = [datetime(2026, 1, 1, 12, 0, 0)]

    class FakeDateTime:
        @staticmethod
        def now():
            return fake_time[0]

    monkeypatch.setattr(detector, "datetime", FakeDateTime)
    monkeypatch.setattr(detector, "syn_attempts", defaultdict(deque))

    connection = ("192.0.2.10", "198.51.100.20", 443)
    observations = detector.syn_attempts[connection]

    observations.append(fake_time[0] - timedelta(seconds=11))
    observations.append(fake_time[0])

    detector.remove_expired(
        observations,
        fake_time[0] - timedelta(seconds=detector.SYN_WINDOW_SECONDS),
    )

    assert len(observations) == 1


def test_port_scan_observations_are_cleaned_during_finalization(monkeypatch):
    fake_time = [datetime(2026, 1, 1, 12, 0, 0)]

    class FakeDateTime:
        @staticmethod
        def now():
            return fake_time[0]

    monkeypatch.setattr(detector, "datetime", FakeDateTime)
    monkeypatch.setattr(detector, "analyze_syn_anomalies", lambda: None)

    monkeypatch.setattr(
        detector,
        "port_scan_tracker",
        defaultdict(
            deque,
            {
                ("192.0.2.10", "198.51.100.20"): deque([
                    (
                        fake_time[0]
                        - timedelta(
                            seconds=detector.PORT_SCAN_WINDOW_SECONDS + 1
                        ),
                        443,
                    )
                ]),
                ("192.0.2.11", "198.51.100.21"): deque([
                    (fake_time[0], 80)
                ]),
            },
        ),
    )

    expired_key = ("192.0.2.10", "198.51.100.20")
    active_key = ("192.0.2.11", "198.51.100.21")

    monkeypatch.setattr(
        detector,
        "port_scan_alerted",
        {expired_key, active_key},
    )

    monkeypatch.setattr(detector, "syn_attempts", defaultdict(deque))
    monkeypatch.setattr(detector, "syn_ack_responses", defaultdict(deque))
    monkeypatch.setattr(detector, "icmp_packets", defaultdict(deque))
    monkeypatch.setattr(detector, "icmp_alerted", set())

    detector.finalize_detection()

    assert expired_key not in detector.port_scan_tracker
    assert expired_key not in detector.port_scan_alerted

    assert active_key in detector.port_scan_tracker
    assert active_key in detector.port_scan_alerted


def test_icmp_observations_and_alert_state_are_cleaned_during_finalization(
    monkeypatch,
):
    fake_time = [datetime(2026, 1, 1, 12, 0, 0)]

    class FakeDateTime:
        @staticmethod
        def now():
            return fake_time[0]

    monkeypatch.setattr(detector, "datetime", FakeDateTime)
    monkeypatch.setattr(detector, "analyze_syn_anomalies", lambda: None)

    expired_source = "192.0.2.80"
    active_source = "192.0.2.81"

    monkeypatch.setattr(
        detector,
        "icmp_packets",
        defaultdict(
            deque,
            {
                expired_source: deque([
                    fake_time[0] - timedelta(
                        seconds=detector.ICMP_WINDOW_SECONDS + 1
                    )
                ]),
                active_source: deque([
                    fake_time[0]
                ]),
            },
        ),
    )

    monkeypatch.setattr(
        detector,
        "icmp_alerted",
        {expired_source, active_source},
    )

    monkeypatch.setattr(detector, "port_scan_tracker", defaultdict(deque))
    monkeypatch.setattr(detector, "port_scan_alerted", set())
    monkeypatch.setattr(detector, "syn_attempts", defaultdict(deque))
    monkeypatch.setattr(detector, "syn_ack_responses", defaultdict(deque))

    detector.finalize_detection()

    assert expired_source not in detector.icmp_packets
    assert expired_source not in detector.icmp_alerted

    assert active_source in detector.icmp_packets
    assert active_source in detector.icmp_alerted


def test_icmp_observation_exactly_at_window_boundary_is_retained(
    monkeypatch,
):
    """Verify an ICMP observation at the exact cutoff is retained."""

    fake_time = [datetime(2026, 1, 1, 12, 0, 0)]

    class FakeDateTime:
        @staticmethod
        def now():
            return fake_time[0]

    monkeypatch.setattr(detector, "datetime", FakeDateTime)

    cutoff_time = (
        fake_time[0]
        - timedelta(seconds=detector.ICMP_WINDOW_SECONDS)
    )

    # Keep observations in chronological order.
    observations = deque([
        cutoff_time - timedelta(microseconds=1),
        cutoff_time,
        fake_time[0],
    ])

    detector.remove_expired(observations, cutoff_time)

    assert len(observations) == 2
    assert observations[0] == cutoff_time
    assert observations[1] == fake_time[0]


def test_periodic_cleanup_removes_expired_port_scan_state(monkeypatch):
    fake_time = datetime(2026, 1, 1, 12, 0, 0)

    class FakeDateTime:
        @staticmethod
        def now():
            return fake_time

    monkeypatch.setattr(detector, "datetime", FakeDateTime)

    expired_key = ("192.0.2.10", "198.51.100.20")
    active_key = ("192.0.2.11", "198.51.100.21")

    monkeypatch.setattr(
        detector,
        "port_scan_tracker",
        defaultdict(
            deque,
            {
                expired_key: deque([
                    (
                        fake_time - timedelta(
                            seconds=detector.PORT_SCAN_WINDOW_SECONDS + 1
                        ),
                        443,
                    )
                ]),
                active_key: deque([
                    (fake_time, 80)
                ]),
            },
        ),
    )

    monkeypatch.setattr(
        detector,
        "port_scan_alerted",
        {expired_key, active_key},
    )

    monkeypatch.setattr(detector, "icmp_packets", defaultdict(deque))
    monkeypatch.setattr(detector, "icmp_alerted", set())

    detector.cleanup_expired_detection_state()

    assert expired_key not in detector.port_scan_tracker
    assert expired_key not in detector.port_scan_alerted

    assert active_key in detector.port_scan_tracker
    assert active_key in detector.port_scan_alerted


def test_periodic_cleanup_removes_expired_icmp_state(monkeypatch):
    fake_time = datetime(2026, 1, 1, 12, 0, 0)

    class FakeDateTime:
        @staticmethod
        def now():
            return fake_time

    monkeypatch.setattr(detector, "datetime", FakeDateTime)

    expired_source = "192.0.2.80"
    active_source = "192.0.2.81"

    monkeypatch.setattr(
        detector,
        "icmp_packets",
        defaultdict(
            deque,
            {
                expired_source: deque([
                    fake_time - timedelta(
                        seconds=detector.ICMP_WINDOW_SECONDS + 1
                    )
                ]),
                active_source: deque([
                    fake_time
                ]),
            },
        ),
    )

    monkeypatch.setattr(
        detector,
        "icmp_alerted",
        {expired_source, active_source},
    )

    monkeypatch.setattr(detector, "port_scan_tracker", defaultdict(deque))
    monkeypatch.setattr(detector, "port_scan_alerted", set())

    detector.cleanup_expired_detection_state()

    assert expired_source not in detector.icmp_packets
    assert expired_source not in detector.icmp_alerted

    assert active_source in detector.icmp_packets
    assert active_source in detector.icmp_alerted
