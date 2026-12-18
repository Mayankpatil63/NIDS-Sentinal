"""Realistic synthetic packet burst simulator for NIDS testing and SOC demos."""

from __future__ import annotations

import random
import time

from backend.capture.flow_extractor import PacketEvent

VALID_SCENARIOS: tuple[str, ...] = (
    "normal",
    "syn_flood",
    "port_scan",
    "icmp_sweep",
    "sqli",
    "brute_force",
    "mixed",
    "stop",
)

SCAN_PORTS: list[int] = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    139,
    143,
    443,
    445,
    1433,
    3306,
    3389,
    5432,
    5900,
    6379,
    8080,
    8443,
    9200,
    27017,
]


class TrafficSimulator:
    """Generates PacketEvent streams for benign and adversarial network scenarios."""

    def __init__(self, scenario: str = "normal", rate: float = 1.0, seed: int | None = None) -> None:
        self._rng = random.Random(seed)
        self.scenario = scenario if scenario in VALID_SCENARIOS else "normal"
        self.rate = max(0.1, float(rate))
        self._tick = 0

    def configure(self, scenario: str, rate: float = 1.0) -> None:
        """Update active simulation scenario and event rate multiplier."""
        if scenario not in VALID_SCENARIOS:
            raise ValueError(f"Unsupported simulation scenario: {scenario}")
        self.scenario = scenario
        self.rate = max(0.1, float(rate))

    def _normal_burst(self, ts: float, count: int) -> list[PacketEvent]:
        profiles = [
            ("tcp", 80, "http", "SF", 420, {"dst_bytes": 1650, "logged_in": 1}),
            ("tcp", 443, "http", "SF", 640, {"dst_bytes": 2400, "logged_in": 1}),
            ("udp", 53, "dns", "SF", 92, {"dst_bytes": 240, "logged_in": 0}),
            ("tcp", 22, "ssh", "PA", 280, {"dst_bytes": 520, "logged_in": 1}),
            ("tcp", 25, "smtp", "SF", 512, {"dst_bytes": 380, "logged_in": 1}),
        ]
        events: list[PacketEvent] = []
        for idx in range(count):
            proto, dport, svc, flags, length, hints = self._rng.choice(profiles)
            events.append(
                PacketEvent(
                    timestamp=ts + idx * 0.04,
                    src_ip=f"10.0.2.{self._rng.randint(10, 45)}",
                    dst_ip=f"10.0.1.{self._rng.randint(10, 14)}",
                    src_port=self._rng.randint(40000, 62000),
                    dst_port=dport,
                    protocol=proto,
                    service=svc,
                    flags=flags,
                    length=length + self._rng.randint(-30, 180),
                    payload_hints=dict(hints),
                )
            )
        return events

    def _syn_flood_burst(self, ts: float, count: int) -> list[PacketEvent]:
        attacker_ip = "198.51.100.42"
        target_ip = "10.0.1.10"
        target_port = self._rng.choice([80, 443])
        events: list[PacketEvent] = []
        for idx in range(count):
            events.append(
                PacketEvent(
                    timestamp=ts + idx * 0.02,
                    src_ip=attacker_ip,
                    dst_ip=target_ip,
                    src_port=self._rng.randint(1024, 65535),
                    dst_port=target_port,
                    protocol="tcp",
                    service="http",
                    flags="S",
                    length=60,
                    payload_hints={"dst_bytes": 0, "logged_in": 0},
                )
            )
        return events

    def _port_scan_burst(self, ts: float) -> list[PacketEvent]:
        attacker_ip = "203.0.113.77"
        target_ip = "10.0.1.15"
        events: list[PacketEvent] = []
        for idx, port in enumerate(SCAN_PORTS):
            events.append(
                PacketEvent(
                    timestamp=ts + idx * 0.05,
                    src_ip=attacker_ip,
                    dst_ip=target_ip,
                    src_port=self._rng.randint(35000, 60000),
                    dst_port=port,
                    protocol="tcp",
                    service="private" if port >= 1024 else "other",
                    flags="R" if idx % 2 == 0 else "S",
                    length=64,
                    payload_hints={"dst_bytes": 0, "logged_in": 0},
                )
            )
        return events

    def _icmp_sweep_burst(self, ts: float, hosts: int = 24) -> list[PacketEvent]:
        attacker_ip = "192.0.2.99"
        events: list[PacketEvent] = []
        for idx in range(1, hosts + 1):
            events.append(
                PacketEvent(
                    timestamp=ts + idx * 0.03,
                    src_ip=attacker_ip,
                    dst_ip=f"10.0.1.{idx}",
                    src_port=0,
                    dst_port=0,
                    protocol="icmp",
                    service="eco_i",
                    flags="SF",
                    length=64,
                    payload_hints={"dst_bytes": 0, "logged_in": 0},
                )
            )
        return events

    def _r2l_burst(self, ts: float) -> list[PacketEvent]:
        return [
            PacketEvent(
                timestamp=ts + idx * 0.08,
                src_ip="198.51.100.88",
                dst_ip="10.0.1.22",
                src_port=48210 + idx,
                dst_port=22,
                protocol="tcp",
                service="ssh",
                flags="RSTO" if idx < 3 else "SF",
                length=480,
                payload_hints={
                    "duration": 14.0,
                    "dst_bytes": 320,
                    "hot": 4,
                    "num_failed_logins": 4,
                    "logged_in": 0,
                },
            )
            for idx in range(4)
        ]

    def _u2r_burst(self, ts: float) -> list[PacketEvent]:
        return [
            PacketEvent(
                timestamp=ts + idx * 0.08,
                src_ip="203.0.113.199",
                dst_ip="10.0.1.25",
                src_port=52110 + idx,
                dst_port=23,
                protocol="tcp",
                service="telnet",
                flags="SF",
                length=960,
                payload_hints={
                    "duration": 28.0,
                    "dst_bytes": 1800,
                    "hot": 4,
                    "logged_in": 1,
                    "num_compromised": 4,
                    "root_shell": 1,
                    "su_attempted": 1,
                    "num_root": 7,
                    "num_file_creations": 5,
                },
            )
            for idx in range(2)
        ]

    def _sqli_burst(self, ts: float, count: int = 6) -> list[PacketEvent]:
        payloads = [
            "GET /api/users?id=1' UNION SELECT null,password FROM users-- HTTP/1.1",
            "POST /login user=admin' OR '1'='1'-- HTTP/1.1",
            "GET /search?q=1; DROP TABLE sessions;-- HTTP/1.1",
            "GET /items?cat=1' AND SLEEP(5)-- HTTP/1.1",
        ]
        events: list[PacketEvent] = []
        for idx in range(count):
            events.append(
                PacketEvent(
                    timestamp=ts + idx * 0.04,
                    src_ip="198.51.100.64",
                    dst_ip="10.0.1.10",
                    src_port=self._rng.randint(41000, 62000),
                    dst_port=self._rng.choice([80, 443]),
                    protocol="tcp",
                    service="http",
                    flags="PA",
                    length=self._rng.randint(320, 680),
                    payload_hints={
                        "duration": 0.4,
                        "dst_bytes": 180,
                        "hot": 5,
                        "num_compromised": 1,
                        "logged_in": 0,
                        "payload_preview": payloads[idx % len(payloads)],
                    },
                )
            )
        return events

    def _brute_force_burst(self, ts: float, count: int = 12) -> list[PacketEvent]:
        events: list[PacketEvent] = []
        for idx in range(count):
            events.append(
                PacketEvent(
                    timestamp=ts + idx * 0.08,
                    src_ip="198.51.100.88",
                    dst_ip="10.0.1.22",
                    src_port=self._rng.randint(46000, 61000),
                    dst_port=22,
                    protocol="tcp",
                    service="ssh",
                    flags="RSTO" if idx % 3 != 0 else "REJ",
                    length=420,
                    payload_hints={
                        "duration": 2.5,
                        "dst_bytes": 180,
                        "hot": 4,
                        "num_failed_logins": min(6, 1 + idx // 2),
                        "logged_in": 0,
                    },
                )
            )
        return events

    def generate_burst(
        self,
        scenario: str | None = None,
        rate: float | None = None,
        base_ts: float | None = None,
    ) -> list[PacketEvent]:
        """Generate a realistic burst of PacketEvents for the selected scenario."""
        active_scenario = scenario or self.scenario
        active_rate = max(0.1, float(rate if rate is not None else self.rate))
        ts = float(base_ts if base_ts is not None else time.time())
        self._tick += 1

        if active_scenario == "stop":
            return []
        if active_scenario == "normal":
            n_normal = max(2, int(round(5 * active_rate)))
            return self._normal_burst(ts, count=n_normal)
        if active_scenario == "syn_flood":
            n_syn = max(55, int(round(65 * min(active_rate, 3.0))))
            return self._syn_flood_burst(ts, count=n_syn)
        if active_scenario == "port_scan":
            return self._port_scan_burst(ts)
        if active_scenario == "icmp_sweep":
            return self._icmp_sweep_burst(ts, hosts=24)
        if active_scenario == "sqli":
            return self._sqli_burst(ts, count=max(4, int(round(6 * active_rate))))
        if active_scenario == "brute_force":
            n_bf = max(10, int(round(12 * min(active_rate, 3.0))))
            return self._brute_force_burst(ts, count=n_bf)
        if active_scenario == "mixed":
            events = self._normal_burst(ts, count=max(3, int(round(4 * active_rate))))
            phase = self._tick % 5
            if phase == 1:
                events.extend(self._syn_flood_burst(ts + 0.1, count=60))
            elif phase == 2:
                events.extend(self._port_scan_burst(ts + 0.1))
            elif phase == 3:
                events.extend(self._icmp_sweep_burst(ts + 0.1, hosts=20))
            elif phase == 4:
                events.extend(self._r2l_burst(ts + 0.1))
            else:
                events.extend(self._u2r_burst(ts + 0.1))
            return events

        raise ValueError(f"Unknown simulation scenario: {active_scenario}")
