"""Sliding-window packet-to-NSL-KDD flow feature extractor."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any

from backend.ml.schema import SERVICE_VALUES, default_flow_features

PORT_SERVICE_MAP: dict[int, str] = {
    20: "ftp",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    443: "http",
    587: "smtp",
    8080: "http",
    8443: "http",
}

PRIVATE_PORTS: set[int] = {
    110,
    135,
    139,
    143,
    445,
    1433,
    3306,
    3389,
    5432,
    5900,
    6379,
    9200,
    27017,
}

NSL_FLAGS: set[str] = {"SF", "S0", "REJ", "RSTO", "SH", "OTH"}


@dataclass
class PacketEvent:
    """Normalized packet metadata emitted by either LiveSniffer or TrafficSimulator."""

    timestamp: float = field(default_factory=time.time)
    src_ip: str = "10.0.1.100"
    dst_ip: str = "10.0.1.10"
    src_port: int = 51234
    dst_port: int = 80
    protocol: str = "tcp"
    service: str = "http"
    flags: str = "SF"
    length: int = 128
    payload_hints: dict[str, Any] = field(default_factory=dict)


def infer_service(
    protocol: str,
    dst_port: int,
    explicit_service: str | None = None,
    src_port: int | None = None,
) -> str:
    """Resolve an NSL-KDD-compatible service label from protocol and port."""
    proto = protocol.lower()
    if explicit_service and explicit_service in SERVICE_VALUES:
        return explicit_service
    if proto == "icmp":
        return "eco_i"
    if dst_port in PORT_SERVICE_MAP:
        return PORT_SERVICE_MAP[dst_port]
    if src_port is not None and dst_port >= 1024 and src_port in PORT_SERVICE_MAP:
        return PORT_SERVICE_MAP[src_port]
    if dst_port < 1024 or dst_port in PRIVATE_PORTS:
        return "private"
    return "other"


def normalize_nsl_flag(protocol: str, raw_flags: str) -> str:
    """Map raw TCP flags (S, SA, A, R, RA, etc.) to NSL-KDD flag symbols."""
    if protocol.lower() != "tcp":
        return "SF"
    flag_upper = (raw_flags or "").strip().upper()
    if flag_upper in NSL_FLAGS:
        return flag_upper
    if "R" in flag_upper:
        return "RSTO" if "A" in flag_upper else "REJ"
    if "S" in flag_upper and "A" not in flag_upper:
        return "S0"
    if any(ch in flag_upper for ch in ("A", "F", "P")):
        return "SF"
    return "OTH"


@dataclass
class _WindowRecord:
    event: PacketEvent
    protocol_type: str
    service: str
    nsl_flag: str
    is_serror: bool
    is_rerror: bool


@dataclass
class _FlowAccumulator:
    first_ts: float
    last_ts: float
    src_bytes: int = 0
    dst_bytes: int = 0
    seen_syn: bool = False
    seen_ack: bool = False
    seen_rst: bool = False


class FlowWindowExtractor:
    """Compute NSL-KDD-compatible flow feature vectors over a sliding time window."""

    def __init__(self, window_seconds: float = 10.0, max_events: int = 4000) -> None:
        self.window_seconds = window_seconds
        self.max_events = max_events
        self._window: deque[_WindowRecord] = deque()
        self._flows: dict[tuple[str, str, int, str], _FlowAccumulator] = {}

        # O(1) sliding-window counters maintained symmetrically on append/evict
        self._dst_count: dict[str, int] = defaultdict(int)
        self._dst_serror: dict[str, int] = defaultdict(int)
        self._dst_rerror: dict[str, int] = defaultdict(int)
        self._svc_count: dict[str, int] = defaultdict(int)
        self._svc_serror: dict[str, int] = defaultdict(int)
        self._svc_rerror: dict[str, int] = defaultdict(int)
        self._dst_svc_count: dict[tuple[str, str], int] = defaultdict(int)
        self._dst_svc_ephem_count: dict[tuple[str, str], int] = defaultdict(int)
        self._dst_port_count: dict[tuple[str, int], int] = defaultdict(int)
        self._svc_dst_count: dict[tuple[str, str], int] = defaultdict(int)
        self._svc_distinct_hosts: dict[str, set[str]] = defaultdict(set)

    @staticmethod
    def _add_count(mapping: dict[Any, int], key: Any, delta: int) -> None:
        nxt = mapping[key] + delta
        if nxt <= 0:
            mapping.pop(key, None)
        else:
            mapping[key] = nxt

    def _apply_record_delta(self, rec: _WindowRecord, delta: int) -> None:
        dst_ip = rec.event.dst_ip
        svc = rec.service
        dport = rec.event.dst_port

        self._add_count(self._dst_count, dst_ip, delta)
        if rec.is_serror:
            self._add_count(self._dst_serror, dst_ip, delta)
            self._add_count(self._svc_serror, svc, delta)
        if rec.is_rerror:
            self._add_count(self._dst_rerror, dst_ip, delta)
            self._add_count(self._svc_rerror, svc, delta)

        self._add_count(self._svc_count, svc, delta)
        self._add_count(self._dst_svc_count, (dst_ip, svc), delta)
        if dport >= 49152:
            self._add_count(self._dst_svc_ephem_count, (dst_ip, svc), delta)
        self._add_count(self._dst_port_count, (dst_ip, dport), delta)

        svc_dst_key = (svc, dst_ip)
        nxt_host = self._svc_dst_count[svc_dst_key] + delta
        if nxt_host <= 0:
            self._svc_dst_count.pop(svc_dst_key, None)
            hosts = self._svc_distinct_hosts.get(svc)
            if hosts is not None:
                hosts.discard(dst_ip)
                if not hosts:
                    self._svc_distinct_hosts.pop(svc, None)
        else:
            self._svc_dst_count[svc_dst_key] = nxt_host
            self._svc_distinct_hosts[svc].add(dst_ip)

    def _evict_expired(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._window and self._window[0].event.timestamp < cutoff:
            self._apply_record_delta(self._window.popleft(), -1)

        if len(self._flows) > 2048:
            stale_keys = [
                key
                for key, acc in self._flows.items()
                if acc.last_ts < cutoff
            ]
            for key in stale_keys:
                del self._flows[key]

    def process_packet(self, event: PacketEvent) -> tuple[PacketEvent, dict[str, Any]]:
        """Ingest one PacketEvent and return (event, NSL-KDD flow feature dict)."""
        proto = event.protocol.lower()
        if proto not in ("tcp", "udp", "icmp"):
            proto = "tcp"

        service = infer_service(proto, event.dst_port, event.service, src_port=event.src_port)
        nsl_flag = normalize_nsl_flag(proto, event.flags)
        is_serror = nsl_flag in ("S0", "SH")
        is_rerror = nsl_flag in ("REJ", "RSTO")

        self._evict_expired(event.timestamp)

        flow_key = (event.src_ip, event.dst_ip, event.dst_port, proto)
        acc = self._flows.get(flow_key)
        if acc is None or (event.timestamp - acc.last_ts) > self.window_seconds:
            acc = _FlowAccumulator(first_ts=event.timestamp, last_ts=event.timestamp)
            self._flows[flow_key] = acc

        acc.last_ts = max(acc.last_ts, event.timestamp)
        acc.src_bytes += max(0, int(event.length))
        hints = event.payload_hints or {}
        if "dst_bytes" in hints:
            acc.dst_bytes = int(hints["dst_bytes"])
        elif nsl_flag == "SF" and proto == "tcp":
            acc.dst_bytes += max(64, int(event.length * 1.4))
        elif proto == "udp" and (service == "dns" or (event.dst_port >= 49152 and event.src_port < 49152)):
            acc.dst_bytes += max(96, int(event.length * 1.8))

        if nsl_flag in ("S0", "SH"):
            acc.seen_syn = True
        elif nsl_flag == "SF":
            acc.seen_ack = True
        elif nsl_flag in ("REJ", "RSTO"):
            acc.seen_rst = True

        record = _WindowRecord(
            event=event,
            protocol_type=proto,
            service=service,
            nsl_flag=nsl_flag,
            is_serror=is_serror,
            is_rerror=is_rerror,
        )
        while len(self._window) >= self.max_events:
            self._apply_record_delta(self._window.popleft(), -1)
        self._window.append(record)
        self._apply_record_delta(record, 1)

        count = max(1, self._dst_count.get(event.dst_ip, 0))
        srv_count = max(1, self._svc_count.get(service, 0))

        serror_rate = self._dst_serror.get(event.dst_ip, 0) / count
        srv_serror_rate = self._svc_serror.get(service, 0) / srv_count
        rerror_rate = self._dst_rerror.get(event.dst_ip, 0) / count
        srv_rerror_rate = self._svc_rerror.get(service, 0) / srv_count

        if proto == "icmp" or service not in ("private", "other"):
            same_port_in_dst = self._dst_svc_count.get((event.dst_ip, service), 0)
        elif event.dst_port >= 49152 and event.src_port < 49152:
            # Inbound replies to ephemeral client ports (>= 49152) are normal flows, not port scans.
            same_port_in_dst = self._dst_svc_ephem_count.get((event.dst_ip, service), 0)
        else:
            same_port_in_dst = self._dst_port_count.get((event.dst_ip, event.dst_port), 0)

        same_srv_rate = same_port_in_dst / count
        diff_srv_rate = max(0.0, 1.0 - same_srv_rate)

        same_host_in_srv = self._svc_dst_count.get((service, event.dst_ip), 0)
        diff_host_in_srv = max(0, srv_count - same_host_in_srv)
        srv_diff_host_rate = diff_host_in_srv / srv_count

        distinct_hosts = len(self._svc_distinct_hosts.get(service, ()))
        dst_host_count = min(255, count if proto != "icmp" else max(count, distinct_hosts))
        dst_host_srv_count = min(255, same_port_in_dst)

        features = default_flow_features()
        features.update(
            {
                "duration": round(float(hints.get("duration", acc.last_ts - acc.first_ts)), 3),
                "src_bytes": float(hints.get("src_bytes", acc.src_bytes)),
                "dst_bytes": float(hints.get("dst_bytes", acc.dst_bytes)),
                "wrong_fragment": float(hints.get("wrong_fragment", 0.0)),
                "urgent": float(hints.get("urgent", 0.0)),
                "hot": float(hints.get("hot", 0.0)),
                "num_failed_logins": float(hints.get("num_failed_logins", 0.0)),
                "logged_in": float(
                    hints.get("logged_in", 1.0 if (proto == "tcp" and nsl_flag == "SF") else 0.0)
                ),
                "num_compromised": float(hints.get("num_compromised", 0.0)),
                "root_shell": float(hints.get("root_shell", 0.0)),
                "su_attempted": float(hints.get("su_attempted", 0.0)),
                "num_root": float(hints.get("num_root", 0.0)),
                "num_file_creations": float(hints.get("num_file_creations", 0.0)),
                "count": float(count),
                "srv_count": float(srv_count),
                "serror_rate": round(serror_rate, 4),
                "srv_serror_rate": round(srv_serror_rate, 4),
                "rerror_rate": round(rerror_rate, 4),
                "srv_rerror_rate": round(srv_rerror_rate, 4),
                "same_srv_rate": round(same_srv_rate, 4),
                "diff_srv_rate": round(diff_srv_rate, 4),
                "srv_diff_host_rate": round(srv_diff_host_rate, 4),
                "dst_host_count": float(dst_host_count),
                "dst_host_srv_count": float(dst_host_srv_count),
                "dst_host_same_srv_rate": round(same_srv_rate, 4),
                "dst_host_diff_srv_rate": round(diff_srv_rate, 4),
                "dst_host_serror_rate": round(serror_rate, 4),
                "protocol_type": proto,
                "service": service,
                "flag": nsl_flag,
            }
        )
        return event, features
