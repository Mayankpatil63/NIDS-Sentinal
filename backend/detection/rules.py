"""Stateful sliding-window signature and behavioral rule engine."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
import re
from typing import Any

from backend.capture.flow_extractor import PacketEvent

_SQLI_PATTERN = re.compile(
    r"(\bunion\s+select\b|'\s*or\s*'1'\s*=\s*'1|\bdrop\s+table\b|\bsleep\s*\(|--\s*$)",
    re.IGNORECASE,
)


@dataclass
class RuleHit:
    """Structured result returned when a stateful detection rule fires."""

    rule_triggered: str
    severity: str
    attack_family: str
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)


class StatefulRuleEngine:
    """Detects Port Scans, SYN Floods, and ICMP Sweeps using bounded sliding windows."""

    def __init__(
        self,
        port_scan_threshold: int = 15,
        port_scan_window: float = 10.0,
        syn_flood_threshold: int = 50,
        syn_flood_window: float = 5.0,
        icmp_sweep_threshold: int = 12,
        icmp_sweep_window: float = 10.0,
        max_deque_len: int = 1000,
        max_tracked_keys: int = 2048,
    ) -> None:
        self.port_scan_threshold = port_scan_threshold
        self.port_scan_window = port_scan_window
        self.syn_flood_threshold = syn_flood_threshold
        self.syn_flood_window = syn_flood_window
        self.icmp_sweep_threshold = icmp_sweep_threshold
        self.icmp_sweep_window = icmp_sweep_window
        self.max_deque_len = max_deque_len
        self.max_tracked_keys = max_tracked_keys

        # src_ip -> deque[(timestamp, dst_port)]
        self._port_history: dict[str, deque[tuple[float, int]]] = defaultdict(
            lambda: deque(maxlen=self.max_deque_len)
        )
        # src_ip -> deque[(timestamp, dst_ip, dst_port)]
        self._syn_by_src: dict[str, deque[tuple[float, str, int]]] = defaultdict(
            lambda: deque(maxlen=self.max_deque_len)
        )
        # (dst_ip, dst_port) -> deque[(timestamp, src_ip)]
        self._syn_by_target: dict[tuple[str, int], deque[tuple[float, str]]] = defaultdict(
            lambda: deque(maxlen=self.max_deque_len)
        )
        # src_ip -> deque[(timestamp, dst_ip)]
        self._icmp_history: dict[str, deque[tuple[float, str]]] = defaultdict(
            lambda: deque(maxlen=self.max_deque_len)
        )

    @staticmethod
    def _prune_before(dq: deque[Any], cutoff: float) -> None:
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def _evict_if_oversized(self, mapping: dict[Any, deque[Any]], cutoff: float) -> None:
        if len(mapping) <= self.max_tracked_keys:
            return
        stale = [k for k, dq in mapping.items() if not dq or dq[-1][0] < cutoff]
        for k in stale:
            del mapping[k]

    @staticmethod
    def _is_syn_only(flags: str) -> bool:
        upper = (flags or "").strip().upper()
        if upper in ("S0", "SH"):
            return True
        if upper in ("SF", "REJ", "RSTO", "OTH"):
            return False
        return "S" in upper and "A" not in upper

    @staticmethod
    def _is_ack(flags: str) -> bool:
        upper = (flags or "").strip().upper()
        if upper == "SF":
            return True
        return "A" in upper

    def _consume_matching_syn(self, event: PacketEvent) -> None:
        # Remove at most one matching pending SYN from reverse or forward tuple
        candidates = (
            (event.src_ip, event.dst_ip, event.dst_port),
            (event.dst_ip, event.src_ip, event.src_port),
        )
        for s_ip, d_ip, d_port in candidates:
            src_dq = self._syn_by_src.get(s_ip)
            if src_dq:
                for idx, (_, cand_dst, cand_port) in enumerate(src_dq):
                    if cand_dst == d_ip and cand_port == d_port:
                        del src_dq[idx]
                        break
            tgt_dq = self._syn_by_target.get((d_ip, d_port))
            if tgt_dq:
                for idx, (_, cand_src) in enumerate(tgt_dq):
                    if cand_src == s_ip:
                        del tgt_dq[idx]
                        break

    def evaluate(self, event: PacketEvent) -> RuleHit | None:
        """Evaluate one PacketEvent against stateful rules and return highest-priority hit."""
        ts = float(event.timestamp)
        proto = event.protocol.lower()

        preview = str(event.payload_hints.get("payload_preview", "") or "")
        if preview:
            match = _SQLI_PATTERN.search(preview)
            if match:
                return RuleHit(
                    rule_triggered="SQLI_SIGNATURE",
                    severity="CRITICAL",
                    attack_family="R2L",
                    summary=(
                        f"SQL injection signature matched from {event.src_ip} -> "
                        f"{event.dst_ip}:{event.dst_port} ({match.group(0)})"
                    ),
                    evidence={"matched_token": match.group(0)},
                )

        if proto == "tcp":
            syn_cutoff = ts - self.syn_flood_window
            if self._is_ack(event.flags):
                self._consume_matching_syn(event)
            elif self._is_syn_only(event.flags):
                src_syns = self._syn_by_src[event.src_ip]
                src_syns.append((ts, event.dst_ip, event.dst_port))
                self._prune_before(src_syns, syn_cutoff)

                tgt_key = (event.dst_ip, event.dst_port)
                tgt_syns = self._syn_by_target[tgt_key]
                tgt_syns.append((ts, event.src_ip))
                self._prune_before(tgt_syns, syn_cutoff)

                self._evict_if_oversized(self._syn_by_src, syn_cutoff)
                self._evict_if_oversized(self._syn_by_target, syn_cutoff)

                if (
                    len(src_syns) > self.syn_flood_threshold
                    or len(tgt_syns) > self.syn_flood_threshold
                ):
                    syn_count = max(len(src_syns), len(tgt_syns))
                    return RuleHit(
                        rule_triggered="SYN_FLOOD",
                        severity="CRITICAL",
                        attack_family="DoS",
                        summary=(
                            f"SYN flood detected: {syn_count} unacknowledged SYNs "
                            f"targeting {event.dst_ip}:{event.dst_port} within "
                            f"{self.syn_flood_window:.0f}s (src {event.src_ip})"
                        ),
                        evidence={
                            "unacked_syns": syn_count,
                            "window_seconds": self.syn_flood_window,
                            "target": f"{event.dst_ip}:{event.dst_port}",
                        },
                    )

        if proto in ("tcp", "udp") and event.dst_port > 0:
            scan_cutoff = ts - self.port_scan_window
            port_dq = self._port_history[event.src_ip]
            port_dq.append((ts, event.dst_port))
            self._prune_before(port_dq, scan_cutoff)
            self._evict_if_oversized(self._port_history, scan_cutoff)

            distinct_ports = {p for _, p in port_dq}
            if len(distinct_ports) > self.port_scan_threshold:
                return RuleHit(
                    rule_triggered="PORT_SCAN",
                    severity="HIGH",
                    attack_family="Probe",
                    summary=(
                        f"Port scan detected from {event.src_ip}: "
                        f"{len(distinct_ports)} distinct ports probed in "
                        f"{self.port_scan_window:.0f}s toward {event.dst_ip}"
                    ),
                    evidence={
                        "distinct_ports": len(distinct_ports),
                        "window_seconds": self.port_scan_window,
                    },
                )

        if proto == "icmp":
            icmp_cutoff = ts - self.icmp_sweep_window
            icmp_dq = self._icmp_history[event.src_ip]
            icmp_dq.append((ts, event.dst_ip))
            self._prune_before(icmp_dq, icmp_cutoff)
            self._evict_if_oversized(self._icmp_history, icmp_cutoff)

            distinct_hosts = {host for _, host in icmp_dq}
            if len(distinct_hosts) > self.icmp_sweep_threshold:
                return RuleHit(
                    rule_triggered="ICMP_SWEEP",
                    severity="MEDIUM",
                    attack_family="Probe",
                    summary=(
                        f"ICMP host sweep detected from {event.src_ip}: "
                        f"{len(distinct_hosts)} distinct targets probed in "
                        f"{self.icmp_sweep_window:.0f}s"
                    ),
                    evidence={
                        "distinct_hosts": len(distinct_hosts),
                        "window_seconds": self.icmp_sweep_window,
                    },
                )

        return None
