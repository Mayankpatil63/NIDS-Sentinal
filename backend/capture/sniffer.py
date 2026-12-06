"""Live Scapy AsyncSniffer wrapper with graceful fallback to simulator mode."""

from __future__ import annotations

import queue
import time
from typing import Any, Callable

from backend.api.validation import ValidationError, validate_interface_name
from backend.capture.flow_extractor import PacketEvent, infer_service


def scapy_packet_to_event(packet: Any) -> PacketEvent | None:
    """Convert a Scapy packet into a normalized PacketEvent, or None if non-IP."""
    try:
        from scapy.layers.inet import ICMP, IP, TCP, UDP
    except Exception:
        return None

    if not packet.haslayer(IP):
        return None

    ip_layer = packet[IP]
    src_ip = str(ip_layer.src)
    dst_ip = str(ip_layer.dst)
    length = int(len(packet))
    ts = float(getattr(packet, "time", time.time()))

    if packet.haslayer(TCP):
        tcp_layer = packet[TCP]
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)
        flags = str(tcp_layer.flags)
        proto = "tcp"
    elif packet.haslayer(UDP):
        udp_layer = packet[UDP]
        src_port = int(udp_layer.sport)
        dst_port = int(udp_layer.dport)
        flags = "SF"
        proto = "udp"
    elif packet.haslayer(ICMP):
        src_port = 0
        dst_port = 0
        flags = "SF"
        proto = "icmp"
    else:
        return None

    service = infer_service(proto, dst_port)
    return PacketEvent(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        service=service,
        flags=flags,
        length=length,
        payload_hints={},
    )


class LiveSniffer:
    """Thread-safe Scapy AsyncSniffer with automatic error handling and fallback metadata."""

    def __init__(self, max_queue_size: int = 2000) -> None:
        self._sniffer: Any = None
        self._queue: queue.Queue[PacketEvent] = queue.Queue(maxsize=max_queue_size)
        self.is_running: bool = False
        self.interface: str | None = None
        self.fallback_reason: str | None = None
        self._on_packet: Callable[[PacketEvent], None] | None = None

    def _handle_packet(self, pkt: Any) -> None:
        event = scapy_packet_to_event(pkt)
        if event is None:
            return
        if self._on_packet is not None:
            self._on_packet(event)
            return
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            try:
                self._queue.get_nowait()
                self._queue.put_nowait(event)
            except queue.Empty:
                pass

    def drain_events(self, limit: int = 500) -> list[PacketEvent]:
        """Drain buffered live PacketEvents without blocking."""
        items: list[PacketEvent] = []
        while len(items) < limit:
            try:
                items.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return items

    def start(
        self,
        interface: str | None = None,
        on_packet: Callable[[PacketEvent], None] | None = None,
    ) -> tuple[bool, str | None]:
        """Attempt to start Scapy AsyncSniffer; returns (started, fallback_reason)."""
        self.stop()
        clean_iface = validate_interface_name(interface)
        self._on_packet = on_packet
        self.interface = clean_iface
        self.fallback_reason = None

        try:
            from scapy.all import AsyncSniffer, get_if_list  # type: ignore

            if clean_iface:
                available = set(get_if_list() or [])
                if available and clean_iface not in available:
                    raise ValidationError(f"Unknown network interface: {clean_iface}")

            kwargs: dict[str, Any] = {
                "prn": self._handle_packet,
                "store": False,
                "filter": "ip",
            }
            if clean_iface:
                kwargs["iface"] = clean_iface

            sniffer = AsyncSniffer(**kwargs)
            sniffer.start()
            # Allow Scapy's background thread a brief moment to surface missing driver errors
            time.sleep(0.15)
            if hasattr(sniffer, "thread") and sniffer.thread is not None and not sniffer.running:
                raise RuntimeError("Scapy sniffer stopped immediately; capture driver unavailable.")

            self._sniffer = sniffer
            self.is_running = True
            return True, None
        except ValidationError:
            raise
        except Exception as exc:
            self._sniffer = None
            self.is_running = False
            self.fallback_reason = (
                f"Live packet capture unavailable ({type(exc).__name__}: {exc}). "
                "Verify Npcap/WinPcap or administrator/CAP_NET_RAW privileges."
            )
            return False, self.fallback_reason

    def stop(self) -> None:
        """Stop the active Scapy AsyncSniffer if running."""
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
        self._sniffer = None
        self.is_running = False
