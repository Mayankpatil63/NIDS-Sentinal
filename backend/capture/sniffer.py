"""Live Scapy AsyncSniffer wrapper with graceful fallback to simulator mode."""

from __future__ import annotations

import io
import os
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


def _is_skipped_virtual_adapter(name: str, desc: str) -> bool:
    """Filter out non-packet Windows WAN Miniport pseudo-adapters."""
    text = f"{name} {desc}".lower()
    return "wan miniport" in text


def _is_loopback_adapter(name: str, desc: str, net_name: str, ip_val: str | None) -> bool:
    text = f"{name} {desc} {net_name}".lower()
    return "loopback" in text or ip_val == "127.0.0.1"


def _discover_capture_targets(conf: Any, get_if_list: Any) -> tuple[list[str], list[str]]:
    """Discover all usable capture devices (Wi-Fi, Ethernet, Hotspot), falling back to Loopback."""
    non_loopback: list[tuple[str, str]] = []
    loopback_targets: list[tuple[str, str]] = []
    seen_nets: set[str] = set()

    if hasattr(conf, "ifaces") and conf.ifaces:
        for dev in conf.ifaces.values():
            raw_name = str(getattr(dev, "name", "") or "").strip()
            desc = str(getattr(dev, "description", "") or raw_name).strip()
            net_name = str(getattr(dev, "network_name", "") or raw_name).strip()
            ip_val = str(getattr(dev, "ip", "") or "").strip() or None
            if not net_name or net_name in seen_nets or _is_skipped_virtual_adapter(raw_name, desc):
                continue
            seen_nets.add(net_name)
            label = raw_name or net_name
            if _is_loopback_adapter(raw_name, desc, net_name, ip_val):
                loopback_targets.append((net_name, label))
            else:
                non_loopback.append((net_name, label))

    chosen = non_loopback if non_loopback else loopback_targets
    if not chosen:
        for raw_net in get_if_list() or []:
            net_s = str(raw_net).strip()
            if net_s and net_s not in seen_nets:
                seen_nets.add(net_s)
                chosen.append((net_s, net_s))

    return [n for n, _ in chosen], [lbl for _, lbl in chosen]


def _format_auto_interface_label(labels: list[str]) -> str:
    if not labels:
        return "auto/all"
    if len(labels) <= 3:
        return "auto/all (" + ", ".join(labels) + ")"
    return f"auto/all ({len(labels)} NICs: {', '.join(labels[:2])}, ...)"


class LiveSniffer:
    """Thread-safe Scapy AsyncSniffer with multi-NIC & automatic fallback metadata."""

    def __init__(self, max_queue_size: int = 2000) -> None:
        self._sniffers: list[Any] = []
        self._queue: queue.Queue[PacketEvent] = queue.Queue(maxsize=max_queue_size)
        self.is_running: bool = False
        self.interface: str | None = None
        self.active_interfaces: list[str] = []
        self._auto_all: bool = False
        self._active_net_ifaces: tuple[str, ...] = ()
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

    def _launch_sniffers(self, AsyncSniffer: Any, target_nets: list[str]) -> list[Any]:
        """Start multi-interface AsyncSniffer, falling back to per-NIC instances if needed."""
        if target_nets:
            try:
                iface_arg: Any = target_nets[0] if len(target_nets) == 1 else target_nets
                sniffer = AsyncSniffer(
                    prn=self._handle_packet,
                    store=False,
                    filter="ip",
                    iface=iface_arg,
                )
                sniffer.start()
                time.sleep(0.15)
                if not (hasattr(sniffer, "thread") and sniffer.thread is not None and not sniffer.running):
                    return [sniffer]
                try:
                    sniffer.stop()
                except Exception:
                    pass
            except Exception:
                pass

            if len(target_nets) > 1:
                started: list[Any] = []
                for net in target_nets:
                    try:
                        sn = AsyncSniffer(
                            prn=self._handle_packet,
                            store=False,
                            filter="ip",
                            iface=net,
                        )
                        sn.start()
                        time.sleep(0.05)
                        if not (hasattr(sn, "thread") and sn.thread is not None and not sn.running):
                            started.append(sn)
                        else:
                            try:
                                sn.stop()
                            except Exception:
                                pass
                    except Exception:
                        continue
                if started:
                    return started

        sniffer = AsyncSniffer(prn=self._handle_packet, store=False, filter="ip")
        sniffer.start()
        time.sleep(0.15)
        if hasattr(sniffer, "thread") and sniffer.thread is not None and not sniffer.running:
            raise RuntimeError("Scapy sniffer stopped immediately; capture driver unavailable.")
        return [sniffer]

    def start(
        self,
        interface: str | None = None,
        on_packet: Callable[[PacketEvent], None] | None = None,
    ) -> tuple[bool, str | None]:
        """Attempt to start Scapy AsyncSniffer across selected or all active NICs."""
        self.stop()
        clean_iface = validate_interface_name(interface)
        self._on_packet = on_packet
        self.fallback_reason = None
        is_auto_all = clean_iface is None or clean_iface.lower() in ("all", "auto", "auto/all")
        self._auto_all = is_auto_all
        self.interface = "auto/all" if is_auto_all else clean_iface
        self.active_interfaces = []
        self._active_net_ifaces = ()

        try:
            import scapy.layers.inet  # noqa: F401
            import scapy.layers.l2  # noqa: F401
            from scapy.config import conf  # type: ignore
            from scapy.interfaces import get_if_list  # type: ignore
            from scapy.sendrecv import AsyncSniffer  # type: ignore

            if os.name == "nt" and not getattr(conf, "use_pcap", False):
                raise RuntimeError(
                    "No Npcap/WinPcap driver detected. Install Npcap (WinPcap API-compatible mode) for live Wi-Fi/NIC capture."
                )

            target_nets: list[str] = []
            target_labels: list[str] = []

            if not is_auto_all and clean_iface:
                available_raw = set(get_if_list() or [])
                matched_iface: str | None = clean_iface if clean_iface in available_raw else None
                if matched_iface is None and hasattr(conf, "ifaces"):
                    for dev in conf.ifaces.values():
                        dev_name = str(getattr(dev, "name", "") or "").strip()
                        dev_net = str(getattr(dev, "network_name", "") or "").strip()
                        if clean_iface == dev_name or clean_iface == dev_net:
                            matched_iface = dev_net or dev_name
                            break
                if matched_iface is None and available_raw:
                    raise ValidationError(f"Unknown network interface: {clean_iface}")
                resolved_net = matched_iface or clean_iface
                target_nets = [resolved_net]
                target_labels = [clean_iface]
            else:
                target_nets, target_labels = _discover_capture_targets(conf, get_if_list)

            started_sniffers = self._launch_sniffers(AsyncSniffer, target_nets)
            self._sniffers = started_sniffers
            self._active_net_ifaces = tuple(target_nets)
            self.active_interfaces = list(target_labels)
            if is_auto_all:
                self.interface = _format_auto_interface_label(target_labels)
            self.is_running = True
            return True, None
        except ValidationError:
            raise
        except Exception as exc:
            self._sniffers = []
            self._active_net_ifaces = ()
            self.active_interfaces = []
            self.is_running = False
            self.fallback_reason = (
                f"Live packet capture unavailable ({type(exc).__name__}: {exc}). "
                "Verify Npcap/WinPcap or administrator/CAP_NET_RAW privileges."
            )
            return False, self.fallback_reason

    def reconcile_auto_interfaces(self) -> bool:
        """Reload multi-NIC capture if adapters were plugged, enabled, or toggled (e.g. Hotspot/Wi-Fi)."""
        if not self.is_running or not self._auto_all:
            return False
        try:
            from scapy.config import conf  # type: ignore
            from scapy.interfaces import get_if_list  # type: ignore

            latest_nets, _ = _discover_capture_targets(conf, get_if_list)
            if tuple(latest_nets) != self._active_net_ifaces and latest_nets:
                started, _ = self.start(interface="all", on_packet=self._on_packet)
                return started
        except Exception:
            pass
        return False

    def stop(self) -> None:
        """Stop all active Scapy AsyncSniffer instances if running."""
        for sniffer in self._sniffers:
            try:
                sniffer.stop()
            except Exception:
                pass
        self._sniffers = []
        self._active_net_ifaces = ()
        self.is_running = False


def list_capture_interfaces() -> list[dict[str, str | None]]:
    """Return local Scapy/Npcap interfaces safe for display and capture selection."""
    try:
        from scapy.config import conf  # type: ignore
        from scapy.interfaces import get_if_list  # type: ignore
    except Exception:
        return []

    results: list[dict[str, str | None]] = [
        {
            "name": "all",
            "description": "All Active Interfaces (Wi-Fi + Ethernet + Hotspot)",
            "ip": None,
        }
    ]
    seen: set[str] = {"all"}
    try:
        if hasattr(conf, "ifaces") and conf.ifaces:
            for dev in conf.ifaces.values():
                raw_name = str(getattr(dev, "name", "") or "").strip()
                desc = str(getattr(dev, "description", "") or raw_name).strip()
                if _is_skipped_virtual_adapter(raw_name, desc):
                    continue
                ip_val = str(getattr(dev, "ip", "") or "").strip() or None
                try:
                    valid_name = validate_interface_name(raw_name)
                except ValidationError:
                    continue
                if not valid_name or valid_name in seen:
                    continue
                seen.add(valid_name)
                results.append(
                    {
                        "name": valid_name,
                        "description": desc[:96] if desc else valid_name,
                        "ip": ip_val,
                    }
                )
        if len(results) == 1:
            for raw_name in get_if_list() or []:
                try:
                    valid_name = validate_interface_name(str(raw_name))
                except ValidationError:
                    continue
                if valid_name and valid_name not in seen:
                    seen.add(valid_name)
                    results.append(
                        {"name": valid_name, "description": valid_name, "ip": None}
                    )
    except Exception:
        return results[:1]

    head = results[:1]
    tail = sorted(
        results[1:],
        key=lambda item: (0 if item.get("ip") else 1, str(item.get("name") or "")),
    )
    return head + tail


def replay_pcap_bytes(raw_bytes: bytes, max_packets: int = 5000) -> list[PacketEvent]:
    """Parse raw .pcap or .pcapng bytes into normalized PacketEvents via Scapy."""
    from scapy.utils import rdpcap  # type: ignore

    packets = rdpcap(io.BytesIO(raw_bytes), count=max_packets)
    events: list[PacketEvent] = []
    for pkt in packets:
        ev = scapy_packet_to_event(pkt)
        if ev is not None:
            events.append(ev)
    return events
