"""Live Scapy AsyncSniffer wrapper with graceful fallback to simulator mode."""

from __future__ import annotations

import io
import os
import queue
import re
import shutil
import socket
import subprocess
import threading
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

    service = infer_service(proto, dst_port, src_port=src_port)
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


_NET_ENV_CACHE_LOCK = threading.Lock()
_NET_ENV_CACHE: tuple[float, dict[str, Any]] | None = None
_NET_ENV_TTL_SEC = 8.0


def _run_quick_cmd(cmd: list[str], timeout: float = 2.0) -> str:
    """Run a local read-only system status command without opening a window."""
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "timeout": timeout,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        res = subprocess.run(cmd, **kwargs)
        return res.stdout or ""
    except Exception:
        return ""


def _classify_adapter_kind(name: str, desc: str = "") -> str:
    """Map an OS network interface name/description to a user-friendly kind."""
    text = f"{name} {desc}".lower()
    if any(tok in text for tok in ("local area connection*", "hotspot", "wi-fi direct", "hosted network")):
        return "Hotspot"
    if any(tok in text for tok in ("wi-fi", "wifi", "wireless", "wlan", "802.11")):
        return "Wi-Fi"
    if any(tok in text for tok in ("vpn", "wireguard", "tailscale", "zerotier", "openvpn", "tunnel", "tap-", "tun")):
        return "VPN"
    if "bluetooth" in text:
        return "Bluetooth"
    if any(tok in text for tok in ("ethernet", "eth", "enp", "eno", "realtek pcie", "intel(r) ethernet", "lan")):
        return "Ethernet"
    if "loopback" in text:
        return "Localhost"
    return "Network"


def _collect_scapy_ip_map() -> dict[str, tuple[str | None, str]]:
    """Collect best-effort {lower_iface_name: (ip, description)} from Scapy."""
    ip_map: dict[str, tuple[str | None, str]] = {}
    try:
        from scapy.config import conf  # type: ignore

        if hasattr(conf, "ifaces") and conf.ifaces:
            for dev in conf.ifaces.values():
                raw_name = str(getattr(dev, "name", "") or "").strip()
                desc = str(getattr(dev, "description", "") or raw_name).strip()
                ip_val = str(getattr(dev, "ip", "") or "").strip() or None
                if ip_val in ("0.0.0.0", "127.0.0.1"):
                    if raw_name and "loopback" not in raw_name.lower():
                        ip_val = None
                if raw_name:
                    ip_map[raw_name.lower()] = (ip_val, desc)
    except Exception:
        pass
    return ip_map


def _parse_windows_wlan(output: str) -> dict[str, str]:
    """Parse key: value pairs from `netsh wlan show interfaces`."""
    parsed: dict[str, str] = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        clean_key = key.strip().lower()
        clean_val = val.strip()
        if clean_key and clean_val and clean_key not in parsed:
            parsed[clean_key] = clean_val
    return parsed


def _parse_windows_firewall(output: str) -> tuple[bool | None, str, str]:
    """Return (active, short_status, detail) from `netsh advfirewall show allprofiles state`."""
    profiles: dict[str, str] = {}
    current_profile: str | None = None
    for raw_line in output.splitlines():
        line = raw_line.strip()
        low = line.lower()
        if "domain profile" in low:
            current_profile = "Domain"
        elif "private profile" in low:
            current_profile = "Private"
        elif "public profile" in low:
            current_profile = "Public"
        elif current_profile and low.startswith("state"):
            parts = line.split()
            if parts:
                profiles[current_profile] = parts[-1].upper()
                current_profile = None

    if not profiles:
        return None, "Unknown", "Windows Defender Firewall status unavailable"

    enabled = [name for name, state in profiles.items() if state == "ON"]
    if len(enabled) == len(profiles):
        return True, "On", f"Windows Defender Firewall ({', '.join(enabled)} ON)"
    if enabled:
        return True, f"Partial ({len(enabled)}/{len(profiles)} On)", (
            f"Windows Defender Firewall ({', '.join(enabled)} ON)"
        )
    return False, "Off", "Windows Defender Firewall is turned OFF"


def _detect_network_environment_uncached() -> dict[str, Any]:
    """Inspect active Wi-Fi, Ethernet, server host, and firewall state."""
    scapy_ips = _collect_scapy_ip_map()
    adapters: list[dict[str, Any]] = []

    wifi_connected = False
    wifi_name: str | None = None
    wifi_band: str | None = None
    ethernet_connected = False
    ethernet_name: str | None = None

    firewall_name = "System Firewall"
    firewall_active: bool | None = None
    firewall_status = "Unknown"
    firewall_detail = "Firewall status not reported"

    if os.name == "nt":
        firewall_name = "Windows Defender Firewall"
        wlan_info = _parse_windows_wlan(_run_quick_cmd(["netsh", "wlan", "show", "interfaces"]))
        wlan_state = wlan_info.get("state", "").lower()
        if wlan_state == "connected":
            wifi_connected = True
            wifi_name = wlan_info.get("ssid") or wlan_info.get("profile") or wlan_info.get("name") or "Wi-Fi"
            wifi_band = wlan_info.get("band")

        iface_out = _run_quick_cmd(["netsh", "interface", "show", "interface"])
        for raw_line in iface_out.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("Admin State") or line.startswith("---"):
                continue
            m = re.match(r"^(Enabled|Disabled)\s+(Connected|Disconnected)\s+\S+\s+(.+)$", line, re.IGNORECASE)
            if not m:
                continue
            admin_state, conn_state, iface_name = m.group(1), m.group(2), m.group(3).strip()
            is_up = conn_state.lower() == "connected"
            if admin_state.lower() == "disabled" and not is_up:
                continue
            ip_val, desc = scapy_ips.get(iface_name.lower(), (None, iface_name))
            kind = _classify_adapter_kind(iface_name, desc)
            detail = desc
            if kind == "Wi-Fi" and is_up and wifi_name:
                detail = f"{wifi_name} ({wifi_band})" if wifi_band else wifi_name
            elif not is_up:
                detail = "Not connected"

            adapters.append(
                {
                    "name": iface_name,
                    "kind": kind,
                    "status": "connected" if is_up else "disconnected",
                    "ip": ip_val,
                    "detail": detail[:96],
                }
            )
            if kind == "Wi-Fi" and is_up and not wifi_name:
                wifi_connected = True
                wifi_name = iface_name
            elif kind == "Ethernet" and is_up and not ethernet_connected:
                ethernet_connected = True
                ethernet_name = desc if desc and desc != iface_name else iface_name

        fw_out = _run_quick_cmd(["netsh", "advfirewall", "show", "allprofiles", "state"])
        firewall_active, firewall_status, firewall_detail = _parse_windows_firewall(fw_out)
    else:
        if shutil.which("iwgetid"):
            ssid = _run_quick_cmd(["iwgetid", "-r"]).strip()
            if ssid:
                wifi_connected = True
                wifi_name = ssid

        for iface_name, (ip_val, desc) in scapy_ips.items():
            kind = _classify_adapter_kind(iface_name, desc)
            is_up = bool(ip_val) and kind != "Localhost"
            if is_up:
                adapters.append(
                    {
                        "name": iface_name,
                        "kind": kind,
                        "status": "connected",
                        "ip": ip_val,
                        "detail": wifi_name if (kind == "Wi-Fi" and wifi_name) else desc[:96],
                    }
                )
                if kind == "Wi-Fi" and not wifi_connected:
                    wifi_connected = True
                    wifi_name = iface_name
                elif kind == "Ethernet" and not ethernet_connected:
                    ethernet_connected = True
                    ethernet_name = iface_name

        if shutil.which("ufw"):
            firewall_name = "UFW Firewall"
            ufw_out = _run_quick_cmd(["ufw", "status"]).lower()
            if "status: active" in ufw_out:
                firewall_active = True
                firewall_status = "On"
                firewall_detail = "UFW Firewall active"
            elif "status: inactive" in ufw_out:
                firewall_active = False
                firewall_status = "Off"
                firewall_detail = "UFW Firewall inactive"

    # Determine primary active connection type & human-readable network name.
    primary_type = "Localhost"
    primary_name = "127.0.0.1 (Local)"
    if wifi_connected and wifi_name:
        primary_type = "Wi-Fi"
        primary_name = wifi_name
    elif ethernet_connected and ethernet_name:
        primary_type = "Ethernet"
        primary_name = ethernet_name
    else:
        for item in adapters:
            if item.get("status") == "connected":
                primary_type = str(item.get("kind") or "Network")
                primary_name = str(item.get("detail") or item.get("name") or primary_type)
                break

    hostname = "localhost"
    local_ip = "127.0.0.1"
    try:
        hostname = socket.gethostname() or "localhost"
        resolved = socket.gethostbyname(hostname)
        if resolved and not resolved.startswith("127."):
            local_ip = resolved
    except OSError:
        pass

    return {
        "connection_type": primary_type,
        "connection_name": primary_name,
        "wifi_connected": wifi_connected,
        "wifi_name": wifi_name,
        "wifi_band": wifi_band,
        "ethernet_connected": ethernet_connected,
        "ethernet_name": ethernet_name,
        "server_name": hostname,
        "local_ip": local_ip,
        "firewall_name": firewall_name,
        "firewall_active": firewall_active,
        "firewall_status": firewall_status,
        "firewall_detail": firewall_detail,
        "adapters": adapters,
    }


def detect_network_environment(server_endpoint: str | None = None, *, force_refresh: bool = False) -> dict[str, Any]:
    """Return cached network, server, and firewall details for display in the UI."""
    global _NET_ENV_CACHE
    now = time.monotonic()
    with _NET_ENV_CACHE_LOCK:
        if not force_refresh and _NET_ENV_CACHE is not None and (now - _NET_ENV_CACHE[0]) < _NET_ENV_TTL_SEC:
            snapshot = dict(_NET_ENV_CACHE[1])
        else:
            snapshot = _detect_network_environment_uncached()
            _NET_ENV_CACHE = (now, dict(snapshot))

    snapshot["server_endpoint"] = server_endpoint or "127.0.0.1:8005"
    return snapshot
