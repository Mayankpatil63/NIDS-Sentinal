"""Lightweight remote sensor forwarder sending packet events to a central NIDS-Sentinel server."""

from __future__ import annotations

import argparse
import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any

from backend.capture.flow_extractor import PacketEvent
from backend.capture.simulator import TrafficSimulator
from backend.capture.sniffer import LiveSniffer


def serialize_event(event: PacketEvent) -> dict[str, Any]:
    """Convert a PacketEvent into a JSON-serializable ingest payload dictionary."""
    return {
        "timestamp": float(event.timestamp),
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "src_port": int(event.src_port),
        "dst_port": int(event.dst_port),
        "protocol": event.protocol,
        "service": event.service,
        "flags": event.flags,
        "length": int(event.length),
        "payload_hints": dict(event.payload_hints),
    }


def forward_events(
    server_url: str,
    sensor_id: str,
    events: list[PacketEvent],
    token: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """POST a batch of PacketEvents to the centralized /api/ingest/events endpoint."""
    endpoint = f"{server_url.rstrip('/')}/api/ingest/events"
    payload = json.dumps(
        {
            "sensor_id": sensor_id,
            "events": [serialize_event(ev) for ev in events[:500]],
        }
    ).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="NIDS-Sentinel remote sensor forwarder.")
    parser.add_argument("--server", required=True, help="Central NIDS API URL (e.g. https://nids.example.com)")
    parser.add_argument("--sensor-id", default=socket.gethostname(), help="Unique sensor identifier")
    parser.add_argument("--token", default=None, help="Admin Bearer token for /api/ingest/events")
    parser.add_argument("--interface", default=None, help="Optional NIC interface name")
    parser.add_argument("--interval", type=float, default=1.0, help="Flush interval in seconds")
    parser.add_argument("--batch-size", type=int, default=200, help="Max events per batch (1-500)")
    parser.add_argument("--test-burst", default=None, help="Send one simulated burst (e.g. port_scan) and exit")
    args = parser.parse_args()

    if args.test_burst:
        sim = TrafficSimulator(scenario=args.test_burst)
        burst = sim.generate_burst(scenario=args.test_burst)
        result = forward_events(args.server, args.sensor_id, burst, token=args.token)
        print(json.dumps(result, indent=2))
        return 0

    sniffer = LiveSniffer()
    started, reason = sniffer.start(interface=args.interface)
    if not started:
        print(f"[sensor_agent] Failed to start capture: {reason}")
        return 1

    print(f"[sensor_agent] Capturing on {args.interface or 'default'} as '{args.sensor_id}' -> {args.server}")
    try:
        while True:
            time.sleep(max(0.2, args.interval))
            batch = sniffer.drain_events(limit=min(500, max(1, args.batch_size)))
            if batch:
                try:
                    res = forward_events(args.server, args.sensor_id, batch, token=args.token)
                    print(f"[sensor_agent] forwarded={res.get('events_processed')} alerts={res.get('alerts_generated')}")
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    print(f"[sensor_agent] Forward error: {exc}")
    except KeyboardInterrupt:
        return 0
    finally:
        sniffer.stop()


if __name__ == "__main__":
    raise SystemExit(main())
