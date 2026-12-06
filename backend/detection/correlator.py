"""Alert correlation combining stateful rules and ML/DL ensemble scores."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from backend.capture.flow_extractor import PacketEvent
from backend.detection.ml_engine import MLEngine
from backend.detection.rules import RuleHit, StatefulRuleEngine


class AlertCorrelator:
    """Fuses rule hits and ML scores into deduplicated unified SOC alerts."""

    def __init__(
        self,
        rule_engine: StatefulRuleEngine | None = None,
        ml_engine: MLEngine | None = None,
        cooldown_seconds: float = 2.5,
    ) -> None:
        self.rule_engine = rule_engine or StatefulRuleEngine()
        self.ml_engine = ml_engine or MLEngine()
        self.cooldown_seconds = cooldown_seconds
        self._dedup_cache: dict[tuple[str, str, str | None], float] = {}

    def _is_duplicate(
        self,
        src_ip: str,
        attack_family: str,
        rule_triggered: str | None,
        timestamp: float,
    ) -> bool:
        key = (src_ip, attack_family, rule_triggered)
        last_ts = self._dedup_cache.get(key)
        if last_ts is not None and (timestamp - last_ts) < self.cooldown_seconds:
            return True
        self._dedup_cache[key] = timestamp

        if len(self._dedup_cache) > 2048:
            cutoff = timestamp - (self.cooldown_seconds * 4.0)
            stale = [k for k, ts in self._dedup_cache.items() if ts < cutoff]
            for k in stale:
                del self._dedup_cache[k]
        return False

    @staticmethod
    def _ml_severity(attack_family: str, ml_scores: dict[str, Any]) -> str:
        conf = float(ml_scores["ml_confidence"])
        bin_prob = float(ml_scores["binary_attack_prob"])
        anom = float(ml_scores["anomaly_score"])
        peak = max(conf, bin_prob)

        if attack_family in ("DoS", "U2R") and peak >= 0.90:
            return "CRITICAL"
        if attack_family in ("DoS", "U2R", "R2L") or peak >= 0.80:
            return "HIGH"
        if attack_family == "Probe" or anom >= 0.65:
            return "MEDIUM"
        return "LOW"

    def _build_alert(
        self,
        event: PacketEvent,
        flow_features: dict[str, Any],
        rule_hit: RuleHit | None,
        ml_scores: dict[str, Any],
        source_mode: str,
    ) -> dict[str, Any] | None:
        if rule_hit is None and not ml_scores.get("is_attack", False):
            return None

        if rule_hit is not None:
            rule_triggered: str | None = rule_hit.rule_triggered
            severity = rule_hit.severity
            attack_family = rule_hit.attack_family
            summary = rule_hit.summary
        else:
            rule_triggered = None
            pred = str(ml_scores["ml_prediction"])
            attack_family = pred if pred != "Normal" else "Anomaly"
            severity = self._ml_severity(attack_family, ml_scores)
            summary = (
                f"ML ensemble flagged {attack_family} activity from {event.src_ip} -> "
                f"{event.dst_ip}:{event.dst_port} ({flow_features.get('service', 'other')}, "
                f"RF={ml_scores['ml_confidence']:.0%}, CNN={ml_scores['cnn_confidence']:.0%})"
            )

        if self._is_duplicate(event.src_ip, attack_family, rule_triggered, event.timestamp):
            return None

        iso_ts = datetime.fromtimestamp(event.timestamp, tz=timezone.utc).isoformat()
        return {
            "id": str(uuid.uuid4()),
            "timestamp": iso_ts,
            "src_ip": event.src_ip,
            "dst_ip": event.dst_ip,
            "src_port": int(event.src_port),
            "dst_port": int(event.dst_port),
            "protocol": event.protocol.upper(),
            "service": str(flow_features.get("service", event.service)),
            "severity": severity,
            "attack_family": attack_family,
            "rule_triggered": rule_triggered,
            "ml_prediction": str(ml_scores["ml_prediction"]),
            "ml_confidence": float(ml_scores["ml_confidence"]),
            "anomaly_score": float(ml_scores["anomaly_score"]),
            "cnn_confidence": float(ml_scores["cnn_confidence"]),
            "source_mode": source_mode,
            "summary": summary,
            "flow_features": dict(flow_features),
        }

    def correlate(
        self,
        event: PacketEvent,
        flow_features: dict[str, Any],
        source_mode: str = "simulator",
    ) -> dict[str, Any] | None:
        """Evaluate a single packet+flow pair and return an alert dict or None."""
        rule_hit = self.rule_engine.evaluate(event)
        ml_scores = self.ml_engine.score_flow(flow_features)
        return self._build_alert(event, flow_features, rule_hit, ml_scores, source_mode)

    def correlate_batch(
        self,
        items: list[tuple[PacketEvent, dict[str, Any]]],
        source_mode: str = "simulator",
    ) -> list[dict[str, Any]]:
        """Evaluate a batch of (PacketEvent, flow_features) pairs efficiently."""
        if not items:
            return []

        rule_hits = [self.rule_engine.evaluate(event) for event, _ in items]
        ml_scores_list = self.ml_engine.score_batch([features for _, features in items])

        alerts: list[dict[str, Any]] = []
        for (event, features), rule_hit, ml_scores in zip(items, rule_hits, ml_scores_list):
            alert = self._build_alert(event, features, rule_hit, ml_scores, source_mode)
            if alert is not None:
                alerts.append(alert)
        return alerts
