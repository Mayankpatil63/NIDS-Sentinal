"""Lightweight pure-Python NSL-KDD feature schema and artifact path constants."""

from __future__ import annotations

from pathlib import Path
from typing import Any

ML_DIR: Path = Path(__file__).resolve().parent
DATA_DIR: Path = ML_DIR / "data"
ARTIFACTS_DIR: Path = ML_DIR / "artifacts"

ARTIFACT_FILENAMES: tuple[str, ...] = (
    "preprocessor.joblib",
    "rf_binary.joblib",
    "rf_multiclass.joblib",
    "isolation_forest.joblib",
    "cnn_1d.pt",
    "model_metrics.json",
)


def artifacts_exist(artifacts_dir: Path | None = None) -> bool:
    """Return True when every required model artifact exists on disk."""
    target_dir = Path(artifacts_dir or ARTIFACTS_DIR)
    return all((target_dir / name).is_file() for name in ARTIFACT_FILENAMES)

NUMERIC_FEATURES: list[str] = [
    "duration",
    "src_bytes",
    "dst_bytes",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_serror_rate",
]

CATEGORICAL_FEATURES: list[str] = [
    "protocol_type",
    "service",
    "flag",
]

ALL_FEATURES: list[str] = NUMERIC_FEATURES + CATEGORICAL_FEATURES

PROTOCOL_VALUES: tuple[str, ...] = ("tcp", "udp", "icmp")
SERVICE_VALUES: tuple[str, ...] = (
    "http",
    "ftp",
    "ssh",
    "dns",
    "smtp",
    "telnet",
    "private",
    "eco_i",
    "other",
)
FLAG_VALUES: tuple[str, ...] = ("SF", "S0", "REJ", "RSTO", "SH", "OTH")

MULTICLASS_LABELS: list[str] = ["Normal", "DoS", "Probe", "R2L", "U2R"]


def default_flow_features() -> dict[str, Any]:
    """Return a neutral NSL-KDD feature dictionary with all required keys."""
    features: dict[str, Any] = {name: 0.0 for name in NUMERIC_FEATURES}
    features["protocol_type"] = "tcp"
    features["service"] = "http"
    features["flag"] = "SF"
    return features
