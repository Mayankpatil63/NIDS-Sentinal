"""NSL-KDD compatible feature schema, synthetic data generator, and sklearn preprocessor."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import urllib.request

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

from backend.ml.schema import (
    ALL_FEATURES,
    CATEGORICAL_FEATURES,
    DATA_DIR,
    FLAG_VALUES,
    MULTICLASS_LABELS,
    NUMERIC_FEATURES,
    PROTOCOL_VALUES,
    SERVICE_VALUES,
    default_flow_features,
)
from backend.api.validation import validate_dataset_path

NSL_KDD_TRAIN_URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt"
NSL_KDD_TEST_URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt"

NSL_KDD_RAW_COLUMNS: list[str] = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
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
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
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
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
    "attack_type",
    "difficulty",
]

NSL_KDD_ATTACK_FAMILY_MAP: dict[str, str] = {
    "normal": "Normal",
    # DoS
    "back": "DoS",
    "land": "DoS",
    "neptune": "DoS",
    "pod": "DoS",
    "smurf": "DoS",
    "teardrop": "DoS",
    "apache2": "DoS",
    "udpstorm": "DoS",
    "processtable": "DoS",
    "mailbomb": "DoS",
    "dos": "DoS",
    # Probe
    "ipsweep": "Probe",
    "nmap": "Probe",
    "portsweep": "Probe",
    "satan": "Probe",
    "mscan": "Probe",
    "saint": "Probe",
    "probe": "Probe",
    # R2L
    "ftp_write": "R2L",
    "guess_passwd": "R2L",
    "imap": "R2L",
    "multihop": "R2L",
    "phf": "R2L",
    "spy": "R2L",
    "warezclient": "R2L",
    "warezmaster": "R2L",
    "sendmail": "R2L",
    "named": "R2L",
    "snmpgetattack": "R2L",
    "snmpguess": "R2L",
    "xlock": "R2L",
    "xsnoop": "R2L",
    "worm": "R2L",
    "httptunnel": "R2L",
    "r2l": "R2L",
    # U2R
    "buffer_overflow": "U2R",
    "loadmodule": "U2R",
    "perl": "U2R",
    "rootkit": "U2R",
    "ps": "U2R",
    "sqlattack": "U2R",
    "xterm": "U2R",
    "u2r": "U2R",
    # Modern flow dataset labels (CIC-IDS2017 / UNSW-NB15 / Zeek)
    "benign": "Normal",
    "ddos": "DoS",
    "dos hulk": "DoS",
    "dos goldeneye": "DoS",
    "dos slowloris": "DoS",
    "dos slowhttptest": "DoS",
    "heartbleed": "DoS",
    "portscan": "Probe",
    "reconnaissance": "Probe",
    "analysis": "Probe",
    "fuzzers": "Probe",
    "ftp-patator": "R2L",
    "ssh-patator": "R2L",
    "brute force": "R2L",
    "web attack": "R2L",
    "sql injection": "R2L",
    "exploits": "R2L",
    "backdoors": "U2R",
    "bot": "R2L",
    "infiltration": "U2R",
}


def features_to_dataframe(flow_features: dict[str, Any] | list[dict[str, Any]]) -> pd.DataFrame:
    """Convert one or more flow feature dictionaries into a schema-aligned DataFrame."""
    rows = [flow_features] if isinstance(flow_features, dict) else list(flow_features)
    normalized: list[dict[str, Any]] = []
    for row in rows:
        item = default_flow_features()
        for key in NUMERIC_FEATURES:
            if key in row and row[key] is not None:
                item[key] = float(row[key])
        for key in CATEGORICAL_FEATURES:
            if key in row and row[key] is not None:
                item[key] = str(row[key])
        normalized.append(item)
    return pd.DataFrame(normalized, columns=ALL_FEATURES)


def map_attack_family(raw_label: Any) -> str:
    """Map a raw NSL-KDD attack label or family name to one of the 5 canonical families."""
    text = str(raw_label).strip().rstrip(".")
    lower = text.lower()
    if lower in NSL_KDD_ATTACK_FAMILY_MAP:
        return NSL_KDD_ATTACK_FAMILY_MAP[lower]
    for family in MULTICLASS_LABELS:
        if lower == family.lower():
            return family
    return "DoS" if "flood" in lower else "Probe"


def normalize_service(raw_service: Any) -> str:
    """Normalize raw NSL-KDD service names to the live flow extractor vocabulary."""
    svc = str(raw_service).strip().lower()
    if svc in SERVICE_VALUES:
        return svc
    if svc in ("ftp_data", "ftp-data"):
        return "ftp"
    if svc in ("domain", "domain_u"):
        return "dns"
    if svc in ("http_443", "http_8001", "http_2784"):
        return "http"
    if svc in ("ecr_i", "eco_i", "tim_i", "urp_i"):
        return "eco_i"
    return "other"


def normalize_flag(raw_flag: Any) -> str:
    """Normalize raw NSL-KDD TCP flags to the live flow extractor vocabulary."""
    flg = str(raw_flag).strip().upper()
    if flg in FLAG_VALUES:
        return flg
    if flg in ("S1", "S2", "S3"):
        return "SF"
    if flg in ("RSTOS0", "RSTR"):
        return "RSTO"
    return "OTH"


def download_nsl_kdd(data_dir: Path | None = None, timeout: int = 30) -> tuple[Path | None, Path | None]:
    """Download and cache real NSL-KDD KDDTrain+.txt and KDDTest+.txt if reachable."""
    target_dir = Path(data_dir or DATA_DIR)
    target_dir.mkdir(parents=True, exist_ok=True)
    train_path = target_dir / "KDDTrain+.txt"
    test_path = target_dir / "KDDTest+.txt"

    for url, dest in ((NSL_KDD_TRAIN_URL, train_path), (NSL_KDD_TEST_URL, test_path)):
        if dest.is_file() and dest.stat().st_size > 100_000:
            continue
        try:
            tmp_dest = dest.with_suffix(".tmp")
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                data = resp.read()
            if len(data) > 100_000:
                tmp_dest.write_bytes(data)
                tmp_dest.replace(dest)
        except Exception:
            if dest.with_suffix(".tmp").exists():
                dest.with_suffix(".tmp").unlink(missing_ok=True)

    return (
        train_path if train_path.is_file() else None,
        test_path if test_path.is_file() else None,
    )


def load_nsl_kdd_txt(txt_path: Path) -> pd.DataFrame:
    """Parse a raw headerless 43-column NSL-KDD .txt file into canonical features + labels."""
    df = pd.read_csv(txt_path, names=NSL_KDD_RAW_COLUMNS, header=None)
    if "difficulty" in df.columns:
        df = df.drop(columns=["difficulty"])

    df["attack_family"] = df["attack_type"].apply(map_attack_family)
    df["binary_label"] = (df["attack_family"] != "Normal").astype(int)
    df["service"] = df["service"].apply(normalize_service)
    df["flag"] = df["flag"].apply(normalize_flag)
    df["protocol_type"] = df["protocol_type"].astype(str).str.strip().str.lower()

    for col in NUMERIC_FEATURES:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0).astype(float)

    return df[ALL_FEATURES + ["binary_label", "attack_family"]].reset_index(drop=True)


UNSW_ATTACK_FAMILY_MAP: dict[str, str] = {
    "normal": "Normal",
    "dos": "DoS",
    "generic": "DoS",
    "fuzzers": "DoS",
    "reconnaissance": "Probe",
    "analysis": "Probe",
    "exploits": "R2L",
    "backdoor": "R2L",
    "backdoors": "R2L",
    "worms": "R2L",
    "shellcode": "U2R",
}


def load_unsw_nb15_csv(csv_path: Path) -> pd.DataFrame:
    """Parse a UNSW-NB15 CSV split and align it to the canonical 30-feature NSL-KDD schema."""
    raw = pd.read_csv(csv_path)
    out = pd.DataFrame(index=raw.index)
    for col in NUMERIC_FEATURES:
        out[col] = 0.0

    out["duration"] = pd.to_numeric(raw.get("dur", 0.0), errors="coerce").fillna(0.0).clip(lower=0.0)
    out["src_bytes"] = pd.to_numeric(raw.get("sbytes", 0.0), errors="coerce").fillna(0.0).clip(lower=0.0)
    out["dst_bytes"] = pd.to_numeric(raw.get("dbytes", 0.0), errors="coerce").fillna(0.0).clip(lower=0.0)

    is_ftp = pd.to_numeric(raw.get("is_ftp_login", 0), errors="coerce").fillna(0) > 0
    dpkts = pd.to_numeric(raw.get("dpkts", 0), errors="coerce").fillna(0)
    state_up = raw.get("state", "INT").astype(str).str.strip().str.upper()
    svc_low = raw.get("service", "-").astype(str).str.strip().str.lower()
    out["logged_in"] = (
        is_ftp
        | (state_up.isin(["FIN", "CON"]) & (dpkts > 0) & svc_low.isin(["http", "ftp", "ssh", "smtp", "pop3"]))
    ).astype(float)

    ct_src_ltm = pd.to_numeric(raw.get("ct_src_ltm", 1.0), errors="coerce").fillna(1.0).clip(lower=0.0)
    ct_srv_src = pd.to_numeric(raw.get("ct_srv_src", 1.0), errors="coerce").fillna(1.0).clip(lower=0.0)
    ct_dst_ltm = pd.to_numeric(raw.get("ct_dst_ltm", 1.0), errors="coerce").fillna(1.0).clip(lower=0.0)
    ct_srv_dst = pd.to_numeric(raw.get("ct_srv_dst", 1.0), errors="coerce").fillna(1.0).clip(lower=0.0)

    out["count"] = ct_src_ltm
    out["srv_count"] = ct_srv_src
    out["dst_host_count"] = ct_dst_ltm
    out["dst_host_srv_count"] = ct_srv_dst

    proto_low = raw.get("proto", "tcp").astype(str).str.strip().str.lower()
    is_tcp = proto_low == "tcp"
    is_serr = (is_tcp & (state_up == "REQ") & (ct_src_ltm >= 10)).astype(float)
    is_rerr = (is_tcp & (state_up == "RST")).astype(float)
    out["serror_rate"] = is_serr
    out["srv_serror_rate"] = is_serr
    out["dst_host_serror_rate"] = is_serr
    out["rerror_rate"] = is_rerr
    out["srv_rerror_rate"] = is_rerr

    same_rate = (ct_srv_dst / ct_dst_ltm.clip(lower=1.0)).clip(0.0, 1.0)
    out["same_srv_rate"] = same_rate
    out["diff_srv_rate"] = (1.0 - same_rate).clip(0.0, 1.0)
    out["dst_host_same_srv_rate"] = same_rate
    out["dst_host_diff_srv_rate"] = (1.0 - same_rate).clip(0.0, 1.0)

    out["protocol_type"] = np.where(
        proto_low.isin(["icmp", "igmp"]),
        "icmp",
        np.where(proto_low == "udp", "udp", "tcp"),
    )
    out["service"] = svc_low.apply(normalize_service)
    mapped_flag = state_up.map({"FIN": "SF", "CON": "SF", "RST": "REJ"}).fillna("OTH")
    out["flag"] = np.where(is_serr > 0, "S0", mapped_flag)

    labels = pd.to_numeric(raw.get("label", 0), errors="coerce").fillna(0).astype(int)
    cats = raw.get("attack_cat", "Normal").astype(str).str.strip().str.lower()
    mapped_cats = cats.map(UNSW_ATTACK_FAMILY_MAP).fillna("DoS")
    out["binary_label"] = (labels != 0).astype(int)
    out["attack_family"] = np.where(out["binary_label"] == 0, "Normal", mapped_cats)
    return out[ALL_FEATURES + ["binary_label", "attack_family"]].reset_index(drop=True)


def load_training_splits(
    csv_path: str | Path | None = None,
    n_synthetic: int = 6000,
    seed: int = 42,
    use_real_nsl_kdd: bool = True,
) -> tuple[pd.DataFrame, pd.DataFrame | None, str]:
    """Load real NSL-KDD + UNSW-NB15 train/test splits when present, or synthetic fallback."""
    if csv_path is not None and Path(csv_path).is_file():
        df = load_or_generate_dataset(csv_path=csv_path, n_samples=n_synthetic, seed=seed)
        return df, None, f"csv:{Path(csv_path).name}"

    if use_real_nsl_kdd:
        train_path, test_path = download_nsl_kdd()
        unsw_train = DATA_DIR / "unsw_nb15" / "UNSW_NB15_training-set.csv"
        unsw_test = DATA_DIR / "unsw_nb15" / "UNSW_NB15_testing-set.csv"

        train_parts: list[pd.DataFrame] = []
        test_parts: list[pd.DataFrame] = []
        source_names: list[str] = []

        if train_path is not None:
            train_parts.append(load_nsl_kdd_txt(train_path))
            source_names.append("NSL-KDD")
            if test_path is not None:
                test_parts.append(load_nsl_kdd_txt(test_path))

        if unsw_train.is_file():
            train_parts.append(load_unsw_nb15_csv(unsw_train))
            source_names.append("UNSW-NB15")
            if unsw_test.is_file():
                test_parts.append(load_unsw_nb15_csv(unsw_test))

        if train_parts:
            combined_train = (
                pd.concat(train_parts, ignore_index=True)
                .sample(frac=1.0, random_state=seed)
                .reset_index(drop=True)
            )
            combined_test = (
                pd.concat(test_parts, ignore_index=True) if test_parts else None
            )
            return combined_train, combined_test, " + ".join(source_names)

    df = generate_synthetic_nsl_kdd(n_samples=n_synthetic, seed=seed).drop(
        columns=["difficulty"], errors="ignore"
    )
    return df, None, "synthetic-nsl-kdd"


def _base_records(n: int, rng: np.random.Generator) -> dict[str, np.ndarray]:
    """Allocate default zeroed/categorical arrays for synthetic NSL-KDD generation."""
    data: dict[str, np.ndarray] = {
        name: np.zeros(n, dtype=float) for name in NUMERIC_FEATURES
    }
    data["protocol_type"] = np.full(n, "tcp", dtype=object)
    data["service"] = np.full(n, "http", dtype=object)
    data["flag"] = np.full(n, "SF", dtype=object)
    data["difficulty"] = rng.integers(10, 22, size=n)
    return data


def _generate_normal(n: int, rng: np.random.Generator) -> pd.DataFrame:
    data = _base_records(n, rng)
    protocols = rng.choice(["tcp", "udp", "icmp"], size=n, p=[0.78, 0.19, 0.03])
    data["protocol_type"] = protocols

    services = np.empty(n, dtype=object)
    tcp_mask = protocols == "tcp"
    udp_mask = protocols == "udp"
    icmp_mask = protocols == "icmp"
    services[tcp_mask] = rng.choice(
        ["http", "ssh", "smtp", "ftp", "other"],
        size=int(tcp_mask.sum()),
        p=[0.55, 0.18, 0.12, 0.08, 0.07],
    )
    services[udp_mask] = rng.choice(
        ["dns", "other"], size=int(udp_mask.sum()), p=[0.85, 0.15]
    )
    services[icmp_mask] = "eco_i"
    data["service"] = services

    flags = rng.choice(["SF", "RSTO", "OTH"], size=n, p=[0.94, 0.04, 0.02])
    flags[~tcp_mask] = "SF"
    data["flag"] = flags

    data["duration"] = rng.exponential(scale=3.5, size=n).round(2)
    data["src_bytes"] = rng.integers(120, 4800, size=n).astype(float)
    data["dst_bytes"] = rng.integers(180, 18000, size=n).astype(float)
    data["logged_in"] = np.where(tcp_mask, rng.choice([0, 1], size=n, p=[0.15, 0.85]), 0).astype(float)
    data["count"] = rng.integers(1, 22, size=n).astype(float)
    data["srv_count"] = np.clip(data["count"] + rng.integers(-2, 6, size=n), 1, 30)
    data["serror_rate"] = rng.uniform(0.0, 0.04, size=n).round(3)
    data["srv_serror_rate"] = rng.uniform(0.0, 0.04, size=n).round(3)
    data["rerror_rate"] = rng.uniform(0.0, 0.05, size=n).round(3)
    data["srv_rerror_rate"] = rng.uniform(0.0, 0.05, size=n).round(3)
    data["same_srv_rate"] = rng.uniform(0.85, 1.0, size=n).round(3)
    data["diff_srv_rate"] = (1.0 - data["same_srv_rate"]).round(3)
    data["srv_diff_host_rate"] = rng.uniform(0.0, 0.18, size=n).round(3)
    data["dst_host_count"] = rng.integers(4, 90, size=n).astype(float)
    data["dst_host_srv_count"] = np.clip(
        data["dst_host_count"] * rng.uniform(0.6, 1.0, size=n), 1, 90
    ).round(0)
    data["dst_host_same_srv_rate"] = rng.uniform(0.8, 1.0, size=n).round(3)
    data["dst_host_diff_srv_rate"] = (1.0 - data["dst_host_same_srv_rate"]).round(3)
    data["dst_host_serror_rate"] = rng.uniform(0.0, 0.05, size=n).round(3)
    data["binary_label"] = np.zeros(n, dtype=int)
    data["attack_family"] = np.full(n, "Normal", dtype=object)
    return pd.DataFrame(data)


def _generate_dos(n: int, rng: np.random.Generator) -> pd.DataFrame:
    data = _base_records(n, rng)
    syn_mask = rng.random(n) < 0.78
    protocols = np.where(syn_mask, "tcp", rng.choice(["icmp", "udp"], size=n, p=[0.6, 0.4]))
    data["protocol_type"] = protocols

    services = np.empty(n, dtype=object)
    services[syn_mask] = rng.choice(["http", "private", "other"], size=int(syn_mask.sum()), p=[0.45, 0.45, 0.10])
    icmp_mask = protocols == "icmp"
    udp_mask = protocols == "udp"
    services[icmp_mask] = "eco_i"
    services[udp_mask] = rng.choice(["private", "dns", "other"], size=int(udp_mask.sum()), p=[0.6, 0.25, 0.15])
    data["service"] = services

    flags = np.where(syn_mask, rng.choice(["S0", "SH"], size=n, p=[0.92, 0.08]), "SF")
    data["flag"] = flags

    data["duration"] = rng.uniform(0.0, 1.2, size=n).round(2)
    syn_bytes = np.where(rng.random(n) < 0.35, 0, rng.integers(40, 96, size=n))
    data["src_bytes"] = np.where(syn_mask, syn_bytes, rng.integers(512, 4096, size=n)).astype(float)
    data["dst_bytes"] = np.zeros(n, dtype=float)
    data["wrong_fragment"] = np.where(udp_mask, rng.choice([0, 1, 3], size=n, p=[0.5, 0.3, 0.2]), 0).astype(float)
    data["count"] = rng.integers(60, 511, size=n).astype(float)
    data["srv_count"] = np.where(syn_mask, rng.integers(45, 450, size=n), rng.integers(80, 511, size=n)).astype(float)
    data["serror_rate"] = np.where(syn_mask, rng.uniform(0.82, 1.0, size=n), rng.uniform(0.0, 0.15, size=n)).round(3)
    data["srv_serror_rate"] = np.where(syn_mask, rng.uniform(0.82, 1.0, size=n), rng.uniform(0.0, 0.15, size=n)).round(3)
    data["rerror_rate"] = rng.uniform(0.0, 0.08, size=n).round(3)
    data["srv_rerror_rate"] = rng.uniform(0.0, 0.08, size=n).round(3)
    data["same_srv_rate"] = rng.uniform(0.7, 1.0, size=n).round(3)
    data["diff_srv_rate"] = (1.0 - data["same_srv_rate"]).round(3)
    data["srv_diff_host_rate"] = rng.uniform(0.0, 0.08, size=n).round(3)
    data["dst_host_count"] = rng.integers(150, 256, size=n).astype(float)
    data["dst_host_srv_count"] = rng.integers(120, 256, size=n).astype(float)
    data["dst_host_same_srv_rate"] = rng.uniform(0.7, 1.0, size=n).round(3)
    data["dst_host_diff_srv_rate"] = (1.0 - data["dst_host_same_srv_rate"]).round(3)
    data["dst_host_serror_rate"] = np.where(syn_mask, rng.uniform(0.8, 1.0, size=n), rng.uniform(0.0, 0.15, size=n)).round(3)
    data["binary_label"] = np.ones(n, dtype=int)
    data["attack_family"] = np.full(n, "DoS", dtype=object)
    return pd.DataFrame(data)


def _generate_probe(n: int, rng: np.random.Generator) -> pd.DataFrame:
    data = _base_records(n, rng)
    sweep_mask = rng.random(n) < 0.35
    protocols = np.where(sweep_mask, "icmp", rng.choice(["tcp", "udp"], size=n, p=[0.85, 0.15]))
    data["protocol_type"] = protocols

    services = np.where(
        sweep_mask,
        "eco_i",
        rng.choice(["private", "other", "http", "ssh", "ftp", "telnet"], size=n, p=[0.4, 0.25, 0.1, 0.1, 0.08, 0.07]),
    )
    data["service"] = services

    flags = np.where(
        sweep_mask,
        "SF",
        rng.choice(["REJ", "S0", "SH", "RSTO"], size=n, p=[0.5, 0.25, 0.15, 0.1]),
    )
    data["flag"] = flags

    data["duration"] = rng.uniform(0.0, 2.5, size=n).round(2)
    data["src_bytes"] = rng.integers(0, 120, size=n).astype(float)
    data["dst_bytes"] = np.zeros(n, dtype=float)
    data["count"] = np.where(sweep_mask, rng.integers(12, 60, size=n), rng.integers(20, 160, size=n)).astype(float)
    data["srv_count"] = np.where(sweep_mask, rng.integers(14, 90, size=n), rng.integers(1, 8, size=n)).astype(float)
    data["serror_rate"] = np.where(flags == "S0", rng.uniform(0.4, 0.9, size=n), rng.uniform(0.0, 0.25, size=n)).round(3)
    data["srv_serror_rate"] = data["serror_rate"]
    data["rerror_rate"] = np.where(flags == "REJ", rng.uniform(0.55, 1.0, size=n), rng.uniform(0.05, 0.4, size=n)).round(3)
    data["srv_rerror_rate"] = data["rerror_rate"]
    data["same_srv_rate"] = np.where(sweep_mask, rng.uniform(0.75, 1.0, size=n), rng.uniform(0.02, 0.25, size=n)).round(3)
    data["diff_srv_rate"] = np.where(sweep_mask, rng.uniform(0.0, 0.25, size=n), rng.uniform(0.65, 1.0, size=n)).round(3)
    data["srv_diff_host_rate"] = np.where(sweep_mask, rng.uniform(0.75, 1.0, size=n), rng.uniform(0.1, 0.65, size=n)).round(3)
    data["dst_host_count"] = rng.integers(120, 256, size=n).astype(float)
    data["dst_host_srv_count"] = np.where(sweep_mask, rng.integers(10, 60, size=n), rng.integers(1, 15, size=n)).astype(float)
    data["dst_host_same_srv_rate"] = np.where(sweep_mask, rng.uniform(0.4, 0.95, size=n), rng.uniform(0.01, 0.22, size=n)).round(3)
    data["dst_host_diff_srv_rate"] = np.where(sweep_mask, rng.uniform(0.05, 0.4, size=n), rng.uniform(0.55, 1.0, size=n)).round(3)
    data["dst_host_serror_rate"] = data["serror_rate"]
    data["binary_label"] = np.ones(n, dtype=int)
    data["attack_family"] = np.full(n, "Probe", dtype=object)
    return pd.DataFrame(data)


def _generate_r2l(n: int, rng: np.random.Generator) -> pd.DataFrame:
    data = _base_records(n, rng)
    data["protocol_type"] = np.full(n, "tcp", dtype=object)
    data["service"] = rng.choice(["ftp", "ssh", "telnet", "smtp", "http"], size=n, p=[0.32, 0.28, 0.18, 0.12, 0.10])
    data["flag"] = rng.choice(["SF", "RSTO", "REJ"], size=n, p=[0.65, 0.2, 0.15])
    data["duration"] = rng.uniform(1.5, 140.0, size=n).round(2)
    data["src_bytes"] = rng.integers(180, 3200, size=n).astype(float)
    data["dst_bytes"] = rng.integers(90, 6500, size=n).astype(float)
    data["hot"] = rng.integers(1, 8, size=n).astype(float)
    data["num_failed_logins"] = rng.integers(1, 6, size=n).astype(float)
    data["logged_in"] = rng.choice([0, 1], size=n, p=[0.6, 0.4]).astype(float)
    data["num_compromised"] = rng.choice([0, 1, 2], size=n, p=[0.65, 0.25, 0.1]).astype(float)
    data["count"] = rng.integers(1, 14, size=n).astype(float)
    data["srv_count"] = rng.integers(1, 12, size=n).astype(float)
    data["serror_rate"] = rng.uniform(0.0, 0.1, size=n).round(3)
    data["srv_serror_rate"] = data["serror_rate"]
    data["rerror_rate"] = np.where(data["flag"] == "SF", rng.uniform(0.0, 0.1, size=n), rng.uniform(0.25, 0.7, size=n)).round(3)
    data["srv_rerror_rate"] = data["rerror_rate"]
    data["same_srv_rate"] = rng.uniform(0.75, 1.0, size=n).round(3)
    data["diff_srv_rate"] = (1.0 - data["same_srv_rate"]).round(3)
    data["srv_diff_host_rate"] = rng.uniform(0.0, 0.15, size=n).round(3)
    data["dst_host_count"] = rng.integers(5, 80, size=n).astype(float)
    data["dst_host_srv_count"] = rng.integers(3, 60, size=n).astype(float)
    data["dst_host_same_srv_rate"] = rng.uniform(0.6, 1.0, size=n).round(3)
    data["dst_host_diff_srv_rate"] = (1.0 - data["dst_host_same_srv_rate"]).round(3)
    data["dst_host_serror_rate"] = data["serror_rate"]
    data["binary_label"] = np.ones(n, dtype=int)
    data["attack_family"] = np.full(n, "R2L", dtype=object)
    return pd.DataFrame(data)


def _generate_u2r(n: int, rng: np.random.Generator) -> pd.DataFrame:
    data = _base_records(n, rng)
    data["protocol_type"] = np.full(n, "tcp", dtype=object)
    data["service"] = rng.choice(["telnet", "ssh", "ftp", "http"], size=n, p=[0.4, 0.3, 0.2, 0.1])
    data["flag"] = np.full(n, "SF", dtype=object)
    data["duration"] = rng.uniform(2.0, 180.0, size=n).round(2)
    data["src_bytes"] = rng.integers(350, 5500, size=n).astype(float)
    data["dst_bytes"] = rng.integers(400, 9000, size=n).astype(float)
    data["hot"] = rng.integers(1, 7, size=n).astype(float)
    data["logged_in"] = np.ones(n, dtype=float)
    data["num_compromised"] = rng.integers(1, 9, size=n).astype(float)
    data["root_shell"] = rng.choice([1, 0], size=n, p=[0.9, 0.1]).astype(float)
    data["su_attempted"] = rng.choice([0, 1, 2], size=n, p=[0.35, 0.5, 0.15]).astype(float)
    data["num_root"] = rng.integers(1, 14, size=n).astype(float)
    data["num_file_creations"] = rng.integers(1, 10, size=n).astype(float)
    data["urgent"] = rng.choice([0, 1], size=n, p=[0.8, 0.2]).astype(float)
    data["count"] = rng.integers(1, 6, size=n).astype(float)
    data["srv_count"] = rng.integers(1, 6, size=n).astype(float)
    data["serror_rate"] = rng.uniform(0.0, 0.05, size=n).round(3)
    data["srv_serror_rate"] = data["serror_rate"]
    data["rerror_rate"] = rng.uniform(0.0, 0.05, size=n).round(3)
    data["srv_rerror_rate"] = data["rerror_rate"]
    data["same_srv_rate"] = rng.uniform(0.85, 1.0, size=n).round(3)
    data["diff_srv_rate"] = (1.0 - data["same_srv_rate"]).round(3)
    data["srv_diff_host_rate"] = rng.uniform(0.0, 0.1, size=n).round(3)
    data["dst_host_count"] = rng.integers(1, 35, size=n).astype(float)
    data["dst_host_srv_count"] = rng.integers(1, 30, size=n).astype(float)
    data["dst_host_same_srv_rate"] = rng.uniform(0.7, 1.0, size=n).round(3)
    data["dst_host_diff_srv_rate"] = (1.0 - data["dst_host_same_srv_rate"]).round(3)
    data["dst_host_serror_rate"] = data["serror_rate"]
    data["binary_label"] = np.ones(n, dtype=int)
    data["attack_family"] = np.full(n, "U2R", dtype=object)
    return pd.DataFrame(data)


def generate_synthetic_nsl_kdd(n_samples: int = 6000, seed: int = 42) -> pd.DataFrame:
    """Generate a synthetic NSL-KDD-compatible dataset with realistic attack profiles."""
    rng = np.random.default_rng(seed)
    n_normal = int(round(n_samples * 0.45))
    n_dos = int(round(n_samples * 0.25))
    n_probe = int(round(n_samples * 0.15))
    n_r2l = int(round(n_samples * 0.10))
    n_u2r = max(1, n_samples - (n_normal + n_dos + n_probe + n_r2l))

    frames = [
        _generate_normal(n_normal, rng),
        _generate_dos(n_dos, rng),
        _generate_probe(n_probe, rng),
        _generate_r2l(n_r2l, rng),
        _generate_u2r(n_u2r, rng),
    ]
    df = pd.concat(frames, ignore_index=True)
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df


def load_or_generate_dataset(
    csv_path: str | Path | None = None,
    n_samples: int = 6000,
    seed: int = 42,
) -> pd.DataFrame:
    """Load a validated NSL-KDD or modern flow CSV dataset, or generate fallback data."""
    if csv_path is not None:
        safe_path = validate_dataset_path(csv_path)
        df = pd.read_csv(safe_path, nrows=500_000)
        df.columns = [str(c).strip() for c in df.columns]
        lower_to_actual = {c.lower(): c for c in df.columns}

        alias_map: dict[str, tuple[str, ...]] = {
            "protocol_type": ("proto", "protocol"),
            "src_bytes": ("sbytes", "totlen_fwd_pkts", "total_length_of_fwd_packets", "orig_bytes"),
            "dst_bytes": ("dbytes", "totlen_bwd_pkts", "total_length_of_bwd_packets", "resp_bytes"),
            "duration": ("dur", "flow_duration"),
            "count": ("spkts", "tot_fwd_pkts", "ct_src_ltm"),
            "srv_count": ("dpkts", "tot_bwd_pkts", "ct_srv_src"),
            "flag": ("state", "tcp_flags"),
        }
        for canonical, aliases in alias_map.items():
            if canonical not in df.columns:
                for alias in aliases:
                    if alias in lower_to_actual:
                        df[canonical] = df[lower_to_actual[alias]]
                        break

        if "difficulty" in df.columns:
            df = df.drop(columns=["difficulty"])

        if "attack_family" not in df.columns:
            label_col = next(
                (
                    lower_to_actual[c]
                    for c in ("attack_family", "attack_cat", "label", "attack", "attack_type", "class", "category")
                    if c in lower_to_actual
                ),
                None,
            )
            if label_col is None:
                raise ValueError("CSV dataset must contain 'attack_family' or a label column.")
            df["attack_family"] = df[label_col].apply(map_attack_family)
        else:
            df["attack_family"] = df["attack_family"].apply(map_attack_family)

        if "binary_label" not in df.columns:
            df["binary_label"] = (df["attack_family"] != "Normal").astype(int)

        for col in NUMERIC_FEATURES:
            if col not in df.columns:
                df[col] = 0.0
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0).astype(float)

        for col in CATEGORICAL_FEATURES:
            if col not in df.columns:
                df[col] = "other"
            df[col] = df[col].astype(str).fillna("other")

        df["protocol_type"] = df["protocol_type"].astype(str).str.strip().str.lower().where(
            df["protocol_type"].astype(str).str.strip().str.lower().isin(PROTOCOL_VALUES),
            "tcp",
        )
        df["service"] = df["service"].apply(normalize_service)
        df["flag"] = df["flag"].apply(normalize_flag)

        return df[ALL_FEATURES + ["binary_label", "attack_family"]].reset_index(drop=True)

    df = generate_synthetic_nsl_kdd(n_samples=n_samples, seed=seed)
    if "difficulty" in df.columns:
        df = df.drop(columns=["difficulty"])
    return df


def log1p_clip(x: np.ndarray) -> np.ndarray:
    """Apply log1p after clipping negatives so heavy-tailed byte/count features scale cleanly."""
    return np.log1p(np.clip(np.asarray(x, dtype=np.float64), 0.0, None))


def build_preprocessor() -> ColumnTransformer:
    """Build the sklearn ColumnTransformer for NSL-KDD numeric + categorical features."""
    numeric_pipeline = Pipeline(
        steps=[
            (
                "log1p",
                FunctionTransformer(
                    log1p_clip,
                    validate=False,
                    feature_names_out="one-to-one",
                ),
            ),
            ("scaler", StandardScaler()),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("num", numeric_pipeline, NUMERIC_FEATURES),
            (
                "cat",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
                CATEGORICAL_FEATURES,
            ),
        ],
        remainder="drop",
    )
