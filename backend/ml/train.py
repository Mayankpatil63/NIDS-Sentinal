"""Model training pipeline for Random Forest, Isolation Forest, and 1D-CNN.

Supports both fast artifact bootstrapping (duration_minutes=0) and structured
time-budgeted training (e.g., --duration-minutes 60) over real NSL-KDD data
with minority-class oversampling, hyperparameter search, cosine-annealed 1D-CNN
schedules, atomic checkpointing, and live progress logging.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import joblib
import numpy as np
import torch
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from backend.ml.models import Nids1DCNN, NidsDeep1DCNN
from backend.ml.preprocess import (
    ALL_FEATURES,
    MULTICLASS_LABELS,
    build_preprocessor,
    load_training_splits,
)
from backend.ml.schema import ARTIFACT_FILENAMES, ARTIFACTS_DIR, artifacts_exist


def _atomic_joblib_dump(obj: Any, dest: Path) -> None:
    tmp = dest.with_name(f"{dest.name}.tmp")
    joblib.dump(obj, tmp)
    os.replace(tmp, dest)


def _atomic_torch_save(payload: dict[str, Any], dest: Path) -> None:
    tmp = dest.with_name(f"{dest.name}.tmp")
    torch.save(payload, tmp)
    os.replace(tmp, dest)


def _atomic_write_text(text: str, dest: Path) -> None:
    tmp = dest.with_name(f"{dest.name}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, dest)


def _fmt_elapsed(seconds: float) -> str:
    mins, secs = divmod(max(0, int(seconds)), 60)
    return f"{mins:02d}:{secs:02d}"


def _log_line(msg: str, log_file: Path | None = None) -> None:
    stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
    line = f"[{stamp}] {msg}"
    print(line, flush=True)
    if log_file is not None:
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def _oversample_minority_classes(
    x_train: np.ndarray,
    y_multi: np.ndarray,
    min_per_class: int = 2500,
    seed: int = 42,
) -> tuple[np.ndarray, np.ndarray]:
    """Upsample minority attack families (R2L, U2R) in training split with light jitter."""
    rng = np.random.default_rng(seed)
    x_parts = [x_train]
    y_parts = [y_multi]

    for label in np.unique(y_multi):
        idx = np.where(y_multi == label)[0]
        if 0 < len(idx) < min_per_class:
            needed = min_per_class - len(idx)
            chosen = rng.choice(idx, size=needed, replace=True)
            jitter = rng.normal(0.0, 0.02, size=(needed, x_train.shape[1])).astype(np.float32)
            x_parts.append(x_train[chosen] + jitter)
            y_parts.append(y_multi[chosen])

    x_bal = np.concatenate(x_parts, axis=0)
    y_bal = np.concatenate(y_parts, axis=0)
    perm = rng.permutation(len(x_bal))
    return x_bal[perm], y_bal[perm]


def _build_baseline_subset(
    x_train: np.ndarray,
    y_binary: np.ndarray,
    contamination: float = 0.04,
    seed: int = 42,
) -> np.ndarray:
    """Construct a clean Normal-traffic baseline so IsolationForest learns true inliers."""
    del contamination, seed
    normal_idx = np.where(y_binary == 0)[0]
    if len(normal_idx) == 0:
        return x_train
    return x_train[normal_idx]


def _stratified_cap_dataframe(
    df: Any,
    max_rows: int = 25000,
    seed: int = 42,
) -> Any:
    """Downsample large datasets cleanly to max_rows while preserving rare attack classes."""
    if len(df) <= max_rows:
        return df
    rng = np.random.default_rng(seed)
    y_multi = df["attack_family"].to_numpy(dtype=str)
    unique_labels, counts = np.unique(y_multi, return_counts=True)
    rare_floor = max(200, min(1000, max_rows // max(1, len(unique_labels) * 4)))
    selected_indices: list[np.ndarray] = []
    remaining_labels: list[tuple[Any, np.ndarray]] = []
    used = 0
    for lbl, cnt in zip(unique_labels, counts):
        idx = np.where(y_multi == lbl)[0]
        if cnt <= rare_floor:
            selected_indices.append(idx)
            used += len(idx)
        else:
            remaining_labels.append((lbl, idx))
    budget = max(0, max_rows - used)
    total_rem = sum(len(idx) for _, idx in remaining_labels)
    if budget > 0 and total_rem > 0:
        for _lbl, idx in remaining_labels:
            take = max(1, int(round(len(idx) * (budget / total_rem))))
            take = min(take, len(idx))
            selected_indices.append(rng.choice(idx, size=take, replace=False))
    if not selected_indices:
        return df
    merged = np.concatenate(selected_indices)
    if len(merged) > max_rows:
        merged = rng.choice(merged, size=max_rows, replace=False)
    rng.shuffle(merged)
    return df.iloc[merged].reset_index(drop=True)


def _eval_cnn(
    model: nn.Module,
    x_data: np.ndarray,
    y_data: np.ndarray,
    batch_size: int = 2048,
) -> tuple[float, float, float]:
    model.eval()
    device = next(model.parameters()).device
    probs_list: list[np.ndarray] = []
    with torch.no_grad():
        for start in range(0, len(x_data), batch_size):
            xb = torch.tensor(x_data[start : start + batch_size], dtype=torch.float32, device=device)
            logits = model(xb)
            probs_list.append(torch.sigmoid(logits).cpu().numpy())
    probs = np.concatenate(probs_list, axis=0)
    preds = (probs >= 0.5).astype(int)
    acc = float(accuracy_score(y_data, preds))
    f1 = float(f1_score(y_data, preds, zero_division=0))
    try:
        auc = float(roc_auc_score(y_data, probs))
    except ValueError:
        auc = acc
    return acc, f1, auc


def _compute_binary_diagnostics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    """Compute precision, recall, and false-positive rate (FPR) for binary predictions."""
    tn, fp, _fn, _tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    prec = float(precision_score(y_true, y_pred, zero_division=0))
    rec = float(recall_score(y_true, y_pred, zero_division=0))
    return {
        "false_positive_rate": round(fpr, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
    }


def train_all(
    csv_path: str | Path | None = None,
    n_samples: int = 6000,
    seed: int = 42,
    artifacts_dir: Path | None = None,
    duration_minutes: float = 0.0,
    use_real_nsl_kdd: bool = True,
    fast_mode: bool = False,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Train all NIDS ML/DL models, checkpoint best weights, and persist metrics."""
    target_dir = Path(artifacts_dir or ARTIFACTS_DIR)
    target_dir.mkdir(parents=True, exist_ok=True)
    log_file = target_dir / "training.log"
    history_file = target_dir / "training_history.json"

    start_wall = time.monotonic()
    total_budget_sec = max(0.0, float(duration_minutes) * 60.0)
    is_timed_mode = total_budget_sec > 0.0

    def _emit_progress(
        stage: str,
        progress_pct: float,
        *,
        current_epoch: int | None = None,
        total_epochs: int | None = None,
    ) -> None:
        if progress_callback is None:
            return
        elapsed = max(0.0, time.monotonic() - start_wall)
        pct = min(100.0, max(0.0, float(progress_pct)))
        eta_sec = round(elapsed * ((100.0 - pct) / pct), 1) if 2.0 <= pct < 100.0 else None
        progress_callback(
            {
                "stage": stage,
                "progress_pct": round(pct, 1),
                "elapsed_sec": round(elapsed, 1),
                "eta_sec": eta_sec,
                "current_epoch": current_epoch,
                "total_epochs": total_epochs,
            }
        )

    _emit_progress("Loading dataset", 4.0)

    if is_timed_mode:
        log_file.write_text("", encoding="utf-8")
        _log_line(
            f"Starting neat time-budgeted NIDS-Sentinel training ({duration_minutes:.1f} min).",
            log_file,
        )

    train_df, holdout_df, dataset_source = load_training_splits(
        csv_path=csv_path,
        n_synthetic=n_samples,
        seed=seed,
        use_real_nsl_kdd=use_real_nsl_kdd,
    )
    if fast_mode and len(train_df) > 25000:
        train_df = _stratified_cap_dataframe(train_df, max_rows=25000, seed=seed)
    _emit_progress("Preprocessing features", 10.0)
    _log_line(
        f"Loaded dataset '{dataset_source}' ({'fast' if fast_mode else 'full'}) | train_pool={len(train_df)} rows"
        + (f" | external_holdout={len(holdout_df)} rows" if holdout_df is not None else ""),
        log_file if is_timed_mode else None,
    )

    x_raw = train_df[ALL_FEATURES]
    y_binary = train_df["binary_label"].to_numpy(dtype=int)
    y_multi = train_df["attack_family"].to_numpy(dtype=str)

    _, counts = np.unique(y_multi, return_counts=True)
    stratify_target = y_multi if (len(counts) > 1 and int(counts.min()) >= 2 and len(x_raw) >= 10) else None
    x_train_raw, x_val_raw, y_bin_train, y_bin_val, y_multi_train, y_multi_val = train_test_split(
        x_raw,
        y_binary,
        y_multi,
        test_size=0.18,
        random_state=seed,
        stratify=stratify_target,
    )

    preprocessor = build_preprocessor()
    x_train = np.nan_to_num(
        np.asarray(preprocessor.fit_transform(x_train_raw), dtype=np.float32),
        nan=0.0,
        posinf=10.0,
        neginf=-10.0,
    )
    x_val = np.nan_to_num(
        np.asarray(preprocessor.transform(x_val_raw), dtype=np.float32),
        nan=0.0,
        posinf=10.0,
        neginf=-10.0,
    )
    _atomic_joblib_dump(preprocessor, target_dir / "preprocessor.joblib")

    x_holdout: np.ndarray | None = None
    y_bin_holdout: np.ndarray | None = None
    y_multi_holdout: np.ndarray | None = None
    if holdout_df is not None and len(holdout_df) > 0:
        x_holdout = np.nan_to_num(
            np.asarray(preprocessor.transform(holdout_df[ALL_FEATURES]), dtype=np.float32),
            nan=0.0,
            posinf=10.0,
            neginf=-10.0,
        )
        y_bin_holdout = holdout_df["binary_label"].to_numpy(dtype=int)
        y_multi_holdout = holdout_df["attack_family"].to_numpy(dtype=str)

    # Balance minority classes (R2L / U2R) so rare attacks and live-flow profiles are well represented
    x_multi_bal, y_multi_bal = _oversample_minority_classes(
        x_train,
        y_multi_train,
        min_per_class=2500 if is_timed_mode else (600 if len(x_train) >= 1000 else 60),
        seed=seed,
    )
    y_bin_bal = (y_multi_bal != "Normal").astype(int)

    history: list[dict[str, Any]] = []
    contamination = 0.04

    def _save_metrics_snapshot(
        bin_acc: float,
        multi_acc: float,
        multi_f1: float,
        cnn_acc: float,
        iso_auc: float,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "binary_accuracy": round(bin_acc, 4),
            "multiclass_accuracy": round(multi_acc, 4),
            "multiclass_f1": round(multi_f1, 4),
            "cnn_accuracy": round(cnn_acc, 4),
            "isolation_forest_contamination": contamination,
            "isolation_forest_auc": round(iso_auc, 4),
            "feature_count": int(x_train.shape[1]),
            "train_samples": int(len(x_train)),
            "test_samples": int(len(x_val)),
            "external_test_samples": int(len(x_holdout)) if x_holdout is not None else 0,
            "dataset_source": dataset_source,
            "class_labels": MULTICLASS_LABELS,
            "trained_at": datetime.now(timezone.utc).isoformat(),
        }
        if extra:
            payload.update(extra)
        _atomic_write_text(json.dumps(payload, indent=2), target_dir / "model_metrics.json")
        return payload

    # =========================================================================
    # Stage 1: Random Forest (Binary + Multiclass) & Isolation Forest Search
    # =========================================================================
    rf_bin_grid = (
        [
            {"n_estimators": 140, "max_depth": 24, "min_samples_leaf": 1, "max_features": "sqrt", "class_weight": "balanced"},
            {"n_estimators": 220, "max_depth": None, "min_samples_leaf": 1, "max_features": "sqrt", "class_weight": "balanced_subsample"},
            {"n_estimators": 260, "max_depth": 32, "min_samples_leaf": 2, "max_features": 0.4, "class_weight": "balanced"},
            {"n_estimators": 320, "max_depth": None, "min_samples_leaf": 1, "max_features": "log2", "class_weight": "balanced"},
            {"n_estimators": 360, "max_depth": 28, "min_samples_leaf": 1, "max_features": 0.35, "class_weight": "balanced_subsample"},
        ]
        if is_timed_mode
        else [
            {"n_estimators": 140, "max_depth": None, "min_samples_leaf": 1, "max_features": "sqrt", "class_weight": "balanced"}
        ]
    )

    best_bin_score = -1.0
    best_bin_acc = 0.0
    best_bin_diag: dict[str, float] = {"false_positive_rate": 0.0, "precision": 0.0, "recall": 0.0}
    best_rf_bin: RandomForestClassifier | None = None

    _emit_progress("RF Binary", 16.0)
    rf_stage_deadline = start_wall + total_budget_sec * 0.22
    for idx, params in enumerate(rf_bin_grid, start=1):
        model = RandomForestClassifier(random_state=seed + idx, n_jobs=-1, **params)
        model.fit(x_multi_bal, y_bin_bal)
        preds = model.predict(x_val)
        acc = float(accuracy_score(y_bin_val, preds))
        f1 = float(f1_score(y_bin_val, preds, zero_division=0))
        score = 0.5 * acc + 0.5 * f1
        if score > best_bin_score:
            best_bin_score = score
            best_bin_acc = acc
            best_bin_diag = _compute_binary_diagnostics(y_bin_val, preds)
            best_rf_bin = model
            _atomic_joblib_dump(best_rf_bin, target_dir / "rf_binary.joblib")
        _emit_progress("RF Binary", 16.0 + 10.0 * (idx / len(rf_bin_grid)))
        if is_timed_mode:
            _log_line(
                f"[Stage 1A | RF-Binary {idx}/{len(rf_bin_grid)}] "
                f"Elapsed {_fmt_elapsed(time.monotonic() - start_wall)} | "
                f"val_acc={acc:.4f} val_f1={f1:.4f} best_acc={best_bin_acc:.4f}",
                log_file,
            )
            if time.monotonic() >= rf_stage_deadline * 0.6 and idx >= 2:
                break

    rf_multi_grid = (
        [
            {"n_estimators": 160, "max_depth": 28, "min_samples_leaf": 1, "max_features": "sqrt", "class_weight": "balanced_subsample"},
            {"n_estimators": 240, "max_depth": None, "min_samples_leaf": 1, "max_features": 0.35, "class_weight": "balanced"},
            {"n_estimators": 300, "max_depth": 32, "min_samples_leaf": 2, "max_features": "sqrt", "class_weight": "balanced_subsample"},
            {"n_estimators": 360, "max_depth": None, "min_samples_leaf": 1, "max_features": "log2", "class_weight": "balanced"},
        ]
        if is_timed_mode
        else [
            {"n_estimators": 120, "max_depth": None, "min_samples_leaf": 1, "max_features": "sqrt", "class_weight": "balanced_subsample"}
        ]
    )

    best_multi_score = -1.0
    best_multi_acc = 0.0
    best_multi_f1 = 0.0
    best_multi_cm: list[list[int]] = []
    best_rf_multi: RandomForestClassifier | None = None

    _emit_progress("RF Multiclass", 27.0)
    for idx, params in enumerate(rf_multi_grid, start=1):
        model = RandomForestClassifier(random_state=seed + 100 + idx, n_jobs=-1, **params)
        model.fit(x_multi_bal, y_multi_bal)
        preds = model.predict(x_val)
        acc = float(accuracy_score(y_multi_val, preds))
        macro_f1 = float(f1_score(y_multi_val, preds, average="macro", zero_division=0))
        weighted_f1 = float(f1_score(y_multi_val, preds, average="weighted", zero_division=0))
        score = 0.5 * macro_f1 + 0.5 * acc
        if score > best_multi_score:
            best_multi_score = score
            best_multi_acc = acc
            best_multi_f1 = weighted_f1
            best_multi_cm = confusion_matrix(y_multi_val, preds, labels=MULTICLASS_LABELS).tolist()
            best_rf_multi = model
            _atomic_joblib_dump(best_rf_multi, target_dir / "rf_multiclass.joblib")
        _emit_progress("RF Multiclass", 27.0 + 11.0 * (idx / len(rf_multi_grid)))
        if is_timed_mode:
            _log_line(
                f"[Stage 1B | RF-Multiclass {idx}/{len(rf_multi_grid)}] "
                f"Elapsed {_fmt_elapsed(time.monotonic() - start_wall)} | "
                f"val_acc={acc:.4f} macro_f1={macro_f1:.4f} weighted_f1={weighted_f1:.4f}",
                log_file,
            )
            if time.monotonic() >= rf_stage_deadline and idx >= 2:
                break

    iso_baseline = _build_baseline_subset(x_train, y_bin_train, contamination=contamination, seed=seed)
    n_base = max(1, len(iso_baseline))
    if is_timed_mode:
        iso_grid = [
            {"n_estimators": 260, "max_samples": min(4096, n_base), "max_features": 0.75, "contamination": 0.03},
            {"n_estimators": 350, "max_samples": min(8192, n_base), "max_features": 0.65, "contamination": 0.02},
            {"n_estimators": 400, "max_samples": min(16384, n_base), "max_features": 0.6, "contamination": 0.03},
            {"n_estimators": 400, "max_samples": min(16384, n_base), "max_features": 0.6, "contamination": 0.015},
        ]
    elif fast_mode:
        iso_grid = [
            {"n_estimators": 240, "max_samples": min(4096, n_base), "max_features": 0.75, "contamination": 0.03}
        ]
    else:
        iso_grid = [
            {"n_estimators": 350, "max_samples": min(8192, n_base), "max_features": 0.65, "contamination": 0.03},
            {"n_estimators": 400, "max_samples": min(16384, n_base), "max_features": 0.6, "contamination": 0.03},
            {"n_estimators": 400, "max_samples": min(16384, n_base), "max_features": 0.6, "contamination": 0.015},
        ]

    best_iso_auc = -1.0
    best_iso_acc = 0.0
    best_iso_score = -1.0
    best_iso_fpr = 0.0
    best_iso: IsolationForest | None = None
    _emit_progress("IsoForest", 39.0)
    for idx, params in enumerate(iso_grid, start=1):
        iso = IsolationForest(random_state=seed + idx, n_jobs=-1, **params)
        iso.fit(iso_baseline)
        # Positive decision_function = inlier, negative = outlier
        val_dec = iso.decision_function(x_val)
        try:
            auc = float(roc_auc_score(y_bin_val, -val_dec))
        except ValueError:
            auc = 0.5
        iso_acc = float(accuracy_score(y_bin_val, (val_dec < 0).astype(int)))
        norm_mask = y_bin_val == 0
        norm_fpr = float((val_dec[norm_mask] < 0).mean()) if np.any(norm_mask) else 0.0
        composite_iso = auc - 0.15 * norm_fpr
        if composite_iso > best_iso_score:
            best_iso_score = composite_iso
            best_iso_auc = auc
            best_iso_acc = iso_acc
            best_iso_fpr = norm_fpr
            contamination = float(params["contamination"])
            best_iso = iso
            _atomic_joblib_dump(best_iso, target_dir / "isolation_forest.joblib")
        _emit_progress("IsoForest", 39.0 + 6.0 * (idx / len(iso_grid)))
        if is_timed_mode:
            _log_line(
                f"[Stage 1C | IsolationForest {idx}/{len(iso_grid)}] "
                f"Elapsed {_fmt_elapsed(time.monotonic() - start_wall)} | "
                f"val_roc_auc={auc:.4f} val_acc={iso_acc:.4f} norm_fpr={norm_fpr:.4f} best_auc={best_iso_auc:.4f}",
                log_file,
            )

    # =========================================================================
    # Stage 2: Deep PyTorch NidsDeep1DCNN Training (CUDA / Batched + Early Stop)
    # =========================================================================
    torch.manual_seed(seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    pos_count = max(1, int((y_bin_train == 1).sum()))
    neg_count = max(1, int((y_bin_train == 0).sum()))
    pos_weight = torch.tensor([min(3.0, neg_count / pos_count)], dtype=torch.float32, device=device)

    train_dataset = TensorDataset(
        torch.tensor(x_train, dtype=torch.float32),
        torch.tensor(y_bin_train, dtype=torch.float32),
    )

    if is_timed_mode:
        schedules = [
            {"lr": 1.5e-3, "weight_decay": 1e-4, "dropout": 0.20, "batch_size": 512, "epochs": 24},
            {"lr": 8.0e-4, "weight_decay": 3e-4, "dropout": 0.25, "batch_size": 512, "epochs": 30},
            {"lr": 5.0e-4, "weight_decay": 5e-4, "dropout": 0.30, "batch_size": 1024, "epochs": 36},
            {"lr": 3.0e-4, "weight_decay": 8e-4, "dropout": 0.22, "batch_size": 512, "epochs": 40},
        ]
    elif fast_mode:
        schedules = [
            {"lr": 2.0e-3, "weight_decay": 1e-4, "dropout": 0.15, "batch_size": 1024, "epochs": 6}
        ]
    else:
        schedules = [
            {"lr": 1.8e-3, "weight_decay": 1e-4, "dropout": 0.15, "batch_size": 1024, "epochs": 14}
        ]

    best_cnn_score = -1.0
    best_cnn_acc = 0.0
    best_cnn_state: dict[str, Any] | None = None
    early_stop_patience = 3

    round_idx = 0
    while True:
        sched = schedules[round_idx % len(schedules)]
        round_idx += 1
        max_ep = int(sched["epochs"])
        no_improve_epochs = 0

        torch.manual_seed(seed + round_idx * 17)
        cnn_model = NidsDeep1DCNN(input_dim=int(x_train.shape[1]), dropout=sched["dropout"]).to(device)
        loader = DataLoader(train_dataset, batch_size=sched["batch_size"], shuffle=True, drop_last=False)
        optimizer = torch.optim.AdamW(
            cnn_model.parameters(),
            lr=sched["lr"],
            weight_decay=sched["weight_decay"],
        )
        scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=max_ep)
        criterion = nn.BCEWithLogitsLoss(pos_weight=pos_weight)

        _emit_progress(f"1D-CNN Epoch 0/{max_ep}", 46.0, current_epoch=0, total_epochs=max_ep)

        for epoch in range(1, max_ep + 1):
            if is_timed_mode and (time.monotonic() - start_wall) >= total_budget_sec:
                break

            cnn_model.train()
            running_loss = 0.0
            step_count = 0
            for xb, yb in loader:
                xb = xb.to(device)
                yb = yb.to(device)
                optimizer.zero_grad()
                logits = cnn_model(xb)
                loss = criterion(logits, yb)
                loss.backward()
                torch.nn.utils.clip_grad_norm_(cnn_model.parameters(), 2.0)
                optimizer.step()
                running_loss += float(loss.item())
                step_count += 1

            scheduler.step()
            avg_loss = running_loss / max(1, step_count)
            val_acc, val_f1, val_auc = _eval_cnn(cnn_model, x_val, y_bin_val)
            composite = 0.5 * val_acc + 0.5 * val_f1

            improved = composite > (best_cnn_score + 1e-4)
            if improved or best_cnn_state is None:
                if composite > best_cnn_score:
                    best_cnn_score = composite
                    best_cnn_acc = val_acc
                    best_cnn_state = {k: v.cpu().clone() for k, v in cnn_model.state_dict().items()}
                    _atomic_torch_save(
                        {
                            "state_dict": best_cnn_state,
                            "input_dim": int(x_train.shape[1]),
                            "arch": "v2",
                            "dropout": sched["dropout"],
                        },
                        target_dir / "cnn_1d.pt",
                    )
                    _save_metrics_snapshot(
                        best_bin_acc,
                        best_multi_acc,
                        best_multi_f1,
                        best_cnn_acc,
                        best_iso_auc,
                        extra={"cnn_round": round_idx, "cnn_epoch": epoch, "cnn_val_auc": round(val_auc, 4)},
                    )
                no_improve_epochs = 0
            else:
                no_improve_epochs += 1

            elapsed = time.monotonic() - start_wall
            history.append(
                {
                    "round": round_idx,
                    "epoch": epoch,
                    "elapsed_sec": round(elapsed, 1),
                    "lr": round(optimizer.param_groups[0]["lr"], 6),
                    "train_loss": round(avg_loss, 5),
                    "val_acc": round(val_acc, 4),
                    "val_f1": round(val_f1, 4),
                    "val_auc": round(val_auc, 4),
                    "improved": improved,
                }
            )
            if len(history) % 2 == 0 or epoch == max_ep:
                _atomic_write_text(json.dumps(history, indent=2), history_file)

            _emit_progress(
                f"1D-CNN Epoch {epoch}/{max_ep}",
                46.0 + 44.0 * (epoch / max(1, max_ep)),
                current_epoch=epoch,
                total_epochs=max_ep,
            )

            if is_timed_mode and (epoch == 1 or improved or epoch % 3 == 0):
                _log_line(
                    f"[Stage 2 | CNN Round {round_idx} Ep {epoch:02d}/{max_ep:02d}] "
                    f"Elapsed {_fmt_elapsed(elapsed)}/{_fmt_elapsed(total_budget_sec)} | "
                    f"loss={avg_loss:.4f} val_acc={val_acc:.4f} val_f1={val_f1:.4f} "
                    f"best_acc={best_cnn_acc:.4f}" + (" *saved*" if improved else ""),
                    log_file,
                )

            if not is_timed_mode and no_improve_epochs >= early_stop_patience:
                _log_line(
                    f"[Stage 2 | Early Stop] No CNN validation improvement for {early_stop_patience} epochs (epoch {epoch}/{max_ep}).",
                    log_file if is_timed_mode else None,
                )
                break

        if not is_timed_mode:
            break
        if (time.monotonic() - start_wall) >= total_budget_sec:
            break

    _emit_progress("Holdout Evaluation", 93.0)

    # =========================================================================
    # Stage 3: Final Holdout Benchmark & Summary
    # =========================================================================
    extra_metrics: dict[str, Any] = {
        "training_duration_sec": round(time.monotonic() - start_wall, 1),
        "false_positive_rate": best_bin_diag["false_positive_rate"],
        "precision": best_bin_diag["precision"],
        "recall": best_bin_diag["recall"],
        "isolation_forest_accuracy": round(best_iso_acc, 4),
        "isolation_forest_false_positive_rate": round(best_iso_fpr, 4),
        "confusion_matrix": {
            "labels": MULTICLASS_LABELS,
            "matrix": best_multi_cm,
        },
    }

    if x_holdout is not None and y_bin_holdout is not None and y_multi_holdout is not None:
        assert best_rf_bin is not None and best_rf_multi is not None and best_cnn_state is not None
        hold_bin_preds = best_rf_bin.predict(x_holdout)
        hold_multi_preds = best_rf_multi.predict(x_holdout)
        hold_bin_diag = _compute_binary_diagnostics(y_bin_holdout, hold_bin_preds)
        if best_iso is not None:
            hold_iso_dec = best_iso.decision_function(x_holdout)
            extra_metrics["holdout_isolation_forest_accuracy"] = round(
                float(accuracy_score(y_bin_holdout, (hold_iso_dec < 0).astype(int))), 4
            )
            try:
                extra_metrics["holdout_isolation_forest_auc"] = round(
                    float(roc_auc_score(y_bin_holdout, -hold_iso_dec)), 4
                )
            except ValueError:
                pass

        eval_cnn = NidsDeep1DCNN(
            input_dim=int(x_train.shape[1]),
            dropout=float(schedules[(round_idx - 1) % len(schedules)]["dropout"]),
        )
        eval_cnn.load_state_dict(best_cnn_state)
        hold_cnn_acc, hold_cnn_f1, hold_cnn_auc = _eval_cnn(eval_cnn, x_holdout, y_bin_holdout)
        with torch.no_grad():
            hold_cnn_probs = torch.sigmoid(eval_cnn(torch.tensor(x_holdout, dtype=torch.float32))).cpu().numpy()
        hold_cnn_diag = _compute_binary_diagnostics(y_bin_holdout, (hold_cnn_probs >= 0.5).astype(int))

        extra_metrics["holdout_binary_accuracy"] = round(
            float(accuracy_score(y_bin_holdout, hold_bin_preds)), 4
        )
        extra_metrics["holdout_false_positive_rate"] = hold_cnn_diag["false_positive_rate"]
        extra_metrics["holdout_precision"] = hold_cnn_diag["precision"]
        extra_metrics["holdout_recall"] = hold_cnn_diag["recall"]
        extra_metrics["holdout_rf_false_positive_rate"] = hold_bin_diag["false_positive_rate"]
        extra_metrics["holdout_multiclass_accuracy"] = round(
            float(accuracy_score(y_multi_holdout, hold_multi_preds)), 4
        )
        extra_metrics["holdout_cnn_accuracy"] = round(hold_cnn_acc, 4)
        extra_metrics["holdout_cnn_f1"] = round(hold_cnn_f1, 4)
        extra_metrics["holdout_cnn_auc"] = round(hold_cnn_auc, 4)

    final_metrics = _save_metrics_snapshot(
        best_bin_acc,
        best_multi_acc,
        best_multi_f1,
        best_cnn_acc,
        best_iso_auc,
        extra=extra_metrics,
    )
    if history:
        _atomic_write_text(json.dumps(history, indent=2), history_file)
    _emit_progress("Finalizing", 98.0)

    if is_timed_mode:
        _log_line(
            f"[Stage 3 | Complete] Total elapsed {_fmt_elapsed(time.monotonic() - start_wall)} | "
            f"Final metrics: {json.dumps(final_metrics)}",
            log_file,
        )
    return final_metrics


def ensure_artifacts(artifacts_dir: Path | None = None) -> Path:
    """Ensure model artifacts exist, training them quickly if missing."""
    target_dir = Path(artifacts_dir or ARTIFACTS_DIR)
    if not artifacts_exist(target_dir):
        train_all(artifacts_dir=target_dir, duration_minutes=0.0)
    return target_dir


def main() -> None:
    parser = argparse.ArgumentParser(description="Train NIDS-Sentinel ML/DL models.")
    parser.add_argument("--csv", type=str, default=None, help="Optional NSL-KDD CSV path.")
    parser.add_argument("--samples", type=int, default=6000, help="Synthetic sample fallback count.")
    parser.add_argument(
        "--duration-minutes",
        type=float,
        default=0.0,
        help="Time budget in minutes for neat iterative tuning (e.g. 60 for 1 hour; 0 for fast fit).",
    )
    parser.add_argument(
        "--synthetic-only",
        action="store_true",
        help="Force synthetic dataset generation instead of downloading real NSL-KDD.",
    )
    args = parser.parse_args()
    metrics = train_all(
        csv_path=args.csv,
        n_samples=args.samples,
        duration_minutes=args.duration_minutes,
        use_real_nsl_kdd=not args.synthetic_only,
    )
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
