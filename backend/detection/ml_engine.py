"""Ensemble ML/DL inference engine (Random Forest + Isolation Forest + 1D-CNN)."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import torch

from backend.ml.preprocess import features_to_dataframe
from backend.ml.train import ARTIFACTS_DIR, Nids1DCNN, NidsDeep1DCNN, ensure_artifacts


class MLEngine:
    """Loads trained NIDS artifacts and scores flow feature vectors."""

    def __init__(self, artifacts_dir: Path | None = None, auto_load: bool = True) -> None:
        self.artifacts_dir = Path(artifacts_dir or ARTIFACTS_DIR)
        self.preprocessor: Any = None
        self.rf_binary: Any = None
        self.rf_multiclass: Any = None
        self.isolation_forest: Any = None
        self.cnn_model: Nids1DCNN | NidsDeep1DCNN | None = None
        self.metrics: dict[str, Any] = {}
        self.is_loaded: bool = False
        self._binary_pos_index: int = 1

        if auto_load:
            self.load()

    def load(self) -> None:
        """Ensure artifacts exist on disk and load every model into memory."""
        ensure_artifacts(self.artifacts_dir)

        self.preprocessor = joblib.load(self.artifacts_dir / "preprocessor.joblib")
        self.rf_binary = joblib.load(self.artifacts_dir / "rf_binary.joblib")
        self.rf_multiclass = joblib.load(self.artifacts_dir / "rf_multiclass.joblib")
        self.isolation_forest = joblib.load(self.artifacts_dir / "isolation_forest.joblib")

        classes = list(getattr(self.rf_binary, "classes_", [0, 1]))
        self._binary_pos_index = classes.index(1) if 1 in classes else len(classes) - 1

        checkpoint = torch.load(
            self.artifacts_dir / "cnn_1d.pt",
            map_location="cpu",
            weights_only=True,
        )
        arch = checkpoint.get("arch", "v1")
        if arch == "v2":
            cnn: Nids1DCNN | NidsDeep1DCNN = NidsDeep1DCNN(
                input_dim=int(checkpoint["input_dim"]),
                dropout=float(checkpoint.get("dropout", 0.25)),
            )
        else:
            cnn = Nids1DCNN(input_dim=int(checkpoint["input_dim"]))
        cnn.load_state_dict(checkpoint["state_dict"])
        cnn.eval()
        self.cnn_model = cnn

        metrics_path = self.artifacts_dir / "model_metrics.json"
        self.metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        self.is_loaded = True

    def get_metrics(self) -> dict[str, Any]:
        """Return loaded model evaluation metrics."""
        if not self.is_loaded:
            self.load()
        return dict(self.metrics)

    @staticmethod
    def _normalize_anomaly(decision_score: float) -> float:
        """Map IsolationForest decision_function (positive=inlier, negative=outlier) to 0..1."""
        val = 1.0 / (1.0 + math.exp(max(-30.0, min(30.0, 8.0 * float(decision_score)))))
        return float(max(0.0, min(1.0, val)))

    def score_batch(self, flow_features_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Score a batch of flow feature dictionaries in one vectorized pass."""
        if not flow_features_list:
            return []
        if not self.is_loaded:
            self.load()

        assert self.cnn_model is not None

        df = features_to_dataframe(flow_features_list)
        x_proc = np.nan_to_num(
            np.asarray(self.preprocessor.transform(df), dtype=np.float32),
            nan=0.0,
            posinf=10.0,
            neginf=-10.0,
        )

        bin_probs = self.rf_binary.predict_proba(x_proc)[:, self._binary_pos_index]
        multi_probs = self.rf_multiclass.predict_proba(x_proc)
        multi_classes = self.rf_multiclass.classes_
        iso_scores = self.isolation_forest.decision_function(x_proc)

        with torch.no_grad():
            logits = self.cnn_model(torch.tensor(x_proc, dtype=torch.float32))
            cnn_probs = torch.sigmoid(logits).cpu().numpy()

        results: list[dict[str, Any]] = []
        non_normal_indices = [
            i for i, label in enumerate(multi_classes) if str(label) != "Normal"
        ]
        for idx in range(len(flow_features_list)):
            row_probs = multi_probs[idx]
            best_idx = int(np.argmax(row_probs))
            ml_prediction = str(multi_classes[best_idx])
            ml_confidence = float(row_probs[best_idx])
            rf_binary_prob = float(bin_probs[idx])
            anomaly_score = self._normalize_anomaly(float(iso_scores[idx]))
            cnn_confidence = float(cnn_probs[idx])
            # Ensemble binary probability combining Random Forest and 1D-CNN
            binary_attack_prob = float(0.4 * rf_binary_prob + 0.6 * cnn_confidence)

            is_attack = bool(
                (ml_prediction != "Normal" and ml_confidence >= 0.50)
                or binary_attack_prob >= 0.55
                or (cnn_confidence >= 0.65 and anomaly_score >= 0.55)
            )
            if is_attack and ml_prediction == "Normal" and non_normal_indices:
                best_attack_idx = max(
                    non_normal_indices, key=lambda i: float(row_probs[i])
                )
                ml_prediction = str(multi_classes[best_attack_idx])
                ml_confidence = max(float(row_probs[best_attack_idx]), binary_attack_prob)
            results.append(
                {
                    "ml_prediction": ml_prediction,
                    "ml_confidence": round(ml_confidence, 4),
                    "binary_attack_prob": round(binary_attack_prob, 4),
                    "anomaly_score": round(anomaly_score, 4),
                    "cnn_confidence": round(cnn_confidence, 4),
                    "is_attack": is_attack,
                }
            )
        return results

    def score_flow(self, flow_features: dict[str, Any]) -> dict[str, Any]:
        """Score a single flow feature dictionary."""
        return self.score_batch([flow_features])[0]
