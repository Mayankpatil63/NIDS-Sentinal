"""Ensemble ML/DL inference engine (Random Forest + Isolation Forest + 1D-CNN)."""

from __future__ import annotations

import json
import math
from pathlib import Path
import threading
from typing import Any

from backend.ml.schema import ARTIFACTS_DIR, artifacts_exist


class MLEngine:
    """Loads trained NIDS artifacts and scores flow feature vectors."""

    def __init__(self, artifacts_dir: Path | None = None, auto_load: bool = True) -> None:
        self.artifacts_dir = Path(artifacts_dir or ARTIFACTS_DIR)
        self.preprocessor: Any = None
        self.rf_binary: Any = None
        self.rf_multiclass: Any = None
        self.isolation_forest: Any = None
        self.cnn_model: Any = None
        self.metrics: dict[str, Any] = {}
        self.is_loaded: bool = False
        self._binary_pos_index: int = 1
        self._lock = threading.RLock()

        if auto_load:
            self.load()

    def load(self) -> None:
        """Ensure artifacts exist on disk and load every model into memory."""
        import joblib
        import torch

        from backend.ml.models import Nids1DCNN, NidsDeep1DCNN

        if not artifacts_exist(self.artifacts_dir):
            from backend.ml.train import ensure_artifacts

            ensure_artifacts(self.artifacts_dir)

        preprocessor = joblib.load(self.artifacts_dir / "preprocessor.joblib")
        rf_binary = joblib.load(self.artifacts_dir / "rf_binary.joblib")
        rf_multiclass = joblib.load(self.artifacts_dir / "rf_multiclass.joblib")
        isolation_forest = joblib.load(self.artifacts_dir / "isolation_forest.joblib")

        classes = list(getattr(rf_binary, "classes_", [0, 1]))
        binary_pos_index = classes.index(1) if 1 in classes else len(classes) - 1

        checkpoint = torch.load(
            self.artifacts_dir / "cnn_1d.pt",
            map_location="cpu",
            weights_only=True,
        )
        arch = checkpoint.get("arch", "v1")
        if arch == "v2":
            cnn: Any = NidsDeep1DCNN(
                input_dim=int(checkpoint["input_dim"]),
                dropout=float(checkpoint.get("dropout", 0.25)),
            )
        else:
            cnn = Nids1DCNN(input_dim=int(checkpoint["input_dim"]))
        cnn.load_state_dict(checkpoint["state_dict"])
        cnn.eval()

        metrics_path = self.artifacts_dir / "model_metrics.json"
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))

        with self._lock:
            self.preprocessor = preprocessor
            self.rf_binary = rf_binary
            self.rf_multiclass = rf_multiclass
            self.isolation_forest = isolation_forest
            self.cnn_model = cnn
            self._binary_pos_index = binary_pos_index
            self.metrics = metrics
            self.is_loaded = True

    def reload(self, artifacts_dir: Path | None = None) -> dict[str, Any]:
        """Atomically reload model artifacts from disk and return updated metrics."""
        target = Path(artifacts_dir or self.artifacts_dir)
        staged = MLEngine(artifacts_dir=target, auto_load=True)
        with self._lock:
            self.artifacts_dir = target
            self.preprocessor = staged.preprocessor
            self.rf_binary = staged.rf_binary
            self.rf_multiclass = staged.rf_multiclass
            self.isolation_forest = staged.isolation_forest
            self.cnn_model = staged.cnn_model
            self._binary_pos_index = staged._binary_pos_index
            self.metrics = dict(staged.metrics)
            self.is_loaded = True
            return dict(self.metrics)

    def get_metrics(self) -> dict[str, Any]:
        """Return loaded model evaluation metrics."""
        if not self.is_loaded:
            metrics_path = self.artifacts_dir / "model_metrics.json"
            if metrics_path.is_file():
                return json.loads(metrics_path.read_text(encoding="utf-8"))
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

        import numpy as np
        import torch

        from backend.ml.preprocess import features_to_dataframe

        with self._lock:
            assert self.cnn_model is not None

            df = features_to_dataframe(flow_features_list)
            x_proc = np.nan_to_num(
                np.asarray(self.preprocessor.transform(df), dtype=np.float32),
                nan=0.0,
                posinf=10.0,
                neginf=-10.0,
            )

            bin_matrix = self.rf_binary.predict_proba(x_proc)
            if bin_matrix.shape[1] == 1:
                only_cls = int(getattr(self.rf_binary, "classes_", [0])[0])
                bin_probs = np.full(len(x_proc), 1.0 if only_cls == 1 else 0.0, dtype=float)
            else:
                bin_probs = bin_matrix[:, self._binary_pos_index]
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
                or (anomaly_score >= 0.78 and binary_attack_prob >= 0.35)
            )
            if is_attack and ml_prediction == "Normal" and non_normal_indices:
                best_attack_idx = max(
                    non_normal_indices, key=lambda i: float(row_probs[i])
                )
                best_attack_prob = float(row_probs[best_attack_idx])
                if best_attack_prob >= 0.25 or binary_attack_prob >= 0.55:
                    ml_prediction = str(multi_classes[best_attack_idx])
                    ml_confidence = max(best_attack_prob, binary_attack_prob)
                else:
                    ml_prediction = "Anomaly"
                    ml_confidence = max(anomaly_score, binary_attack_prob)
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
