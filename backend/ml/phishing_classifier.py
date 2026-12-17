"""Offline CPU-only ML classifier inference wrapper for phishing URL awareness.

Security & Reliability Guarantees:
- Loads a pre-trained artifact from disk; never retrains on API requests.
- Never downloads models at runtime or visits user-submitted URLs.
- Validates feature schema compatibility (`FEATURE_SCHEMA_VERSION`, `FEATURE_NAMES`)
  and artifact integrity before inference.
- Fails explicitly via `MLArtifactError` (or returns explicit `unavailable` status at
  API integration layer) rather than fabricating fake predictions.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from backend.analyzer.config import AnalyzerConfig
from backend.analyzer.url_parser import URLAnalysisContext
from backend.ml.feature_extractor import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    extract_feature_vector,
)

DEFAULT_MODEL_DIR = Path(__file__).resolve().parent / "model"


class MLArtifactError(RuntimeError):
    """Raised when the trained ML model artifact or metadata is missing or invalid."""


@dataclass(frozen=True)
class MLPrediction:
    """Structured offline ML inference output."""

    prediction: str
    phishing_likelihood: float
    threshold: float
    model_name: str
    model_version: str
    calibration_method: str
    feature_schema_version: str
    note: str


class OfflinePhishingClassifier:
    """Loads a pre-trained scikit-learn classifier and runs offline inference."""

    def __init__(
        self,
        model: Any,
        metadata: dict[str, Any],
    ) -> None:
        self._model = model
        self._metadata = metadata
        self.model_name = str(metadata["selected_model"])
        self.model_version = str(metadata["model_version"])
        self.calibration_method = str(metadata.get("calibration_method", "unknown"))
        self.threshold = float(metadata.get("recommended_threshold", 0.5))
        self.feature_schema_version = str(metadata["feature_schema_version"])

    @classmethod
    def from_directory(cls, model_dir: Path | None = None) -> "OfflinePhishingClassifier":
        """Load and validate trained artifact and metadata from `model_dir`."""
        resolved_dir = model_dir if model_dir is not None else DEFAULT_MODEL_DIR
        metadata_path = resolved_dir / "model_metadata.json"
        if not metadata_path.is_file():
            raise MLArtifactError(f"Model metadata file not found: {metadata_path}")

        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise MLArtifactError(f"Invalid model metadata JSON: {exc}") from exc

        if not isinstance(metadata, dict):
            raise MLArtifactError("Model metadata must be a JSON object.")

        if metadata.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
            raise MLArtifactError(
                f"Feature schema version mismatch: expected {FEATURE_SCHEMA_VERSION}, "
                f"found {metadata.get('feature_schema_version')}."
            )

        if metadata.get("feature_names") != list(FEATURE_NAMES):
            raise MLArtifactError(
                "Feature schema names in model metadata do not match feature_extractor.FEATURE_NAMES."
            )

        artifact_name = metadata.get("artifact_filename")
        if not isinstance(artifact_name, str) or not artifact_name.strip():
            raise MLArtifactError("Model metadata missing valid 'artifact_filename'.")

        artifact_path = resolved_dir / artifact_name
        if not artifact_path.is_file():
            raise MLArtifactError(f"Trained model artifact not found: {artifact_path}")

        expected_sha = metadata.get("artifact_sha256")
        if isinstance(expected_sha, str) and expected_sha:
            actual_sha = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
            if actual_sha != expected_sha:
                raise MLArtifactError(
                    "Model artifact SHA-256 verification failed; artifact may be corrupted."
                )

        try:
            model = joblib.load(artifact_path)
        except Exception as exc:
            raise MLArtifactError(f"Failed to deserialize model artifact: {exc}") from exc

        if not hasattr(model, "predict_proba"):
            raise MLArtifactError("Loaded model artifact does not support predict_proba().")

        return cls(model=model, metadata=metadata)

    def predict(
        self, ctx: URLAnalysisContext, config: AnalyzerConfig | None = None
    ) -> MLPrediction:
        """Run offline lexical classification on a parsed `URLAnalysisContext`."""
        features = extract_feature_vector(ctx, config=config)
        X = np.asarray([features], dtype=np.float32)
        probs = self._model.predict_proba(X)
        phishing_prob = float(probs[0][1])
        is_suspicious = phishing_prob >= self.threshold

        label = "phishing_like" if is_suspicious else "benign_like"
        note = (
            "Advisory lexical ML signal based on URL structure patterns seen in historical "
            "datasets. It complements static rules and does not guarantee phishing detection "
            "or website safety."
        )
        return MLPrediction(
            prediction=label,
            phishing_likelihood=round(phishing_prob, 4),
            threshold=round(self.threshold, 4),
            model_name=self.model_name,
            model_version=self.model_version,
            calibration_method=self.calibration_method,
            feature_schema_version=self.feature_schema_version,
            note=note,
        )


@lru_cache(maxsize=1)
def get_default_classifier() -> OfflinePhishingClassifier:
    """Return cached offline classifier loaded from the default model directory."""
    return OfflinePhishingClassifier.from_directory()
