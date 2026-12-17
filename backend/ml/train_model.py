"""Reproducible offline dataset preparation, model comparison, calibration, and training.

Sources:
1. BiURL Dataset (Zenodo 23619907, CC BY 4.0) — uses ONLY `benign` (label=0) and
   `phishing` (label=1); explicitly excludes `malware` and `defacement`.
2. PhishTank verified online feed (Cisco Talos / OpenDNS) — active verified
   phishing URLs (label=1) with verification timestamps for temporal checks.

Anti-leakage & Anti-bias Guarantees:
- Validates every URL via `parse_and_validate_url`.
- Deduplicates by normalized URL and resolves label conflicts by removal.
- Caps URLs per `(registered_domain, label)` pair (`MAX_PER_DOMAIN = 20`) to
  prevent high-volume hosting domains from dominating lexical statistics.
- Splits into Train (60%), Validation (20%), and Held-out Test (20%) strictly
  grouped by `registered_domain` (`StratifiedGroupKFold`) so zero registered
  domains overlap between Train, Validation, and Test.
- Evaluates a separate 2026 temporal PhishTank slice on unseen domains.
"""

from __future__ import annotations

import collections
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import time
from typing import Any

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.frozen import FrozenEstimator
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from backend.analyzer.config import get_default_config
from backend.analyzer.url_parser import URLValidationError, parse_and_validate_url
from backend.ml.feature_extractor import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    extract_feature_vector,
)

RANDOM_SEED = 42
MAX_PER_DOMAIN = 20
RAW_DIR = Path("data/raw")
PROCESSED_DIR = Path("data/processed")
MODEL_DIR = Path("backend/ml/model")


def _compute_metrics(
    y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5
) -> dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)
    return {
        "threshold": round(float(threshold), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision_phishing": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall_phishing": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_phishing": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "precision_benign": round(
            float(precision_score(y_true, y_pred, pos_label=0, zero_division=0)), 4
        ),
        "recall_benign": round(
            float(recall_score(y_true, y_pred, pos_label=0, zero_division=0)), 4
        ),
        "f1_benign": round(float(f1_score(y_true, y_pred, pos_label=0, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "brier_score": round(float(brier_score_loss(y_true, y_prob)), 4),
        "fpr": round(float(fpr), 4),
        "fnr": round(float(fnr), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def _load_and_clean_records() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    biurl_path = RAW_DIR / "biurl_merged_dataset_final.csv"
    phishtank_path = RAW_DIR / "phishtank_online_valid.csv"
    if not biurl_path.is_file() or not phishtank_path.is_file():
        raise FileNotFoundError(
            "Required raw datasets not found in data/raw/. Run dataset download first."
        )

    config = get_default_config()
    rng = random.Random(RANDOM_SEED)

    audit: dict[str, Any] = {
        "biurl_excluded_malware_or_defacement": 0,
        "biurl_invalid_urls": 0,
        "phishtank_invalid_urls": 0,
        "duplicate_normalized_urls_dropped": 0,
        "label_conflicts_dropped": 0,
    }

    # First pass: collect valid parsed records keyed by normalized_url to remove exact/label conflicts.
    by_norm_url: dict[str, dict[str, Any]] = {}
    conflict_urls: set[str] = set()

    with biurl_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            cat = (row.get("category") or "").strip().lower()
            if cat not in ("benign", "phishing"):
                audit["biurl_excluded_malware_or_defacement"] += 1
                continue
            label = 0 if cat == "benign" else 1
            raw_url = (row.get("url") or "").strip()
            try:
                ctx = parse_and_validate_url(raw_url)
            except URLValidationError:
                audit["biurl_invalid_urls"] += 1
                continue

            norm_u = ctx.parsed.normalized_url
            if norm_u in conflict_urls:
                continue
            existing = by_norm_url.get(norm_u)
            if existing is not None:
                if existing["label"] != label:
                    conflict_urls.add(norm_u)
                    del by_norm_url[norm_u]
                    audit["label_conflicts_dropped"] += 1
                else:
                    audit["duplicate_normalized_urls_dropped"] += 1
                continue

            reg = ctx.parsed.registered_domain or ctx.parsed.hostname
            by_norm_url[norm_u] = {
                "url": raw_url,
                "normalized_url": norm_u,
                "label": label,
                "source": "biurl",
                "registered_domain": reg,
                "year": None,
                "features": extract_feature_vector(ctx, config=config),
            }

    with phishtank_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            raw_url = (row.get("url") or "").strip()
            vtime = (row.get("verification_time") or "").strip()
            year = int(vtime[:4]) if len(vtime) >= 4 and vtime[:4].isdigit() else None
            try:
                ctx = parse_and_validate_url(raw_url)
            except URLValidationError:
                audit["phishtank_invalid_urls"] += 1
                continue

            norm_u = ctx.parsed.normalized_url
            if norm_u in conflict_urls:
                continue
            existing = by_norm_url.get(norm_u)
            if existing is not None:
                if existing["label"] != 1:
                    conflict_urls.add(norm_u)
                    del by_norm_url[norm_u]
                    audit["label_conflicts_dropped"] += 1
                else:
                    # Upgrade year metadata if PhishTank provides a timestamp
                    if existing["year"] is None and year is not None:
                        existing["year"] = year
                    audit["duplicate_normalized_urls_dropped"] += 1
                continue

            reg = ctx.parsed.registered_domain or ctx.parsed.hostname
            by_norm_url[norm_u] = {
                "url": raw_url,
                "normalized_url": norm_u,
                "label": 1,
                "source": "phishtank",
                "registered_domain": reg,
                "year": year,
                "features": extract_feature_vector(ctx, config=config),
            }

    all_clean = list(by_norm_url.values())
    audit["unique_valid_clean_total"] = len(all_clean)
    audit["unique_clean_benign"] = sum(1 for r in all_clean if r["label"] == 0)
    audit["unique_clean_phishing"] = sum(1 for r in all_clean if r["label"] == 1)

    # Cap per (registered_domain, label) deterministically so single platforms do not dominate.
    buckets: dict[tuple[str, int], list[dict[str, Any]]] = collections.defaultdict(list)
    for rec in all_clean:
        buckets[(rec["registered_domain"], rec["label"])].append(rec)

    capped: list[dict[str, Any]] = []
    for key in sorted(buckets.keys()):
        items = buckets[key]
        if len(items) > MAX_PER_DOMAIN:
            items = sorted(items, key=lambda x: x["normalized_url"])
            rng.shuffle(items)
            items = items[:MAX_PER_DOMAIN]
        capped.extend(items)

    # Deterministic final ordering before splitting
    capped.sort(key=lambda x: x["normalized_url"])
    audit["capped_total"] = len(capped)
    audit["capped_benign"] = sum(1 for r in capped if r["label"] == 0)
    audit["capped_phishing"] = sum(1 for r in capped if r["label"] == 1)
    audit["unique_registered_domains"] = len({r["registered_domain"] for r in capped})
    return capped, audit


def train_and_evaluate() -> dict[str, Any]:
    """Run dataset preparation, domain-grouped splitting, comparison, calibration, and saving."""
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    records, audit = _load_and_clean_records()
    X = np.array([r["features"] for r in records], dtype=np.float32)
    y = np.array([r["label"] for r in records], dtype=np.int32)
    groups = np.array([r["registered_domain"] for r in records])

    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_SEED)
    fold_indices = list(sgkf.split(X, y, groups))

    # Fold 0 = Validation (20%), Fold 1 = Held-out Test (20%), Folds 2..4 = Train (60%)
    val_idx = fold_indices[0][1]
    test_idx = fold_indices[1][1]
    train_idx = np.concatenate([fold_indices[2][1], fold_indices[3][1], fold_indices[4][1]])

    train_domains = set(groups[train_idx])
    val_domains = set(groups[val_idx])
    test_domains = set(groups[test_idx])
    assert len(train_domains & val_domains) == 0
    assert len(train_domains & test_domains) == 0
    assert len(val_domains & test_domains) == 0

    X_train, y_train = X[train_idx], y[train_idx]
    X_val, y_val = X[val_idx], y[val_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    candidates = {
        "logistic_regression": Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "clf",
                    LogisticRegression(
                        C=1.0,
                        class_weight="balanced",
                        max_iter=1000,
                        random_state=RANDOM_SEED,
                    ),
                ),
            ]
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=150,
            max_depth=18,
            min_samples_leaf=5,
            class_weight="balanced_subsample",
            random_state=RANDOM_SEED,
            n_jobs=-1,
        ),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=200,
            max_depth=8,
            learning_rate=0.08,
            min_samples_leaf=20,
            class_weight="balanced",
            random_state=RANDOM_SEED,
        ),
    }

    val_results: dict[str, Any] = {}
    fitted_models: dict[str, Any] = {}
    for name, model in candidates.items():
        t0 = time.perf_counter()
        model.fit(X_train, y_train)
        train_sec = round(time.perf_counter() - t0, 3)
        val_probs = model.predict_proba(X_val)[:, 1]
        metrics = _compute_metrics(y_val, val_probs, threshold=0.5)
        metrics["train_seconds"] = train_sec
        val_results[name] = metrics
        fitted_models[name] = model

    # Select best candidate by Validation PR-AUC (primary imbalanced ranking metric) & F1
    best_name = max(
        val_results.keys(),
        key=lambda n: (val_results[n]["pr_auc"], val_results[n]["f1_phishing"]),
    )
    best_base_model = fitted_models[best_name]

    # Calibrate probabilities on Validation set using Platt scaling (sigmoid) if it improves Brier score
    raw_val_probs = best_base_model.predict_proba(X_val)[:, 1]
    raw_val_brier = brier_score_loss(y_val, raw_val_probs)

    calibrated_model = CalibratedClassifierCV(
        FrozenEstimator(best_base_model), method="sigmoid"
    )
    calibrated_model.fit(X_val, y_val)
    cal_val_probs = calibrated_model.predict_proba(X_val)[:, 1]
    cal_val_brier = brier_score_loss(y_val, cal_val_probs)

    if cal_val_brier < raw_val_brier:
        final_model = calibrated_model
        calibration_method = "sigmoid_validation_fit"
    else:
        final_model = best_base_model
        calibration_method = "none_uncalibrated_better"

    # Choose operating threshold on Validation set prioritizing low FPR (<= 0.05) with best recall
    val_probs_final = final_model.predict_proba(X_val)[:, 1]
    best_threshold = 0.5
    best_recall = -1.0
    for thr in np.linspace(0.30, 0.85, 56):
        m = _compute_metrics(y_val, val_probs_final, threshold=float(thr))
        if m["fpr"] <= 0.05 and m["recall_phishing"] > best_recall:
            best_recall = m["recall_phishing"]
            best_threshold = float(thr)

    # Single final evaluation on Held-out Test set (Folds untouched during selection/calibration)
    t_inf0 = time.perf_counter()
    test_probs = final_model.predict_proba(X_test)[:, 1]
    inf_total_ms = (time.perf_counter() - t_inf0) * 1000.0
    avg_inf_ms_batch = round(inf_total_ms / max(len(X_test), 1), 5)

    # Measure single-URL inference latency (100 single predictions)
    single_times = []
    for i in range(min(100, len(X_test))):
        s0 = time.perf_counter()
        final_model.predict_proba(X_test[i : i + 1])
        single_times.append((time.perf_counter() - s0) * 1000.0)
    median_single_ms = round(float(np.median(single_times)), 3)

    test_metrics_default = _compute_metrics(y_test, test_probs, threshold=0.5)
    test_metrics_tuned = _compute_metrics(y_test, test_probs, threshold=best_threshold)

    # Temporal evaluation: 2026 PhishTank rows in Test split (unseen registered domains!)
    temporal_mask = np.array(
        [
            records[idx]["source"] == "phishtank" and records[idx]["year"] == 2026
            for idx in test_idx
        ]
    )
    temporal_2026_recall = None
    temporal_2026_count = int(temporal_mask.sum())
    if temporal_2026_count > 0:
        temporal_probs = test_probs[temporal_mask]
        temporal_2026_recall = round(
            float(np.mean(temporal_probs >= best_threshold)), 4
        )

    # Save artifact and metadata
    artifact_path = MODEL_DIR / "phishing_classifier.joblib"
    joblib.dump(final_model, artifact_path, compress=3)
    artifact_size_bytes = artifact_path.stat().st_size
    artifact_sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()

    # Extract top feature importances from base tree/linear model for auditability
    feature_importances: dict[str, float] = {}
    if hasattr(best_base_model, "feature_importances_"):
        importances = best_base_model.feature_importances_
        feature_importances = {
            name: round(float(val), 5)
            for name, val in sorted(
                zip(FEATURE_NAMES, importances), key=lambda kv: kv[1], reverse=True
            )
        }
    elif hasattr(best_base_model, "named_steps"):
        coefs = np.abs(best_base_model.named_steps["clf"].coef_[0])
        feature_importances = {
            name: round(float(val), 5)
            for name, val in sorted(
                zip(FEATURE_NAMES, coefs), key=lambda kv: kv[1], reverse=True
            )
        }
    else:
        perm = permutation_importance(
            best_base_model,
            X_val[:5000],
            y_val[:5000],
            n_repeats=5,
            random_state=RANDOM_SEED,
            n_jobs=-1,
        )
        feature_importances = {
            name: round(float(val), 5)
            for name, val in sorted(
                zip(FEATURE_NAMES, perm.importances_mean),
                key=lambda kv: kv[1],
                reverse=True,
            )
        }

    metadata = {
        "model_version": "1.0.0",
        "selected_model": best_name,
        "calibration_method": calibration_method,
        "recommended_threshold": round(best_threshold, 4),
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "random_seed": RANDOM_SEED,
        "max_per_domain": MAX_PER_DOMAIN,
        "artifact_filename": artifact_path.name,
        "artifact_size_bytes": artifact_size_bytes,
        "artifact_sha256": artifact_sha256,
        "dataset_audit": audit,
        "split_summary": {
            "train_rows": int(len(train_idx)),
            "val_rows": int(len(val_idx)),
            "test_rows": int(len(test_idx)),
            "train_domains": len(train_domains),
            "val_domains": len(val_domains),
            "test_domains": len(test_domains),
            "domain_overlap_train_test": 0,
            "domain_overlap_val_test": 0,
        },
        "validation_comparison": val_results,
        "held_out_test_metrics_at_0_5": test_metrics_default,
        "held_out_test_metrics_at_recommended_threshold": test_metrics_tuned,
        "temporal_2026_phishtank_unseen_domains": {
            "count": temporal_2026_count,
            "recall_at_recommended_threshold": temporal_2026_recall,
        },
        "inference_latency": {
            "batch_ms_per_url": avg_inf_ms_batch,
            "median_single_url_ms": median_single_ms,
        },
        "top_features": dict(list(feature_importances.items())[:15]),
    }

    metadata_path = MODEL_DIR / "model_metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    summary_path = PROCESSED_DIR / "dataset_summary.json"
    summary_path.write_text(json.dumps(audit, indent=2), encoding="utf-8")

    return metadata


if __name__ == "__main__":
    result = train_and_evaluate()
    print(json.dumps(result, indent=2))
