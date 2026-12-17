# Phase 1.2 — Dataset Research, Data Preparation & ML Implementation Report

## 1. Executive Summary

Phase 1.2 researched, audited, and integrated an **offline, CPU-only lexical ML classifier** as a complementary advisory signal alongside the deterministic Phase 1/1.1 static analysis engine.

- **Implemented & Tested:**
  - Dataset research, license verification, and raw-data audit across 4 downloaded sources (`BiURL`, `PhishTank`, `PhiUSIIL`, `PhishVN ISCX/PhishStorm`), with `PhiUSIIL` benign and `PhishVN` hostname-only files explicitly rejected based on empirical bias/format audits.
  - Leakage-free, bias-mitigated dataset preparation (`376,250` domain-capped URLs across `225,540` registered domains; `0` registered-domain overlap between Train, Validation, and Held-out Test).
  - Reusable 34-feature lexical extractor ([feature_extractor.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/ml/feature_extractor.py), schema `1.1.0`) reusing `URLAnalysisContext` and explicitly excluding `is_https`, `www.` prefix, and biased `path_keyword_count`.
  - Model comparison (`LogisticRegression`, `RandomForestClassifier`, `HistGradientBoostingClassifier`), Platt sigmoid calibration on validation data, and held-out evaluation ([train_model.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/ml/train_model.py)).
  - Offline inference wrapper with SHA-256 & schema verification ([phishing_classifier.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/ml/phishing_classifier.py)) and backward-compatible hybrid integration into `POST /api/analyze` ([main.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/main.py), [models.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/models.py)).
  - 112 passing automated pytest tests + live Uvicorn verification.
- **Investigated, Not Implemented:**
  - Character n-gram TF-IDF classifiers on raw URL strings were evaluated conceptually and deferred because pure structural features already transfer across `225,540` unseen domains (`0.9296` ROC-AUC) without memorizing dataset-specific domain tokens and keep the artifact lightweight (`306 KB`, `2.39 ms` single-URL latency).

---

## 2. Dataset Provenance & Data-Cleaning Decisions

Full provenance, licenses, and filtering counts are recorded in [dataset_provenance.md](file:///c:/Projects/Phishing-URL-Awareness-Checker/docs/dataset_provenance.md).

Key audit findings that shaped our cleaning pipeline:
1. **Excluded PhiUSIIL (`UCI 967`) from URL training:** Auditing `PhiUSIIL_Phishing_URL_Dataset.csv` (`235,795` rows) proved `100%` (`134,850 / 134,850`) of its benign URLs are bare `https://www.<domain>` homepages (`has_path=0`, `has_query=0`, `http=0`).
2. **Excluded PhishVN `iscx_compphish.csv` & `phishstorm_compphish.csv`:** Auditing them showed they contain hostnames only, without schemes, paths, or query parameters.
3. **Excluded `malware` and `defacement` categories from `BiURL` (`Zenodo 23619907`, CC BY 4.0):** Removed `138,726` non-phishing threat URLs so the classifier targets phishing-vs-benign specifically.
4. **Combined `BiURL` (`benign` + `phishing`) with `PhishTank` (`online-valid.csv`):** Preserved modern HTTPS phishing representation (`95.5%` HTTPS in PhishTank vs `18.0%` HTTPS in BiURL phishing) and enabled temporal evaluation on `2026` PhishTank records.
5. **Deduplication, Conflict Removal & Domain Capping:** Removed `5,290` normalized-URL duplicates, `1` conflicting URL, and `847` malformed URLs; capped `(registered_domain, label)` at `20` URLs (`376,250` final rows across `225,540` domains).

---

## 3. Feature Definitions & Bias Mitigation (`Schema 1.1.0`)

Implemented in [feature_extractor.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/ml/feature_extractor.py) (`34` float features):

- **URL Structure (14):** `effective_url_char_len`, `hostname_length`, `registered_domain_length`, `tld_length`, `path_length`, `query_length`, `subdomain_count` (excluding `www`), `path_segment_count`, `query_param_count`, `dot_count_host`, `hyphen_count_host`, `hyphen_count_path_query`, `underscore_count`, `special_sep_count`.
- **Character Distribution & Entropy (8):** `digit_ratio_host`, `digit_ratio_path_query`, `alpha_ratio_host`, `special_ratio_url`, `entropy_sld` (base-2 Shannon entropy), `entropy_path_query`, `max_consecutive_digits_host`, `max_consecutive_consonants_sld`.
- **Hostname Characteristics (7):** `is_ip_address`, `has_credentials`, `has_punycode`, `has_mixed_script`, `has_non_default_port`, `max_label_length_host`, `mean_label_length_host`.
- **Lexical Pattern Indicators (5):** `lure_token_count_host`, `has_external_url_in_query`, `has_double_encoding_or_opaque_query`, `vowel_ratio_sld`, `digit_alpha_transition_ratio_host`.

**Why `is_https`, `www.`, and `path_keyword_count` were excluded:**
- `is_https` and leading `www.` reflect dataset collection differences (`94.5%` `www.` in BiURL benign vs `11.6%` in BiURL phishing; `82%` HTTP in BiURL phishing vs `95.5%` HTTPS in PhishTank).
- An ablation experiment (`schema 1.0.0` vs `1.1.0`) proved that including `path_keyword_count` caused `https://github.com/login` to score `0.9815` (`phishing_like`) and `https://example.com:8443/login?next=dashboard` to score `0.9639` because only `0.36%` of BiURL benign URLs contained auth keywords. Removing `path_keyword_count` dropped those scores to `0.497` and `0.4337` (`benign_like`) while keeping held-out ROC-AUC virtually unchanged (`0.9312` -> `0.9296`).

---

## 4. Model Comparison, Calibration & Held-Out Results

Training script: [train_model.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/ml/train_model.py) (`RANDOM_SEED = 42`, `StratifiedGroupKFold(n_splits=5)` grouped by `registered_domain`; Train `227,324` / Val `74,193` / Test `74,733`; `0` shared domains across splits).

### Validation Set Model Comparison (`threshold = 0.50`)

| Model | Accuracy | Precision (Phish) | Recall (Phish) | F1 (Phish) | ROC-AUC | PR-AUC | Brier | FPR | Train Time |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `LogisticRegression` (scaled, balanced) | 0.7699 | 0.5722 | 0.7773 | 0.6592 | 0.8522 | 0.7140 | 0.1551 | 0.2331 | 1.725s |
| `RandomForestClassifier` (150 trees, depth 18) | 0.8579 | 0.7143 | 0.8393 | 0.7718 | 0.9277 | 0.8659 | 0.1041 | 0.1347 | 6.840s |
| **`HistGradientBoostingClassifier`** (selected) | **0.8592** | 0.7128 | **0.8512** | **0.7759** | **0.9318** | **0.8739** | **0.1004** | 0.1376 | 2.644s |

### Probability Calibration & Threshold Selection
- **Calibration:** Fitted Platt scaling (`CalibratedClassifierCV(..., method="sigmoid")`) on the Validation set (`FrozenEstimator`), reducing Brier score from `0.1004` (uncalibrated validation) to `0.0894` (held-out test).
- **Operating Threshold (`0.56`):** Selected on the Validation set to keep `FPR <= 0.05` while maximizing phishing recall.

### Held-Out Test Set Results (`74,733` URLs across `45,091` unseen domains)

| Operating Point | Accuracy | Precision (Phish) | Recall (Phish) | F1 (Phish) | Precision (Benign) | Recall (Benign) | F1 (Benign) | ROC-AUC | PR-AUC | Brier | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Default (`0.50`) | 0.8754 | 0.8071 | 0.7416 | 0.7730 | 0.8997 | 0.9289 | 0.9141 | 0.9296 | 0.8700 | 0.0894 | 0.0711 | 0.2584 |
| **Tuned (`0.56`)** | **0.8747** | **0.8373** | **0.6978** | **0.7612** | **0.8865** | **0.9456** | **0.9151** | **0.9296** | **0.8700** | **0.0894** | **0.0544** | **0.3022** |

- **Held-out Confusion Matrix (`0.56`):** `TN = 50,452`, `FP = 2,900`, `FN = 6,462`, `TP = 14,919`.
- **Temporal Unseen-Domain Slice (`2026` PhishTank, `961` URLs in Test):** `recall = 0.6452` (`64.52%`), demonstrating why static lexical ML cannot detect every modern phishing link hosted on clean shorteners or legitimate cloud domains.
- **Artifact Size & Inference Latency:** `306,214` bytes (`~299 KB`); median single-URL inference `2.389 ms` (`0.00351 ms`/URL batched).
- **Top Permutation Importances (Validation subsample):** `path_segment_count` (`0.06336`), `path_length` (`0.01748`), `digit_ratio_path_query` (`0.01688`), `entropy_path_query` (`0.00632`), `hyphen_count_path_query` (`0.00620`), `subdomain_count` (`0.00588`).

---

## 5. Hybrid Integration & Artifact Management

- **Model Artifacts:** Stored in `backend/ml/model/phishing_classifier.joblib` and [model_metadata.json](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/ml/model/model_metadata.json) (includes `artifact_sha256`, `feature_schema_version`, `feature_names`, and full evaluation metrics).
- **Runtime Behavior ([phishing_classifier.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/ml/phishing_classifier.py), [main.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/main.py)):**
  - Loaded once via `get_default_classifier()`; verifies SHA-256 and schema `1.1.0`; never retrains or fetches external data.
  - Exposed on `POST /api/analyze` as `ml_assessment` alongside intact deterministic `findings` and `reputation: {"status": "not_checked"}`.
  - If the model artifact is missing or tampered with, `MLArtifactError` is handled explicitly and `ml_assessment.status` reports `"unavailable"` while deterministic analysis completes normally.

---

## 6. Reproducibility Commands

1. **Train & evaluate from `data/raw/`:**
   ```powershell
   .\backend\.venv\Scripts\python.exe -m backend.ml.train_model
   ```
2. **Run complete automated test suite:**
   ```powershell
   .\backend\.venv\Scripts\python.exe -m pytest backend/tests -v
   ```

---

## 7. Tests Executed and Actual Results

Executed after all Phase 1.2 edits:

- **Full pytest suite:** `112 passed, 0 failed in 2.55s`
  - `backend/tests/test_api.py`: 6 passed
  - `backend/tests/test_config.py`: 5 passed
  - `backend/tests/test_detection_rules.py`: 27 passed
  - `backend/tests/test_ml.py`: 15 passed (feature extraction, `www.`/scheme invariance, SHA-256 & schema tamper checks, offline inference, hybrid API & unavailable-model fallback)
  - `backend/tests/test_url_parser.py`: 59 passed
- **Live Uvicorn (`127.0.0.1:8013`) verification:**
  - `https://www.wikipedia.org` -> HTTP `200`, `rules=[]`, `ml=benign_like (0.0268)`
  - `http://paypal-login.security-check.example.com/verify-account` -> HTTP `200`, `rules=[POTENTIAL_BRAND_IMPERSONATION, EXCESSIVE_SUBDOMAINS, INSECURE_HTTP_SCHEME, SUSPICIOUS_PATH_OR_QUERY]`, `ml=phishing_like (0.9331)`
  - `http://acme-login.security-check.example.com/verify-account` -> HTTP `200`, `rules=[HOSTNAME_SECURITY_LURE, EXCESSIVE_SUBDOMAINS, INSECURE_HTTP_SCHEME, SUSPICIOUS_PATH_OR_QUERY]`, `ml=phishing_like (0.9273)`
  - `https://github.com/login` -> HTTP `200`, `rules=[SUSPICIOUS_PATH_OR_QUERY]`, `ml=benign_like (0.4970)`
  - `https://sub.service.gov.uk` -> HTTP `200`, `rules=[]`, `ml=benign_like (0.0149)`
  - `https://example.com:8443/login?next=dashboard` -> HTTP `200`, `rules=[SUSPICIOUS_PATH_OR_QUERY]`, `ml=benign_like (0.4337)`
  - `http://192.168.1.1/login` -> HTTP `200`, `rules=[IP_HOSTNAME, INSECURE_HTTP_SCHEME, SUSPICIOUS_PATH_OR_QUERY]`, `ml=phishing_like (0.9985)`

---

## 8. Known Limitations

1. **Non-zero false-positive and false-negative rates:** Held-out test evaluation shows `5.44%` FPR and `30.22%` FNR at threshold `0.56` (`64.52%` recall on unseen 2026 PhishTank domains). Multi-segment documentation/cloud paths (e.g., `https://docs.python.org/3/library/urllib.parse.html` at `0.6039`) can still trigger borderline scores.
2. **Phishing on trusted platforms:** Phishing URLs hosted on clean shorteners (`bit.ly`, `qrco.de`) or legitimate infrastructure (`docs.google.com`, `pages.dev`) remain difficult for static lexical features alone and require Phase 3 external threat intelligence.
3. **Training data dependency:** `data/raw/` and `data/processed/` are gitignored; reproducing training requires re-fetching `BiURL` and `PhishTank`, whereas offline inference uses the committed `306 KB` artifact.
