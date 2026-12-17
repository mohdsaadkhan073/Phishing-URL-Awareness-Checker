# Dataset Provenance & Audit Log (Phase 1.2)

**Download Date:** 2026-12-17  
**Storage Policy:** Raw and processed datasets are stored under `data/raw/` and `data/processed/`, which are excluded from Git via [.gitignore](file:///c:/Projects/Phishing-URL-Awareness-Checker/.gitignore) (`/data/`). Target URLs inside datasets were **never** visited, crawled, or executed.

---

## 1. Datasets Investigated and Used for Training / Evaluation

### A. BiURL Dataset (Used: `benign` + `phishing` only)
- **Source Name:** BiURL Dataset (Zenodo Record `23619907`)
- **Original URL:** `https://zenodo.org/api/records/23619907/files/merged_dataset_final.csv/content` (Zenodo landing: `https://zenodo.org/records/23619907`)
- **Publication Date:** `2026-10-24`
- **License:** Creative Commons Attribution 4.0 International (**CC BY 4.0**)
- **Original Label Definitions & Record Counts:**
  - `benign`: `444,180` rows (sourced from Mendeley *URL-Phish*, `doi:10.17632/65z9twcx3r.1`)
  - `phishing`: `121,024` rows (sourced from Mendeley *Phishing URL Dataset*, `doi:10.17632/vfszbj9b36.1`)
  - `defacement`: `76,280` rows (**Excluded** — defacement is not phishing)
  - `malware`: `62,446` rows (from abuse.ch URLhaus — **Excluded** — malware distribution is not phishing)
- **Processing & Filtering:**
  - Excluded `138,726` `defacement` + `malware` rows.
  - Dropped `814` URLs failing `parse_and_validate_url()` (`809` phishing, `5` benign).
- **Known Limitations Observed in Audit:**
  - `94.5%` (`419,725 / 444,175`) of `benign` URLs begin with `www.`, versus `11.6%` (`14,001 / 120,215`) of `phishing` URLs.
  - `85.5%` of `benign` URLs use HTTPS, whereas `82.0%` of BiURL `phishing` URLs use HTTP (legacy phishing bias).
  - Only `1,621` (`0.36%`) benign URLs contain authentication words (`login`, `signin`, `account`, `auth`, `verify`, `register`), and `96` (`0.02%`) contain redirect parameter names.

### B. PhishTank Verified Online Feed (Used: verified `phishing` + 2026 temporal slice)
- **Source Name:** PhishTank Verified Online Phishing Feed (Cisco Talos / OpenDNS)
- **Original URL:** `https://data.phishtank.com/data/online-valid.csv`
- **Download Date:** `2026-12-17` (verification timestamps spanning `2013`–`2026`, predominantly `2023`–`2026`, including `13,043` records verified in `2026`)
- **License & Restrictions:** Free for commercial and non-commercial use without charge, provided "as-is" without warranty; automated fetches require a descriptive `User-Agent` header. Do not redistribute raw feed dumps without respecting provider terms.
- **Original Label Definitions & Record Counts:**
  - Community-submitted, multi-vote verified active online phishing URLs (`41,797` total rows, `41,795` unique raw URLs, `41,764` valid HTTP/HTTPS URLs, `33` invalid).
- **Known Limitations Observed in Audit:**
  - Heavy domain concentration: `41,764` URLs span only `5,149` unique registered domains; top 10 domains (`google.com`, `qrco.de`, `q-r.to`, `ead.me`, `web.app`, `firebaseapp.com`, `bit.ly`, etc.) represent over half of all records.
  - `95.5%` (`39,877 / 41,764`) use HTTPS, contrasting sharply with BiURL's 18% HTTPS phishing share.

---

## 2. Datasets Audited and Excluded from Training

| Dataset | Source / License | Why Investigated | Why Excluded |
|---|---|---|---|
| **PhiUSIIL** (`UCI ID 967`, `15.38 MB`) | `https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip` (CC BY 4.0, 2024) | 235,795 labeled URLs (`134,850` benign, `100,945` phishing) | **Severe structural bias:** Audit proved `100%` (`134,850 / 134,850`) of benign URLs are bare homepages (`has_path=0`, `has_query=0`, `starts_www=134,850`, `http=0`). Training on it teaches trivial homepage/`www` shortcuts. |
| **PhishVN External Corpora** (`iscx_compphish.csv`, `phishstorm_compphish.csv`, Zenodo `24301295`) | `https://zenodo.org/records/24301295` (CC BY 4.0, 2026-11-17) | Clean balanced subsamples of ISCX-URL2016 and PhishStorm | Audit confirmed the `url` column contains **hostnames only** (schemes, paths, and queries stripped), making it unsuitable for full-URL lexical modeling. |
| **OpenPhish Community Feed** | `https://openphish.com/feed.txt` | Active phishing feed | Restricted to **non-commercial use only** and prohibits redistribution/operational security tool usage without commercial license; not downloaded. |
| **URLhaus (`abuse.ch`)** | CC0 (also embedded as `malware` in BiURL) | Large active threat feed | Contains **malware distribution** URLs rather than phishing URLs; excluded to preserve semantic label integrity. |

---

## 3. Combined Cleaning, Deduplication, and Domain-Capping Summary

Implemented in [train_model.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/ml/train_model.py):

1. **Deduplication & Conflict Removal:** Normalized URL deduplication removed `5,290` duplicates across BiURL (`benign` + `phishing`) and PhishTank (`4,663` overlapping phishing URLs plus within-feed normalized duplicates) and removed `1` cross-label conflict, leaving `600,862` unique valid URLs (`443,878` benign, `156,984` phishing).
2. **Per-Domain Concentration Capping:** Capped each `(registered_domain, label)` bucket at `MAX_PER_DOMAIN = 20` URLs (`RANDOM_SEED = 42`) to prevent high-volume hosts (`wikipedia.org`, `google.com`, `qrco.de`) from skewing lexical feature weights.
   - Final modeling dataset: **`376,250` URLs** (`269,417` benign, `106,833` phishing) across **`225,540` unique registered domains**.
3. **Domain-Grouped Splitting:** `StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)` grouped by `registered_domain` produced:
   - Train (60%): `227,324` URLs across `135,358` domains
   - Validation (20%): `74,193` URLs across `45,091` domains
   - Held-out Test (20%): `74,733` URLs across `45,091` domains
   - Domain overlap across Train/Test and Val/Test: **0**.
