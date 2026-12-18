[![CI](https://github.com/timmybx/canary/actions/workflows/ci.yml/badge.svg)](https://github.com/timmybx/canary/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/timmybx/canary/branch/main/graph/badge.svg)](https://codecov.io/gh/timmybx/canary)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/timmybx/canary/badge)](https://scorecard.dev/viewer/?uri=github.com/timmybx/canary)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/11904/badge)](https://www.bestpractices.dev/projects/11904)
[![License](https://img.shields.io/github/license/timmybx/canary)](https://github.com/timmybx/canary/blob/main/LICENSE)
[![Last Commit](https://img.shields.io/github/last-commit/timmybx/canary)](https://github.com/timmybx/canary/commits/main)
![Ruff](https://img.shields.io/badge/lint-ruff-2ea44f?logo=ruff)
[![Renovate](https://img.shields.io/badge/renovate-enabled-1a1f6c?logo=renovate)](https://docs.renovatebot.com/)
![Python](https://img.shields.io/badge/python-3.12-blue?logo=python)
[![Checked with pyright](https://microsoft.github.io/pyright/img/pyright_badge.svg)](https://microsoft.github.io/pyright/)
[![security: bandit](https://img.shields.io/badge/security-bandit-yellow.svg)](https://github.com/PyCQA/bandit)
[![ClusterFuzzLite PR fuzzing](https://github.com/timmybx/canary/actions/workflows/cflite_pr.yml/badge.svg)](https://github.com/timmybx/canary/actions/workflows/cflite_pr.yml)
[![zizmor](https://github.com/timmybx/canary/actions/workflows/zizmor.yml/badge.svg)](https://github.com/timmybx/canary/actions/workflows/zizmor.yml)
[![CodeQL](https://img.shields.io/badge/CodeQL-enabled-brightgreen?logo=github)](https://github.com/timmybx/canary/security/code-scanning)
[![Mutation Testing](https://github.com/timmybx/canary/actions/workflows/mutation.yml/badge.svg)](https://github.com/timmybx/canary/actions/workflows/mutation.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21970271.svg)](https://doi.org/10.5281/zenodo.21970271)

# 🐤 CANARY — Component Analytics & Near-term Advisory Risk Yardstick

CANARY is a research prototype that predicts near-term security advisory risk for Jenkins plugins using publicly observable project signals — commit patterns, governance artifacts, advisory history, and ecosystem metadata.

A live demo is available at **[canary-score.com](https://canary-score.com)**. The console is organized by validation layer: the pre-registered out-of-time holdout is the default view, the embargoed rolling backtests and the diagnostic single-split suites sit behind it, every recorded configuration can be explored fold by fold, and the Score tab applies the frozen holdout champion to the newest month of the panel.

The project includes a Docker-based CLI, a publicly deployed web console, collectors for registry/snapshot/advisory/install-statistics/healthscore/GitHub/GHArchive/Software Heritage data, a monthly panel of 2,053 plugins from January 2018 to June 2026 (102 months), a four-layer evaluation protocol with a label embargo and a pre-registered holdout, and an AI-powered explanation feature.

> **Dependency source of truth:** `pyproject.toml` is the source of dependency declarations.
> `requirements*.txt` files are generated lockfiles used for reproducible installs.

---

## 🔥 What CANARY Does Right Now

- ✅ Collects the Jenkins plugin registry (“universe snapshot”) as JSONL
- ✅ Collects per-plugin snapshot data
  - curated/offline mode for deterministic testing
  - real mode via the Jenkins plugins API
  - bulk mode over the registry
- ✅ Collects Jenkins advisories as JSONL
  - sample mode (offline / deterministic)
  - real mode via plugin snapshot → `securityWarnings` → advisory URLs
  - batch mode via `collect enrich`
- ✅ Collects the Jenkins Plugin Health Score dataset in bulk
- ✅ Batch-enriches plugins from the registry with snapshot + advisories + GitHub + healthscore + Software Heritage
- ✅ Collects historical GitHub activity windows from GH Archive via BigQuery
- ✅ Collects Software Heritage archival origin/visit/snapshot metadata
- ✅ Collects per-plugin monthly installation statistics from stats.jenkins.io
- ✅ Builds a static current-point feature bundle for scoring and reporting
- ✅ Builds a separate monthly time-bounded feature bundle for modeling
- ✅ Labels monthly feature rows with future advisory horizons
- ✅ Builds normalized advisory events for downstream analytics / ML
- ✅ Trains baseline ML models on labeled monthly rows, with an optional label embargo
- ✅ Attaches seven second-generation feature families to the panel from data already on disk (`tools/enrich_monthly_features.py`)
- ✅ Runs embargoed rolling-origin backtests and the pre-registered out-of-time holdout (`tools/rolling_backtest.py`)
- ✅ Scores the newest panel month with the frozen holdout champion (`tools/latest_forecast.py`) and shows drivers per plugin
- ✅ Provides AI-powered plain-English explanations of scores via Claude or ChatGPT
- ✅ Shows, for each holdout fold, the top-ranked plugins against the advisories that followed
- ✅ Runs tests, linting, fuzzing, and security checks in a consistent Docker environment

---

## 📌 Current Status

- Modeling is frozen at **v0.1.16**: no feature, threshold or hyperparameter of the reported
  configurations has changed since. v0.1.17 recorded the pre-registered out-of-time runs against
  that frozen code; v0.1.18 through v0.1.23 carry the web console reorganization,
  figures, sensitivity tooling, uncertainty and calibration reporting, documentation updates,
  dependency bumps and a runtime-image refactor. The recorded results are the ones reported in
  the praxis and archived on Zenodo.
- The panel covers 2,053 plugins over 102 months (January 2018 to June 2026; 209,406 plugin-months),
  built from one registry snapshot collected 2026-02-28. `tools/survivorship_audit.py` bounds what
  that fixed frame misses (7.5% of advisory/plugin pairs in the window name delisted plugins).
- The web console is organized by validation layer (Results / Score a plugin / Explore / PyPI cross-check / About);
  the stored-label diagnostics remain reachable at `?tab=ml`.
- Research status and the two-layer reading of the results are in the section of that name below.

---

## 🧜‍♀️ How CANARY Works

```mermaid
flowchart TB

    %% ---- Styles ----
    classDef source fill:#e1f5fe,stroke:#01579b,stroke-width:2px,color:#000;
    classDef collect fill:#fff9c4,stroke:#f9a825,stroke-width:2px,color:#000;
    classDef feature fill:#f3e5f5,stroke:#7b1fa2,stroke-width:2px,color:#000;
    classDef model fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px,color:#000;
    classDef output fill:#ffe0b2,stroke:#ef6c00,stroke-width:2px,color:#000;

    %% ---- Public sources ----
    subgraph SOURCES["Public Data Sources"]
        direction LR
        JENKINS["Jenkins<br/>Registry, Advisories<br/>& Install Statistics"]:::source
        GH["GitHub Archive"]:::source
        SWH["Software Heritage"]:::source
        META["Plugin Site / GitHub API<br/>Metadata (current state)"]:::source
    end

    %% ---- Collection ----
    COLLECT["CANARY Data Collection<br/>& Normalization"]:::collect

    %% ---- Two feature paths ----
    subgraph FEATURES["Feature Engineering"]
        direction LR

        CURRENT["Current-Point Features<br/><small>Live plugin scoring</small>"]:::feature

        MONTHLY["Monthly Time-Bounded Features<br/><small>Historical modeling</small>"]:::feature
    end

    %% ---- Research / model path ----
    TRAIN["Train & Evaluate Models<br/>XGBoost · LightGBM · Random Forest · Logistic Regression"]:::model

    %% ---- Scoring path ----
    SCORE["Near-Term Advisory<br/>Risk Score"]:::model

    %% ---- Outputs ----
    subgraph OUTPUTS["Analyst / Research Outputs"]
        direction LR
        SHAP["SHAP<br/>Feature Drivers"]:::output
        RANK["Ranked Plugin<br/>Triage List"]:::output
        WEB["Web Console / CLI"]:::output
        RESEARCH["Metrics · Ablations<br/>Case-Study Validation"]:::output
    end

    %% ---- Main flow ----
    SOURCES --> COLLECT
    COLLECT --> CURRENT
    COLLECT --> MONTHLY

    MONTHLY --> TRAIN
    TRAIN --> SCORE

    CURRENT --> SCORE

    SCORE --> SHAP
    SCORE --> RANK
    SCORE --> WEB

    TRAIN --> RESEARCH
```

---

## 📦 Project Structure

```text
├── canary/                         # Python package
│   ├── cli/                        # CLI entrypoint (`canary ...`), one module per command group
│   │   ├── collect.py              # `canary collect ...` (registry, snapshot, advisories, enrich, ...)
│   │   ├── build.py                # `canary build ...` (features, monthly features, labels, events)
│   │   ├── train.py                # `canary train ...` (baseline, feature-select)
│   │   └── score.py                # `canary score` / `canary score-ml`
│   ├── webapp.py                   # Web console WSGI app + routing (serves canary-score.com; runs locally via `canary-web`)
│   ├── web/                        # Web console internals
│   │   ├── ui.py                   # CSS and HTML renderers (presentation layer)
│   │   ├── charts.py / honest_viz.py # Server-rendered SVG charts for the validation-layer views
│   │   └── services.py             # Plugin-choice cache, live-commit lookup, rate-limit state
│   ├── plugin_aliases.py           # Canonical plugin-id aliasing used by CLI, scoring, and webapp
│   ├── collectors/                 # Data collectors
│   │   ├── github_plugin.py
│   │   ├── github_repo.py
│   │   ├── gharchive_history.py
│   │   ├── healthscore.py
│   │   ├── install_stats.py                # stats.jenkins.io monthly installation history
│   │   ├── jenkins_advisories.py
│   │   ├── plugin_snapshot.py
│   │   ├── plugins_registry.py
│   │   ├── software_heritage.py            # SWH REST API backend
│   │   ├── software_heritage_athena.py     # SWH bulk backend via AWS Athena
│   │   └── software_heritage_backend.py    # Backend dispatch (athena | api)
│   ├── build/                      # Dataset builders / normalizers
│   │   ├── advisories_events.py
│   │   ├── enrich_monthly.py        # Second-generation feature families (as-of each month)
│   │   ├── features_bundle.py
│   │   ├── monthly_labels.py
│   │   └── monthly_features.py
│   ├── train/
│   │   ├── baseline.py              # Model training; label embargo; window-feature exclusion
│   │   ├── feature_selection.py     # SHAP-based feature selection (H3 analysis)
│   │   ├── forecast.py              # Apply a frozen fold model to the newest panel month
│   │   └── registry.py              # Model registry (hyperparameters: data/processed/models/README.md)
│   └── scoring/
│       ├── baseline.py              # Heuristic scorer (explainable)
│       └── ml.py                    # ML-backed scorer
├── tools/                          # Analysis scripts and drivers (see tools/README.md)
├── crossval/pypi/                  # PyPI cross-ecosystem check (see crossval/pypi/README.md)
├── docs/
│   └── panel_extension_protocol.md # Pre-registered out-of-time protocol and its changelog
├── fuzzers/
│   └── jenkins_url_fuzzer.py
├── tests/
├── data/                           # Layout: data/README.md
│   ├── raw/                        # Collected raw artifacts (generated)
│   │   ├── registry/
│   │   ├── plugins/
│   │   ├── advisories/
│   │   ├── github/
│   │   ├── healthscore/
│   │   ├── jenkins_stats/
│   │   ├── gharchive/
│   │   ├── software_heritage_api/
│   │   ├── software_heritage_athena/       # 2025-10-08 export (the reported panel)
│   │   └── software_heritage_athena_2026/  # 2026-06-04 export (archival record; not in the reported results)
│   └── processed/                  # Derived datasets / features (generated)
│       ├── events/
│       ├── features/
│       ├── models/                 # Single-split runs (see data/processed/models/README.md)
│       ├── results/                # Analysis outputs; rolling_backtest/<run>/ holds the honest-layer runs
│       └── figures/
├── .github/
│   └── workflows/
├── DEPLOYMENT.md                   # Production deployment notes (canary-score.com)
├── Dockerfile
├── compose.yaml
├── Makefile
├── pyproject.toml
└── requirements*.txt               # Hash-locked lockfiles
```

### Data outputs (generated)

Raw:
- `data/raw/registry/plugins.jsonl` — plugin registry (the universe snapshot)
- `data/raw/plugins/<plugin>.snapshot.json` — plugin snapshot
- `data/raw/advisories/<plugin>.advisories.{sample|real}.jsonl` — advisories (per plugin)
- `data/raw/healthscore/plugins/plugins.healthscore.json` — bulk healthscore dataset
- `data/raw/github/<plugin>.*` — best-effort GitHub API payloads
- `data/raw/gharchive/windows/<start>_<end>.gharchive.jsonl` — historical GH Archive features by window
- `data/raw/gharchive/plugins/<plugin>.gharchive.jsonl` — historical GH Archive timeline per plugin
- `data/raw/gharchive/gharchive_index.json` — GH Archive collection run summary
- `data/raw/jenkins_stats/<plugin>.stats.json` — monthly installation history from stats.jenkins.io
- `data/raw/software_heritage_api/<plugin>.swh_{index|origin|visits|latest_visit|snapshot}.json` and `data/raw/software_heritage_athena/<plugin>.swh_athena_index.json` + `data/raw/software_heritage_athena/<plugin>.swh_athena_visits.jsonl` — Software Heritage metadata from API and Athena backends

Processed:
- `data/processed/events/advisories.jsonl` — normalized/deduped advisory events stream
- `data/processed/features/plugins.features.jsonl` — static current-point feature bundle
- `data/processed/features/plugins.features.csv` — CSV export of the static feature bundle
- `data/processed/features/plugins.features.summary.json` — static feature summary
- `data/processed/features/plugins.monthly.features.jsonl` — monthly time-bounded feature bundle
- `data/processed/features/plugins.monthly.features.csv` — CSV export of the monthly feature bundle
- `data/processed/features/plugins.monthly.features.summary.json` — monthly feature summary
- `data/processed/features/plugins.monthly.labeled.jsonl` — monthly features with future advisory labels
- `data/processed/features/plugins.monthly.labeled.csv` — CSV export of labeled monthly rows
- `data/processed/features/plugins.monthly.labeled.summary.json` — labeled monthly summary
- `data/processed/features/plugins.monthly.labeled.enriched.jsonl` (+ `.summary.json`) — the panel with the second-generation families attached (`tools/enrich_monthly_features.py`); input to the honest layer
- `data/processed/results/rolling_backtest/<run>/` — one directory per embargoed rolling-origin run (`rolling_backtest.json` plus a `fold_<YYYY-MM>/` directory per fold with the artifacts below)
- `data/processed/results/latest_forecast.json` — the frozen champion applied to the newest panel month (Score tab)
- `data/processed/models/<run>/metrics.json` — model metrics and selected feature columns
- `data/processed/models/<run>/model.joblib` — trained sklearn pipeline
- `data/processed/models/<run>/feature_columns.json` — ordered feature contract used by ML scoring
- `data/processed/models/<run>/test_predictions.csv` — held-out predictions ranked by predicted probability
- `data/processed/models/<run>/precision_at_k.json` — operational precision@k analysis and scenario results
- `data/processed/models/<run>/feature_selection.json` — SHAP-based feature selection results (H3 analysis)

### Feature outputs

- `build features` creates the broader **static current-point** dataset used for current scoring, reporting, and GUI workflows. This path can use present-day enriched metadata.
- `build monthly-features` creates the **monthly time-bounded** dataset used for model training and evaluation. This path is intentionally restricted to time-bounded feature families.
- `build monthly-labels` adds future advisory labels such as `label_advisory_within_6m` to the monthly rows.
- `train baseline` fits a baseline model from labeled monthly rows and writes reusable model artifacts for `score-ml` and the web console.

---

## 🗃️ Published Dataset & Model Artifacts (Zenodo)

The datasets, trained models and evaluation artifacts behind the reported results are archived
on Zenodo as versions of one record (the concept DOI below always resolves to the latest version):
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21970271.svg)](https://doi.org/10.5281/zenodo.21970271)

- **v0.1.15** — [10.5281/zenodo.21970272](https://doi.org/10.5281/zenodo.21970272) — the historical / diagnostic layer: all labeled monthly datasets
  (master plus the per-family ablation variants), the full saved model suite, the analysis
  result JSONs, and a sha256 manifest.
- **v0.1.17** — [10.5281/zenodo.22679867](https://doi.org/10.5281/zenodo.22679867) — adds the honest layer: the enriched panels (`enriched`, `enriched2`,
  `enriched_asof`, with their completion markers), the `_embargo` model suite, every
  rolling-backtest run directory (development sweep, pre-registered out-of-time runs,
  sensitivity runs), and `docs/panel_extension_protocol.md` as the provenance record.
  Quarantined `*_INVALID_*` / `*_PARTIAL_*` directories are excluded.

See each version's `DATASET_README.md` for the file inventory and the two-layer reading guide.

To reproduce reported results without re-running data collection:

1. Clone this repo at the tag matching the record version (e.g. `v0.1.17`).
2. Download the record, gunzip the feature files into `data/processed/features/`,
   and extract `models.tar.gz` / `results.tar.gz` into `data/processed/`.
3. Build the pinned container (`make build`) and run the version-drift self-check,
   which re-scores a saved model against its saved predictions:

   ```bash
   docker compose run --rm canary python tools/shap_single_model.py
   ```

   Expected: `max |diff| = 0.00e+00`.

4. Honest layer: `tools/rolling_backtest.py` reproduces any run directory from the enriched
   panel; the exact command lines are in `docs/panel_extension_protocol.md` and `tools/README.md`.

The bundle is produced by `tools/make_zenodo_bundle.sh`. All data derives from public
sources (Jenkins registry and advisories, GitHub Archive, Software Heritage, stats.jenkins.io
install statistics, plugin health scores) and is licensed CC-BY-4.0.

## ✅ Prerequisites

CANARY can run from a plain Python 3.12 virtual environment. Docker Compose remains supported for reproducible CI-like runs and local demos.

Required:
- Python 3.12+
- Internet access for dependency installation

Optional:
- Docker Desktop (includes Docker Engine and Docker Compose v2)

Local Python setup:

```bash
python -m pip install --require-hashes -r requirements.txt
python -m pip install --require-hashes -r requirements-dev.txt
```

Verify Docker install if you plan to use Compose:

```bash
docker --version
docker compose version
```

---

## 🚀 Quickstart

The examples below use Docker Compose. In a local Python environment, drop the `docker compose run --rm canary` prefix and run the `canary ...` command directly.

### 1) Build the image

```bash
docker compose build
```

### 2) Show CLI help

```bash
docker compose run --rm canary canary --help
```

### 3) Start the local web console

```bash
docker compose up canary-web
```

Then open:
- `http://localhost:8000`

With a local Python environment, you can also run:

```bash
canary-web
```

The web console is publicly deployed at **[canary-score.com](https://canary-score.com)** and can also be run locally. It provides:
- **Results** — the four validation layers, with the pre-registered out-of-time holdout as the default view: leaky-versus-embargoed comparison, the 16-fold ROC timeline against the 0.55 criterion, the holdout gain curve, and per-fold top-25 lists against the advisories that followed
- **Score a plugin** — the CANARY forecast for any plugin from the frozen holdout champion applied to the newest panel month (rank and share of the panel, the uncalibrated score, feature drivers), its honest track record across every forecast date, and current-state context signals labelled as not validated
- **Explore** — pick a layer, configuration and fold; metrics, fold-aggregated feature drivers with sign agreement, gain and ROC curves, and the top-25 case study for that run
- **PyPI cross-check** — the second-ecosystem replication of the advisory-history family under the same embargoed protocol
- **About** — how the layers relate and how to read a rank

The stored-label diagnostics (the 64-configuration single-split suite and its legacy case study) remain reachable at `?tab=ml` and `?tab=casestudy`. `CANARY_WEB_OFFLINE=1` runs the console without live GitHub lookups or AI explanations, for demos.

You can also run it directly inside the container with:

```bash
docker compose run --rm --service-ports canary-web
```

Deployment of the public instance is documented in [`DEPLOYMENT.md`](DEPLOYMENT.md).

### 4) Collect the plugin registry

```bash
docker compose run --rm canary canary collect registry --real
```

Writes:
- `data/raw/registry/plugins.jsonl`

Sanity check for duplicate plugin IDs:

```bash
docker compose run --rm canary python - <<'PY'
import json
pids=[]
for line in open("data/raw/registry/plugins.jsonl", "r", encoding="utf-8"):
    if line.strip():
        pids.append(json.loads(line)["plugin_id"])
print("lines:", len(pids))
print("unique:", len(set(pids)))
PY
```

### 5) Batch-enrich plugins (recommended path)

Run all main collection stages for a smaller batch:

```bash
docker compose run --rm canary canary collect enrich --real --max-plugins 25
```

Run a larger batch:

```bash
docker compose run --rm canary canary collect enrich --real --max-plugins 200
```

Stage-specific examples:

```bash
docker compose run --rm canary canary collect enrich --real --only snapshot   --max-plugins 200
docker compose run --rm canary canary collect enrich --real --only advisories --max-plugins 200
docker compose run --rm canary canary collect enrich --real --only github     --max-plugins 200
docker compose run --rm canary canary collect enrich --real --only healthscore
docker compose run --rm canary canary collect enrich --real --only software-heritage --max-plugins 200
```

### 6) Collect a single plugin snapshot

Curated snapshot (offline):

```bash
docker compose run --rm canary canary collect plugin --id cucumber-reports
```

Real snapshot:

```bash
docker compose run --rm canary canary collect plugin --id cucumber-reports --real
```

### 7) Collect advisories for a single plugin

Sample mode:

```bash
docker compose run --rm canary canary collect advisories --plugin cucumber-reports --out-dir data/raw/advisories
```

Real mode:

```bash
docker compose run --rm canary canary collect advisories --plugin cucumber-reports --real --data-dir data/raw --out-dir data/raw/advisories
```

### 8) Collect healthscores (bulk)

```bash
docker compose run --rm canary canary collect healthscore
```

Writes:
- `data/raw/healthscore/plugins/plugins.healthscore.json`

### 9) Build normalized advisory events

```bash
docker compose run --rm canary canary build advisories-events
```

Writes:
- `data/processed/events/advisories.jsonl`

### 10) Build static features

```bash
docker compose run --rm canary canary build features
```

Writes:
- `data/processed/features/plugins.features.jsonl`
- `data/processed/features/plugins.features.csv`
- `data/processed/features/plugins.features.summary.json`

### 11) Build monthly time-bounded features

```bash
docker compose run --rm canary canary build monthly-features --start 2024-01 --end 2025-12
```

Writes:
- `data/processed/features/plugins.monthly.features.jsonl`
- `data/processed/features/plugins.monthly.features.csv`
- `data/processed/features/plugins.monthly.features.summary.json`

### 12) Label monthly rows for ML

```bash
docker compose run --rm canary canary build monthly-labels
```

Writes:
- `data/processed/features/plugins.monthly.labeled.jsonl`
- `data/processed/features/plugins.monthly.labeled.csv`
- `data/processed/features/plugins.monthly.labeled.summary.json`

### 13) Train a baseline model

```bash
docker compose run --rm canary canary train baseline --model logistic
```

The default target is `label_advisory_within_6m`, and the default output directory is:
- `data/processed/models/baseline_6m`

Available model names are `logistic`, `random_forest`, `xgboost`, and `lightgbm`.
`xgboost` and `lightgbm` require their optional packages to be installed. Hyperparameters are
fixed in `canary/train/registry.py` and listed in `data/processed/models/README.md`; `--embargo`
rebuilds training labels as of the forecast date (the honest protocol).

### 14) Score a plugin with the heuristic scorer

```bash
docker compose run --rm canary canary score cucumber-reports --real --json
```

Output includes:
- final numeric score
- human-readable reasons
- raw feature values

### 15) Score a plugin with a trained ML model

```bash
docker compose run --rm canary canary score-ml cucumber-reports --model-dir data/processed/models/baseline_6m --json
```

Output includes:
- predicted advisory risk score
- risk category
- top contributing features
- feature vector aligned to the trained model contract

---

## 📚 Historical GitHub Activity via GH Archive (BigQuery)

CANARY includes a first-class collector for historical GitHub activity windows pulled from GH Archive via BigQuery. The collector writes CANARY-style JSON artifacts under `data/raw/gharchive/` so the historical data lines up with the rest of the project.

### 1) One-time local setup (Google Cloud CLI + ADC)

Install Google Cloud CLI, then initialize and authenticate:

```bash
gcloud --version
gcloud init
gcloud config set project <YOUR_PROJECT_ID>
gcloud services enable bigquery.googleapis.com --project <YOUR_PROJECT_ID>
gcloud auth application-default login
gcloud auth application-default set-quota-project <YOUR_PROJECT_ID>
```

Install the Python dependency in the environment that will run the collector:

```bash
pip install google-cloud-bigquery
```

### 2) Make sure plugin snapshots exist

The GH Archive collector uses plugin snapshots to resolve plugins to GitHub repositories.

```bash
docker compose run --rm canary canary collect enrich --real --only snapshot --max-plugins 200
```

Or for one plugin:

```bash
docker compose run --rm canary canary collect plugin --id cucumber-reports --real
```

### 3) Collect historical windows

Example: full registry, full year, 30-day windows, 1% sample:

```bash
docker compose run --rm canary canary collect gharchive \
  --registry-path ./data/raw/registry/plugins.jsonl \
  --start 20250101 \
  --end 20251231 \
  --bucket-days 30 \
  --sample-percent 1.0 \
  --max-bytes-billed 600000000000 \
  --overwrite
```

Single-plugin example:

```bash
docker compose run --rm canary canary collect gharchive \
  --plugin cucumber-reports \
  --start 20250101 \
  --end 20250331 \
  --bucket-days 30
```

Writes:
- `data/raw/gharchive/windows/<start>_<end>.gharchive.jsonl`
- `data/raw/gharchive/plugins/<plugin>.gharchive.jsonl`
- `data/raw/gharchive/gharchive_index.json`

Each record includes a plugin id, repo name, time window, and historical activity features such as:
- pushes / committers / active days
- PR open / close / merge counts
- issue open / close / reopen counts
- merge / close latency proxies
- churn / owner concentration / security-label proxy

### 4) Practical notes on cost and sampling

- Queries are executed window-by-window, which keeps collection manageable and easier to reason about.
- `--max-bytes-billed` is your main safety rail for BigQuery cost control.
- `--sample-percent 1.0` means **1% TABLESAMPLE**, not 100%.
- In practice, scan volume has scaled primarily with **time range**, while adding more plugins mainly increased matches returned.

### 5) Fallback behavior

If a snapshot lacks an explicit GitHub repo mapping, you can optionally fall back to the common `jenkinsci/<plugin>-plugin` naming convention:

```bash
docker compose run --rm canary canary collect gharchive \
  --start 20250101 \
  --end 20250331 \
  --allow-jenkinsci-fallback
```

---

## 🧪 Running Tests

```bash
pytest -ra
```

Docker equivalent:

```bash
docker compose run --rm canary pytest
```

Generate HTML coverage:

```bash
docker compose run --rm canary pytest --cov-report=html
```

Then open `htmlcov/index.html`.

---

## 🧹 Linting & Formatting

Fix lint issues Ruff can auto-fix:

```bash
ruff check . --fix
```

Docker equivalent:

```bash
docker compose run --rm canary ruff check . --fix
```

Format code:

```bash
ruff format .
```

Docker equivalent:

```bash
docker compose run --rm canary ruff format .
```

---

## 🔐 Security & Supply Chain Notes

CANARY aims to be reproducible and supply-chain aware:

- dependencies are hash-locked (`requirements*.txt`) and installed with `--require-hashes` in containers / CI
- vulnerability auditing runs in Docker to reduce OS-specific drift
- GitHub Actions are pinned to commit SHAs where practical
- OpenSSF Scorecard is enabled to track supply-chain posture over time

---

## 🧠 How Scoring Works

The CANARY score ranks plugins by near-term advisory risk: whether a plugin is more or less likely than its peers to be named in a Jenkins security advisory in the six calendar months after the observation month. The label is a *published advisory*, which is not the same as a vulnerability being present; advisories are written where people are looking, so the score forecasts where advisories will be published.

**The validated forecast (Score tab).** `tools/latest_forecast.py` applies the frozen holdout champion (logistic regression over the activity-recency clocks and contributor-dynamics families, trained on months before 2025-11 with labels as known 2025-12) to the newest month of the panel. Nothing is retrained and no label is read. The output per plugin is its rank and share of the 2,053-plugin panel, the model's raw score (a probability output in [0, 1] that is **not calibrated**; the validated use is the ranking), and the feature drivers with their direction. The Score tab also shows the plugin's honest track record: its percentile at every recorded forecast date.

**Key input signals of the honest-layer models** (all as-of the observation month):

- **Activity recency clocks** (GH Archive) — days since the last human push, any push, release, pull request opened/merged/reviewed, issue opened, tag created
- **Contributor dynamics** (GH Archive) — active humans in trailing windows, newcomers, departures, turnover, top-contributor share
- **Install base** (stats.jenkins.io) — scale, trend and ecosystem rank, one-month publication lag respected

The first-generation families (advisory history, GH Archive monthly counts, Software Heritage snapshot and revision signals, registry metadata) are the inputs to the stored-label diagnostic layer; under the embargo they fall to the base rate (see Research Status).

**Current-state context.** The Score tab also shows present-day heuristic signals (dependency advisories, governance files, security warnings). These are labelled *not validated*: they come from the static current-point feature bundle, which no reported model uses.

The `canary score-ml` CLI path loads any trained model from `data/processed/models/<run>/`, builds a current feature vector from collected raw data, and returns the score, top drivers, and the aligned feature vector.

---

## 🔬 Research Status

CANARY was developed as a Doctor of Engineering praxis at The George Washington University.
The praxis manuscript is complete and the defense is scheduled for January 2027.

**Read the results as two layers.** A label-leakage audit (August 2026) showed that the
original chronological-split headline was structurally optimistic for this task: entity-level
label overlap between training and test observations of the same plugin, plus advisory-label
maturity, let the model recover test-window advisories from training labels. Those numbers are
kept as the **historical / diagnostic layer**; the **honest layer** below is the reported result.

**Honest layer (embargoed rolling-origin backtests — the reported result):**

- Protocol: at every fold, training labels are rebuilt using only advisories published before the
  fold's scoring date (the label embargo); 13 non-overlapping folds 2023-05 → 2025-05, 53,378
  test plugin-months, 760 advisory-positive; pooled metrics over all folds' predictions.
- Development sweep (19 declared configurations): activity-recency clocks + contributor dynamics
  (logistic) **pooled ROC-AUC 0.638**, AP lift 2.16×; clocks + install base (XGBoost) 0.632, the
  only configuration ≥ 0.55 in all 13 folds; clocks alone (logistic) 0.627. Advisory recurrence,
  security-keyword activity and Software Heritage visit deltas score at or below chance.
- **Pre-registered out-of-time evaluation** (`docs/panel_extension_protocol.md`, committed on
  2026-08-30, before the labels for the holdout months were built on 2026-09-02; a retrospective
  temporal holdout of three folds 2025-07 → 2025-12, 127 positives, each configuration run
  once): champion **0.670** (AP lift 3.8×), clocks + install base 0.628,
  clocks alone 0.638 — every fold above the pre-specified 0.55 criterion. One encoding defect
  found by the reproduction check is disclosed in the protocol with a pre-declared sensitivity
  run (dev +0.005, out-of-time −0.002).
- Uncertainty and calibration (`tools/honest_uncertainty.py`, recorded predictions only): plugin-level
  bootstrap intervals clear 0.55 for every declared configuration on the development folds
  (champion 0.638 [0.585, 0.690]); on the holdout the champion's interval is [0.565, 0.764], the
  runner-up's [0.552, 0.697] and the baseline's [0.545, 0.723]. The scores are rankings, not
  probabilities: the logistic champion's mean score is 0.50 against an observed rate of 0.014
  (Brier skill −18, ECE 0.48), so no honest-layer score should be read as a probability.
- Interpretation: weak but measurable discrimination, validated out of time — not strong
  operational triage. Top-25 precision stays at 4–12% against a ~1% base rate; CANARY is a triage
  signal, not evidence that a component is vulnerable.

**Historical / diagnostic layer (standard chronological split; not deployment-valid):**

- XGBoost, Advisory + Software Heritage features, time split, window features excluded:
  AP 0.583 / ROC-AUC 0.930 on the May–June 2025 window (4,106 rows, 77 positives). Under the
  embargo protocol the same configuration scores AP 0.019 / ROC-AUC ≈ 0.5 — the entire headline
  rests on 105 training labels (0.06%) that depended on test-window advisories.
- The full 64-model suite and its `_embargo` twin are retained so the inflation can be reproduced
  configuration by configuration (`data/processed/results/embargo_suite_comparison.csv`).
- Case-study validation (23 of 25 top-ranked predictions confirmed) and the 92.4% feature-selection
  retention (H3) belong to this layer and are reported as such. H3 is reported as not validated:
  on the embargoed retrain of the same model the top 15 features kept 87.8% of the full model's
  average precision, below the 90% criterion, with the full model at chance (ROC-AUC 0.491). The
  family comparison at the honest layer is related evidence and does not change that verdict:
  the 9-feature clock family alone matches or exceeds the 45-feature all-families model (pooled
  AP ratio 1.05 logistic, 1.30 XGBoost). The holdout case study (top-25 per fold against the advisories
  that followed) confirms 5 of 75 slots, consistent with the ~1% base rate and a 4-12% top-25 precision.

---

## 🗺️ Roadmap

- [x] CLI scaffold (`collect`, `score`) with Docker Compose workflow
- [x] Plugin snapshot collection (curated + `--real` via Jenkins plugins API)
- [x] Plugin registry collection (`collect registry`)
- [x] Advisory collection (sample + real)
- [x] Healthscore bulk collector
- [x] Historical GH Archive collector integrated into the main workflow
- [x] Baseline scoring with explainable features
- [x] Add GitHub signals as first-class collectors in `collect enrich`
- [x] Build monthly advisory labels for ML training
- [x] Train baseline ML models from labeled monthly features
- [x] Add ML-backed plugin scoring with SHAP feature drivers
- [x] Feature selection study (H3 analysis) across model families
- [x] Operational precision@k analysis and scenario evaluation
- [x] Deploy publicly accessible web console (canary-score.com)
- [x] AI-powered plain-English score explanations (Claude / ChatGPT)
- [x] Case study: top-ranked predictions vs. the advisories that followed (stored-label layer, then per holdout fold)
- [x] Complete 64-model experiment matrix across 4 algorithms × 8 feature sets × 2 evaluation strategies
- [x] Label-leakage audit; label embargo in the core training path; embargoed twin of the full suite
- [x] Second-generation feature families from data already on disk; embargoed rolling-origin backtests (13 folds)
- [x] Pre-registered out-of-time holdout (three folds, July to December 2025) with disclosed sensitivity runs
- [x] Panel extended to June 2026 (102 months); install-statistics collector
- [x] Web console reorganized by validation layer; frozen-champion forecast on the newest month
- [x] Dataset and model artifacts archived on Zenodo (two versions, two-layer reading guide)
- [x] PyPI cross-ecosystem check of the advisory-history family under the embargoed protocol
- [x] Survivorship audit of the fixed registry frame against the public advisory archive
- [x] Bootstrap intervals (plugin-level) and reliability analysis for the honest layer from recorded predictions: the scores are rankings, not calibrated probabilities
- [ ] PyPI with the activity, contributor and install-base families (the ecosystem-inversion test)
- [ ] Monthly registry frame (delisted plugins inside the sampling frame)
- [ ] Post-hoc calibration (Platt or isotonic, fitted on development folds) and a declared threshold against a review budget
- [ ] Longitudinal drift analysis as new advisories are published
- [ ] Severity-aware scoring (weight predictions by expected CVSS)

---

## 🧯 Troubleshooting

### Registry has duplicates (`unique << lines`)

If you see far fewer unique `plugin_id`s than lines in `plugins.jsonl`, downstream bulk collection will only cover that smaller set. Re-run `collect registry --real` and verify uniqueness with the snippet above.

### `FileNotFoundError` for `--registry-path`

If the file exists in the repo but the command cannot find it, double-check the relative path you passed inside the containerized working directory. For example, this commonly works:

```bash
--registry-path ./data/raw/registry/plugins.jsonl
```

### Rebuild if Docker cached something weird

```bash
docker compose build --no-cache canary
```

---

## 🎤 Talks and Coverage

- **SCORED '26** (Software Supply Chain Offensive Research and Ecosystem Defenses, co-located with OpenSSF Community Day Europe, Prague, 6 October 2026): *Canary in the Code Mine: Predictive Risk Scoring for Open-Source Supply Chain Security* — [recording](https://www.youtube.com/watch?v=im2n_blOmoU) (22 min, including Q&A). The talk covers the label-leakage finding (0.93 ROC-AUC to chance under embargoed labels), the four validation layers, and the pre-registered out-of-time result.
- OpenSSF's [Community Day Europe 2026 recap](https://openssf.org/blog/2026/11/06/openssf-community-day-europe-2026-driving-systemic-security-and-operational-resilience-in-open-source/) lists the talk in its SCORED track summary.
- Andrew Nesbitt's [This Week in Package Management, 10 October 2026](https://nesbitt.io/2026/10/10/this-week-in-package-management.html) wrote it up in one line: "A ROC-AUC of 0.96 turned out to come from a label leak," with 0.67 out of time under a pre-registered protocol.

## 📖 How to Cite

If you use CANARY in academic work, please cite it using the metadata in [`CITATION.cff`](CITATION.cff).
GitHub displays a **Cite this repository** button on the repository home page that generates APA and BibTeX entries automatically.

---

## 📄 License

Apache-2.0

---

## 🤖 AI Use Attribution

Portions of this project were developed with assistance from generative AI tools, including ChatGPT, Copilot and Claude. AI assistance was used to support software development activities such as code generation, refactoring, debugging, test development, and documentation drafting.

All AI-assisted code was reviewed, tested, and integrated by the author. The author remains responsible for the design decisions, implementation, validation, interpretation of results, and ability to explain the code and methodology to academic advisors, course instructors, and defense committee members.

---

## ⚠️ Disclaimer

This is a research prototype. Scores are **not** security guarantees and should not be used as the sole basis for operational risk decisions.

---

## 👤 Author

**Timothy Brennan**
