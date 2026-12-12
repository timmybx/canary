# Changelog

All notable changes to this project will be documented in this file.

This project follows a lightweight adaptation of “Keep a Changelog”.
(Research prototype: entries focus on features, data pipeline changes, and scoring behavior.)

## [Unreleased]

### Added
- **Web console: holdout outcomes page.** The "advisory outcomes" count on the Results and Explore tabs now links to a new page (`/?tab=outcomes`) that lists every positive plugin-month of the recorded out-of-time holdout, with the plugin's rank that month and the Jenkins advisory and SECURITY issues behind its label, each linked to jenkins.io. The page states what the count measures: the 127 outcomes are positive plugin-months from 51 plugins named in 7 Jenkins security advisories (63 SECURITY issues), because a plugin is scored in each month of a fold and one advisory can make several rows positive. Rows can be ordered by fold and month, by rank or by plugin, and the ranks of the other recorded configurations are one click away. Display only: the page reads the recorded fold predictions and the local advisory files, and no model, label or recorded number changes. New `honest_viz.positive_rows`, `webapp._load_holdout_outcomes` and `ui._render_outcomes_tab`, with tests in `tests/test_honest_viz.py`.

### Changed
- **Praxis cross-references refreshed.** Section and table pointers in `tools/README.md`, `crossval/pypi/README.md` and in comments and docstrings (`canary/build/enrich_monthly.py`, `canary/train/baseline.py`, `canary/scoring/ml.py`, `tools/brier_score.py`, `tools/make_figures.py`, `tools/shap_consistency.py`, `tools/shap_single_model.py`) now match the current praxis numbering. The holdout outcomes page and its docstrings now write "plugin-months" with a hyphen, matching the rest of the console and the praxis. Wording only; no behavior change.
- **`tools/make_figures.py`: cleaner single-model SHAP figure.** `shap_single.png` no longer prints the repository model identifier in its title, its legend lists only the feature families that have a bar, and a legend entry now explains the faded bars (weak direction, |r| below the threshold recorded in the JSON). The plotted values are unchanged.
- **`tools/make_figures.py`: `--h1-only` for the H1 forest plot.** `h1_forest.png` can now be drawn with only the three factors H1 names (stale releases, small team, either), dropping the supplementary commit-staleness and off hours rows. This is the form the praxis uses for Figure 4-4. The default six-row figure is unchanged.

### Fixed
- **Type check under scikit-learn 1.10.** `roc_auc_score` results in `canary/train/baseline.py` and `canary/train/oot_sensitivity.py` are narrowed to `float` with `typing.cast` before conversion. scikit-learn 1.10 widened the function's inferred return type, and Pyright rejected `float(...)` on it (#482). Runtime behavior and recorded results are unchanged.

## [0.1.22] - 2026-12-02

### Added
- **Tests for the live GitHub commit date lookup.** `tests/test_webapp_services.py` gains five tests for the web console's `_fetch_live_commit_date` helper (#441): author date formatting, fallback to the committer date, a retry with the bare repository name after a failed lookup, a `None` result for unusable payloads, and rejection of an unsafe plugin id before any network call. All of them stub `urlopen`, so no live GitHub request is made.

### Changed
- **Runtime dependency declarations and lockfiles updated.** Direct dependency floors moved to: `boto3` 1.43.126→1.44.18 (#419, #421, #423, #425, #428, #432, #433, #434, #439, #442, #444, #447, #452, #454, #455, #458, #460, #463, #467, #470), `cryptography` 50.0.2→51.0.0 (#468), `numpy` 2.5.4→2.5.5 (#429), and `pandas` 3.1.1→3.1.2 (#462). Notable transitive runtime updates include `botocore` 1.43.126→1.44.18, `certifi` 2026.10.23→2026.11.20, `google-api-core` 2.43.2→2.44.0, `google-auth` 2.62.1→2.63.1, `grpcio`/`grpcio-status` 1.85.1→1.86.0, `narwhals` 2.28.0→2.30.0, `opentelemetry-api` 1.45.2→1.45.3, `packaging` 26.3→26.4, and `soupsieve` 4.0.1→4.1.4. Lockfiles were regenerated in #418, #424, #430, #436, #446, #461, #466.
- **Development and build dependencies updated.** Dev/build tooling updates include `ruff` 0.17.4→0.17.6 (#426, #437), `ruff-pre-commit` 0.17.4→0.17.6 (#427, #438), the `typos` pre-commit hook 1.52.0→1.53.0 (#420, #422, #464), `pip-tools` 7.6.2→7.7.0 (#431), `mutmut` 3.8.1→3.10.0 (#457, #469), and `pyinstaller-hooks-contrib` 2026.9→2026.10. Notable transitive dev updates include `cachecontrol` 0.14.4→0.15.0, `coverage` 7.17.2→7.18.0, `cyclonedx-python-lib` 11.12.0→11.14.0, `filelock` 4.2.9→4.3.2, `fonttools` 4.68.0→4.69.1, `markdown-it-py` 4.2.0→4.3.0, `platformdirs` 4.14.5→4.14.9, `python-discovery` 1.9.4→1.9.9, `pyyaml` 6.0.3→6.0.4, and `virtualenv` 21.15.5→21.15.14.
- **Pinned CI actions and container images updated.** `ossf/scorecard-action` advanced to v2.6.0 (#435), `docker/scout-action` to v1.30.0 (#443), `github/codeql-action` moved to v4.39.5 (#440, #453), and `zizmor-action` moved to v0.9.2 (#445, #449). The pinned `python:3.12-slim` digest was refreshed three times (#450, #451, #456), landing on the latest reviewed digest in both Docker stages, and the ClusterFuzzLite `base-builder-python` digest was refreshed three times (#448, #459, #465).

## [0.1.21] - 2026-11-08

### Added
- **Talks and coverage section in the README.** The new section documents the SCORED '26 talk recording (*Canary in the Code Mine: Predictive Risk Scoring for Open-Source Supply Chain Security*, OpenSSF Community Day Europe, Prague) and coverage from OpenSSF's Community Day Europe 2026 recap and This Week in Package Management, including the reported validation findings.

### Changed
- **Feature-family rationale documented and SHAP figure clarified.** `data/README.md` now mirrors praxis Table 3-1 with the supporting literature behind each feature family, and the advisory-source README grounds its recency features with corrected and extended references (Shahzad et al., 2012; Alexopoulos et al., 2022). The honest-layer SHAP figure caption now states which model the bars come from (the XGBoost runner-up) and what the clock colours mean (coefficient sign in the logistic regression on the same columns), with the install-base family labelled as collinear columns with no direction read from either model.
- **Runtime dependency declarations and lockfiles updated.** Direct dependency floors moved to: `boto3` 1.43.120→1.43.126 (#394, #398, #399, #406, #413, #416), `google-cloud-bigquery` 3.46.2→3.47.0 (#397), and `pandas` 3.1.0→3.1.1 (#407). Notable transitive runtime updates include `botocore` 1.43.120→1.43.126, `grpcio`/`grpcio-status` 1.84.1→1.85.1, `narwhals` 2.27.1→2.28.0, `opentelemetry-api` 1.45.1→1.45.2, `soupsieve` 3.0.4→4.0.1, and `threadpoolctl` 3.7.0→3.8.0. Lockfiles were regenerated in #396, #400, #411.
- **Development and build dependencies updated.** Dev/build tooling updates include `ruff` 0.17.3→0.17.4 (#414), `ruff-pre-commit` 0.17.3→0.17.4 (#415), the `typos` pre-commit hook 1.51.1→1.52.0 (#403), and `pip` 26.2.2→26.3 (#402). Notable transitive dev updates include `filelock` 4.2.4→4.2.9, `fonttools` 4.67.0→4.68.0, `msgpack` 1.2.3→1.2.4, `nodeenv` 1.11.0→1.12.0, `platformdirs` 4.13.5→4.14.5, `python-discovery` 1.6.4→1.9.4, and `virtualenv` 21.14.13→21.15.5.
- **Pinned CI actions and container images updated.** `docker/scout-action` advanced to v1.29.0 (#395), the `docker/login-action` digest was refreshed (#409), `github/codeql-action/upload-sarif` moved to v4.39.3 (#405, #408), and `zizmor-action` moved to v0.8.1 (#404). The pinned `python:3.12-slim` digest was refreshed four times (#401, #410, #412, #417), landing on the latest reviewed digest in both Docker stages.

## [0.1.20] - 2026-10-28

### Added
- **`tools/survivorship_audit.py`: a sampling-frame audit for advisory coverage.** The new tool quantifies the registry-snapshot survivorship gap by crawling the Jenkins security advisory archive, extracting plugin mentions, and counting advisory/plugin pairs whose plugin is absent from the fixed 2026 registry frame. It cross-checks against the Update Center warnings feed, writes a JSON summary and per-pair CSV under `data/processed/results/`, caches pages for offline reruns, and restricts fetches to an allowlisted set of jenkins.io hosts.
- **`tools/make_figures.py`: data-free leakage and validation-layer schematics.** Two new figures were added for the methods narrative: `leakage_timeline.png` (stored-label vs embargoed-label timing around a forecast date) and `eval_layers.png` (the four validation layers as train/test calendar cuts). Both are registered in `FIGURES` and documented in `tools/README.md`.
- **`tools/honest_uncertainty.py` and honest-layer reliability outputs.** A new post-processing tool computes plugin-level cluster-bootstrap 95% intervals for pooled ROC-AUC, AP and AP lift from recorded predictions (no retraining), plus Brier skill, ECE, and a decile reliability table. It writes `data/processed/results/honest_uncertainty.json`, and `tools/make_figures.py` gains `honest_reliability` to visualize calibration.

### Changed
- **Web console honest layer: uncertainty and calibration are first-class outputs.** The honest tab now includes an "Uncertainty and calibration" card populated from `honest_uncertainty.json`, with added tooltips for score, confidence interval, Brier skill, and ECE. Forecast/About copy now states explicitly that CANARY scores are ranking values (not calibrated probabilities), matching the observed holdout base-rate context.
- **Documentation refreshed for the current validation state and tooling.** Project and data READMEs were updated to reflect the 102-month panel, the four-layer embargoed evaluation protocol (including the pre-registered holdout), expanded tooling surface (including survivorship and latest-forecast utilities), model artifact documentation, and the honest-layer uncertainty/calibration interpretation.
- **Runtime dependency declarations and lockfiles updated.** Direct dependency floors moved to: `boto3` 1.43.114→1.43.120 (#363, #365, #372, #376, #383, #390), `google-cloud-bigquery` 3.46.1→3.46.2 (#357), `pandas` 3.0.6→3.1.0 (#374), `pyasn1` 0.6.4→0.6.5 (#388), and `shap` 0.53.0→0.54.1 (#361). Notable transitive runtime updates include `botocore` 1.43.114→1.43.120, `certifi` 2026.7.22→2026.10.23, `googleapis-common-protos` 1.75.5→1.76.0, `grpcio`/`grpcio-status` 1.84.0→1.84.1, `pycparser` 3.11→3.12, `s3transfer` 0.19.2→0.19.3, and `soupsieve` 3.0.2→3.0.4. Lockfiles were regenerated in #362, #367, #382.
- **Development and build dependencies updated.** Python's minimum supported patch release is 3.12.15→3.12.16 (#387). Dev/build tooling updates include `pytest` 9.1.1→9.2.0 (#391), `ruff` 0.17.0→0.17.3 (#358, #377, #385), `ruff-pre-commit` 0.17.0→0.17.3 (#359, #379, #386), `validate-pyproject` 0.26→0.27 (#375), `pip` 26.2.1→26.2.2 (#364), `setuptools` 84.0.0→84.2.1 (#366), and `pyinstaller-hooks-contrib` 2026.8→2026.9.
- **Pinned CI actions and container images updated.** `actions/setup-python` advanced to v7.1.0 (#373), `docker/scout-action` to v1.28.0 (#371, #389), `docker/login-action` digest was refreshed (#381), `github/codeql-action/upload-sarif` moved to v4.39.1 (#370), and `zizmor-action` moved to v0.8.0 (#380). The pinned `python:3.12-slim` digest was refreshed four times (#368, #369, #378, #384), landing on the latest reviewed digest in both Docker stages.

### Fixed
- **Baseline DataFrame indexing test uses explicit positional access.** `tests/test_train_baseline.py` now uses `df.iat[0, 0]` instead of chained Series indexing in `test_rows_to_matrix_basic`, avoiding label/typing ambiguity with modern pandas/pyright while preserving test intent.

## [0.1.19] - 2026-10-15

### Changed
- **Docker: the runtime image carries only the application's locked runtime dependencies.** The `runtime` stage (the image Render deploys and CI scans) is now built from the base image rather than from the `development` stage, so it installs `requirements.txt` only. The development stage is unchanged and still carries `requirements-dev.txt` (pytest, ruff, pyright, bandit, pip-audit, pip-tools, pre-commit, mutmut, atheris, matplotlib and their transitive dependencies), the test suite and `jq`; none of that is needed to serve the web console or run the CLI, and every shipped package is surface a container scanner has to track. The runtime stage keeps `libatomic1`/`libgomp1` (xgboost, lightgbm) and `rsync` (Render disk synchronisation), performs the hash-checked install with the pinned build tooling, and uninstalls `pip` and `wheel` afterwards. The CI smoke tests (`canary --help`, `import canary.webapp`) exercise this image. No application behaviour changes.
- **Runtime dependency declarations and lockfiles updated.** Direct dependencies: `boto3` 1.43.102→1.43.114 (#342, #344, #351, #353, #354), `google-cloud-bigquery` 3.45.2→3.46.1, `cryptography` 50.0.1→50.0.2, `numpy` 2.5.3→2.5.4 (#347), `python-dotenv` 1.2.3→1.2.4, and `shap` 0.52.0→0.53.0. Transitive runtime dependencies: `botocore` 1.43.102→1.43.114, `charset-normalizer` 3.5.1→3.5.2, `google-cloud-core` 2.7.0→2.8.0, `google-resumable-media` 2.10.2→2.11.0, `googleapis-common-protos` 1.75.4→1.75.5, `narwhals` 2.26.0→2.27.1, `opentelemetry-api` 1.44.0→1.45.1, `proto-plus` 1.28.4→1.29.0, `pycparser` 3.0→3.11, and `soupsieve` 2.10→3.0.2. The Copilot-authored refresh in #342 supplied the coordinated constraint and lockfile changes; #350 regenerated the lockfiles after later Renovate updates.
- **Development and build dependencies updated.** Python's minimum supported patch release is 3.12.14→3.12.15 (#343). `ruff` 0.16.9→0.17.0 (#345), `pre-commit` 4.6.2→4.7.0 (#352), `pip-tools` 7.6.1→7.6.2, `pyinstaller-hooks-contrib` 2026.7→2026.8, `filelock` 4.0.3→4.1.1, `fonttools` 4.66.0→4.66.1, `identify` 2.6.19→2.6.20, `iniconfig` 2.3.0→2.3.1, `msgpack` 1.2.2→1.2.3, `nodeenv` 1.10.0→1.11.0, `platformdirs` 4.11.12→4.13.0, `python-discovery` 1.6.1→1.6.2, `setproctitle` 1.3.7→1.3.8, `tomli` 2.4.1→2.5.0, and `virtualenv` 21.12.1→21.14.7. Pre-commit hooks moved from `ruff-pre-commit` 0.16.9→0.17.0 (#332, #346) and `typos` 1.50.3→1.51.1 (#338).
- **Pinned CI actions and container images updated.** `docker/scout-action` 1.24.0→1.26.0 (#331), `actions/upload-artifact` 7.0.1→7.0.2 (#339), `ossf/scorecard-action` 2.4.4→2.5.0 (#348), `github/codeql-action` 4.38.2→4.39.0 (#340, #356), and `zizmor-action` 0.6.4→0.7.0 (#355). Renovate refreshed the pinned `python:3.12-slim` digest five times (#333, #334, #336, #337, #341) and the OSS-Fuzz Python builder digest twice (#335, #349), leaving both at their newest reviewed digests.

## [0.1.18] - 2026-09-29

### Fixed
- **Web console: the label horizon is described as it is computed.** The panel's label is positional — an advisory in any of the six calendar months after the scored month (`label_advisory_within_6m`, months t+1 to t+6) — so a December row's window runs to 30 June and a lead time counted from the first of the scored month can exceed 180 days. Every "180 days" / "180-day window" phrase in the console (track record, case studies, About, PyPI tab, chart legends) now says "six months" / "six-month window", and the case-study footnote says how lead time is counted. Wording only; no metric changes.
- **Case study: a positive label from a fold's second month is joined with that month's advisory window.** `fold_top_n` keeps each plugin's higher-scoring month, but the positive label could come from the fold's other month; the advisory look-up used the shown month's 180-day window and so missed advisories that fell just after it, rendering the row as "label only". Rows now carry `label_month` and the look-up closes at that month's horizon. On the PyPI development folds this resolved every such row (ten, e.g. `werkzeug` in fold 2025-05, whose GHSA-hgf8-39gv-g3f2 of 2025-12-02 sits inside the 2025-06 window); the Jenkins holdout had none. Display only; no metric changes.

### Added
- **`tools/make_figures.py`: two praxis figures from the rolling backtest files.** `fold_timeline` draws per fold ROC-AUC of the three declared configurations across the 13 embargoed development folds and the 3 pre registered holdout folds, with the 0.55 criterion, the chance line and the holdout shaded. `honest_shap` draws mean |SHAP| per feature over the embargoed folds of the runner up (`ghclock_installs_xgb`, development beside `oot_runnerup`, bar = mean over folds, whisker = range), with the activity clocks coloured by the coefficient sign of the logistic run of the same configuration when it agrees in every fold; direction is not read from the tree model. The H1 forest plot's legend moves to the lower left so it no longer covers the supplementary rows. `--rolling-root` overrides the results root.
- **`tools/h1_odds_ratio.py`: off hours commit factors.** Two supplementary factors join the marginal test: any weekend commits (`swh_weekend_commit_fraction` > `--offhours-min`, default 0) and any late night commits, computed only over rows with at least one archived commit so an undefined fraction is never read as zero. The stored label SHAP analysis had read these fractions as protective; because the Software Heritage family carries no forward signal under the embargo, that reading could not be kept as a model finding. The odds ratio tests the association on the panel itself, without a model, so it does not depend on the embargo. `tools/make_figures.py` labels the two factors on the H1 forest plot and drops the title that asserted every factor lies below 1.0. The H1 criterion flag is reported as n/a for supplementary factors (they are not part of H1). `tools/simpson_stratified.py` accepts `--factor weekend` and `--factor late_night` so the off hours association can be checked within attention strata. Results are not recorded here; run the tools to produce them.
- **Web console: Results is the landing tab; a data-as-of footer.** A bare URL (and an unknown `tab`) now opens on Results, so a visitor sees the validated numbers first; scoring is one click away and `?tab=score` links are unchanged (`LANDING_TAB`). Every page ends with a provenance line: Jenkins panel span and forecast month (from `latest_forecast.json`), the pre-registered holdout folds and development boundary, the newest local Jenkins advisory date (cached on the advisory directory's modification time), and the PyPI snapshot's package count and newest OSV advisory date. UI only.
- **Web console: PyPI cross-check tab.** A fifth tab, "PyPI cross-check", shows the second-ecosystem replication as its own story instead of one ladder column on Results. It opens with the study's design and headline numbers (packages in the download-ranked universe with a resolvable GitHub repository, package-months scored, advisory outcomes and base rate, pooled embargoed ROC-AUC beside the Jenkins advisory-only run under the identical protocol) and a picker for configuration (`pypi_run`, the embargoed PyPI runs), case-study fold (`pypi_fold`, the newest fold by default or `all`) and a package look-up (`package`). Then, in order: *The leak replicates* — the PyPI stored-labels / embargoed pair drawn beside the Jenkins pair with the same inputs; *The verdict inverts* — per-fold ROC-AUC of the PyPI runs and the Jenkins advisory-only twin on one axis against the 0.55 criterion; the gain and ROC curves of the chosen PyPI run; the looked-up package's track record (rank among every scored package at each forecast date, download rank, PyPI and GitHub links, OSV advisories on record); the top-25-per-fold case study joined with the OSV advisory that followed (PYSEC / GHSA ids linking to osv.dev, severity and CVSS, lead time); and a reading guide with the study's scope (advisory-history inputs only, download-ranked universe, monitoring setting with no group split). OSV records from `data/pypi/raw/advisories.jsonl` are adapted to the shape the Jenkins case-study enrichment reads (`_osv_advisory_record`), and the universe file supplies download rank; both are cached on file modification time. The shared renderers gain the parameters this needs (`unit`, link template, source footnote, an axis unit on the gain chart, `run_series` in `honest_viz`), with Jenkins output unchanged. Tests in `tests/test_honest_viz.py`; the route tests list the new tab. UI only; no result file is modified.
- **Latest forecast: the frozen champion applied to the newest panel month, and a Score tab that says what it is.** New `tools/latest_forecast.py` (logic in `canary/train/forecast.py`) loads a recorded fold model (default: `oot_champion/fold_2025-11`, the champion's last out-of-time fold, trained on months before 2025-11 with labels as known 2025-12), scores every plugin row of the newest month in the panel that run recorded (or `--in-path` / `--month`), and writes `data/processed/results/latest_forecast.json` with each plugin's probability, rank, share of panel and, for linear models, its coefficient × imputed-value driver contributions. Inference only: nothing is trained, no label is read, no recorded result changes. The Score tab now opens with a **CANARY forecast** card from that file (share of panel and rank as the headline, the probability shown but explicitly not calibrated, the plugin's drivers, and the model's lineage), followed by the honest track record and the heuristic signals, whose card is renamed "Current-state context" with a "Heuristic · not validated" pill. The Layer 1 model picker leaves the Score tab; a `score_model_dir` in the query still attaches that model's score, now labelled "Layer 1 model score · stored labels". With no forecast file the card says how to generate one. The About tab's Low / Medium / High table (thresholds set on the stored-label probability scale) is replaced by a rank-based explanation of the forecast, the track record and the signals. Tests in `tests/test_forecast.py`.
- **Web console: every layer is in Explore; the Layer 1 tab is retired.** The Explore picker now offers four validation layers: Layer 4 holdout and Layer 3 development sweep (rolling runs, as before) plus Layer 2 group time split and Layer 1 chronological time split, which read single-split model directories. Each single-split layer lists the configurations the praxis reports (`EXPLORE_SINGLE_SPLIT_STEMS`, existence-checked: the official reporting configuration and its embargoed retrain, the advisory-only pair, and the all-features logistic model) and folds the historical algorithm × feature set × split picker into a collapsed "browse all historical configurations" expander, so the full ablation matrix stays reachable without organizing the site. A single-split view shows readable metrics with top-K precision and a stored-labels / embargoed-retrain pill, the model's own feature drivers (coefficients or mean |SHAP|), the operational scenario analysis and feature-selection panels where recorded, and the top-25 case study for its test window with a note that stored-label results include the leak. A valid `model_out_dir` in the query selects its own layer; paths outside the models root are ignored. Navigation is now Results, Score a plugin, Explore, About; `?tab=ml` and `?tab=casestudy` remain as unlisted legacy views. The operational panel's "Key finding" banner is reworded "As recorded for this split" and its context note is split-aware; the page header describes the site as honestly evaluated advisory forecasting. Tests in `tests/test_honest_viz.py`. UI only.
- **Web console: the site is organized by validation layer.** Tabs are now Results (the former Honest-evaluation tab), Score a plugin, Explore, Layer 1 diagnostics and About. The new **Explore** tab replaces the Case-study tab and carries the panels the historical model viewer offered, computed from the embargoed rolling runs: a picker for validation layer (Layer 4 pre-registered holdout by default, Layer 3 development sweep), configuration (the declared runs of that layer) and fold; readable metrics with the per-fold table; **feature drivers aggregated across folds** (`honest_viz.fold_drivers`: mean coefficient and sign agreement across folds for logistic models, mean |SHAP| for tree models with direction deliberately not shown, since the signed mean over a zero-heavy panel is an averaging artifact); the gain and ROC curves; and the top-25-per-fold case study against the advisories that followed. Query parameters `layer`, `run` and `fold` are validated against what exists on disk and fall back to the first choice. The stored-label single-split case study stays reachable at `?tab=casestudy` with its model picker but leaves the navigation. The About tab's signals table and the former "Machine learning tab" section are rewritten around the four layers and the honest feature families. Tests in `tests/test_honest_viz.py`; the route tests list the new tab set. UI only.
- **Web console: ecosystem ladder, Layer 1 banner, tab order, offline mode.** The Honest-evaluation tab gains a "Which signals survive, by ecosystem" figure: the best embargoed development result per single feature family for Jenkins beside PyPI (plus the best multi-family configuration when it beats every single family), bars anchored at the chance line so length is distance from chance, the 0.55 criterion drawn in, and the family present in both ecosystems outlined — advisory history at the bottom of the Jenkins ladder and at the top of the PyPI one (`honest_viz.family_ladder`, `charts.svg_family_ladder`; PyPI runs are read from `data/pypi/processed/results/rolling_backtest/`). The Machine-learning tab is renamed "Layer 1 diagnostics" and opens with a banner stating that its numbers use stored labels and do not survive the embargo, with a link to the Honest tab; tab order is now Honest evaluation, Scoring, Case study, Layer 1 diagnostics, About (the default landing tab is unchanged). New `CANARY_WEB_OFFLINE=1` (`canary.web.services.web_offline`) makes the console self-contained for a demo on an untrusted network: the Scoring tab skips the live GitHub last-commit lookup, the in-page AI explanation call is refused and its buttons are replaced by a muted note, and the page header shows an "offline mode" pill. `_load_rolling_backtests` takes an optional root. Tests in `tests/test_honest_viz.py` and `tests/test_webapp_services.py`. UI only.
- **Web console: out-of-time case study and per-plugin honest track record.** The Case-study tab now opens on the recorded out-of-time run (picker for the declared runs; `oot_run` query parameter, validated against the discovered run names) and shows, per holdout fold, the top-25 plugins by their best month score with the advisory that followed inside the 180-day window, the fold's precision at 25 and its lift over the fold base rate; the historical single-split model picker moves under a collapsed "stored labels, diagnostic" section and still renders the previous view when a model is chosen. The Scoring tab gains an "Honest track record" card for the scored plugin: an SVG strip of its percentile rank among every scored plugin at each of the champion configuration's forecast dates (development folds and the shaded holdout), with advisory-followed months marked, plus a table of the holdout months (score, rank of panel, share of panel, the advisory that followed). Both views read recorded `fold_*/test_predictions.csv` files only — nothing is re-scored — through a month-ranked index in `canary/web/honest_viz.py` (`ranked_index`, `plugin_track`, `fold_top_n`; cached on the files' modification times). The case-study row enrichment is factored into `_enrich_prediction_row` / `_label_window_end` and reused by both the historical and the out-of-time views. Tests in `tests/test_honest_viz.py`; the case-study empty-state test now pins an empty rolling-results root. UI only.
- **Web console: the Honest-evaluation tab now has figures.** Three server-rendered SVG charts (no JavaScript charting dependency, so the page renders with no network access and the figures can be saved as vectors): (1) *The turning point* — the same configuration on the same test data under stored labels and under the embargo, as paired ROC-AUC and average-precision bars, discovered from `<run>_leaky` / `<run>` rolling siblings in both the Jenkins and PyPI result roots plus the named time-split `<stem>` / `<stem>_embargo` model pair (`HONEST_VIZ_TIME_SPLIT_STEMS`); (2) *Every fold, one criterion* — per-fold ROC-AUC of every pre-registered configuration across the 13 development folds and the 3 out-of-time folds on one axis, with the chance line, the protocol's 0.55 criterion (`H2_ROC_CRITERION`) and the development boundary drawn in, larger markers on the recorded holdout folds; (3) *What the holdout ranking looks like* — cumulative-gain curves (share of advisories caught vs share of plugins reviewed) for each out-of-time configuration with the champion's per-fold spread, a headline computed from the curve (top 20% reviewed → share caught, against the base rate), and the champion's per-fold ROC curves. Curve math lives in `canary/web/honest_viz.py` (gain and ROC from `fold_*/test_predictions.csv`, ties advanced together, cached on the files' modification times so a run is parsed once; pooled ROC-AUC reproduces the recorded values exactly) and the SVG builders in `canary/web/charts.py`; `_render_honest_tab` takes an optional `viz` argument and renders exactly as before without it. Tests in `tests/test_honest_viz.py`. UI only; no result file is modified.
- **PyPI cross-ecosystem check can now run under the embargoed rolling protocol.** `crossval/pypi/02_build_monthly.py` emits two bookkeeping columns, `plugin_id` (alias of `package_id`, the key the core embargo relabeler and group split use) and `advisory_count_this_month` (advisories published in the observation month, which lets `relabel_as_of` rebuild each training label from advisories published before the fold's as-of month). Both are in `DEFAULT_EXCLUDE_COLUMNS` and never enter a model; the feature set stays the three `advisory_*_to_date` columns. New `crossval/pypi/05_rolling_embargo.sh` runs the advisory-only configuration through `tools/rolling_backtest.py` on the same 13 embargoed folds as the Jenkins development sweep (xgboost and logistic, plus a `--no-embargo` run on the same folds for the leaky-vs-honest comparison). The existing `03_train.py` single-split result is a stored-label (Layer 1) number and is now documented as such in `crossval/pypi/README.md`, whose Results section is rewritten around the embargoed layer. Recorded 2026-09-16 (PyPI, 13 folds, 183,378 pooled test rows / 2,143 positives): advisory-only XGBoost pooled ROC-AUC 0.720 embargoed vs 0.773 on stored labels (AP 0.187 vs 0.288); advisory-only logistic 0.778 embargoed. Against Jenkins advisory-only under the identical protocol (0.553 embargoed / 0.602 stored), the leakage mechanism replicates and the feature verdict inverts: advisory recurrence is strong forward signal in PyPI and at the criterion or below in Jenkins. No Jenkins data, model or holdout is touched.
- **`tools/oot_migration_sensitivity.py` (logic in `canary/train/oot_sensitivity.py`) — the fold-3 migration sensitivity the protocol promised.** The 2026-09-01 protocol entry (Event 2) disclosed that `ghclock_days_since_issue_opened` is not actor-filtered and resets for the ~155 plugins whose JIRA issues `jenkins-infra-bot` migrated into GitHub on 2025-12-01, inside the third out-of-time fold, and committed to reporting a sensitivity that excludes those plugins as a secondary, descriptive number. The tool identifies the affected plugins from the normalized event store (IssuesEvent opened by that account in 2025-11/12), then re-scores the **already recorded** `test_predictions.csv` of each declared OOT run (`oot_champion`, `oot_runnerup`, `oot_ghclock_logistic`) with those plugins' fold-3 rows dropped — fold-3 and pooled ROC-AUC / AP / lift / P@25, with and without the exclusion. Because the migrated plugins are the ones that had a JIRA tracker (the active, watched plugins, which carry a disproportionate share of advisories), dropping them removes a positive-rich subset and would move the ROC-AUC even if the clock reset had no effect, so the tool also reports two descriptive controls: the same exclusion applied to every fold, including the 13 development folds of the same configuration (`--control-runs`), where no migration happened; and within-subset ROC-AUC (ranking quality among the migrated plugins only, and among the rest only) per fold. No model is trained and no feature is rebuilt; the primary numbers are untouched. Writes `data/processed/results/rolling_backtest/oot_migration_sensitivity.json`.

### Changed
- **Python dependency declarations and hash-locked environments refreshed (#327).** Direct requirements: `boto3` 1.43.81→1.43.102, `google-cloud-bigquery` 3.44.0→3.45.2, `numpy` 2.5.2→2.5.3, `scikit-learn` 1.9.0→1.9.1, and `pandas` 3.0.5→3.0.6. Developer/build declarations: `pyinstaller` 6.22.2→6.22.3, `ruff` 0.16.5→0.16.9, `pyright` 1.1.411→1.1.414, `mutmut` 3.7.0→3.8.0, and `matplotlib` 3.11.1→3.11.2. Regenerated lockfiles also bump `build` 1.5.0→1.6.1, `click` 8.4.2→8.5.0, `contourpy` 1.3.3→1.4.0, `coverage` 7.15.4→7.16.1, `filelock` 3.32.x→4.0.3, `fonttools` 4.63.0→4.66.0, `google-api-core` 2.34.0→2.39.0, `google-auth` 2.56.3→2.58.1, `google-cloud-core` 2.6.1→2.7.0, `google-crc32c` 1.8.0→1.9.0, `google-resumable-media` 2.10.1→2.10.2, `googleapis-common-protos` 1.75.1→1.75.4, `grpcio` / `grpcio-status` 1.83.0→1.84.0, `idna` 3.19→3.20, `joblib` 1.5.3→1.6.0, `kiwisolver` 1.5.0→1.5.1, `linkify-it-py` 2.1.0→2.2.0, `msgpack` 1.2.1→1.2.2, `narwhals` 2.25.0→2.26.0, `nvidia-nccl-cu13` 2.31.2→2.32.3, `pip-api` 0.0.34→0.0.35, `platformdirs` 4.11.x→4.11.12, `proto-plus` 1.28.3→1.28.4, `protobuf` 7.36.0→7.36.2, `pyparsing` 3.3.2→3.3.3, `pyproject-hooks` 1.2.0→1.3.3, `python-discovery` 1.5/1.6.0→1.6.1, `soupsieve` 2.9.2→2.10, `threadpoolctl` 3.6.0→3.7.0, `tqdm` 4.70.0→4.70.1, `urllib3` 2.7.0→2.8.0, and `virtualenv` 21.7.x→21.12.1; `opentelemetry-api` 1.44.0 is added and `uc-micro-py` 2.0.0 removed from the resolved environment.
- **Renovate-managed tooling and CI updates (#312–#326, #328–#330).** Pre-commit hooks: `zizmor-action` 0.6.3→0.6.4, `pyright-python` 1.1.411→1.1.414, `ruff-pre-commit` 0.16.6→0.16.9, and `typos` 1.50.1→1.50.3. GitHub Actions: `codecov-action` 7.0.0→7.1.1 and `codeql-action` 4.37.9→4.38.2. The `python:3.12-slim` image and `gcr.io/oss-fuzz-base/base-builder-python` image received digest-only refreshes (two and three updates respectively).

## [0.1.17] - 2026-09-09
**The out-of-time release.** Panel extended to 2026-06 under the pre-registered protocol
(`docs/panel_extension_protocol.md`), the three declared out-of-time runs recorded (champion
pooled ROC-AUC 0.670, runner-up 0.628, baseline 0.638 — every fold above 0.55), one encoding
defect found by the reproduction gate disclosed with its sensitivity analysis, and the web
console's honest tab made readable by people who are not the author. Modelling remains frozen at
v0.1.16; nothing in this release changes a feature, threshold or hyperparameter of the reported
configurations.

### Added
- **Web console: the Honest-evaluation tab distinguishes development, out-of-time and sensitivity runs.** The loader classifies every rolling run by where its fold test windows sit relative to the pre-registered protocol's development boundary (`OOT_BOUNDARY_MONTH`, observation months through 2025-06 — see `docs/panel_extension_protocol.md`): development, out-of-time, or a mixed curve across the boundary; run directories ending in `_asof` are flagged as the protocol's declared sensitivity analyses. The "Best embargoed result" card is now the best embargoed **development** result (the sweep the champion was selected on), so a three-fold out-of-time number can no longer displace the thirteen-fold development champion, and a new "Pre-registered out-of-time result" card lists each primary OOT run beside the development-era pooled ROC-AUC of the same configuration. The run table gains a Window column with pills (development / out-of-time / dev + out-of-time, plus sensitivity), and rows sort development → out-of-time → mixed within the embargoed group. Every status pill (embargoed, stored labels, and the window pills) and every remaining column header (feature set, model, development and out-of-time ROC-AUC, positives / rows) now carries a plain-language hover description. UI only.
- **Web console: plain-language feature-set names and tooltips on the Honest-evaluation tab.** Run labels such as `ghclock, ghdyn` now render as family names ("Activity-recency clocks + Contributor dynamics") with a hover description of what each family is composed of (the columns, source and encoding), model names carry a one-line description of the estimator, and a collapsible "What the feature-set names mean" legend lists every family for readers without hover. The raw run directory name stays beneath the label. Descriptions live in `_HONEST_FAMILY_TIPS` / `_HONEST_MODEL_TIPS` in `canary/web/ui.py`; a test guards that every family in `canary.build.enrich_monthly.ALL_FAMILIES` has an entry. Model names now use the ML tab's coloured model badges (wrapped in the same hover description), and every metric label on the tab — champion card, run table and per-fold tables (pooled ROC-AUC, pooled AP, AP lift, fold ROC mean/range, folds, positives, protocol, test window, labels as-of) — carries a plain-language tooltip in the ML tab's style (`_METRIC_TIPS`). The rolling-backtest loader now skips run directories whose name contains `REBUILT` (integrity-gate reruns that reproduce a frozen run bit-for-bit and otherwise appear as duplicate rows), alongside the existing `INVALID` skip. UI only — no change to data, training or evaluation.
- `tools/extract_jenkins_swh_subset.py` gains `--visit-start` / `--visit-end` (defaults unchanged: 2018-01-01 / 2025-10-01, preserving the dev-era extraction bit-for-bit) to support the incremental SWH 2026-06-04 pull into a separate `swh_jenkins_2026` database (visits 2025-10-01 -> 2026-06-01) without touching the frozen `swh_jenkins` subset.

### Fixed
- **`ghdyn_has_actors` is now as-of.** The flag was computed as `bool(months)` over the plugin's entire actor-month map, i.e. "this plugin has human activity anywhere in the event store", which leaks future knowledge into earlier rows: extending the event store from 2025-09 to 2026-06 flipped it on development-era rows of plugins whose first human activity came later, and the `ghclock_,ghdyn_` logistic development folds no longer reproduced the frozen run exactly (pooled 0.6381 → 0.6422; every fold moved by 0.001–0.010). It now means "any human actor event in a month at or before the observation month", matching every other `ghdyn_*` column. The as-of test now asserts the flag for a dormant-then-active plugin. Under `docs/panel_extension_protocol.md` §6 this is a post-freeze modelling change: the frozen champion and the recorded out-of-time results stand as reported, and the corrected encoding is evaluated as the pre-declared sensitivity analysis (`ghclock_ghdyn_logistic_asof`, `oot_champion_asof`) — see the protocol changelog, 2026-09-07.
- **`jenkins-infra-bot` classified as a bot actor.** Added to `_BOT_LOGINS` in `canary/build/monthly_features.py`. The account has no `[bot]` suffix, so the human/bot split used by `ghclock_human_push` and the `ghdyn_*` contributor features treated it as a person. It first appears in the GH Archive stream in 2025-11 and ran the Dec-2025 bulk JIRA→GitHub issue migration (17,642 issues opened across 155 plugin repos on 2025-12-01). Zero events exist for it in any 2018-01..2025-10 month, so every development-era feature value is unchanged (data-integrity correction under `docs/panel_extension_protocol.md` §6; see its changelog).

### Dependencies
- Routine Renovate updates merged between v0.1.16 and v0.1.17 (`requirements*.txt` lockfiles, pre-commit hooks, GitHub Actions); `git log v0.1.16..v0.1.17 --author=renovate --oneline` lists them. Application dependencies used by the reported runs are unchanged (`requirements.txt` last changed 2026-08-27).

## [0.1.16] - 2026-09-01
### Added
- **Tier-1 feature enrichment (`advhist_*` / `ghclock_*`).** New `tools/enrich_monthly_features.py` (logic in `canary/build/enrich_monthly.py`) attaches two feature families to the existing labeled monthly dataset with no new data collection, writing `plugins.monthly.labeled.enriched.jsonl`: `advhist_*` — advisory-recurrence features from the rows' own advisory calendar (months since last/first advisory, advisory-month and advisory counts to date, trailing 12/24-month counts, mean inter-advisory gap, size of the ecosystem batch the latest advisory arrived in, recency decay, has-history flag); `ghclock_*` — recency clocks from the normalized GH Archive events (days since last human push / any push / release / PR opened / PR merged / PR review / issue opened / tag create, measured at month end), refining the month-granularity `gharchive_months_since_*` signals with day precision, finer event kinds, and capped-not-None "never" encoding, and superseding the Software Heritage visit-based staleness clocks. Both families are as-of the observation month and emit no missing values: "never" is an explicit cap (120 months / 3650 days) plus a has-history flag, so imputation can never turn "no history" into "just happened".
- **Filter tool column fix (affects all family-filtered datasets).** `tools/filter_monthly_labeled_features.py` derived its column list from the FIRST row only; the advisory builder emits its rich history keys only on rows whose plugin has advisory data, so every family file silently dropped `advisory_days_since_latest_to_date`, `advisory_mean_cvss_to_date`, `advisory_cvss_ge_7_count_to_date`, `advisory_span_days_to_date`, `advisory_days_since_first_to_date` — the advisory-family suites (both pre- and post-embargo) were trained without any advisory recency features. The tool now unions columns across all rows, and the ablation driver's advisory family is now `advisory_,advisories_` (matching the imputation layer's definition, picking up `advisories_present_any` / `advisories_last_365d`). Regenerated family files therefore have more columns than the frozen suites were trained on — intended; keep the old files to reproduce those suites.
- **Label embargo in the core training path.** `train_model()` / `train_baseline()` accept `label_as_of_month`: training labels are rebuilt using only advisories published strictly before that month (`canary.train.baseline.relabel_as_of`, the positional as-of relabeling that `tools/embargo_backtest.py --as-of` introduced), so no training label depends on advisories inside the test label window. CLI: `canary train baseline --label-as-of-month YYYY-MM` or `--embargo` (shorthand for the month after `--test-start-month`, the deployment-realistic choice; e.g. test start 2025-05 -> labels as known June 1, 2025). Fully matured windows must reproduce their stored labels or training fails loudly; an as-of month inside the test label window is rejected. `metrics.json` records `label_as_of_month`, `label_horizon_months` and `label_as_of_stats`. On the official dataset the relabel withholds exactly the documented 105 training label bits (5,292 -> 5,187 positives, 0 matured mismatches). Family-filtered datasets without advisory features (gharchive_only, swh_only, gharchive_swh) are supported by reconstructing the advisory calendar from `label_advisory_within_1m` (exact for relabeling: only a first-grid-month advisory is invisible, and no row's future window can reach it).
- `canary train feature-select` accepts the same flags and, when they are omitted, reads `label_as_of_month` / `test_end_month` from the model's own `metrics.json`, so subset retrains inherit the embargo the full model was trained under.
- `tools/run_monthly_ablation_experiments.sh --embargo`: reruns the identical ablation matrix under the embargo with every output directory suffixed `_embargo`; pre-embargo models are never overwritten and both suites appear side by side in the web console. New section 9 trains the official no-window reporting configuration (`xgb_6m_advisory_swh_no_window_time`, previously a manual run) and its advisory-only counterpart, in both suites.
- `train_model()` gained `test_end_month` (inclusive upper bound of the test window; CLI `--test-end-month`) and `rows=` (pre-loaded dataset for callers that train many models on one file).
- `tools/rolling_backtest.py`: rolling-origin (expanding-window) backtest that applies the embargo at every fold, writes per-fold artifacts plus `rolling_backtest.json` with across-fold mean/sd/descriptive CI and, when test windows do not overlap, pooled AP / ROC-AUC over all folds' test predictions. `--no-embargo` produces the leaky counterpart for a side-by-side curve.
- Tests (`tests/test_train_embargo.py`): as-of unset reproduces stored labels; matured windows unchanged and inputs never mutated; only future-dependent positives flip; relabeling never creates positives; inconsistent stored labels are detected; as-of beyond the test start + 1 is rejected; `test_end_month` bounds the window; CLI flag resolution; rolling backtest fold generation, per-fold metadata, pooled summary and the no-embargo/overlap paths.
### Added (carried from the working tree, committed Aug 22)
- `tools/embargo_backtest.py`: standalone label-embargo backtest of the official reporting configuration — training-cutoff runs, the deployment-realistic `--as-of` relabeling run, `--test-start/--test-end` for the earlier-era control, verification that fully matured windows reproduce stored labels, and dedup-compatible per-run predictions. Full motivation, tables, and mechanism discussion in the new `tools/README.md` embargo section. (Now superseded for suite work by the core-path embargo above; retained as the documented proof of concept.)
- Web-console feature tooltips for the new enrichment families (`advhist_*`, `ghclock_*`) in `canary/web/ui.py`, matching the per-feature rationale style of the existing tips.
- **Web console: new "Honest evaluation" tab** rendering the embargoed rolling-backtest results (`data/processed/results/rolling_backtest/*/rolling_backtest.json`): a best-embargoed-result card, a run table (feature set, model, protocol pill for embargoed vs stored-label runs, pooled ROC-AUC / AP / lift, per-fold ranges) with collapsible per-fold detail, and a how-to-read explainer contrasting these deployment-honest numbers with the historical/diagnostic metrics on the ML tab. Below-chance feature sets are shown deliberately as part of the negative-result story. Quarantined result directories (name containing INVALID) are skipped.
- **Second-wave feature enrichment (`ghtext_*` / `contagion_*` / `ghdyn_*` / `swhdelta_*`).** `tools/enrich_monthly_features.py` now attaches four more families, still with no new data collection (select with `--families`, default all six): `ghtext_*` — security/CVE-vocabulary recency and counts from the normalized events' `text_blob` (the most direct probe of the surveillance/attention channel); `contagion_*` — shared-maintainer graph features where the maintainer graph is rebuilt as-of each month from event actors (never from the 2026-collected contributor snapshots, which would leak future maintainer knowledge into early rows), with neighbor-advisory recency and trailing hit counts from the in-panel advisory calendar; `ghdyn_*` — contributor turnover, newcomers, departures, top-actor concentration and single-maintainer flag over trailing windows; `swhdelta_*` — Software Heritage visit-to-visit deltas (commit rate, security-fix commits) and governance-adoption events from the per-plugin Athena visit files, with defensive coercion of stringified Athena values. All four event families share ONE pass over the events directory (`canary.build.enrich_monthly.scan_events`); every family keeps the as-of and cap-plus-flag no-missing-values discipline. Tests in `tests/test_enrich_families.py`, including a guard that every enriched column has a web-console tooltip.
- `docs/panel_extension_protocol.md`: pre-registered protocol for extending the panel with the SWH 2026-06-04 export (+ incremental GH Archive/advisories) and evaluating the frozen post-audit configuration on 2025-07..2025-12 as a temporal holdout — what is frozen, the declared 3-run OOT sweep, allowed/forbidden uses of the new months, deviation policy, and integrity gates. Committed before any post-2025-06 data was collected.
- **New data source + `installs_*` feature family: Jenkins install statistics (stats.jenkins.io).** `canary collect installstats` fetches each registry plugin's monthly installation-trend JSON (true history back to 2008; ~2,000 small static GETs, throttled, resumable, 404s recorded as `missing` rather than errors) into `data/raw/jenkins_stats/`. The enrichment tool's new `installs` family turns it into the study's first demand-side signal: install count (raw + log10), install-share percent, ecosystem percentile rank, 3/12-month growth (clamped), peak ratio (legacy-decay archetype), 12-month rank delta, months of data, has-data flag. Publication-lag aware — observation month T uses the series only through T-1, since a month's figures publish after it ends; historical values are never restated, so the family needs no embargo machinery. Source-less checkouts degrade gracefully: with default families, a missing `data/raw/jenkins_stats/` (or SWH visits) directory now downgrades that family to a warning; naming it explicitly via `--families` stays a hard error. Tests in `tests/test_install_stats.py` (collector resume/404/error handling, series parsing, publication lag, growth caps, rank features, CLI behavior, tooltip coverage).
- `tools/run_second_wave_backtests.sh`: the declared 14-run measurement grid for the new families (each alone, each with the ghclock_ champion, the all-honest combination, logistic variants) with a pre-flight guard that refuses a missing or truncated enriched file (summary-marker + row-count check) and skip-on-rerun resumability.
- Web-console feature tooltips and data-folder documentation for the new families: `ghtext_`/`contagion_`/`ghdyn_` field references in `data/raw/gharchive/README.md`, `swhdelta_` in `data/raw/software_heritage_athena/README.md`, and the enriched-dataset entry in `data/README.md` now lists all six families.
- Data-folder documentation: `data/README.md` gains an "ML-ready monthly datasets" section (labeled, family-filtered, and enriched files); `data/raw/advisories/README.md` gains the `advhist_` field reference; `data/raw/gharchive/README.md` gains the `ghclock_` field reference.

### Fixed
- Enrichment CLI tests made hermetic: `test_enrich_cli_all_six_families` and the default-families skip test previously depended on the working directory NOT containing real `data/raw/jenkins_stats/` / SWH collections — once the install-stats crawl landed, the default family list picked up the real data and the six-family assertion failed (and the tests silently read thousands of real files). They now pin `--families` / point source dirs at empty temp paths.
- Web console (`canary/web/ui.py`, `canary/webapp.py`): ecosystem-context line now reports advisory-positive observations over rows ("77 of 4,106 plugin-months") instead of mixing units (77/2,053 shown as 3.8%), and the AI-explain prompt now receives the row-based base rate (1.9%/49×) instead of 3.75%/24×.
- Dockerfile: `PYTHONNOUSERSITE=1` so a stale pip (or any package) accidentally installed into the bind-mounted repo's `.local/` can no longer shadow the image's pinned versions across rebuilds — root cause of a pre-commit pip-audit failure that a hash-locked build could not see.
- `tests/test_scoring_ml.py`: class-scoped fixtures defined as instance methods (deprecated, removed in pytest 10) lifted to module-scoped fixtures.

### Changed
- README: CANARY flow diagram refreshed; scoring language clarified and research results updated; Dependabot badge replaced with Renovate (the repo's actual updater).
- Dockerfile pip upgrade pinned by hash to satisfy the OpenSSF Scorecard supply-chain check (#299).
- Dependency pin refreshes via Renovate: `boto3` (#280, #281, #283, #287, #288, #290, #293, #295, #298); `cryptography` to >=50.0.1 (#296); `google-cloud-bigquery` to >=3.44.0 (#294); `ruff` to >=0.16.4 (#285) then >=0.16.5 (#300) with matching pre-commit hook bumps (#286, #301); `pyinstaller` to v6.22.2 (#279); `Pygments` to >=2.21.0 (#278); `python-dotenv` to >=1.2.3 (#275); pre-commit hooks `abravalheri/validate-pyproject` to v0.26 (#282) and `crate-ci/typos` to v1.49.1 (#303) then v1.50.0 (#304); pip-compile output refreshes (#277, #284, #291).
- CI workflow updates: `github/codeql-action` to v4.37.8 (#289) then v4.37.9 (#297); `python:3.12-slim` Docker digest refreshes (#276, #292, #302).


## [0.1.15] - 2026-08-16
### Added
- Reproducibility snapshot published on Zenodo (DOI [10.5281/zenodo.21970272](https://doi.org/10.5281/zenodo.21970272)): all labeled monthly datasets, the full saved model suite, and analysis result files, with sha256 manifest and reproduction steps; built by the new `tools/make_zenodo_bundle.sh`.
- Parametrized regression test (`tests/test_train_baseline.py`) verifying that `train_baseline` correctly applies and records the `include_window_features` flag, checking both returned metrics and persisted artifacts.

### Changed
- **Window features excluded by default**: `window_index`/`window_month`/`window_year` are no longer used as training features unless explicitly requested, avoiding inflated metrics from label maturity across the train/test boundary. A new opt-in CLI/training flag restores the historical behavior, the choice is recorded in training metadata, and the monthly ablation driver opts back in so published experiment configurations remain reproducible.
- `tools/make_figures.py` `shap_profiles` figure refined for print readability: profiles limited to the top recency/staleness (`_since_`) features, grid reduced to a 2x2 layout of 4 panels, font sizes increased, and annotation placement adjusted to avoid overlapping the curve (the Figure 4-2 redesign).
- pip-compile and Renovate config hardened: Renovate's Poetry manager disabled, a pip-compile python version rule keeps `requires-python` aligned with the 3.12 container, and pip retries/timeouts added to both compose services and all `make reqs` pip-compile commands.
- Temporary handling of cryptography advisory GHSA-g6cj-pr64-35w5 while awaiting a fix release: pip-audit ignore entry and a repository VEX document (`not_affected`; the vulnerable PKCS#7 decryption path is not used) with CI consuming the VEX file; all removed again after `cryptography` 50.0.0 (#245) and a compatible pyOpenSSL landed. Net effect: `cryptography` now pinned at >=50.0.0 with no suppressions.
- pip-compile output refreshes (#261) with manual corrections (restored `build==1.5.1` after an unintended downgrade; restored missing pyinstaller hashes); lockfile NCCL package moved from `nvidia-nccl-cu12` to `nvidia-nccl-cu13` at the same version (2.30.7).
- CI workflow updates: `github/codeql-action` to v4.37.5-v4.37.7 (#240, #243, #267); `gcr.io/oss-fuzz-base/base-builder-python` digest refresh (#239); `python:3.12-slim` digest refreshes (#246, #270).
- Dependency pin refreshes: Python to >=3.12.13 (#253) then >=3.12.14 (#271); `xgboost` to >=3.4.0 (#244) then >=3.4.1 (#273) — verified via the `shap_single_model.py` version-drift self-check that both reported models (`xgb_6m_advisory_swh_time`, `xgb_6m_full_no_time_time`) reproduce all 4,106 saved test predictions exactly under 3.4.1 (max |diff| 0.00e+00); `numpy` to >=2.5.2 (#265); `pip` to v26.2.1 (#249); `pip-tools` to >=7.6.1 (#260); `ruff` to >=0.16.2 (#250) then >=0.16.3 (#266) with matching pre-commit hook bumps (#252, #268); `crate-ci/typos` pre-commit hook to v1.49.0 (#241); `setuptools` to v84 (#256); `wheel` to v0.48.0 (#263); `pre-commit` to v4.6.2 (#262); `pyinstaller` to v6.22.0 (#255) then v6.22.1 (#274); `google-cloud-bigquery` to >=3.43.0 (#254); `boto3` (#242, #247, #251, #258, #259, #264, #269, #272).

## [0.1.14] - 2026-08-02
### Added
- Analysis toolchain (`tools/`, all containerized, documented with results in `tools/README.md`):
  - `tools/h1_odds_ratio.py`: direct marginal test of H1 from the labeled monthly dataset (2x2 tables, Woolf 95% CIs, Haldane-Anscombe correction, constant-memory streaming). Train-window odds ratios run 0.31-0.41 — the hypothesized risk factors are associated with *lower* advisory odds, a surveillance effect in advisory-labeled data; H1 is not supported as stated.
  - `tools/simpson_stratified.py`: attention-stratified test of the H1 reversal (`gharchive_unique_actors` terciles). Monotone attenuation of the stale/fresh ratio (0.37 -> 0.63 -> 0.73) with no within-stratum sign flip: mechanism supported, textbook Simpson's paradox label withheld.
  - `tools/heuristic_baseline.py`: trivial-rule comparison on the fully labeled 2025-05 snapshot. "Flag any plugin with a prior advisory" flags 629 plugins (30.6% of the ecosystem) at exactly 1.0x lift; CANARY at the same budget achieves 3.3x with full coverage; ranking by advisory count finds zero true positives in its top 50 (tie-dominated).
  - `tools/shap_single_model.py`: source of record for feature interpretation. Exact TreeExplainer over the full test set for one specified configuration; direction reported as the Pearson correlation between feature values and per-row SHAP (answering "do high values raise or lower predicted risk"); adaptive binned dependence profiles; observed-only profiles for high-missingness features; version-drift self-check that reproduces the saved `test_predictions.csv` before explaining (max |diff| 0.00e+00 on both reported models).
  - `tools/shap_consistency.py`: cross-configuration stability check only — explicitly not a source of record (mixed signed/unsigned importances and feature-set-size effects make magnitudes incomparable).
  - `tools/compare_model_metrics.py`: before/after retrain diff over saved metrics artifacts (per-model AP/ROC-AUC deltas, largest movers).
  - `tools/brier_score.py`: Brier score with base-rate reference and skill score from saved test predictions (headline model +0.236, deployed full model +0.268) — the preliminary calibration check reported in praxis Section 4.7.
  - `tools/make_figures.py`: praxis/defense figure registry (`h1_forest`, `simpson`, `h3_retention`, `precision_coverage`, `calibration`, `shap_single`, `shap_profiles`, and others) rendered from saved artifacts in the family-colored diverging style.
- `--resume` flag on `tools/run_monthly_ablation_experiments.sh`: skips any feature-selection run whose `feature_selection.json` is newer than the model's `model.joblib`, so a crashed driver (e.g. docker client "unexpected EOF" under WSL2 memory pressure) never repeats completed work.
- `matplotlib` added to dev dependencies for figure rendering.

### Changed
- Full 64-model suite retrained under the corrected imputation pipeline in the pinned container. Headline advisory+SWH time-split AP 0.7725 -> 0.7886; full cleaned (deployed interpretation) model 0.7637 -> 0.7674; H3 configuration 0.5589 -> 0.5828 (top-15 subset retains 92.4%). Advisory-free logistic/LightGBM configurations moved exactly 0.0000, confirming data and splits unchanged; per-model deltas recorded in `data/processed/results/imputation_fix_deltas.json`.
- Feature interpretation reworked around the single-model SHAP toolchain: staleness clocks (months since release tag/push, days since last commit) are protective at high values, activity-rate features are risk-raising, and governance signals are protective — consistent with the H1 surveillance mechanism. Cross-model SHAP aggregation demoted to a stability check.
- `crossval/pypi/README.md`: results updated to the July 31 container run under the corrected pipeline (XGBoost AP 0.2704, package-level dedup P@10 0.70) with row-level vs component-level columns explicitly labeled.
- Dockerfile: runtime stage now strips pip from the final image (attack-surface reduction); temp data directories ignored; metrics documentation and contributor docs formatting tidied.
- CI workflow updates: `github/codeql-action` to v4.37.2-v4.37.4 (#210, #211, #230); `ossf/scorecard-action` to v2.4.4 (#217); `zizmorcore/zizmor-action` to v0.6.1 (#218) then v0.6.2 (#238); `docker/scout-action` to v1.24.0 (#231); `docker/login-action` digest refreshes (#214, #220, #225, #227); `gcr.io/oss-fuzz-base/base-builder-python` digest refreshes (#206, #222, #224).
- Dependency pin refreshes: `pip` to v26.2 (#229); `pandas` to >=3.0.5 (#213); `ruff` to >=0.16.0 (#215) then >=0.16.1 (#234) with matching pre-commit hook bumps (#219, #235); `pre-commit` to v4.6.1 (#209); `mutmut` to v3.7.0 (#236); `google-cloud-bigquery` to >=3.42.3 (#233); `boto3` (#207, #208, #212, #216, #221, #223, #226, #228, #232).

### Fixed
- Advisory feature imputation: `advisory_*`/`advisories_*` features are now zero-filled instead of median-imputed (`canary/train/baseline.py` via ColumnTransformer with advisory columns ordered first; `feature_columns.json` matches transformer order; mirrored in `crossval/pypi/03_train.py` and `04_dedup_precision.py`). The advisory feed is complete by construction — a missing value means no advisory history — so median imputation was placing no-history plugins in the middle of the observed severity range and entangling them with genuine mid-severity history.
- Serving-side imputation contract: `ml.py` now builds `X_raw` with `dtype=float` so all-None inputs enter the pipeline as float64 NaN and impute correctly; the coverage regression test was rewritten to enforce the float64/NaN contract.

## [0.1.13] - 2026-07-20
### Added
- Component-level (deduplicated) precision-at-k as the primary operational ranking metric. Evaluation rankings are over plugin-month observations, so a single high-risk component could occupy several top-k rows; metrics are now also computed over distinct components (each component's highest-scored row). Jenkins headline results were robust to the correction (advisory+SWH time-split P@10 1.00 -> 0.90; full-feature model dedup P@10 1.00, P@25 0.92).
- Web console ML tab now shows a "Component-level precision (distinct plugins)" block as the primary operational view, with the observation-level table explicitly labeled as such; regression tests added (`tests/test_webapp_rendering.py`).
- `tools/dedup_precision.py`: generic stdlib CLI that recomputes row-level vs deduplicated P@k from any saved `test_predictions.csv` (auto-detects `plugin_id`/`package_id`, configurable k values, optional JSON output).
- `crossval/pypi/04_dedup_precision.py`: package-level deduplicated P@k robustness check for the PyPI cross-validation study (XGBoost dedup P@10 0.70, ~42x base rate).
- `make build-clean` target for from-scratch (`--no-cache`) image builds; `make build` now uses the Docker layer cache for day-to-day rebuilds.

### Changed
- Dockerfile: pip installs now use BuildKit cache mounts and `--resume-retries 5` (pip 26) so interrupted wheel downloads resume instead of failing the build; removed the global `PIP_NO_CACHE_DIR` env (the editable install keeps an explicit `--no-cache-dir`). Hash-locked installs (`--require-hashes`) unchanged.
- `crossval/pypi/README.md`: documented container execution as the standard (library-version sensitivity: XGBoost/LightGBM reproduce exactly across versions, Random Forest/Logistic Regression shift), added July 2026 container-run results and the deduplicated P@k comparison table.
- Renovate configuration: pre-commit manager explicitly enabled (it is disabled by default, so hook `rev` pins were not being updated); pip-compile manager patterns broadened from `requirements-dev.txt` only to all four compiled outputs (`requirements.txt`, `-dev`, `-build`, `-ci`).
- Pre-commit hooks: `crate-ci/typos` to v1.48.0 (#195) plus digest refresh (#191); `pyright` hook to v1.1.411 (#181).
- CI workflow updates: `actions/setup-python` to v7 (#203); `github/codeql-action` to v4.37.1 (#190); `zizmorcore/zizmor-action` to v0.6.0 (#187).
- Dependency pin refreshes: `lightgbm` to >=4.7.0 (#202); `pip-tools` to >=7.6.0 (#201); `boto3` (#192, #193, #200); `setuptools` to v83 (#197, #199); `cryptography` to >=49.0.0 (#194); `ruff` to >=0.15.21 (#180) then >=0.15.22 (#189); `python:3.12-slim` digest refreshes (#186, #188); `gcr.io/oss-fuzz-base/base-builder-python` digest refreshes (#183, #185, #204); pip-compile output refreshes (#182, #184).

## [0.1.12] - 2026-07-04
### Added
- OpenSSF Best Practices badge added to the README.

### Changed
- Renovate configuration: fuzz-image Docker digest updates are now batched on a weekly schedule instead of opening a PR per digest.
- CI workflow updates: `github/codeql-action` bumped to v4.36.3 (#172) then v4.37.0 (#179); `docker/scout-action` bumped to v1.23.0 (#173) then v1.23.1 (#175); `docker/login-action` digest refreshes (#171, #174); `actions/setup-python` bumped to v6.3.0 (#161).
- Dependency pin refreshes: `ruff` to >=0.15.19 (#159) then >=0.15.20 (#164); `pyright` to >=1.1.411 (#162); multiple `gcr.io/oss-fuzz-base/base-builder-python` digest refreshes (#158, #163, #165, #166, #167, #168, #170, #176, #178) and `python:3.12-slim` digest refreshes (#160, #169); pip-compile output refreshes (#177).
- `.gitignore` now excludes PowerPoint working files (symposium presentation drafts).

### Fixed
- Software Heritage feature extraction now selects the visit with the latest `visit_date` (visits are stored oldest-first in the JSONL), instead of `visits[0]`, so `swh_has_readme`, `swh_days_since_last_commit`, `swh_commit_count`, and `swh_has_dot_github` reflect the most recent archive visit. Added a regression test covering the newest-visit selection.

## [0.1.11] - 2026-06-23
### Added
- PyPI cross-validation study (`crossval/pypi/`) demonstrating that CANARY's advisory-history signal generalises beyond the Jenkins plugin ecosystem. Four self-contained scripts collect the package universe, download OSV advisories, build a monthly labeled dataset, and train/evaluate advisory-only models with a side-by-side comparison against Jenkins. After correcting for selection bias by scoping to the top-8,000 PyPI packages by downloads (regardless of advisory history), both ecosystems exhibit near-identical positive rates (~1.7% vs ~1.9%), and advisory history remains predictive above base rate in both (XGBoost AP 0.27 vs base rate 0.017). A `crossval/pypi/README.md` documents the methodology, results, and limitations.

### Changed
- Removed `pre-commit-autoupdate.yml` nightly workflow and `dependabot.yml`; Renovate now handles all dependency update automation (GitHub Actions, pip, pip-compile, pre-commit hooks, and Docker digests) from a single configuration. Added `"pre-commit": {"pinDigests": true}` to `renovate.json` to preserve frozen SHA pinning equivalent to `pre-commit autoupdate --freeze`.
- Removed the custom CodeQL GitHub Actions workflow (`codeql.yml`); GitHub's default dynamic CodeQL scanning now runs analysis, eliminating the duplicate failing run that was occurring on every push.
- Renovate configuration hardened: narrowed pip-compile manager to `requirements-dev.txt` only via `managerFilePatterns`, disabled `pip_requirements` manager to avoid conflicts, restricted Python version updates to `<3.13` for both Docker and GitHub Actions managers, and added `America/Denver` timezone.
- CI workflow updates: `docker/login-action` bumped to v4 (#127); Docker job permissions hardened with explicit `contents: read`; fixed-only vulnerability scan mode enabled; `actions/checkout` bumped to v7 (#148); `github/codeql-action` bumped to v4.36.x (#131, #143); `docker/scout-action` bumped to v1.21.0 (#132) then v1.22.0 (#156); `zizmorcore/zizmor-action` bumped to v0.5.7 (#153).
- Dependency pin refreshes: `ruff` to 0.15.17 (#135), `pyinstaller` to 6.21.0 (#137), `atheris` to 3.1.0 (#136), `msgpack` to 1.2.1 (#151); multiple `gcr.io/oss-fuzz-base/base-builder-python` digest refreshes (#146, #149, #151, #152, #154, #157) and `python:3.12-slim` digest refreshes (#129); pip-compile output refreshes (#139, #155).

### Fixed
- Replaced incomplete URL substring checks (`"github.com" in url.lower()`) with proper hostname validation via `urllib.parse.urlparse()` in `crossval/pypi/00_collect_universe.py`, resolving three CodeQL "Incomplete URL substring sanitization" (high severity) findings that could allow lookalike-domain bypass.
- Updated CodeQL badge in README from a dynamic badge (which showed stale/misleading state) to a static shields.io badge linking directly to the code scanning results page (#147).

## [0.1.10] - 2026-06-06
### Added
- SHAP-based signed feature importances for tree models (XGBoost/LightGBM): `_extract_feature_importance` now accepts an `X_sample` parameter and uses `shap.TreeExplainer` to compute `mean_shap` (direction) and `mean_abs_shap` (magnitude), assembling top positive/negative feature lists with a fallback to `feature_importances_` when SHAP or sample data are unavailable. The ML results UI surfaces "risk-raising" vs "risk-reducing" semantics accordingly.
- Case-study AI explain feature in the web console: AI prompt building (`_build_cs_explain_prompt`), explain card rendering (`_render_cs_explain_card`) with Copy/Open buttons and BYO-AI options, prediction row loading (`_load_cs_prediction_rows`), rate-limit handling, and training start month display in the case-study header.
- Codecov upload step added to the CI workflow with a corresponding README coverage badge.
- Unique plugin counts for train/test sets recorded in training metrics; "Ecosystem context" panel added to the case-study UI showing plugins scored, total unique plugins, advisories in window with percentage of scored plugins, and base rate/lift.
- `tools/collect_canary_results.py`: CLI utility to collect per-model outputs (metrics, precision-at-k, PR curve, feature columns, feature selection, test predictions) and top-level summaries into a ZIP for sharing; skips large files and common binary/raw formats.
- Disclaimer added to AI-generated explanation cards (both standard and ML variants) clarifying that explanations are for informational purposes only and may contain inaccuracies.
- Data documentation: added `data/raw/advisories/README.md` and `data/raw/plugins/README.md` describing file layout, features, usage, and data limitations; extended `data/raw/software_heritage_athena/README.md` with archival/visit-context signal descriptions.
- Expanded regression coverage across high-change test surfaces:
  - `features_bundle.py` branch coverage raised from 81% to 99% (PR #109).
  - `jenkins_advisories` collector edge/error path coverage (PR #108).
  - Webapp case-study and AI explain GET flows, including missing `test_predictions.csv` handling, prediction ranking/dedup, and advisory enrichment (PR #105).
  - Webapp rendering/explain paths aligned with current redirect semantics (`_render_operational_panel`, `_render_ml_metrics`, `_render_feature_selection_panel`, `_render_ml_tab`, `_render_ml_explain_card`, explain/prompt helpers) (PR #102).
  - `monthly_features` (GH Archive/advisory) helper functions, bot detection, keyword matching, rolling-feature calculations, and CVSS/CVE extraction.
  - Software Heritage Athena entry points, collector branches, and feature extraction/bundling, including new test fixtures (`demo-plugin.swh_athena_index.json`, `demo-plugin.swh_athena_visits.jsonl`).
  - GH Archive history collection (dry-run mode, `_infer_repo_url` fallbacks) and SWH monthly feature aggregation from Athena JSONL fixtures.
  - Train baseline helpers (`_load_jsonl`, `_select_feature_columns`, `_extract_feature_importance`, `_split_rows`, `_stable_plugin_bucket`, `_write_predictions_csv`).
  - Feature selection helpers (`compute_shap_global_importance`, `run_feature_selection`, Random Forest MDI fast path, SHAP fallback, subset retraining, error paths).
  - `pip_audit_wrapper` argument building, exit code mapping, and network-failure handling.
  - CLI error/output paths (`_cmd_score_ml`, `_cmd_train_feature_select`, `_cmd_collect_plugin`, `_cmd_collect_advisories`).
  - Coverage-gap tests for staleness/governance scoring, advisory CVSS extraction, pip-audit ignore file loading, model registry functions, and plugin alias snapshot handling.
  - Extra tests for GH Archive helpers (`_parse_yyyymmdd`, `_fallback_repo_names`), Jenkins advisories sampling, plugins registry `_fetch_json` retry/error handling, and Software Heritage Athena pure helpers.
  - Extra tests for plugin snapshot collector branches (HTTP/URL/JSON errors, top-contributor share, workflows, posture fields) and Software Heritage collector edge cases (`_scm_to_url`, `_http_get_json`, `_load_plugin_snapshot` validation, and `collect_software_heritage_real` snapshot extraction paths).
  - Webapp `main()` tests covering waitress startup, wsgiref fallback, and invalid numeric env var handling.

### Changed
- Removed POST `/explain` and POST `/score` handlers from `webapp.py` to simplify request processing.
- Case study advisory table now reads `r['adv_date']` per record rather than a stale outer-scope variable, ensuring the per-record advertisement date is correctly displayed and escaped.
- Plugin counts display in the case-study UI simplified to a single "Plugins scored:" entry, removing reliance on `train_unique_plugin_count`.
- README citations and references updated: added a direct URL for the Alexopoulos et al. (2022) citation in `data/raw/plugins/README.md`; corrected the PR latency citation in `data/raw/software_heritage_athena/README.md` to Zhang et al. (2022) with updated DOI.
- Raised minimum versions for runtime dependencies in `pyproject.toml` (`boto3`, `requests`, `beautifulsoup4`, `cryptography`, `scikit-learn`, `python-dotenv`, `waitress`, `xgboost`, `lightgbm`, `shap`) and regenerated `requirements.txt` lockfile (PR #97).
- Refreshed dependency pins: `ruff` (multiple bumps through 0.15.15, PRs #96 and #110), `numpy` (2.4.4 → 2.4.6), `pyinstaller` (6.10.0 → 6.20.0, PR #106), `boto3` (1.43.17 → 1.43.18, PR #112).
- Updated CI/tooling automation: three pre-commit autoupdates (PRs #98, #104, #111) and GitHub Action bumps for CodeQL (PR #99) and Codecov (PR #107).
- Aligned ClusterFuzzLite build/runtime setup for Python 3.12-era ML dependencies so `shap==0.52.0` resolves during fuzz builds (PR #103); pinned `pip` to `26.1.1` in the ClusterFuzzLite Dockerfile (PR #100).

### Fixed
- Corrected the web console Machine Learning tab model-configuration count (29 → 64) (PR #101).

## [0.1.9] - 2026-05-26
### Added
- SHAP-based feature-selection study support, including a new CLI workflow, experiment helpers, web-console experiment sections, and more robust feature-selection artifact loading.
- In-page AI explanation support for scoring results, including rate limiting, clearer Anthropic error handling, formatted output, model context preservation, and a dedicated explanation card.
- Additional web-console analysis surfaces, including an About tab, case-study/advisory validation tab, operational precision@k metrics, grouped model dropdowns, and a live GitHub commit signal for plugins.
- Deployment documentation for the Render-based CANARY service, persistent data disk, SSH access, and data synchronization workflow.
- Extra regression coverage for webapp scoring/explanation behavior, CodeQL exception-sanitization handling, pip-audit wrapper behavior, and plugin alias helpers.

### Changed
- The local web console now focuses on scoring and read-only ML/model inspection: data-collection controls and the `/run` path were removed from the UI surface.
- Scoring flows now use GET-friendly URLs with a `/score` redirect, improved CANARY score presentation, refined ML result copy, and cleaner feature-driver formatting that filters imputed drivers.
- Feature-selection and training helpers now guard average-precision calculations, cap expensive random-forest work, skip unnecessary full retrains, add `train_start_month` reporting, and improve output-error handling.
- Container and deployment behavior now starts the web app by default, honors Render's `PORT` environment variable, gives the app user a shell for SSH, adds `rsync`, and removes the unused default Nginx config.
- README guidance was refreshed for ML labels/training, Software Heritage output paths, and current web-console scoring behavior.

### Fixed
- Prevented information exposure through raw exception strings in webapp scoring/explanation errors, with regression coverage for the CodeQL finding.
- Improved plugin alias matching resilience and added a network guard around pip-audit wrapper flows used by local hooks.
- Fixed the docker pytest pre-commit hook so coverage output is written to a writable `/tmp` path.
- Tightened score-form layout, feature-list styling, model-directory preservation, and several web-console edge cases.

### Security
- Upgraded `urllib3` to address `CVE-2026-44431` and `CVE-2026-44432`.
- Upgraded `idna` to address `CVE-2026-45409`.
- Removed the stale `PYSEC-2024-277` pip-audit ignore after confirming CANARY is pinned to `joblib` 1.5.3.
- Refreshed CodeQL, Scorecard, Zizmor, pre-commit, and Dependabot automation, and updated dependency pins including `pip`, `ruff`, `boto3`/`botocore`, `requests`, `pandas`, and `numpy`.

## [0.1.8] - 2026-05-10
### Added
- ML-backed scoring support for the CLI and local web console, including model-directory selection and SHAP-style driver extraction for trained baseline models.
- A componentized scoring model layer that separates baseline score components from aggregation logic while preserving explainable score output.
- Additional UI affordances for the web console, including score form refinements, tooltips, badges, clearer empty-feature messaging, and model-name display in ML scoring results.
- Expanded regression coverage for CLI helpers, ML scoring, feature-bundle path handling, train registry behavior, collector path utilities, and webapp scoring flows, raising coverage to roughly 81%.
- A `pytest-docker` pre-commit hook and expanded monthly ablation experiment helper script support.

### Changed
- ML scoring now reports model names, excludes time-window feature leakage from driver output, accepts broader mapping-like feature vectors, and uses the newer `shap.maskers.Independent` LinearExplainer API.
- Baseline scoring internals were refactored into smaller components, with follow-up fixes for the affected unit-test expectations.
- Software Heritage Athena loading is now lazy, reducing import-time coupling for flows that do not use the Athena backend.
- Refreshed pre-commit hooks and dependency pins, including updates for the pip tooling group, `boto3`/`botocore`, `cryptography`, and `s3transfer`.

### Fixed
- Prevented plugin ID path traversal in collectors and feature-bundle handling by centralizing strict path validation and adding regression tests for CodeQL CWE-022 findings.
- Fixed ML driver extraction and scoring UI edge cases, including alignment between `_extract_drivers(...)`, score form behavior, and test expectations.
- Resolved scoring baseline regressions that caused six unit tests to fail after the componentized scoring refactor.
- Updated webapp empty-feature assertions and previously skipped ML/train-registry test coverage.

## [0.1.7] - 2026-04-29
### Added
- Flexible train/test split controls for `canary train baseline`, including `time`, `group`, and `group_time` strategies with configurable grouping, holdout fraction, and seed behavior.
- Large helper-focused regression suites for CLI parsing, feature-bundle helpers, GH Archive helpers, GitHub repository helpers, and webapp helpers, raising overall coverage from 71% to 77%.
- Repository guidance for AI coding agents via `AGENTS.md` plus a unit-test agent spec under `.github/agents/`.

### Changed
- Refreshed runtime dependency floors and regenerated lockfiles for runtime, build, CI, and developer environments, including newer `boto3`, `google-cloud-bigquery`, `requests`, `numpy`, `pandas`, `ruff`, `pre-commit`, `pip`, `packaging`, and `wheel` versions.
- Updated Dependabot configuration to group pip ecosystem updates and refreshed pinned GitHub Action revisions across CodeQL, Scorecard, Zizmor, and pull-request automation workflows.
- Refreshed the Docker base image digest and supporting lockfiles so requirement regeneration and container-based workflows stay aligned with current packaging tooling.

### Fixed
- Restored compatibility between the train-baseline CLI and the backwards-compatible `train_baseline(...)` wrapper by accepting and forwarding the newer split-related keyword arguments.
- Resolved `make reqs` / lockfile regeneration failures caused by outdated packaging inputs and stale dependency constraints.

### Security
- Removed the blanket Bandit `B101` skip so assertion usage is checked again during security scans.
- Bumped `pip` to `26.1` to address `CVE-2026-3219`.

## [0.1.6] - 2026-04-13
### Added
- Model registry support for model-agnostic training, including CLI selection for logistic, random forest, XGBoost, and LightGBM workflows.
- Additional Athena visit-record merging helpers and tests for Software Heritage collection behavior.
- Expanded regression coverage across Jenkins advisory helpers, monthly labels, plugin aliases, scoring helpers, Software Heritage backends, training registry behavior, and webapp paths.

### Changed
- Upgraded the project baseline from Python 3.11 to Python 3.12 across package metadata, Docker image, CI, documentation, and regenerated requirement lockfiles.
- Updated Software Heritage Athena tooling for the 2025-10-08 export, refreshed Jenkins extraction/schema scripts, and clarified extraction/repartitioning documentation.
- Recomputed Software Heritage last-commit day calculations and extended the monthly feature window used by downstream training data.
- Moved development dependencies out of `pyproject.toml` extras and into `requirements-dev.in`, with CI and Makefile generation paths updated accordingly.
- Refreshed project naming/citation language around the "Component Analytics" CANARY tagline.

### Fixed
- Athena Software Heritage collection can now revisit existing indices instead of assuming a one-pass collection state.
- Dependabot requirement compilation now uses `requirements.txt` as a constraints file to avoid pip-compile conflicts.
- Container and pre-commit workflows were adjusted by removing unnecessary pre-commit rebuilds and adding `libgomp1` for native ML dependencies.
- Test modules were tidied for formatting, imports, and UTC-aware datetime usage.

### Security
- Bumped `cryptography` to `46.0.7`.
- Updated CodeQL/Scorecard GitHub Action pins and refreshed pre-commit hooks.
- Updated lint/test tooling pins, including Ruff `0.15.9` and pytest-cov `7.1.0`.

## [0.1.5] - 2026-04-02
### Added
- Software Heritage Athena backend support for collection and enrich flows, including Athena-specific raw data layout and collector wiring through the CLI/backend layer.
- Expanded Software Heritage feature extraction for both feature bundles and monthly features, including additional repository-structure flags, revision-level activity signals, and the late-night commit fraction metric.
- Additional GH Archive-derived behavioral features covering bot activity, keyword/security signals, and timing-oriented event summaries.
- Data documentation for `data/raw/gharchive` and `data/raw/software_heritage_athena` to clarify the new raw artifact layouts.

### Changed
- Feature bundle assembly now prefers the configured Software Heritage backend and normalizes Athena visit inputs into the same modeling-friendly shape used by downstream build steps.
- Software Heritage Athena collection was refined around Jenkins Athena tables, cached clients, batched directory inspection, timestamp normalization, and improved visit/snapshot feature derivation.
- Local tooling and container workflows were updated for more reliable security and typing checks, including the pip-audit wrapper flow, explicit compose DNS settings, `/tmp` cache handling, and requirement regeneration aligned to `pip>=26,<27`.
- Repository documentation was refreshed across README/CITATION-style materials to reflect the expanded data sources, metrics, and research references.

### Fixed
- Pyright/test breakages caused by newly added Software Heritage fields and backend refactors.
- Dependabot/pip audit workflow issues, including cache permission problems and the vulnerable pre-26 pip pin in requirements regeneration.
- Follow-up correctness issues in Software Heritage visit normalization, empty/default revision metrics, and bundled feature propagation for newly added SWH signals.

## [0.1.4] - 2026-03-20
### Added
- GH Archive and BigQuery-backed collection workflow for plugin event history, including CLI support and data directory scaffolding for raw and normalized monthly event outputs.
- Feature engineering pipeline for plugin risk modeling, including feature bundle generation, monthly feature bundle generation, and monthly label generation commands.
- Baseline training workflow with a dedicated CLI entry point and logistic baseline training support.
- Rolling GH Archive feature calculations with include-prefix support for building time-windowed training data.
- Model output directory tracking via `data/processed/models/.gitkeep`.

### Changed
- GH Archive ingestion moved from earlier proof-of-concept code to normalized monthly event builders with improved timestamp handling and sampling-aware raw event queries.
- Feature bundle assembly was refined to incorporate normalized GH Archive history and corrected healthscore integration behavior.
- Local development and cloud execution setup were updated for Google Cloud / BigQuery usage, including compose cleanup and ignoring local override configuration.
- Tooling and maintenance updates landed across pre-commit hooks, the Zizmor GitHub Action, and build requirements with a `setuptools` bump to `82.0.1`.
- README and data documentation were refreshed to reflect the new data pipeline and training workflow.

### Fixed
- Timestamp normalization and event-row generation issues in GH Archive history processing, with regression tests covering the monthly history pipeline.
- Healthscore feature assembly issues in the bundled feature output.

## [0.1.3] - 2026-03-08
### Added
- Web UI with `canary-web` entry point, static assets, and autocomplete-backed search flow.
- NGINX deployment configuration for serving the web frontend.
- New data collection and build capabilities for GitHub plugin metadata, plugin registry snapshots, healthscore data, and advisory event assembly.
- CVSS score collection and severity-category support for Jenkins advisories.
- Expanded Makefile targets and data directory scaffolding (`raw`, `processed`, `cache`) for repeatable pipeline runs.

### Changed
- Baseline scoring logic iterated across dependency scoring, real-data scoring pathways, and broader scoring refinements.
- CLI orchestration expanded to cover new collection and enrichment workflows.
- CI and security automation updated across CodeQL, Scorecard, ClusterFuzzLite, Dependabot, pre-commit autoupdate, and new Zizmor workflow checks.
- Docker and compose configuration updated for frontend serving and additional hardening tied to CodeQL findings.
- Repository governance and docs updates including CODEOWNERS, README flow updates, and citation metadata refresh.

### Fixed
- Plugin registry ingestion and GitHub link handling fixes to reduce collector edge-case failures.
- Collection/scoring integration fixes and follow-up stability fixes in baseline processing and webapp paths.
- Security audit and static-analysis warning remediation across application and container config.

## [0.1.2] - 2026-02-08
### Added
- CodeQL workflow for `main` push/PR and weekly scheduled analysis across `python` and `actions`.
- GH Archive dataset feature builder script at `canary/datasets/gharchive.py` (BigQuery -> parquet).

### Changed
- Refreshed pinned GitHub Action SHAs across CI, Scorecard, and pre-commit automation workflows.
- Tightened `pre-commit-autoupdate` token handling: kept `GITHUB_TOKEN` read-only and switched PR creation to `PR_BOT_TOKEN`.
- Refined CodeQL permissions to least privilege by keeping workflow-level read-only and elevating `security-events: write` only at the analyze job.
- Iterated ClusterFuzzLite PR workflow Docker-in-Docker configuration; current update adds checkout and removes TLS/cert env overrides while preserving `DOCKER_HOST` targeting the DinD service.
- Bumped `setuptools` from `72.2.0` to `82.0.0` in build requirements input.
- Bumped `pre-commit` from `4.3.0` to `4.5.1` in CI requirements input and lockfile.

### Fixed
- Addressed ClusterFuzzLite Docker client initialization failures caused by TLS cert path lookups (`/tmp/docker-config/ca.pem`) in PR fuzzing.

### Planned
- Live Jenkins advisory collector.
- Normalized advisory schema + validation.

## [0.1.1] - 2026-02-08
### Added
- ClusterFuzzLite PR fuzzing workflow (build + run fuzzers on pull requests using AddressSanitizer).
- Python fuzzing build pipeline that packages `*_fuzzer.py` targets into standalone executables (PyInstaller) and emits runnable wrappers into the expected output directory.
- Deterministic fuzzer dependency installation using hash-locked requirements (`pip --require-hashes`).
- OpenSSF scoring
- Added additional tests

### Changed
- Fuzzer discovery updated to search from the repo working directory to avoid `$SRC` path ambiguity.
- Improved build-time diagnostics (print `$SRC/$OUT`, list directories, and enumerate discovered fuzz targets) to speed up CI troubleshooting.
- Wrapper script updated to include the standard detection marker required for fuzz target discovery.

### Fixed
- Hardened Jenkins URL canonicalization to avoid crashes on malformed inputs discovered via fuzzing (invalid bracketed IPv6 forms); added regression coverage for the crash case.

## [0.1.0] - 2026-02-05
### Added
- Initial CANARY project scaffold (Python package + CLI)
- Sample Jenkins advisory collection output (JSONL)
- Baseline scoring with explainable reasons
- Unit tests for collectors and scoring
- Docker Compose dev workflow + Dockerfile
- Repo hygiene tooling: Ruff (lint/format), Bandit, pip-audit
- GitHub Actions CI (push/PR + scheduled), Dependabot updates
- Documentation: README, SECURITY.md, CITATION.cff
- Licensing: Apache-2.0 (LICENSE + NOTICE)
