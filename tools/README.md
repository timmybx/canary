# CANARY analysis tools

Standalone analysis scripts that operate on the pipeline's saved outputs
(`data/processed/`). Each is designed to run inside the project container so
results are reproducible under pinned dependencies:

```bash
docker compose run --rm canary python tools/<script>.py
```

| Tool | Question it answers |
|---|---|
| `run_monthly_ablation_experiments.sh` | (driver) Trains the full 64-configuration ablation suite. |
| `summarize_ablation_metrics.py` | Summarizes metrics across the trained suite. |
| `dedup_precision.py` | What is precision-at-k over *distinct components* rather than component-month rows? |
| `h1_odds_ratio.py` | Does hypothesis H1's marginal claim (stale/small → ≥50% higher advisory odds) hold? |
| `simpson_stratified.py` | Does the H1 reversal survive stratification by an attention proxy? |
| `heuristic_baseline.py` | Does the ML model beat the trivial rule "flag anything with a prior advisory"? |
| `brier_score.py` | Do the predicted probabilities carry information beyond the base rate (Brier / skill score)? |
| `shap_single_model.py` | **Source of record for feature interpretation**: signed SHAP for one specified model, direction from feature values, binned dependence profiles. |
| `shap_consistency.py` | Robustness check only: is a feature's importance stable across model configurations? |
| `compare_model_metrics.py` | How much did a pipeline change move the metrics? (before/after retrain diff) |
| `embargo_backtest.py` | Does the time-split headline survive when training labels are restricted to those matured before the prediction date? |
| `rolling_backtest.py` | How stable is the honest (embargoed) result across many test windows, not just 2025-05/06? |
| `enrich_monthly_features.py` | Tier-1 feature families (`advhist_*`, `ghclock_*`) added to the labeled dataset from data already on disk. |
| `make_figures.py` | Renders praxis/defense figures from the saved artifacts above. |
| `survivorship_audit.py` | How many advisories in the study window name plugins that are outside the fixed registry snapshot (sampling frame bound)? |
| `honest_uncertainty.py` | How wide are the intervals on the honest-layer pooled metrics (plugin-level bootstrap), and are the scores calibrated probabilities (Brier skill, ECE, reliability table)? |
| `oot_migration_sensitivity.py` | Does the third out-of-time fold hold when the plugins hit by the Dec 2025 JIRA-to-GitHub issue migration are excluded (descriptive, per the panel extension protocol)? |
| `latest_forecast.py` | Scores the newest panel month with the frozen champion fold model for the web console (inference only). |
| `run_second_wave_backtests.sh` | (driver) The declared 14-run rolling backtest grid for the second-wave enrichment families. |
| `filter_monthly_labeled_features.py` | Writes the per-family feature files the ablation driver trains on. |
| `collect_canary_results.py` | Zips the small per-model result files (metrics, predictions, feature lists) for sharing. |
| `make_zenodo_bundle.sh` | Builds the reproducibility bundle (datasets, models, results) for the Zenodo upload. |
| `extract_jenkins_swh_subset.py`, `repartition_swh_tables.py`, `create_swh_athena_tables.py`, `test_athena_connection.py` | One-time Software Heritage / Athena ETL and connectivity checks used during collection; not analysis tools. |

---

## July 2026: advisory imputation correction

Advisory-family features (`advisory_*`, `advisories_*`) derive from the
Jenkins security advisory feed, which is **complete by construction** — a
missing value means the plugin has no advisory history, not that data went
unobserved. These features are now **zero-filled** instead of median-imputed
(`canary/train/baseline.py`; same fix mirrored in `crossval/pypi/03_train.py`
and `04_dedup_precision.py`). The previous global median imputation placed
no-history plugins in the middle of the observed severity range, entangling
them with genuine mid-severity history.

Consequences for the results in this README:

- **Dataset-level analyses are unaffected** (`h1_odds_ratio.py`,
  `simpson_stratified.py`): they read the labeled JSONL directly and never
  touch a model. Their result tables below remain current.
- **Model-derived results were regenerated after the July 28 retrain**:
  `shap_full_model.json` (July 29), `heuristic_baseline.json` and
  `shap_single_model.json` (July 31), `brier_scores.json` (August 1).
  `imputation_fix_deltas.json` (`compare_model_metrics.py`) records the
  before/after change across the suite. The one exception is
  `shap_consistency.json` (July 27), which predates the retrain; it is the
  cross-model stability check, not a source of record, and was not rerun.

---

## run_monthly_ablation_experiments.sh — training driver

Trains the full experiment matrix (4 model families x 2 split strategies x 8
feature families) plus the feature selection runs behind the H3 analysis.
Sections can be run individually; `--skip-filter` reuses existing per-family
feature files (they are dataset-level and unaffected by pipeline changes);
`--dry-run` prints commands. Full suite is roughly 5.5 hours.
`summarize_ablation_metrics.py` tabulates the resulting metrics.

`--embargo` reruns the identical matrix under the label embargo (see
`embargo_backtest.py` below): every `canary train baseline` call gets
`--embargo`, i.e. training labels rebuilt as-of the month after
`TEST_START_MONTH` (labels as known June 1, 2025 for the official test
window), and every output directory gets an `_embargo` suffix. The
pre-embargo directories are never touched — they are the
historical/diagnostic layer — and both suites sit in the same models root,
so the web console's model picker shows them side by side. Feature-selection
runs inherit the embargo automatically (`canary train feature-select` reads
`label_as_of_month` from the model's `metrics.json`). Section 9 adds the
official no-window reporting configuration
(`xgb_6m_advisory_swh_no_window_time`, historically trained by hand) and its
advisory-only counterpart so the embargoed suite contains them too:

```bash
bash tools/run_monthly_ablation_experiments.sh --embargo --skip-filter
```

---

## dedup_precision.py — component-level precision-at-k

Recomputes P@k after deduplicating a model's ranked test predictions to each
component's highest-scored row. This is the primary operational metric used in
the praxis (Methodology 3.10) and the web console. Works on any
`test_predictions.csv` (auto-detects `plugin_id`/`package_id`).

```bash
docker compose run --rm canary python tools/dedup_precision.py \
    data/processed/models/xgb_6m_advisory_swh_time --k 10 25 50 100
```

Jenkins and PyPI results are documented in `crossval/pypi/README.md` and in
the praxis (Tables 4-4 and 4-10).

---

## h1_odds_ratio.py — direct marginal test of H1

*Dataset-level; unaffected by model retraining.*

H1 states that infrequent releases or small contributor teams raise six-month
advisory odds by at least fifty percent (OR ≥ 1.5). This tool computes the
odds ratios directly from `plugins.monthly.labeled.jsonl` using 2x2
contingency tables with Woolf 95% confidence intervals (Haldane-Anscombe
correction on zero cells). The 1.3 GB dataset is streamed at constant memory.

```bash
docker compose run --rm canary python tools/h1_odds_ratio.py \
    --json data/processed/results/h1_odds.json
```

### Results (container run, July 2026)

| Window | Factor | OR | 95% CI | Exposed rate | Unexposed rate | H1 met? |
|---|---|---|---|---|---|---|
| train | releases ≥ 12 months since release tag | 0.350 | [0.322, 0.381] | 2.00% | 5.52% | no |
| train | team ≤ 2 human actors (trailing 6m) | 0.307 | [0.291, 0.325] | 1.80% | 5.63% | no |
| train | either (H1 disjunction) | 0.395 | [0.368, 0.424] | 2.48% | 6.05% | no |
| train | commits ≥ 365 days since last commit | 0.410 | [0.384, 0.439] | 2.20% | 5.19% | no |
| test | releases ≥ 12 months since release tag | 0.896 | [0.530, 1.515] | 0.46% | 0.52% | no |
| test | team ≤ 2 human actors (trailing 6m) | 0.903 | [0.560, 1.457] | 0.45% | 0.50% | no |
| test | either (H1 disjunction) | 0.667 | [0.393, 1.131] | 0.42% | 0.62% | no |
| test | commits ≥ 365 days since last commit | 1.326 | [0.818, 2.152] | 0.53% | 0.40% | no |

Cells are plugin-month observations; rates are P(advisory within 6 months).
Missing factor values are excluded per factor, never treated as unexposed.
JSON artifact: `data/processed/results/h1_odds.json`.

### Interpretation

The marginal association is significantly **reversed**: plugin-months with
stale releases or tiny teams received advisories at roughly a third the rate
of actively maintained ones (train-window ORs 0.31-0.41 with tight CIs).
This does not mean neglected plugins are safer. The label measures *published*
advisories, and publication requires attention: active plugins attract
scrutiny, scrutiny produces labels, and quiet plugins accumulate unexamined
risk that never becomes one. This is a form of **surveillance bias** — the
outcome can only be recorded where someone is looking, so maintenance
conditions that correlate with attention inherit a protective-looking
marginal association. Test-window estimates are underpowered (few positives)
and partially right-censored; the train window is authoritative. H1 is
therefore **not supported as stated**; see praxis Section 4.8, and
`simpson_stratified.py` below for a direct test of the mechanism.

### Supplementary off hours factors (added September 2026)

Two supplementary factors test the off hours commit fractions that the
stored-label SHAP analysis had read as protective: any weekend commits
(`swh_weekend_commit_fraction` > `--offhours-min`, default 0) and any late
night commits. Both are computed only over rows with at least one archived
commit (`swh_commit_count` > 0), so an undefined fraction is never read as
zero. They are not part of H1, so the H1 criterion column prints `n/a` for
them.

Results (container run, September 2026, 102 month panel; the train-window
values of the four original factors are unchanged from July, the test window
now extends to 2026-06):

| Window | Factor | OR | 95% CI | Exposed rate | Unexposed rate |
|---|---|---|---|---|---|
| train | weekend commit fraction > 0 | 1.470 | [1.355, 1.595] | 3.87% | 2.67% |
| train | late night commit fraction > 0 | 1.658 | [1.552, 1.771] | 4.36% | 2.68% |
| test | weekend commit fraction > 0 | 1.137 | [0.766, 1.687] | 0.70% | 0.62% |
| test | late night commit fraction > 0 | 2.368 | [1.640, 3.421] | 0.88% | 0.37% |

The direction is the **opposite** of the stored-label SHAP reading: off hours
commits are associated with higher advisory odds, the same attention
direction as every other factor in the table (a sign that somebody is working
on a plugin raises the odds that an advisory is published for it). The
conditional protective sign from the leaky model is withdrawn; the family
carries no forward signal under the embargo. See the stratified check below
for how much of this is attention.

---

## simpson_stratified.py — attention-stratified test of the H1 reversal

*Dataset-level; unaffected by model retraining.*

If the reversal is surveillance bias, stratifying by an attention proxy
should weaken it. This tool splits plugin-months into three strata of
`gharchive_unique_actors` (none / at-or-below median nonzero / above median)
and compares stale vs fresh advisory rates per stratum and pooled.

```bash
docker compose run --rm canary python tools/simpson_stratified.py \
    --json data/processed/results/simpson_stratified.json
```

### Results (container run, July 2026; releases factor, train window)

| Stratum | n | Fresh rate | Stale rate | Stale/fresh ratio |
|---|---|---|---|---|
| No observed activity | 44,549 | 4.30% | 1.57% | 0.37 |
| Lower activity | 25,300 | 5.12% | 3.21% | 0.63 |
| Higher activity | 19,742 | 7.05% | 5.13% | 0.73 |
| **All pooled** | 89,591 | 5.52% | 2.00% | **0.36** |

### Interpretation

The sign does **not** flip within strata, so this is not a textbook Simpson's
paradox demonstration: staleness remains marginally protective in every
stratum. What the stratification shows instead is a **monotone attenuation**
exactly where the surveillance mechanism predicts it: the stale/fresh ratio
climbs from 0.37 among unwatched plugins toward 0.73 in the most active
stratum. A single activity proxy captures attention only coarsely (the top
stratum still spans a wide attention range), which is consistent with the
residual protective association within strata. Mechanism supported; textbook
label withheld.

### Off hours factors (container run, September 2026; train window)

`--factor weekend` and `--factor late_night` stratify the supplementary
factors of `h1_odds_ratio.py` the same way (exposed = fraction > 0, over rows
with at least one archived commit; median nonzero attention = 2 actors).

| Stratum | n | Weekend OR | 95% CI | Late night OR | 95% CI |
|---|---|---|---|---|---|
| No observed activity | 73,358 | 1.232 | [1.109, 1.368] | 1.302 | [1.187, 1.428] |
| Lower activity | 23,225 | 0.933 | [0.795, 1.094] | 1.093 | [0.956, 1.248] |
| Higher activity | 16,018 | 1.244 | [0.920, 1.681] | 1.309 | [1.078, 1.590] |
| **All pooled** | 112,601 | **1.470** | [1.355, 1.595] | **1.658** | [1.552, 1.771] |

Stratifying by attention removes most of the pooled association: within
strata the weekend ratio is 0.93 to 1.24 and only the unwatched stratum is
clear of 1.0; late night keeps a modest residual (1.09 to 1.31) in two of
three strata. The off hours signal is therefore mostly a marker of maintained
projects, with a small late night residual that this check cannot separate
from historical attention (the fraction is cumulative over the archived
history while the attention proxy is monthly). Neither the protective reading
nor the "careless code" reading is supported as stated.

---

## heuristic_baseline.py — trivial rule vs the ML ranking

Because advisory history is a natural candidate policy, a fair question is
whether the model beats the obvious rule: "flag any plugin that has ever had
an advisory." This tool compares, on a single fully-labeled observation month
(default 2025-05):

1. the flag rule as a set (size, precision, coverage, lift),
2. CANARY's top-N at the same review budget N as the rule flagged,
3. the heuristic *ranked* by advisory count vs CANARY at k = 10/25/50/100
   (with tie-group sizes reported — count-based rankings are mostly ties).

```bash
docker compose run --rm canary python tools/heuristic_baseline.py \
    --json data/processed/results/heuristic_baseline.json
```

### Results (container run, July 31 2026, `xgb_6m_full_cleaned_time`, post zero-fill retrain)

Snapshot 2025-05: 2,053 plugins, 37 positive (component base rate 1.80%).
(37 is the distinct advisory plugins for this single observation month's
6-month window; the full May-November test window contains 39.)

| Approach | Review size | Precision | Coverage | Lift |
|---|---|---|---|---|
| Flag rule (≥ 1 prior advisory) | 629 (30.6% of ecosystem) | 0.018 | 30% | **1.0x** |
| CANARY at the same budget | 629 | 0.059 | 100% | **3.3x** |

Ranked comparison at fixed review sizes:

| k | Heuristic P@k | Heuristic coverage | CANARY P@k | CANARY coverage |
|---|---|---|---|---|
| 10 | 0.000 | 0% | 1.000 | 27% |
| 25 | 0.000 | 0% | 0.880 | 59% |
| 50 | 0.000 | 0% | 0.640 | 86% |
| 100 | 0.060 | 16% | 0.350 | 95% |

### Interpretation

The trivial rule is operationally worthless: it flags 30.6% of the ecosystem
for a lift of exactly **1.0x** — prior-advisory status alone is no better
than random review selection. At the same 629-plugin budget the model
achieves 3.3x lift and 100% coverage. Ranked by advisory count, the heuristic
finds **zero** true positives in the top 10, 25, and 50. Advisory history is
a *feature*; it is a weak *policy*. The multivariate model is what converts
signals into a useful ranking. The rule itself is model-independent; the CANARY
columns are from the retrained (zero-fill) model and moved by at most 0.04 at any
k from the pre-correction run. This comparison is on stored labels (Layer 1);
under the embargo the model columns fall to the base rate and the rule is no
worse than the model (`embargo_backtest.py`).

---

## brier_score.py — preliminary probability calibration check

Computes the Brier score (mean squared error between predicted probability
and binary outcome) from a model's saved `test_predictions.csv`, alongside a
base-rate reference (always predict the test-set base rate) and the Brier
skill score, BSS = 1 − BS/BS_ref. At CANARY's ~1.9% base rate a raw Brier
score is deceptively small, so only the skill score is meaningful: positive
skill means the probabilities carry information beyond the base rate.

```bash
docker compose run --rm canary python tools/brier_score.py \
    --json data/processed/results/brier_scores.json
```

### Results (container run, August 2026, post zero-fill retrain)

| Model | n | Base rate | Brier | Base-rate ref | Skill |
|---|---|---|---|---|---|
| `xgb_6m_advisory_swh_time` (headline) | 4,106 | 0.0188 | 0.0141 | 0.0184 | **+0.236** |
| `xgb_6m_full_cleaned_time` (deployed) | 4,106 | 0.0188 | 0.0135 | 0.0184 | **+0.268** |

This was the preliminary check on the stored-label models (the praxis now
reports calibration for the embargoed champion, Section 4.6.3). It is
necessary but not sufficient for interpreting scores as probabilities;
formal calibration (reliability analysis, ECE, threshold justification)
remains future work.

---

## shap_single_model.py — feature interpretation (source of record)

Computes exact TreeExplainer SHAP for **one specified model configuration**
over the full test set, and reports for each feature:

- **magnitude**: mean |SHAP| (importance ranking),
- **direction**: the Pearson correlation between imputed feature values and
  per-row SHAP contributions — answering "do HIGH values raise or lower
  predicted risk?", the question praxis prose actually asks. (The per-model
  `mean_shap` sign answers a different question — "which way is the *average*
  plugin pushed?" — and is unstable for zero-inflated features.) Correlations
  with |r| < 0.2 are flagged weak.
- **binned dependence profiles**: mean SHAP within value bins, with adaptive
  binning (quintiles; one bin per value for low-cardinality features; a
  minimum-value bin plus terciles for zero-inflated features). A `bin_shape`
  verdict (increasing / decreasing / non-monotone) is derived per feature.
- **observed-only profiles** for features with >10% missingness: bins over
  only the rows where the value was genuinely observed, excluding imputed
  rows. This is what isolated the advisory severity signal from the
  pre-correction median imputation.
- **version-drift self-check**: reproduces the model's saved
  `test_predictions.csv` before computing SHAP and reports the max
  difference, so unpickling under newer library versions can never silently
  change what is being explained. (July 2026 runs: max |diff| = 0.0 on both
  reported models.)

Temporal window features are excluded (praxis Section 4.4.1).

```bash
# interpretation model (deployed full configuration)
docker compose run --rm canary python tools/shap_single_model.py \
    --model-dir data/processed/models/xgb_6m_full_cleaned_time \
    --json data/processed/results/shap_full_model.json

# Advisory+SWH headline configuration (robustness comparison)
docker compose run --rm canary python tools/shap_single_model.py \
    --json data/processed/results/shap_single_model.json
```

Results live in the JSON artifacts and regenerate after the imputation
correction retrain; see praxis Section 4.4.4 for the reported
interpretation.

---

## shap_consistency.py — cross-model stability check (NOT a source of record)

Aggregates the `top_positive_features` / `top_negative_features` lists from
each model's `metrics.json` across a set of configurations. Useful as a
*stability check* (does a feature appear among top contributors in many
configurations?) and it is the tool that caught the temporal window features
topping the raw rankings. It is **not** used for reported importance numbers
because the aggregation:

- mixes signed SHAP (XGBoost/LightGBM) with unsigned fallbacks (Random
  Forest MDI, logistic coefficients),
- averages magnitudes that are not comparable across feature-set sizes
  (a 5-feature model concentrates SHAP mass that a 40-feature model spreads),
- counts appearances in a way that favors small models,
- inherits the mean-sign direction instability described above.

```bash
docker compose run --rm canary python tools/shap_consistency.py \
    --json data/processed/results/shap_consistency.json
```

---

## compare_model_metrics.py — before/after retrain diff

Quantifies how much a pipeline change moved the metrics, so a retrain's
effect is measured rather than eyeballed.

```bash
# BEFORE retraining: snapshot the small artifacts
tar czf models_backup_$(date +%Y%m%d).tgz \
    data/processed/models/*/metrics.json \
    data/processed/models/*/feature_selection.json \
    data/processed/models/*/precision_at_k.json

# AFTER retraining:
# extract INSIDE the repo tree (host /tmp is not mounted into the container)
mkdir -p data/tmp_before && tar xzf models_backup_*.tgz -C data/tmp_before
docker compose run --rm canary python tools/compare_model_metrics.py \
    --before data/tmp_before/data/processed/models \
    --after data/processed/models \
    --json data/processed/results/imputation_fix_deltas.json
```

Reports AP/ROC-AUC per model with deltas, the largest movers, and the max
absolute change across the suite.

---

## embargo_backtest.py — label-embargo backtest of the time-split protocol

Six-month labels look forward, so the labels of the final training months
(2024-12 through 2025-04) are determined by advisory events that also fall in
the test outcome window. A model standing at the test prediction date could
not have used those labels — they had not yet matured. This tool measures how
much of the reported time-split performance depends on that overlap.

No relabeling is required: labels derive from advisory publication dates, so
for any observation month whose window closed before the embargo date, the
truncated feed and the full feed produce identical labels. The embargo
therefore reduces to a training-month cutoff over the existing labeled
dataset. The tool retrains the official configuration (feature columns taken
verbatim from `xgb_6m_advisory_swh_no_window_time/feature_columns.json`,
same registry estimator, same imputation) at each cutoff and evaluates on
the identical 4,106 test rows, sanity-checking them against the saved
official predictions. Nothing under `data/processed/models/` is touched;
outputs go to `data/processed/results/embargo_backtest/`, with per-run
`test_predictions.csv` files compatible with `dedup_precision.py`.

A deployment-realistic variant (`--as-of YYYY-MM`) keeps every training
observation and instead rebuilds each label as it was knowable at that
date: 1 if an advisory fell in the observation's window and was published
in a month strictly before the as-of date, 0 otherwise (a censored
"no advisory yet" counts as 0, as it would in deployment). This is the
most generous honest protocol — everything a system retraining on
prediction day could legally have known. `--as-of 2025-06` = labels as
known June 1, 2025.

```bash
docker compose run --rm canary python tools/embargo_backtest.py --as-of 2025-06

# earlier-era control (repeat the protocol around a 2024 test window)
docker compose run --rm canary python tools/embargo_backtest.py \
    --test-start 2024-05 --test-end 2024-06 --cutoffs 2023-11 2023-05
```

### Results (container run, August 2026)

Test rows: observation months 2025-05/06 (4,106 rows, 77 positives, base
rate 1.88%). `cutoff_2024-11` removes only the training rows whose label
windows overlap the test outcome window; `cutoff_2024-05` additionally
requires every training label to have matured by 2024-11-30.

| Run | Train through | Rows | AP | ROC-AUC | P@25 (rows) | P@25 (dedup) | P@50 (dedup) |
|---|---|---|---|---|---|---|---|
| full (= official) | 2025-04 | 180,664 | 0.5831 | 0.9302 | 92% | 76% | 46% |
| cutoff_2024-11 | 2024-11 | 170,399 | 0.0193 | 0.4776 | 4% | 4% | 2% |
| cutoff_2024-05 | 2024-05 | 158,081 | 0.0220 | 0.4920 | 8% | 4% | 2% |
| asof_2025-06 | 2025-04 | 180,664 | 0.0193 | 0.4816 | 8% | 4% | 2% |

### Interpretation

Removing the overlapping training rows — 6% of the data — collapses the
time-split configuration to base-rate performance (AP ≈ 0.02 against a
1.88% base rate; ROC ≈ 0.5). The embargoed result converges with the
group-time split for the same feature family (`xgb_6m_advisory_swh_gt`,
AP 0.0233): two independent controls, one severing plugin identity and one
severing label maturity, arrive at the same number.

The as-of run makes the attribution exact. It kept all 180,664 training
rows and 5,187 of the 5,292 stored positives — withholding only the 105
positive labels that depended on advisories published during the test
outcome window — and collapsed identically (AP 0.0193). The entire gap
between AP 0.583 and base-rate performance therefore rests on 105 label
bits about the test outcome window, 0.06% of the training data. Partial
label maturity carries essentially no forward signal for this window, and
the most generous honest protocol fails the same way as the strictest one.

The mechanism is visible in the test positives. Of the 41 distinct plugins
with a positive test label, 29 had no advisory history before 2025; they
were hit by batch advisory publications (2025-07-09 covers 20 of them,
2025-10-29 another 12). The overlapping training rows of those same plugins
carry positive labels, and the SWH features are close to a per-plugin
fingerprint, so the full model can learn *which specific plugins* are in an
ongoing advisory wave from supervision that postdates the prediction date.
The embargoed models fall back to genuine forward signal — they rank
long-history plugins such as `workflow-cps` and `script-security` highest —
but the 2025 batches swept first-time plugins, so that signal does not
transfer to this test window.

Read with the ablation-suite results: the time-split headline (AP 0.5831)
measures within-window entity continuity, not prospective forecasting skill.
The deployment-honest estimate for this task is the embargoed/group-time
level. The window-feature exclusion documented in
`canary/train/baseline.py` removed the calendar-position channel of the same
optimism (~+0.21 AP); this backtest measures the entity-level channel that
remains.

### Era control (container run, August 2026)

The earlier-era control repeats the protocol around a 2024 test window
(observation months 2024-05/06: 4,106 rows, 23 positives, base rate 0.56%)
with the analogous cutoffs:

| Run | Train through | Rows | AP | AP ÷ base rate | ROC-AUC | P@25 (dedup) |
|---|---|---|---|---|---|---|
| cutoff_2023-11 | 2023-11 | 145,763 | 0.0122 | 2.2× | 0.5427 | 0% |
| cutoff_2023-05 | 2023-05 | 133,445 | 0.0090 | 1.6× | 0.6048 | 0% |

The collapse reproduces in an independent era: embargoed performance sits at
1–2× base rate in both 2024 and 2025 (the lower absolute AP in 2024 reflects
its lower base rate, not worse behavior), versus ~31× base rate under the
standard protocol. The structural reading stands — this is how the task
behaves, not a quirk of the 2025 batch composition. With only 23 positives
the 2024 estimates are noisy; the defensible statement is "at or near base
rate in every honest configuration, in both eras tested."

### The embargo in the core training path

The `--as-of` relabeling above now lives in `canary.train.baseline` as
`relabel_as_of()` and is exposed on `train_model()` / `train_baseline()` as
`label_as_of_month`, on the CLI as `--label-as-of-month YYYY-MM` or the
shorthand `--embargo` (= the month after `--test-start-month`, the
deployment-realistic choice), and on the ablation driver as `--embargo`.
The standalone script remains as the documented proof of concept; the core
path is what the suite-wide rerun uses.

Semantics, once more: observation month T is scored on the first day of
T+1, when advisories published through T are known and T's label window
(T+1 .. T+6) has not yet begun. So `--embargo` with test start 2025-05
means labels as-of 2025-06 — every training row keeps its features, and a
row is positive only if an advisory fell inside its six-month window AND
was published before June 2025. Rows whose windows fully matured before
the as-of month reproduce their stored labels exactly (the code raises if
they do not — a guard against a mismatched `--target-col` or a non-dense
grid); only rows overlapping the unseen future can flip 1 -> 0. Test labels
are never modified. An as-of month more than one month after the test start
is rejected, because training labels would then see advisories inside a
test label window. `metrics.json` records `label_as_of_month`,
`label_horizon_months` and `label_as_of_stats` (stored vs as-of positives,
rows flipped, matured mismatches — always 0).

Regression check on the official dataset: `relabel_as_of` over the 180,664
training rows with as-of 2025-06 reports 5,292 stored positives, 105
flipped to 0, 0 matured mismatches — the same 105 label bits as the
standalone tool.

`train_model()` also gained `test_end_month` (inclusive; rows after it are
dropped, so a fold scores a fixed-width window) and `rows=` (pre-loaded
dataset, for callers that train many models on one file).

---

## rolling_backtest.py — rolling-origin backtest under the embargo

The official evaluation scores one two-month window (4,106 rows, 77
positives). Any honest number measured there has a wide interval, and
iterating features or hyperparameters against it invites overfitting to
those 77 positives. `rolling_backtest.py` re-runs the same protocol at many
cutoffs: for each fold test start t it calls `train_model` with
`test_start_month=t`, `test_end_month=t+test_months-1` and
`label_as_of_month=t+1` (the deployment-realistic embargo), then slides t
forward by `--step`. Training sets nest (expanding window), so per-fold
numbers are not independent and the across-fold 95% interval is
descriptive. When test windows do not overlap (`--step >= --test-months`)
the tool also pools every fold's test predictions and reports pooled AP /
ROC-AUC, the single most defensible summary number. `--no-embargo` runs the
same folds on the stored labels for a leaky-vs-honest curve.

```bash
docker compose run --rm canary python tools/rolling_backtest.py \
    --in-path data/processed/features/plugins.monthly.labeled.advisory_only.jsonl \
    --model xgboost --start 2023-05 --end 2025-05 --step 2 --test-months 2 \
    --out-dir data/processed/results/rolling_backtest/advisory_only_xgb
```

Writes `<out-dir>/fold_<YYYY-MM>/` (the usual `train_model` artifacts) and
`<out-dir>/rolling_backtest.json` (per-fold metrics, summary, pooled
metrics). Each fold retrains from scratch, so a 13-fold XGBoost run costs
roughly 13x one training run; the dataset is loaded once.

---

## enrich_monthly_features.py — tier-1 feature enrichment

Attaches `advhist_*` (advisory recurrence from the rows' own advisory
calendar) and `ghclock_*` (event-timestamp recency clocks from the
normalized GH Archive files) to the labeled dataset — no new collection.
`ghclock_*` refines the existing month-granularity `gharchive_months_since_*`
signals: day precision at month end, human/bot push split, PR opened /
merged / reviewed as separate clocks, and capped-not-None "never" encoding
(the existing signals leave None to median imputation). Field-level docs:
`data/raw/advisories/README.md` and `data/raw/gharchive/README.md`.
All values are as-of the observation month; "never" is an explicit cap plus
a has-history flag, never zero (imputation-semantics discipline). Output:
`plugins.monthly.labeled.enriched.jsonl` (+ `.summary.json`). Measure with
the rolling backtest via `--include-prefixes` on the enriched file — no new
family files needed:

```bash
docker compose run --rm canary python tools/enrich_monthly_features.py
docker compose run --rm canary python tools/rolling_backtest.py \
    --in-path data/processed/features/plugins.monthly.labeled.enriched.jsonl \
    --model xgboost --start 2023-05 --end 2025-05 --step 2 --test-months 2 \
    --include-prefixes advisory_,advisories_,advhist_ \
    --out-dir data/processed/results/rolling_backtest/advhist_xgb
```

Related fix: `filter_monthly_labeled_features.py` previously derived columns
from the first row only, silently dropping the sparse advisory recency/
severity columns from every family file — the advisory-family suites were
trained without them. Fixed to union columns across all rows; the driver's
advisory family is now `advisory_,advisories_`. Old family files reproduce
the frozen suites; regenerate (section 0) to get the full columns.

---

## survivorship_audit.py — sampling frame bound (advisories outside the registry snapshot)

*Dataset-level; reads the public advisory archive, not the panel.*

The panel observes one registry snapshot (`data/raw/registry/plugins.jsonl`,
2,053 plugins, collected 2026-02-28) at every month from 2018-01 to 2026-06.
Jenkins does not publish historical registry snapshots, so plugins delisted
or suspended before the snapshot date are outside the sampling frame, and any
advisories they received are positives the panel never contains. This tool
bounds that gap. It downloads the advisory index at
`https://www.jenkins.io/security/advisories/` and each advisory page in the
window (cached under `data/cache/advisory_pages/`), extracts the
`plugins.jenkins.io/<id>` links inside each advisory's main content, and
counts advisory/plugin pairs whose plugin is not in the snapshot. It also
cross-checks the Update Center feed
(`https://updates.jenkins.io/update-center.actual.json`), the
machine-readable list of plugin security warnings, as an independent route
to the same set of plugins.

```bash
python tools/survivorship_audit.py
python tools/survivorship_audit.py --start 2018-01-01 --end 2026-06-30 --skip-update-center
```

Outputs: `data/processed/results/survivorship_audit.json` (summary, per-year
breakdown, the outside-frame plugin list, advisories with no plugin links)
and `survivorship_audit_pairs.csv` (one row per advisory/plugin pair with an
in-frame flag). Network access is required on the first run; later runs use
the page cache.

### Results (October 2026, registry snapshot 2026-02-28)

142 advisories in the window name 1,179 advisory/plugin pairs across 731
distinct plugins. 88 pairs (7.5%) name a plugin outside the snapshot: 70
distinct plugins, appearing in 52 advisories.

| Year | Pairs | Outside frame |
|---|---|---|
| 2018 | 106 | 11 |
| 2019 | 250 | 23 |
| 2020 | 173 | 19 |
| 2021 | 63 | 2 |
| 2022 | 271 | 24 |
| 2023 | 165 | 7 |
| 2024 | 48 | 0 |
| 2025 | 66 | 2 |
| 2026 | 37 | 0 |

22 advisories in the window link no plugin at all (core-only advisories, to
be confirmed by hand) and one (2018-12-05) links only a wiki page. The Update
Center cross-check finds 1,360 plugin warnings in the window, 115 of them
(74 distinct plugins) on plugins outside the snapshot; 69 of the 70 plugins
found from the advisory pages are also in the Update Center set, so the two
routes agree.

### Interpretation

The excluded set is small (7.5% of pairs) and concentrated in 2018-2023
(86 of 88), which is consistent with delisting after unresolved advisories.
It is not a random sample of plugins: a plugin removed after an advisory is,
by construction, one that had an advisory, so the missing rows are enriched
for the quiet-with-advisory profile that the H1 reversal and the
surveillance-bias reading depend on. Including them would most likely
weaken the protective-looking marginal association of staleness slightly
rather than strengthen it. The fix is a monthly registry frame rebuilt from
the installation statistics archive (`stats.jenkins.io`) and Maven release
history; that is future work (praxis Chapter 5), not a change to the frozen
v0.1.16 results. Separately, 16% of panel rows (33,700 plugin-months,
169 of them positive) precede the plugin's first observed GH Archive or
Software Heritage activity; those rows stay in the panel under the imputation
rules in `canary/train/baseline.py` and are a coverage issue, not a frame
issue.

---

## honest_uncertainty.py — intervals and calibration for the honest layer

*Reads recorded predictions only; nothing is retrained and no recorded number
changes.* For each rolling-backtest run it concatenates the fold
`test_predictions.csv` files (the pooled test set the praxis reports on) and
computes (1) a **cluster bootstrap over plugins** — plugins resampled with
replacement, each drawn plugin bringing all of its test rows, so the dependence
between a plugin's months is respected — giving 95% percentile intervals for
pooled ROC-AUC, AP and AP lift; and (2) **calibration**: Brier score and skill
against the base-rate reference, expected calibration error over ten quantile
bins of the score, and the per-decile reliability table that
`make_figures.py --only honest_reliability` draws. ROC-AUC and AP are computed
in NumPy (rank statistic with tie correction; step-wise PR integral with one
step per distinct score) and reproduce scikit-learn to machine precision.

```bash
docker compose run --rm canary python tools/honest_uncertainty.py            # the six praxis runs, 2,000 resamples
python tools/honest_uncertainty.py data/processed/results/rolling_backtest/oot_champion --resamples 5000
```

### Results (October 2026, 2,000 resamples, seed 42)

| Run | rows / positives | pooled ROC-AUC | 95% CI | AP lift | 95% CI | mean score / observed rate | Brier skill | ECE |
|---|---|---|---|---|---|---|---|---|
| `ghclock_ghdyn_logistic` | 53,378 / 760 | 0.638 | [0.585, 0.690] | 2.16x | [1.66, 2.96] | 0.496 / 0.0142 | -17.7 | 0.48 |
| `ghclock_installs_xgb` | 53,378 / 760 | 0.632 | [0.590, 0.675] | 1.78x | [1.44, 2.38] | 0.133 / 0.0142 | -2.5 | 0.12 |
| `ghclock_only_logistic` | 53,378 / 760 | 0.627 | [0.578, 0.677] | 1.92x | [1.48, 2.72] | 0.505 / 0.0142 | -18.4 | 0.49 |
| `oot_champion` | 12,318 / 127 | 0.670 | [0.565, 0.764] | 3.81x | [2.02, 9.00] | 0.478 / 0.0103 | -22.4 | 0.47 |
| `oot_runnerup` | 12,318 / 127 | 0.628 | [0.552, 0.697] | 2.03x | [1.23, 5.25] | 0.052 / 0.0103 | -0.7 | 0.04 |
| `oot_ghclock_logistic` | 12,318 / 127 | 0.638 | [0.545, 0.723] | 1.77x | [1.22, 3.49] | 0.486 / 0.0103 | -23.4 | 0.48 |

### Interpretation

**Intervals.** On the 13 development folds every declared configuration's
interval clears the H2 criterion of 0.55. On the three holdout folds (127
positives) the intervals are wide: the champion clears 0.55 (lower bound
0.565), the runner-up clears it by two thousandths (0.552), and the baseline's
interval includes it (0.545). AP-lift intervals exclude 1.0 in every run. H2
as pre-registered (per-fold point values above 0.55) holds as recorded; the
interval statement is the honest companion to it, and it is the one a reader
should quote for the holdout.

**Calibration.** The honest-layer scores are rankings, not probabilities.
Balanced class weights push the logistic champion's mean score to 0.50 against
an observed rate of 0.014 (Brier skill −18, ECE 0.48); the XGBoost runner-up
(fixed positive-class weight 18) sits at a mean score of 0.13. The ranking
still carries the signal — observed advisory rate rises from below the base
rate in the middle deciles to 4.0% in the top decile on the holdout (3.9× the
base rate) — but no honest-layer score should be read as a probability, and
the positive Brier skill recorded for the stored-label models in
`brier_score.py` does not carry over (their sharpness came from the leaked
separation). Post-hoc calibration (Platt or isotonic fitted on the development
folds, applied to the holdout) is the step before any threshold use; it is
monotone, so it would not change a ranking number. Praxis Sections 3.10.5,
3.11, 4.6, 4.9 and 5.4.

---

## make_figures.py — praxis and defense figures

Renders figures from the saved artifacts above (no retraining, no new
experiments). Requires matplotlib (dev dependency).

| Figure | Source artifact |
|---|---|
| `h1_forest.png` | `results/h1_odds.json` |
| `simpson.png` | `results/simpson_stratified.json` |
| `precision_coverage.png` | `<model>/test_predictions.csv` (component-level) |
| `h3_retention.png` | `<model>/feature_selection.json` |
| `calibration.png` | `<model>/test_predictions.csv` |
| `shap_single.png` | `results/shap_single_model.json` (diverging importance) |
| `shap_profiles.png` | `results/shap_single_model.json` (dependence small-multiples) |
| `shap_consistency.png` | `results/shap_consistency.json` (stability check) |
| `shap_importance.png` | `<model>/feature_selection.json` (superseded by shap_single) |
| `fold_timeline.png` | `rolling_backtest/<run>/rolling_backtest.json` for the three declared configurations (`TIMELINE_SERIES`): per-fold ROC-AUC across the 13 embargoed development folds and the 3 pre-registered holdout folds |
| `honest_shap.png` | `rolling_backtest/ghclock_installs_xgb/fold_*/metrics.json` and `oot_runnerup/fold_*/metrics.json` (mean \|SHAP\| per fold); clock colours from the coefficient signs in `ghclock_installs_logistic/fold_*/metrics.json` |
| `leakage_timeline.png` | none (schematic): one plugin's training and test rows around the reference forecast date, stored labels beside embargoed labels; praxis Section 3.10.3 and the defense deck |
| `eval_layers.png` | none (schematic): the four validation layers as train/test cuts on the panel calendar (single-split cuts, 13 embargoed rolling folds, 3 holdout folds); praxis Section 3.10 |
| `honest_reliability.png` | `results/honest_uncertainty.json`: observed advisory rate by score decile beside the reliability curve, holdout champion and runner-up plus the development champion |

```bash
# everything
docker compose run --rm canary python tools/make_figures.py

# praxis interpretation figures from the full model
docker compose run --rm canary python tools/make_figures.py \
    --only shap_single shap_profiles \
    --shap-single-json data/processed/results/shap_full_model.json \
    --out-dir data/processed/figures/praxis

# honest-layer figures (rolling backtest files only; --rolling-root overrides the root)
docker compose run --rm canary python tools/make_figures.py \
    --only fold_timeline honest_shap h1_forest
```

`h1_forest.png` now carries six rows (the four H1 factors plus the two
supplementary off hours factors) with the legend at lower left. Pass `--h1-only` to plot
just the three factors H1 names (releases, team, either), which is the form
the praxis uses (Figure 4-4); the legend then moves to the lower right.
