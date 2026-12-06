"""Behavior tests for the Honest-tab charts: curve math, run pairing, rendering."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import canary.webapp as webapp
from canary.web import charts, honest_viz
from canary.web.ui import _render_honest_tab


def _write_fold(run_dir: Path, month: str, rows: list[tuple[str, int, float]]) -> None:
    d = run_dir / f"fold_{month}"
    d.mkdir(parents=True, exist_ok=True)
    with (d / "test_predictions.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["plugin_id", "month", "y_true", "y_prob"])
        w.writeheader()
        for pid, y, p in rows:
            w.writerow({"plugin_id": pid, "month": month, "y_true": y, "y_prob": p})


def _rolling_payload(
    *, embargo: bool, prefixes: list[str] | None, model: str, folds: list[tuple[str, float, int]]
) -> dict[str, Any]:
    fold_dicts = [
        {"test_start_month": m, "test_end_month": m, "roc_auc": roc, "test_positive_count": pos}
        for m, roc, pos in folds
    ]
    mean = sum(f[1] for f in folds) / len(folds)
    return {
        "model_name": model,
        "embargo": embargo,
        "include_prefixes": prefixes,
        "in_path": "data/processed/features/plugins.monthly.labeled.jsonl",
        "folds": fold_dicts,
        "summary": {"fold_count": len(folds), "roc_auc": {"mean": mean}},
        "pooled": {
            "roc_auc": mean,
            "average_precision": 0.03,
            "ap_lift_over_base_rate": 2.0,
            "n_positive": sum(f[2] for f in folds),
        },
    }


# ---------------------------------------------------------------------------
# Curve math
# ---------------------------------------------------------------------------


def test_gain_and_roc_on_a_perfect_ranking() -> None:
    rows = [(1, 0.9), (1, 0.8)] + [(0, 0.1)] * 18
    gain = honest_viz.gain_curve(rows)
    roc = honest_viz.roc_curve(rows)
    assert gain is not None and roc is not None
    # Two positives sit at the top of twenty rows: the top 10% captures all of them.
    captured = dict(zip(gain["fractions"], gain["captured"], strict=True))
    assert captured[0.10] == 1.0
    assert captured[0.05] == 0.5
    assert roc["auc"] == 1.0


def test_roc_advances_tied_scores_together_and_matches_rank_auc() -> None:
    # One positive tied with one negative at the top: AUC must be 0.5 for that
    # pair, not 1.0 (which sweeping ties one row at a time would report).
    rows = [(1, 0.9), (0, 0.9), (0, 0.1)]
    roc = honest_viz.roc_curve(rows)
    assert roc is not None
    assert roc["auc"] == 0.75
    assert roc["fpr"][1] == 0.5 and roc["tpr"][1] == 1.0


def test_curves_are_undefined_without_both_classes() -> None:
    assert honest_viz.gain_curve([(0, 0.2), (0, 0.4)]) is None
    assert honest_viz.roc_curve([(1, 0.2), (1, 0.4)]) is None
    assert honest_viz.roc_curve([]) is None


def test_load_curves_pools_folds_and_caches_on_file_signature(tmp_path: Path) -> None:
    run_dir = tmp_path / "oot_run"
    _write_fold(run_dir, "2025-07", [("a", 1, 0.9), ("b", 0, 0.1)] * 5)
    _write_fold(run_dir, "2025-09", [("c", 0, 0.7), ("d", 1, 0.3)] * 5)
    first = honest_viz.load_curves(run_dir)
    assert first is not None
    assert [f["month"] for f in first["folds"]] == ["2025-07", "2025-09"]
    assert first["n_rows"] == 20 and first["n_positive"] == 10
    assert first["folds"][0]["roc_auc"] == 1.0 and first["folds"][1]["roc_auc"] == 0.0
    assert first["pooled"]["gain"] is not None
    # Same files -> same cached object; a rewritten fold -> recomputed.
    assert honest_viz.load_curves(run_dir) is first
    _write_fold(run_dir, "2025-09", [("c", 1, 0.7), ("d", 0, 0.3)] * 5)
    second = honest_viz.load_curves(run_dir)
    assert second is not first
    assert second is not None and second["folds"][1]["roc_auc"] == 1.0
    assert honest_viz.load_curves(tmp_path / "missing") is None
    assert honest_viz.load_curves(tmp_path) is None  # no fold_* directories


# ---------------------------------------------------------------------------
# Timeline and leakage pairing
# ---------------------------------------------------------------------------


def test_timeline_pairs_development_and_oot_runs_by_configuration() -> None:
    dev = _rolling_payload(
        embargo=True,
        prefixes=["ghclock_"],
        model="logistic",
        folds=[("2023-05", 0.7, 100), ("2023-07", 0.6, 90)],
    )
    oot = _rolling_payload(
        embargo=True, prefixes=["ghclock_"], model="logistic", folds=[("2025-07", 0.65, 40)]
    )
    other_dev = _rolling_payload(
        embargo=True, prefixes=["advhist_"], model="xgboost", folds=[("2023-05", 0.45, 100)]
    )
    leaky = _rolling_payload(
        embargo=False, prefixes=["ghclock_"], model="logistic", folds=[("2025-07", 0.9, 40)]
    )
    sens = dict(oot, run_name="oot_asof")
    for name, run, kind, sensitivity in (
        ("ghclock_only_logistic", dev, "development", False),
        ("oot_ghclock", oot, "out_of_time", False),
        ("advhist_xgb", other_dev, "development", False),
        ("oot_ghclock_leaky", leaky, "out_of_time", False),
        ("oot_asof", sens, "out_of_time", True),
    ):
        run.update(run_name=name, window_kind=kind, sensitivity=sensitivity)

    series = honest_viz.timeline_series([dev, oot, other_dev, leaky, sens])

    # Only the configuration that has an out-of-time run becomes a series, and
    # its points run development first, then holdout, in month order.
    assert len(series) == 1
    assert series[0]["run_names"] == ["ghclock_only_logistic", "oot_ghclock"]
    assert [p["month"] for p in series[0]["points"]] == ["2023-05", "2023-07", "2025-07"]
    assert [p["window"] for p in series[0]["points"]][-1] == "out_of_time"

    # With no out-of-time runs at all, the best development configuration is shown alone.
    alone = honest_viz.timeline_series([dev, other_dev])
    assert [s["run_names"] for s in alone] == [["ghclock_only_logistic"]]


def test_rolling_leakage_pairs_need_an_embargoed_sibling(tmp_path: Path) -> None:
    root = tmp_path / "rolling"
    honest = _rolling_payload(
        embargo=True, prefixes=["advisory_"], model="xgboost", folds=[("2023-05", 0.55, 50)]
    )
    leaky = _rolling_payload(
        embargo=False, prefixes=["advisory_"], model="xgboost", folds=[("2023-05", 0.60, 50)]
    )
    for name, payload in (
        ("advisory_only_xgb", honest),
        ("advisory_only_xgb_leaky", leaky),
        ("orphan_leaky", leaky),
    ):
        (root / name).mkdir(parents=True)
        (root / name / "rolling_backtest.json").write_text(json.dumps(payload), encoding="utf-8")

    pairs = honest_viz.rolling_leakage_pairs(root, "PyPI")

    assert [p["run_name"] for p in pairs] == ["advisory_only_xgb"]
    assert pairs[0]["ecosystem"] == "PyPI" and pairs[0]["layer"] == "rolling"
    assert pairs[0]["stored"]["roc_auc"] == 0.60 and pairs[0]["embargoed"]["roc_auc"] == 0.55
    assert honest_viz.rolling_leakage_pairs(tmp_path / "nowhere", "PyPI") == []


def test_time_split_pairs_use_listed_stems_and_derive_lift(tmp_path: Path) -> None:
    models = tmp_path / "models"
    stored = {
        "roc_auc": 0.93,
        "average_precision": 0.58,
        "test_positive_count": 77,
        "test_row_count": 4106,
        "model_name": "xgboost",
    }
    embargoed = dict(stored, roc_auc=0.48, average_precision=0.019, label_as_of_month="2025-06")
    for name, payload in (("official", stored), ("official_embargo", embargoed), ("other", stored)):
        (models / name).mkdir(parents=True)
        (models / name / "metrics.json").write_text(json.dumps(payload), encoding="utf-8")

    pairs = honest_viz.time_split_leakage_pairs(
        models, {"official": "Official config", "missing": "Not there"}, "Jenkins"
    )

    assert len(pairs) == 1
    assert pairs[0]["label"] == "Official config" and pairs[0]["layer"] == "time split"
    assert round(pairs[0]["stored"]["ap_lift"], 1) == round(0.58 / (77 / 4106), 1)
    assert pairs[0]["embargoed"]["n_positive"] == 77


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def test_svg_charts_escape_labels_and_draw_reference_lines() -> None:
    timeline = charts.svg_timeline(
        [
            {
                "label": "a <b> & c",
                "points": [
                    {"month": "2025-05", "roc_auc": 0.6, "positives": 3, "window": "development"},
                    {"month": "2025-07", "roc_auc": 0.7, "positives": 4, "window": "out_of_time"},
                ],
            }
        ],
        criterion=0.55,
        boundary_month="2025-06",
    )
    assert "<b>" not in timeline and "a &lt;b&gt; &amp; c" in timeline
    assert "pre-registered criterion 0.55" in timeline and "pre-registered holdout" in timeline
    assert timeline.count("<circle") == 2

    bars = charts.svg_paired_bars(
        [{"label": "x", "stored": 0.9, "embargoed": None}], metric_label="ROC-AUC", chance=0.5
    )
    assert bars.count("<rect") == 3  # two legend swatches + one bar (None draws nothing)
    assert "chance 0.50" in bars
    assert charts.svg_paired_bars([], metric_label="ROC-AUC") == ""
    assert charts.svg_gain([{"label": "x", "fractions": [], "captured": []}]) == ""
    assert charts.svg_roc([]) == ""


def test_honest_tab_renders_charts_when_viz_is_supplied_and_tables_without() -> None:
    dev = _rolling_payload(
        embargo=True,
        prefixes=["ghclock_"],
        model="logistic",
        folds=[("2023-05", 0.7, 100), ("2023-07", 0.6, 90)],
    )
    oot = _rolling_payload(
        embargo=True, prefixes=["ghclock_"], model="logistic", folds=[("2025-07", 0.65, 40)]
    )
    dev.update(run_name="ghclock_only_logistic", window_kind="development", sensitivity=False)
    oot.update(run_name="oot_ghclock", window_kind="out_of_time", sensitivity=False)
    runs = [dev, oot]

    plain = _render_honest_tab(runs)
    assert "<svg" not in plain and "All rolling backtest runs" in plain

    rows = [(1, 0.9), (0, 0.2), (0, 0.1)]
    viz = {
        "timeline": honest_viz.timeline_series(runs),
        "criterion": 0.55,
        "boundary_month": "2025-06",
        "curves": [
            {
                "run": oot,
                "curves": {
                    "run_name": "oot_ghclock",
                    "n_rows": 3,
                    "n_positive": 1,
                    "base_rate": 1 / 3,
                    "pooled": {"gain": honest_viz.gain_curve(rows), "roc_auc": 1.0},
                    "folds": [
                        {
                            "month": "2025-07",
                            "n_rows": 3,
                            "n_positive": 1,
                            "roc_auc": 1.0,
                            "roc": honest_viz.roc_curve(rows),
                            "gain": honest_viz.gain_curve(rows),
                        }
                    ],
                },
            }
        ],
        "pairs": [
            {
                "ecosystem": "Jenkins",
                "layer": "rolling",
                "run_name": "r",
                "folds": 13,
                "include_prefixes": ["ghclock_"],
                "model_name": "logistic",
                "stored": {"roc_auc": 0.7, "average_precision": 0.05, "n_positive": 10},
                "embargoed": {"roc_auc": 0.6, "average_precision": 0.03, "n_positive": 10},
            }
        ],
    }
    rich = _render_honest_tab(runs, viz=viz)
    assert rich.count("<svg") == 5  # two leakage charts, timeline, gain, ROC
    assert "The turning point" in rich and "Every fold, one criterion" in rich
    assert "Activity-recency clocks · Logistic Regression" in rich
    # The gain headline is computed from the curve, not hard-coded.
    assert "would have caught 100% of the advisories that followed" in rich
    assert "(by fold: 100%)" in rich


def test_load_honest_viz_reads_oot_curves_and_pairs(tmp_path: Path, monkeypatch: Any) -> None:
    rolling = tmp_path / "rolling"
    pypi = tmp_path / "pypi"
    models = tmp_path / "models"
    for root in (rolling, pypi, models):
        root.mkdir()
    oot = _rolling_payload(
        embargo=True, prefixes=["ghclock_"], model="logistic", folds=[("2025-07", 0.65, 5)]
    )
    (rolling / "oot_run").mkdir()
    (rolling / "oot_run" / "rolling_backtest.json").write_text(json.dumps(oot), encoding="utf-8")
    _write_fold(rolling / "oot_run", "2025-07", [("a", 1, 0.9), ("b", 0, 0.1)] * 5)
    monkeypatch.setattr(webapp, "ROLLING_RESULTS_ROOT", rolling)
    monkeypatch.setattr(webapp, "PYPI_ROLLING_RESULTS_ROOT", pypi)
    monkeypatch.setattr(webapp, "MODEL_OUTPUTS_ROOT", models)

    runs = webapp._load_rolling_backtests()
    viz = webapp._load_honest_viz(runs)

    assert viz["boundary_month"] == webapp.OOT_BOUNDARY_MONTH
    assert viz["criterion"] == webapp.H2_ROC_CRITERION
    assert [c["run"]["run_name"] for c in viz["curves"]] == ["oot_run"]
    assert viz["curves"][0]["curves"]["pooled"]["roc_auc"] == 1.0
    assert viz["pairs"] == []
    page = webapp.render_page({"active_tab": "honest"})
    assert "Advisories caught vs plugins reviewed" in page


# ---------------------------------------------------------------------------
# Ranked index: plugin track record and per-fold top-N
# ---------------------------------------------------------------------------


def test_ranked_index_ranks_within_month_and_tracks_a_plugin(tmp_path: Path) -> None:
    dev = tmp_path / "dev"
    oot = tmp_path / "oot"
    _write_fold(dev, "2025-05", [("a", 0, 0.9), ("b", 1, 0.5), ("c", 0, 0.1)])
    _write_fold(oot, "2025-07", [("a", 1, 0.2), ("b", 0, 0.8), ("c", 0, 0.7)])
    index = honest_viz.ranked_index([dev, oot, tmp_path / "missing"])
    assert index is not None

    track = honest_viz.plugin_track(index, "a")
    assert [(r["month"], r["rank"], r["n"]) for r in track] == [
        ("2025-05", 1, 3),
        ("2025-07", 3, 3),
    ]
    assert track[0]["percentile"] == 100.0 and track[1]["percentile"] == 0.0
    assert track[1]["fold"] == "2025-07" and track[1]["run_name"] == "oot"
    assert honest_viz.plugin_track(index, "nobody") == []
    assert honest_viz.ranked_index([tmp_path / "missing"]) is None


def test_fold_top_n_keeps_each_plugin_once_with_its_best_month(tmp_path: Path) -> None:
    run = tmp_path / "oot"
    _write_fold(
        run,
        "2025-11",
        [("a", 0, 0.9), ("b", 0, 0.3)]  # November
        + [("a", 1, 0.6), ("b", 0, 0.8)],  # December (rows carry their own month below)
    )
    # Give the second pair a December month so the fold has two months.
    path = run / "fold_2025-11" / "test_predictions.csv"
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[3] = lines[3].replace("2025-11", "2025-12")
    lines[4] = lines[4].replace("2025-11", "2025-12")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    index = honest_viz.ranked_index([run])
    assert index is not None
    top = honest_viz.fold_top_n(index, "2025-11", n_top=25)

    # "a" is kept once, at its November score, but its December label counts.
    assert [(r["plugin_id"], r["month"], r["y_prob"], r["y_true"]) for r in top] == [
        ("a", "2025-11", 0.9, 1),
        ("b", "2025-12", 0.8, 0),
    ]
    assert [r["rank"] for r in top] == [1, 2]
    # The label month travels with the row so the advisory behind a
    # December label is looked up in December's window, not November's.
    assert [r["label_month"] for r in top] == ["2025-12", ""]
    assert honest_viz.fold_top_n(index, "2099-01") == []


def test_plugin_track_and_honest_case_study_loaders(tmp_path: Path, monkeypatch: Any) -> None:
    rolling = tmp_path / "rolling"
    advisories = tmp_path / "advisories"
    rolling.mkdir()
    advisories.mkdir()
    dev = _rolling_payload(
        embargo=True, prefixes=["ghclock_"], model="logistic", folds=[("2025-05", 0.7, 1)]
    )
    oot = _rolling_payload(
        embargo=True, prefixes=["ghclock_"], model="logistic", folds=[("2025-07", 0.65, 1)]
    )
    oot["folds"][0].update(test_row_count=3, label_as_of_month="2025-08", test_end_month="2025-08")
    for name, payload in (("dev_run", dev), ("oot_run", oot)):
        (rolling / name).mkdir()
        (rolling / name / "rolling_backtest.json").write_text(json.dumps(payload), encoding="utf-8")
    _write_fold(rolling / "dev_run", "2025-05", [("a", 0, 0.9), ("b", 0, 0.5), ("c", 0, 0.1)])
    _write_fold(rolling / "oot_run", "2025-07", [("a", 1, 0.9), ("b", 0, 0.5), ("c", 0, 0.1)])
    (advisories / "a.advisories.real.jsonl").write_text(
        json.dumps(
            {
                "published_date": "2025-09-03",
                "url": "https://example.test/adv",
                "security_warning_ids": ["SECURITY-1"],
                "severity_summary": {"max_severity_label": "medium", "max_cvss_base_score": 5.0},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(webapp, "ROLLING_RESULTS_ROOT", rolling)
    monkeypatch.setattr(webapp, "ADVISORY_DATA_ROOT", advisories)

    track = webapp._load_plugin_track("a")
    assert track is not None
    assert track["run_names"] == ["dev_run", "oot_run"]
    assert [r["window"] for r in track["rows"]] == ["development", "out_of_time"]
    assert track["rows"][1]["adv_id"] == "SECURITY-1"
    assert track["n_positive"] == 1 and track["holdout_mean_percentile"] == 100.0
    assert webapp._load_plugin_track("nobody") is None

    view = webapp._load_honest_case_study({"oot_run": "not-a-run"})
    assert view is not None
    assert view["run"]["run_name"] == "oot_run"  # unknown names fall back to the first run
    fold = view["folds"][0]
    assert fold["fold"] == "2025-07" and fold["base_rate"] == 1 / 3
    assert [r["plugin_id"] for r in fold["confirmed_rows"]] == ["a"]
    assert fold["confirmed_rows"][0]["adv_date"] == "2025-09-03"
    assert [r["plugin_id"] for r in fold["unconfirmed_rows"]] == ["b", "c"]

    # The Explore tab opens on the holdout case study and the plugin's score
    # page carries its track record.
    page = webapp.render_page({"active_tab": "explore"})
    assert "Top-25 per holdout fold vs. what followed" in page and "SECURITY-1" in page
    score_result = {
        "plugin": "a",
        "ml": None,
        "reasons": [],
        "features": {},
        "pretty_features": "{}",
        "pretty_json": "{}",
    }
    page = webapp.render_page({"active_tab": "score", "plugin": "a"}, score_result=score_result)
    assert "Where a ranked before each window" in page and "top 0.00%" in page


def test_svg_plugin_track_marks_hits_and_holdout() -> None:
    rows = [
        {"month": "2025-05", "percentile": 80.0, "rank": 2, "n": 5, "y_true": 0, "y_prob": 0.4},
        {"month": "2025-07", "percentile": 100.0, "rank": 1, "n": 5, "y_true": 1, "y_prob": 0.9},
    ]
    svg = charts.svg_plugin_track(rows, boundary_month="2025-06")
    assert svg.count("<circle") == 4  # two points + two legend swatches
    assert "out-of-time holdout" in svg and "advisory followed within six months" in svg
    assert charts.svg_plugin_track([], boundary_month="2025-06") == ""


# ---------------------------------------------------------------------------
# Family ladder per ecosystem
# ---------------------------------------------------------------------------


def test_family_ladder_keeps_best_model_per_single_family_plus_champion() -> None:
    def _run(name: str, prefixes: list[str] | None, model: str, roc: float, **extra: Any) -> dict:
        run = _rolling_payload(
            embargo=True, prefixes=prefixes, model=model, folds=[("2024-01", roc, 5)]
        )
        run.update({"run_name": name, "window_kind": "development", "sensitivity": False, **extra})
        return run

    runs = [
        _run("ghclock_only_logistic", ["ghclock_"], "logistic", 0.627),
        _run("ghclock_only_xgb", ["ghclock_"], "xgboost", 0.621),
        _run("ghclock_ghdyn_logistic", ["ghclock_", "ghdyn_"], "logistic", 0.638),
        _run("advhist_only_xgb", ["advhist_"], "xgboost", 0.435),
        # No prefix filter: the family comes from the pre-filtered dataset name.
        _run(
            "advisory_only_xgb",
            None,
            "xgboost",
            0.553,
            in_path="data/processed/features/plugins.monthly.labeled.advisory_only.jsonl",
        ),
        _run("leaky", ["ghclock_"], "logistic", 0.9, embargo=False),
        _run("oot", ["ghclock_"], "logistic", 0.7, window_kind="out_of_time"),
    ]
    ladder = honest_viz.family_ladder(runs, "Jenkins")

    assert [(e["run_name"], e["champion"]) for e in ladder] == [
        ("ghclock_ghdyn_logistic", True),
        ("ghclock_only_logistic", False),
        ("advisory_only_xgb", False),
        ("advhist_only_xgb", False),
    ]
    assert ladder[2]["family"] == ("advisory",)

    # Without a multi-family run that beats the singles, no champion row is added.
    assert all(not e["champion"] for e in honest_viz.family_ladder(runs[:2] + runs[3:], "J"))


def test_svg_family_ladder_anchors_bars_at_chance_and_outlines_shared() -> None:
    svg = charts.svg_family_ladder(
        [
            {"title": "A", "items": [{"label": "x", "value": 0.7, "highlight": True}]},
            {"title": "B", "items": [{"label": "y", "value": 0.45, "highlight": False}]},
        ],
        criterion=0.55,
    )
    assert svg.count("<rect") == 2
    assert svg.count('stroke="var(--text)"') == 1
    assert "criterion 0.55" in svg and "chance 0.50" in svg
    assert charts.svg_family_ladder([{"title": "A", "items": []}]) == ""


# ---------------------------------------------------------------------------
# Explore tab: fold-aggregated drivers and the layer/run/fold picker
# ---------------------------------------------------------------------------


def _write_fold_metrics(run_dir: Path, month: str, pos: list[dict], neg: list[dict]) -> None:
    d = run_dir / f"fold_{month}"
    d.mkdir(parents=True, exist_ok=True)
    (d / "metrics.json").write_text(
        json.dumps({"top_positive_features": pos, "top_negative_features": neg}), encoding="utf-8"
    )


def test_fold_drivers_average_coefficients_and_count_sign_agreement(tmp_path: Path) -> None:
    run = tmp_path / "run"
    _write_fold_metrics(
        run,
        "2025-07",
        [{"feature": "a", "coefficient": 2.0}],
        [{"feature": "b", "coefficient": -1.0}],
    )
    _write_fold_metrics(
        run,
        "2025-09",
        [{"feature": "b", "coefficient": 0.5}],
        [{"feature": "a", "coefficient": -1.0}],
    )
    out = honest_viz.fold_drivers(run)
    assert out is not None and out["kind"] == "coefficient" and out["n_folds"] == 2
    by_name = {d["feature"]: d for d in out["drivers"]}
    # Sorted by mean magnitude: a (1.5) before b (0.75).
    assert [d["feature"] for d in out["drivers"]] == ["a", "b"]
    assert by_name["a"]["mean_signed"] == 0.5 and by_name["a"]["mean_magnitude"] == 1.5
    assert (by_name["a"]["n_positive"], by_name["a"]["n_negative"]) == (1, 1)
    assert honest_viz.fold_drivers(tmp_path / "missing") is None

    # Tree models: |SHAP| is the magnitude and the kind says so.
    tree = tmp_path / "tree"
    _write_fold_metrics(
        tree, "2025-07", [], [{"feature": "x", "mean_abs_shap": 0.4, "mean_shap": -0.3}]
    )
    out = honest_viz.fold_drivers(tree)
    assert out is not None and out["kind"] == "shap"
    assert out["drivers"][0]["mean_magnitude"] == 0.4 and out["drivers"][0]["mean_signed"] == -0.3


def test_explore_view_validates_layer_run_and_fold(tmp_path: Path, monkeypatch: Any) -> None:
    rolling = tmp_path / "rolling"
    rolling.mkdir()
    monkeypatch.setattr(webapp, "ROLLING_RESULTS_ROOT", rolling)
    monkeypatch.setattr(webapp, "ADVISORY_DATA_ROOT", tmp_path / "advisories")
    dev = _rolling_payload(
        embargo=True, prefixes=["ghclock_"], model="logistic", folds=[("2025-05", 0.7, 1)]
    )
    oot = _rolling_payload(
        embargo=True, prefixes=["ghclock_"], model="logistic", folds=[("2025-07", 0.65, 1)]
    )
    for name, payload in (("dev_run", dev), ("oot_run", oot)):
        (rolling / name).mkdir()
        (rolling / name / "rolling_backtest.json").write_text(json.dumps(payload), encoding="utf-8")
    _write_fold(rolling / "oot_run", "2025-07", [("a", 1, 0.9), ("b", 0, 0.1)])
    _write_fold_metrics(rolling / "oot_run", "2025-07", [{"feature": "f", "coefficient": 1.0}], [])

    # Defaults: the holdout layer and its first run, all folds.
    view = webapp._load_explore_view({})
    assert view is not None
    assert view["layer"]["key"] == "holdout" and view["run"]["run_name"] == "oot_run"
    assert view["fold"] == "" and view["fold_months"] == ["2025-07"]
    assert view["drivers"]["drivers"][0]["feature"] == "f"
    assert view["curves"]["pooled"]["roc_auc"] == 1.0
    assert [f["fold"] for f in view["case_study"]] == ["2025-07"]

    # Explicit choices are honored; unknown ones fall back.
    view = webapp._load_explore_view({"layer": "rolling", "run": "nope", "fold": "2099-01"})
    assert view is not None
    assert view["layer"]["key"] == "rolling" and view["run"]["run_name"] == "dev_run"
    assert view["fold"] == "" and view["drivers"] is None and view["case_study"] == []

    page = webapp.render_page({"active_tab": "explore"})
    assert "Pick a validation layer and a configuration" in page
    assert "What moved the score, and how consistently" in page
    assert "Top-25 per holdout fold vs. what followed" in page

    # With no rolling runs and no model directories there is nothing to explore.
    monkeypatch.setattr(webapp, "ROLLING_RESULTS_ROOT", tmp_path / "none")
    monkeypatch.setattr(webapp, "_discover_model_output_dirs", lambda: [])
    assert webapp._load_explore_view({}) is None
    assert "No results found" in webapp.render_page({"active_tab": "explore"})


def test_explore_single_split_layers_read_model_directories(
    tmp_path: Path, monkeypatch: Any
) -> None:
    models = tmp_path / "models"
    rolling = tmp_path / "rolling"
    models.mkdir()
    rolling.mkdir()
    monkeypatch.setattr(webapp, "ROLLING_RESULTS_ROOT", rolling)
    monkeypatch.setattr(webapp, "MODEL_OUTPUTS_ROOT", models)
    monkeypatch.setattr(webapp, "ADVISORY_DATA_ROOT", tmp_path / "advisories")

    def _model(stem: str, **extra: Any) -> None:
        d = models / stem
        d.mkdir()
        metrics = {
            "model_name": "xgboost",
            "roc_auc": 0.9,
            "average_precision": 0.5,
            "test_row_count": 4,
            "test_positive_count": 1,
            "test_start_month": "2025-05",
            "split_strategy": "gt" if stem.endswith("_gt") else "time",
            "feature_count": 2,
            "ranking_metrics": {"precision_at_10": 0.25},
            "top_positive_features": [],
            "top_negative_features": [{"feature": "f", "mean_abs_shap": 0.4, "mean_shap": -0.1}],
            **extra,
        }
        (d / "metrics.json").write_text(json.dumps(metrics), encoding="utf-8")
        with (d / "test_predictions.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["plugin_id", "month", "y_true", "y_prob"])
            w.writeheader()
            for pid, y, prob in (("a", 1, 0.9), ("b", 0, 0.2)):
                w.writerow({"plugin_id": pid, "month": "2025-05", "y_true": y, "y_prob": prob})

    _model("xgb_6m_advisory_swh_no_window_time")
    _model("xgb_6m_advisory_swh_gt_embargo", label_as_of_month="2025-06")
    _model("rf_6m_swh_only_time")
    options = [
        str(Path(*webapp.MODEL_OUTPUTS_ROOT_PARTS, stem))
        for stem in (
            "xgb_6m_advisory_swh_no_window_time",
            "xgb_6m_advisory_swh_gt_embargo",
            "rf_6m_swh_only_time",
        )
    ]

    # With no rolling runs, the single-split layers are all there is, group first.
    view = webapp._load_explore_view({}, options)
    assert view is not None
    assert [lyr["key"] for lyr in view["layers"]] == ["group", "time"]
    assert view["layer"]["key"] == "group"
    assert view["single"]["stem"] == "xgb_6m_advisory_swh_gt_embargo"
    assert view["single"]["embargoed"] is True

    # A curated run name selects within the layer; the drivers and case study come from disk.
    view = webapp._load_explore_view({"layer": "time"}, options)
    assert view is not None and view["single"]["stem"] == "xgb_6m_advisory_swh_no_window_time"
    assert view["single"]["drivers"]["kind"] == "shap"
    assert view["single"]["drivers"]["drivers"][0]["feature"] == "f"
    fold = view["single"]["case_study"][0]
    assert fold["fold"] == "2025-05" and [r["plugin_id"] for r in fold["confirmed_rows"]] == ["a"]

    # A valid model directory overrides the layer and reaches non-curated models;
    # a path outside the models root is ignored.
    view = webapp._load_explore_view({"layer": "group", "model_out_dir": options[2]}, options)
    assert view is not None and view["layer"]["key"] == "time"
    assert view["single"]["stem"] == "rf_6m_swh_only_time"
    view = webapp._load_explore_view({"model_out_dir": "../../etc/passwd"}, options)
    assert view is not None and view["layer"]["key"] == "group"

    page = webapp.render_page({"active_tab": "explore", "layer": "time"}, model_dir_options=options)
    assert "Browse all 2 historical configurations" in page
    assert "Top-25 per time split fold vs. what followed" in page
    assert "stored labels" in page


# ---------------------------------------------------------------------------
# PyPI cross-check tab
# ---------------------------------------------------------------------------


def test_osv_records_take_the_jenkins_advisory_shape() -> None:
    rec = webapp._osv_advisory_record(
        {
            "advisory_id": "PYSEC-2025-1",
            "package_id": "pkg",
            "published_date": "2025-09-03T00:00:00",
            "cve_ids": ["CVE-2025-1"],
            "cvss": 7.5,
            "severity": "HIGH",
        }
    )
    assert rec["published_date"] == "2025-09-03"
    assert rec["url"] == "https://osv.dev/vulnerability/PYSEC-2025-1"
    assert rec["security_warning_ids"] == ["PYSEC-2025-1"]
    assert rec["severity_summary"] == {"max_severity_label": "HIGH", "max_cvss_base_score": 7.5}
    bare = webapp._osv_advisory_record({"advisory_id": "", "cvss": None})
    assert bare["url"] == "" and bare["security_warning_ids"] == []
    assert bare["severity_summary"]["max_cvss_base_score"] is None


def test_pypi_view_joins_osv_advisories_and_renders(tmp_path: Path, monkeypatch: Any) -> None:
    pypi = tmp_path / "pypi"
    jenkins = tmp_path / "jenkins"
    pypi.mkdir()
    jenkins.mkdir()
    honest = _rolling_payload(
        embargo=True,
        prefixes=["advisory_"],
        model="logistic",
        folds=[("2025-03", 0.8, 1), ("2025-05", 0.75, 1)],
    )
    honest.update(
        in_path="data/pypi/processed/monthly_labeled.jsonl", start="2025-03", end="2025-05"
    )
    for fold in honest["folds"]:
        fold.update(test_row_count=3, label_as_of_month="2025-06")
    honest["pooled"].update(n_rows=6, base_rate=1 / 3)
    leaky = dict(honest, embargo=False, pooled=dict(honest["pooled"], roc_auc=0.9))
    twin = _rolling_payload(
        embargo=True, prefixes=None, model="xgboost", folds=[("2025-03", 0.55, 2)]
    )
    twin["in_path"] = "data/processed/features/plugins.monthly.labeled.advisory_only.jsonl"
    twin_leaky = dict(twin, embargo=False, pooled=dict(twin["pooled"], roc_auc=0.6))
    for root, name, payload in (
        (pypi, "advisory_only_logistic", honest),
        (pypi, "advisory_only_logistic_leaky", leaky),
        (jenkins, "advisory_only_xgb", twin),
        (jenkins, "advisory_only_xgb_leaky", twin_leaky),
    ):
        (root / name).mkdir()
        (root / name / "rolling_backtest.json").write_text(json.dumps(payload), encoding="utf-8")
    _write_fold(
        pypi / "advisory_only_logistic",
        "2025-03",
        [("django", 0, 0.9), ("flask", 0, 0.5), ("numpy", 0, 0.1)],
    )
    _write_fold(
        pypi / "advisory_only_logistic",
        "2025-05",
        [("django", 1, 0.9), ("flask", 0, 0.5), ("numpy", 0, 0.1)],
    )
    (tmp_path / "advisories.jsonl").write_text(
        json.dumps(
            {
                "advisory_id": "PYSEC-2025-9",
                "package_id": "django",
                "published_date": "2025-07-02",
                "cve_ids": ["CVE-2025-9"],
                "cvss": 9.8,
                "severity": "CRITICAL",
            }
        )
        + "\n"
        + json.dumps(
            {"advisory_id": "PYSEC-2020-1", "package_id": "django", "published_date": "2020-01-01"}
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "universe.jsonl").write_text(
        json.dumps(
            {
                "package_id": "django",
                "github_url": "https://github.com/django/django",
                "downloads_rank": 12,
                "monthly_downloads": 1000,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(webapp, "PYPI_ROLLING_RESULTS_ROOT", pypi)
    monkeypatch.setattr(webapp, "ROLLING_RESULTS_ROOT", jenkins)
    monkeypatch.setattr(webapp, "PYPI_ADVISORIES_PATH", tmp_path / "advisories.jsonl")
    monkeypatch.setattr(webapp, "PYPI_UNIVERSE_PATH", tmp_path / "universe.jsonl")

    view = webapp._load_pypi_view({"pypi_run": "nope", "pypi_fold": "", "package": " Django "})
    assert view is not None
    assert view["run"]["run_name"] == "advisory_only_logistic"  # leaky sibling is not a choice
    assert view["fold"] == "2025-05"  # newest fold by default
    assert view["twin"]["run_name"] == "advisory_only_xgb"
    assert [s["ecosystem"] for s in view["timeline"]] == ["PyPI", "Jenkins"]
    assert [p["ecosystem"] for p in view["pairs"]] == ["PyPI", "Jenkins"]
    assert view["n_universe"] == 1 and view["n_advisories"] == 2
    fold = view["case_study"]["folds"][0]
    assert fold["fold"] == "2025-05"
    hit = fold["confirmed_rows"][0]
    assert hit["plugin_id"] == "django" and hit["sec_ids"] == ["PYSEC-2025-9"]
    assert hit["adv_url"] == "https://osv.dev/vulnerability/PYSEC-2025-9"
    assert hit["adv_sev"] == "Critical" and hit["adv_cvss"] == 9.8
    track = view["track"]
    assert track is not None and view["package"] == "django"
    assert [r["window"] for r in track["rows"]] == ["development", "development"]
    assert track["rows"][1]["adv_id"] == "PYSEC-2025-9"
    assert track["downloads_rank"] == 12 and track["n_advisories_total"] == 2
    assert track["pypi_url"] == "https://pypi.org/project/django/"

    all_folds = webapp._load_pypi_view({"pypi_fold": "all"})
    assert all_folds is not None
    assert [f["fold"] for f in all_folds["case_study"]["folds"]] == ["2025-03", "2025-05"]
    assert all_folds["track"] is None

    page = webapp.render_page({"active_tab": "pypi", "package": "django"})
    assert "Does the method travel?" in page
    assert "Where django ranked before each window" in page
    assert "Download rank #12 on PyPI" in page
    assert "PYSEC-2025-9" in page and "Advisory history (base panel)" not in page
    assert "Advisories caught vs packages reviewed" in page
    assert 'href="/?tab=pypi&package=django"' in page
    missing = webapp.render_page({"active_tab": "pypi", "package": "nothing"})
    assert "<code>nothing</code> was not scored" in missing

    monkeypatch.setattr(webapp, "PYPI_ROLLING_RESULTS_ROOT", tmp_path / "none")
    assert webapp._load_pypi_view({}) is None
    assert "No PyPI results found" in webapp.render_page({"active_tab": "pypi"})


# ---------------------------------------------------------------------------
# Holdout outcomes page: the positive rows behind the recorded result
# ---------------------------------------------------------------------------


def _write_two_month_fold(
    run_dir: Path, fold: str, rows: list[tuple[str, str, int, float]]
) -> None:
    d = run_dir / f"fold_{fold}"
    d.mkdir(parents=True, exist_ok=True)
    with (d / "test_predictions.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["plugin_id", "month", "y_true", "y_prob"])
        w.writeheader()
        for pid, month, y, p in rows:
            w.writerow({"plugin_id": pid, "month": month, "y_true": y, "y_prob": p})


def _advisory(day: str, issues: list[str], cvss: float | None = None) -> dict[str, Any]:
    url = f"https://example.test/advisory/{day}/"
    return {
        "advisory_id": day,
        "published_date": day,
        "url": url,
        "security_warning_ids": issues,
        "vulnerabilities": [
            {"security_warning_id": i, "url_fragment": f"{url}#{i}"} for i in issues
        ],
        "severity_summary": {
            "max_severity_label": "high" if cvss else None,
            "max_cvss_base_score": cvss,
        },
    }


def test_positive_rows_are_one_per_positive_plugin_month_in_fold_month_rank_order(
    tmp_path: Path,
) -> None:
    run = tmp_path / "run"
    _write_two_month_fold(
        run,
        "2025-09",
        [("a", "2025-09", 0, 0.9), ("b", "2025-09", 1, 0.2), ("b", "2025-10", 1, 0.8)],
    )
    _write_two_month_fold(
        run,
        "2025-07",
        [
            ("a", "2025-07", 1, 0.3),
            ("b", "2025-07", 1, 0.7),
            ("c", "2025-07", 0, 0.5),
            ("a", "2025-08", 1, 0.6),
        ],
    )
    index = honest_viz.ranked_index([run])
    assert index is not None
    rows = honest_viz.positive_rows(index)
    # A plugin positive in both months of a fold counts twice; negatives never appear.
    assert [(r["fold"], r["month"], r["plugin_id"], r["rank"]) for r in rows] == [
        ("2025-07", "2025-07", "b", 1),
        ("2025-07", "2025-07", "a", 3),
        ("2025-07", "2025-08", "a", 1),
        ("2025-09", "2025-09", "b", 2),
        ("2025-09", "2025-10", "b", 1),
    ]
    assert honest_viz.positive_rows({}) == []


def test_label_window_advisories_cover_the_six_months_after_the_scored_month() -> None:
    seen: list[tuple[str, str, str]] = []

    def lookup(plugin_id: str, after: str, before: str) -> list[dict[str, Any]]:
        seen.append((plugin_id, after, before))
        days = ["2025-07-31", "2025-08-01", "2026-01-31", "2026-02-01"]
        return [{"published_date": d} for d in days if after < d <= before]

    found = webapp._label_window_advisories("a", "2025-07", lookup)
    # Months t+1 to t+6: an advisory in the scored month or in month t+7 is outside.
    assert [r["published_date"] for r in found] == ["2025-08-01", "2026-01-31"]
    assert seen == [("a", "2025-07-31", "2026-01-31")]
    assert webapp._label_window_advisories("a", "not-a-month", lookup) == []


def test_holdout_outcomes_join_each_positive_row_with_its_advisories(
    tmp_path: Path, monkeypatch: Any
) -> None:
    rolling = tmp_path / "rolling"
    advisories = tmp_path / "advisories"
    advisories.mkdir()
    for name, model in (("oot_a", "logistic"), ("oot_b", "xgboost")):
        payload = _rolling_payload(
            embargo=True,
            prefixes=["ghclock_"],
            model=model,
            folds=[("2025-07", 0.65 if model == "logistic" else 0.6, 4)],
        )
        payload["folds"][0].update(test_end_month="2025-08")
        payload["summary"]["total_test_positives"] = 4
        (rolling / name).mkdir(parents=True)
        (rolling / name / "rolling_backtest.json").write_text(json.dumps(payload), encoding="utf-8")
        _write_two_month_fold(
            rolling / name,
            "2025-07",
            [
                ("a", "2025-07", 1, 0.2),
                ("b", "2025-07", 1, 0.9),
                ("c", "2025-07", 0, 0.5),
                ("a", "2025-08", 1, 0.8),
                ("b", "2025-08", 0, 0.7),
                ("c", "2025-08", 1, 0.1),
            ],
        )
    # One advisory inside both of a's windows, a second inside the August window only.
    (advisories / "a.advisories.real.jsonl").write_text(
        json.dumps(_advisory("2025-09-03", ["SECURITY-1"], 7.5))
        + "\n"
        + json.dumps(_advisory("2026-02-10", ["SECURITY-2", "SECURITY-3"]))
        + "\n",
        encoding="utf-8",
    )
    # An older record shape: issue ids only, no per-issue links.
    bare = _advisory("2025-09-03", ["SECURITY-4"])
    del bare["vulnerabilities"]
    (advisories / "b.advisories.real.jsonl").write_text(json.dumps(bare) + "\n", encoding="utf-8")
    monkeypatch.setattr(webapp, "ROLLING_RESULTS_ROOT", rolling)
    monkeypatch.setattr(webapp, "ADVISORY_DATA_ROOT", advisories)

    view = webapp._load_holdout_outcomes({"oot_run": "not-a-run", "sort": "not-a-sort"})
    assert view is not None
    assert view["run"]["run_name"] == "oot_a" and view["sort"] == "fold"
    assert [(r["plugin_id"], r["month"], r["rank"], r["n"]) for r in view["rows"]] == [
        ("b", "2025-07", 1, 3),
        ("a", "2025-07", 3, 3),
        ("a", "2025-08", 1, 3),
        ("c", "2025-08", 3, 3),
    ]
    # Four positive plugin months from three plugins and two advisory dates; the
    # plugin with no advisory file is counted as unmatched, never dropped.
    assert (view["n_rows"], view["n_expected"], view["n_plugins"]) == (4, 4, 3)
    assert (view["n_advisories"], view["n_issues"], view["n_unmatched"]) == (2, 4, 1)
    assert view["folds"] == [
        {
            "fold": "2025-07",
            "test_end_month": "2025-08",
            "n_rows": 4,
            "n_plugins": 3,
            "n_expected": 4,
        }
    ]
    a_august = view["rows"][2]["advisories"]
    assert [adv["advisory_id"] for adv in a_august] == ["2025-09-03", "2026-02-10"]
    assert [i["id"] for i in a_august[1]["issues"]] == ["SECURITY-2", "SECURITY-3"]
    # Without per-issue links the issue falls back to the advisory page.
    assert view["rows"][0]["advisories"][0]["issues"] == [
        {"id": "SECURITY-4", "url": "https://example.test/advisory/2025-09-03/"}
    ]

    by_rank = webapp._load_holdout_outcomes({"oot_run": "oot_b", "sort": "rank"})
    assert by_rank is not None and by_rank["run"]["run_name"] == "oot_b"
    assert [r["rank"] for r in by_rank["rows"]] == [1, 1, 3, 3]
    by_plugin = webapp._load_holdout_outcomes({"sort": "plugin"})
    assert by_plugin is not None
    assert [r["plugin_id"] for r in by_plugin["rows"]] == ["a", "a", "b", "c"]

    page = webapp.render_page({"active_tab": "outcomes"})
    assert "The advisory outcomes behind the holdout result" in page
    assert 'href="https://example.test/advisory/2025-09-03/#SECURITY-1"' in page
    assert "label only, no advisory record found" in page
    # Severity uses the case-study colours: red for high.
    assert '<span style="color:#e05c5c;font-weight:600">High (7.5)</span>' in page
    assert "4 outcomes come from 3 plugins named in 2 Jenkins security advisories" in page
    assert "/?tab=outcomes&amp;oot_run=oot_b&amp;sort=fold" in page  # the other configuration

    # The count on the Results and Explore tabs is the way in.
    assert "<a href='/?tab=outcomes'" in webapp.render_page({"active_tab": "honest"})
    assert "/?tab=outcomes&amp;oot_run=oot_a" in webapp.render_page({"active_tab": "explore"})

    captured: list[str] = []
    body = webapp.app(
        {"REQUEST_METHOD": "GET", "PATH_INFO": "/", "QUERY_STRING": "tab=outcomes&sort=rank"},
        lambda status, headers: captured.append(status),
    )
    assert captured == ["200 OK"]
    assert "<strong>rank</strong>" in b"".join(body).decode("utf-8")


def test_holdout_outcomes_page_explains_missing_runs_and_count_mismatches(
    tmp_path: Path, monkeypatch: Any
) -> None:
    rolling = tmp_path / "rolling"
    rolling.mkdir()
    monkeypatch.setattr(webapp, "ROLLING_RESULTS_ROOT", rolling)
    monkeypatch.setattr(webapp, "ADVISORY_DATA_ROOT", tmp_path / "advisories")
    assert webapp._load_holdout_outcomes({}) is None
    assert "No out-of-time run found" in webapp.render_page({"active_tab": "outcomes"})

    payload = _rolling_payload(
        embargo=True, prefixes=["ghclock_"], model="logistic", folds=[("2025-07", 0.65, 2)]
    )
    payload["summary"]["total_test_positives"] = 2
    (rolling / "oot").mkdir()
    (rolling / "oot" / "rolling_backtest.json").write_text(json.dumps(payload), encoding="utf-8")
    assert "No fold predictions found" in webapp.render_page({"active_tab": "outcomes"})

    # A summary that disagrees with the fold predictions is stated, not hidden.
    _write_fold(rolling / "oot", "2025-07", [("a", 1, 0.9), ("b", 0, 0.5)])
    page = webapp.render_page({"active_tab": "outcomes"})
    assert "The run summary records 2 positives and 1 positive rows were found" in page
