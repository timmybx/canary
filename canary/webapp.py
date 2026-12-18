from __future__ import annotations

# ruff: noqa: E501
import csv
import json
import logging
import mimetypes
import os
import re
import time as _time
import urllib.parse
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol, cast
from wsgiref.simple_server import make_server

from canary.scoring.baseline import score_plugin_baseline
from canary.scoring.ml import MLScorer, load_ml_scorer, score_plugin_ml
from canary.web import honest_viz
from canary.web.services import (
    _EXPLAIN_RATE_LIMIT,  # noqa: F401
    _EXPLAIN_RATE_LIMIT_LOCK,  # noqa: F401
    _EXPLAIN_RATE_MAX,  # noqa: F401
    _EXPLAIN_RATE_WINDOW,  # noqa: F401
    _fetch_live_commit_date,  # noqa: F401
    _inject_live_commit_signal,  # noqa: F401
    _load_plugin_choices,  # noqa: F401
    _load_registry_plugin_choices_cached,  # noqa: F401
    web_offline,
)
from canary.web.ui import (
    _ALGO_LABELS,  # noqa: F401
    _ALGO_ORDER,  # noqa: F401
    _FEATURE_LABELS,  # noqa: F401
    _FEATURE_ORDER,  # noqa: F401
    _FEATURE_TIPS,  # noqa: F401
    _METRIC_TIPS,  # noqa: F401
    _MODEL_LABELS,  # noqa: F401
    _SPLIT_LABELS,  # noqa: F401
    _SPLIT_ORDER,  # noqa: F401
    CSS,  # noqa: F401
    _build_cs_explain_prompt,  # noqa: F401
    _build_explain_prompt,  # noqa: F401
    _build_ml_explain_prompt,  # noqa: F401
    _build_model_index,  # noqa: F401
    _checkbox,  # noqa: F401
    _escape,  # noqa: F401
    _float_or_none,  # noqa: F401
    _fmt_driver_value,  # noqa: F401
    _input_text,  # noqa: F401
    _int_or_none,  # noqa: F401
    _metric_value,  # noqa: F401
    _ml_score_payload,  # noqa: F401
    _parse_model_dir,  # noqa: F401
    _plugin_picker,  # noqa: F401
    _render_about_tab,  # noqa: F401
    _render_base_rate_bar,  # noqa: F401
    _render_case_study_tab,  # noqa: F401
    _render_class_report,  # noqa: F401
    _render_command_result,  # noqa: F401
    _render_confusion_matrix,  # noqa: F401
    _render_cs_explain_card,  # noqa: F401
    _render_data_footer,  # noqa: F401
    _render_explain_card,  # noqa: F401
    _render_explore_tab,  # noqa: F401
    _render_feature_columns_panel,  # noqa: F401
    _render_feature_item,  # noqa: F401
    _render_feature_selection_panel,  # noqa: F401
    _render_honest_tab,  # noqa: F401
    _render_ml_explain_card,  # noqa: F401
    _render_ml_metrics,  # noqa: F401
    _render_ml_score_panel,  # noqa: F401
    _render_ml_tab,  # noqa: F401
    _render_model_badge,  # noqa: F401
    _render_model_picker,  # noqa: F401
    _render_operational_panel,  # noqa: F401
    _render_outcomes_tab,  # noqa: F401
    _render_pypi_tab,  # noqa: F401
    _render_ranking_row,  # noqa: F401
    _render_score_section,  # noqa: F401
    _score_payload,  # noqa: F401
    _select,  # noqa: F401
    _tip,  # noqa: F401
    _validation_script,  # noqa: F401
)

DEFAULT_REGISTRY_PATH = "data/raw/registry/plugins.jsonl"
DEFAULT_MODEL_DIR = "data/processed/models/baseline_6m"
MODEL_OUTPUTS_ROOT = Path("data/processed/models").resolve()
ROLLING_RESULTS_ROOT = Path("data/processed/results/rolling_backtest").resolve()
# Development-era boundary of the pre-registered out-of-time protocol
# (docs/panel_extension_protocol.md): every modelling decision used observation
# months through 2025-06, so a fold whose test window starts after that month is
# out-of-time. Run directories ending in this suffix are the protocol's declared
# sensitivity analyses (same configuration, corrected encoding) and are shown
# beside — never instead of — the primary runs.
OOT_BOUNDARY_MONTH = "2025-06"
SENSITIVITY_RUN_SUFFIX = "_asof"
# The protocol's H2 criterion: pooled ROC-AUC under the embargo, drawn on the
# Honest tab's fold timeline. 0.50 is chance for every base rate.
H2_ROC_CRITERION = 0.55
# Cross-ecosystem rolling results (crossval/pypi/05_rolling_embargo.sh) and
# the single-split model pairs whose stored-label vs embargoed retrains
# (tools/run_monthly_ablation_experiments.sh --embargo) are charted as the
# before-and-after of the label leak. Only listed stems are drawn.
PYPI_ROLLING_RESULTS_ROOT = Path("data/pypi/processed/results/rolling_backtest").resolve()
# The PyPI cross-check's inputs (crossval/pypi/): OSV advisories for the
# download-ranked package universe, and the universe itself. The Jenkins run
# named here is the PyPI study's twin — the same advisory-history features
# under the same protocol — drawn beside the PyPI runs on the PyPI tab.
PYPI_ADVISORIES_PATH = Path("data/pypi/raw/advisories.jsonl").resolve()
PYPI_UNIVERSE_PATH = Path("data/pypi/raw/package_universe.jsonl").resolve()
JENKINS_ADVISORY_ONLY_RUN = "advisory_only_xgb"
# The frozen champion applied to the newest panel month (tools/latest_forecast.py).
LATEST_FORECAST_PATH = Path("data/processed/results/latest_forecast.json").resolve()
HONEST_UNCERTAINTY_PATH = Path("data/processed/results/honest_uncertainty.json").resolve()
HONEST_VIZ_TIME_SPLIT_STEMS: dict[str, str] = {
    "xgb_6m_advisory_swh_no_window_time": "Advisory + Software Heritage (official config)",
}
ADVISORY_DATA_ROOT = Path("data/raw/advisories").resolve()
MODEL_OUTPUTS_ROOT_PARTS = Path("data/processed/models").parts
VALID_TABS = frozenset(
    {"score", "ml", "about", "casestudy", "honest", "explore", "pypi", "outcomes"}
)
# Row orders of the holdout outcomes page (?tab=outcomes&sort=...); the first is the default.
OUTCOME_SORTS = ("fold", "rank", "plugin")
# The tab a bare URL opens: the results, so a visitor sees the validated
# numbers first and scoring is one click away.
LANDING_TAB = "honest"
MODEL_OUTPUT_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")

DEFAULTS: dict[str, Any] = {
    "active_tab": LANDING_TAB,
    "plugin": "",
    "real": True,
    "overwrite": False,
    "registry_path": DEFAULT_REGISTRY_PATH,
    "model_out_dir": DEFAULT_MODEL_DIR,
    "score_model_dir": DEFAULT_MODEL_DIR,
    "oot_run": "",
    "layer": "",
    "run": "",
    "fold": "",
    "package": "",
    "pypi_run": "",
    "pypi_fold": "",
    "sort": "",
}

STATIC_DIR = Path(__file__).with_name("static")
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# In-page AI explanation — rate limiter constants
# ---------------------------------------------------------------------------
class _WaitressServe(Protocol):
    def __call__(
        self,
        app: Any,
        *,
        host: str,
        port: int,
        threads: int,
        connection_limit: int,
    ) -> None: ...


def _load_waitress_serve() -> _WaitressServe | None:
    try:
        from waitress import serve  # pyright: ignore[reportMissingModuleSource]
    except ImportError:  # pragma: no cover
        return None
    return cast(_WaitressServe, serve)


waitress_serve = _load_waitress_serve()


def _bool_from_form(value: Any) -> bool:
    return str(value).lower() in {"1", "true", "on", "yes"}


def _optional_str(value: str) -> str | None:
    value = value.strip()
    return value or None


def _merge_defaults(form: dict[str, str] | None = None) -> dict[str, Any]:
    values = DEFAULTS.copy()
    if form:
        for key, default in DEFAULTS.items():
            if isinstance(default, bool):
                values[key] = _bool_from_form(form.get(key))
            else:
                values[key] = (form.get(key) or default).strip()
    return values


def _plugin_known(plugin_id: str, registry_path: str) -> bool:
    plugin_id = plugin_id.strip()
    if not plugin_id:
        return False
    choices = _load_plugin_choices(registry_path)
    return not choices or plugin_id in choices


@lru_cache(maxsize=128)
def _load_model_metrics_cached(
    model_dir_parts: tuple[str, ...], mtime_ns: int
) -> dict[str, Any] | None:
    target = MODEL_OUTPUTS_ROOT.joinpath(*model_dir_parts, "metrics.json")
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _load_model_metrics(model_out_dir: str | Path) -> dict[str, Any] | None:
    try:
        model_dir_parts = _model_output_dir_parts(model_out_dir)
    except ValueError:
        return None
    target = MODEL_OUTPUTS_ROOT.joinpath(*model_dir_parts, "metrics.json")
    if not target.exists() or not target.is_file():
        return None
    try:
        stat = target.stat()
    except OSError:
        return None
    return _load_model_metrics_cached(model_dir_parts, stat.st_mtime_ns)


def _model_output_dir_parts(path: str | Path) -> tuple[str, ...]:
    raw_value = str(path).strip()
    if not raw_value:
        raise ValueError("Please choose a model output directory.")
    normalized = raw_value.replace("\\", "/")
    if normalized.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", normalized):
        raise ValueError(f"Model output directories must stay under {MODEL_OUTPUTS_ROOT}.")
    parts = tuple(part for part in normalized.split("/") if part)
    if len(parts) <= len(MODEL_OUTPUTS_ROOT_PARTS):
        raise ValueError(f"Model output directories must stay under {MODEL_OUTPUTS_ROOT}.")
    if parts[: len(MODEL_OUTPUTS_ROOT_PARTS)] != MODEL_OUTPUTS_ROOT_PARTS:
        raise ValueError(f"Model output directories must stay under {MODEL_OUTPUTS_ROOT}.")
    suffix = parts[len(MODEL_OUTPUTS_ROOT_PARTS) :]
    if any(part in {".", ".."} or not MODEL_OUTPUT_SEGMENT_RE.fullmatch(part) for part in suffix):
        raise ValueError(f"Model output directories must stay under {MODEL_OUTPUTS_ROOT}.")
    return suffix


def _normalize_model_output_dir(path: str | Path) -> str:
    return str(Path(*MODEL_OUTPUTS_ROOT_PARTS, *_model_output_dir_parts(path)))


def _model_metrics_path(path: str | Path) -> Path:
    return MODEL_OUTPUTS_ROOT.joinpath(*_model_output_dir_parts(path), "metrics.json")


@lru_cache(maxsize=32)
def _discover_model_output_dirs_cached(
    base_dir_str: str, signature: tuple[tuple[str, int], ...]
) -> list[str]:
    found: list[str] = []
    for child_name, _mtime_ns in signature:
        found.append(str(Path(*MODEL_OUTPUTS_ROOT_PARTS, child_name)))
    return found


def _discover_model_output_dirs(base_dir: str | Path = "data/processed/models") -> list[str]:
    base = Path(base_dir)
    if not base.exists() or not base.is_dir():
        return []
    signature: list[tuple[str, int]] = []
    try:
        children = sorted(
            (child for child in base.iterdir() if child.is_dir()), key=lambda p: p.name
        )
    except OSError:
        return []
    for child in children:
        metrics_path = child / "metrics.json"
        if not metrics_path.exists() or not metrics_path.is_file():
            continue
        try:
            signature.append((child.name, metrics_path.stat().st_mtime_ns))
        except OSError:
            continue
    return _discover_model_output_dirs_cached(str(base.resolve()), tuple(signature))


def _get_ml_scorer(model_dir: str) -> MLScorer | None:
    """Load the ML scorer from *model_dir*, returning None if not yet trained."""
    try:
        return load_ml_scorer(model_dir)
    except FileNotFoundError:
        return None


def _check_explain_rate_limit(ip: str) -> bool:
    """Return True if this IP is within the allowed request rate."""
    now = _time.monotonic()
    with _EXPLAIN_RATE_LIMIT_LOCK:
        timestamps = _EXPLAIN_RATE_LIMIT[ip]
        cutoff = now - _EXPLAIN_RATE_WINDOW
        # Prune old timestamps
        _EXPLAIN_RATE_LIMIT[ip] = [t for t in timestamps if t > cutoff]
        if len(_EXPLAIN_RATE_LIMIT[ip]) >= _EXPLAIN_RATE_MAX:
            return False
        _EXPLAIN_RATE_LIMIT[ip].append(now)
        return True


def _call_anthropic_explain(prompt: str) -> str:
    """
    Call the Anthropic API and return the explanation text.
    Uses a tight token cap to bound cost.
    Raises RuntimeError with the full API error body on failure.
    """
    import urllib.error
    import urllib.parse
    import urllib.request

    if web_offline():
        raise ValueError("Offline mode: in-page AI explanations are disabled.")
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        raise ValueError("ANTHROPIC_API_KEY environment variable is not set.")

    payload = json.dumps(
        {
            "model": "claude-haiku-4-5-20251001",
            "max_tokens": 800,
            "system": (
                "You are a concise cybersecurity analyst assistant. "
                "Explain CANARY risk scores in plain English. "
                "Keep responses to 3-5 short paragraphs. Be direct and actionable. "
                "Do not use markdown headers or bullet lists — write in flowing prose only."
            ),
            "messages": [{"role": "user", "content": prompt}],
        }
    ).encode()

    api_url = "https://api.anthropic.com/v1/messages"
    parsed = urllib.parse.urlparse(api_url)
    if parsed.scheme != "https" or parsed.netloc != "api.anthropic.com":
        raise ValueError("Refusing to call non-allowlisted Anthropic API URL.")

    req = urllib.request.Request(
        api_url,
        data=payload,
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310
            data = json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        body = exc.read().decode(errors="replace")
        raise RuntimeError(f"Anthropic API error {exc.code}: {body}") from exc

    blocks = data.get("content") or []
    return "\n\n".join(b["text"] for b in blocks if b.get("type") == "text").strip()


# Feature descriptions: what the feature measures and why it was collected,
# based on the literature motivating its inclusion. No results-based judgements.
def _load_precision_at_k(model_out_dir: str | Path) -> dict[str, Any] | None:
    """Load precision_at_k.json from a model directory if it exists.

    The stored values rank plugin-month observations. When the model
    directory also contains ``test_predictions.csv``, a component-level
    (deduplicated) recomputation is attached under ``component_level`` so
    the UI can present the triage-relevant view alongside the stored one.
    """
    try:
        parts = _model_output_dir_parts(model_out_dir)
    except ValueError:
        return None
    # Try direct path first (works on Render where paths resolve consistently)
    stem = Path(str(model_out_dir)).name
    for target in [
        MODEL_OUTPUTS_ROOT / stem / "precision_at_k.json",
        MODEL_OUTPUTS_ROOT.joinpath(*parts, "precision_at_k.json"),
    ]:
        if target.exists():
            try:
                data = json.loads(target.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                return None
            component = _load_component_precision(model_out_dir)
            if component:
                data["component_level"] = component
            return data
    return None


def _load_component_precision(
    model_out_dir: str | Path, ks: tuple[int, ...] = (10, 25, 50, 100)
) -> dict[str, Any] | None:
    """
    Component-level (deduplicated) precision-at-k from test_predictions.csv.

    The evaluation ranking is over plugin-month observations, so one plugin
    can occupy several top-k rows. This keeps each plugin's single
    highest-scored test row and recomputes precision-at-k over distinct
    plugins — "of the k distinct plugins ranked riskiest, what fraction
    received an advisory in the prediction window" — which is the number a
    triage queue actually delivers. Lift is measured against the
    component-level base rate (plugins whose selected row is positive, over
    all plugins in the test set).
    """
    try:
        parts = _model_output_dir_parts(model_out_dir)
    except ValueError:
        return None
    stem = Path(str(model_out_dir)).name
    csv_path: Path | None = None
    for target in [
        MODEL_OUTPUTS_ROOT / stem / "test_predictions.csv",
        MODEL_OUTPUTS_ROOT.joinpath(*parts, "test_predictions.csv"),
    ]:
        if target.exists():
            csv_path = target
            break
    if csv_path is None:
        return None
    # Keep each plugin's highest-probability row; the label of the selected
    # row is what a ranked triage queue would actually have delivered.
    best: dict[str, tuple[float, int]] = {}
    try:
        with csv_path.open(encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                plugin_id = str(row.get("plugin_id") or row.get("package_id") or "")
                if not plugin_id:
                    continue
                prob = float(row.get("y_prob") or 0.0)
                truth = int(row.get("y_true") or 0)
                prev = best.get(plugin_id)
                if prev is None or prob > prev[0]:
                    best[plugin_id] = (prob, truth)
    except Exception:  # noqa: BLE001
        return None
    if not best:
        return None
    ranked = sorted(best.values(), key=lambda item: item[0], reverse=True)
    n_components = len(ranked)
    n_positive = sum(truth for _, truth in ranked)
    base_rate = n_positive / n_components if n_components else 0.0
    p_at_k: list[dict[str, Any]] = []
    for k in ks:
        if n_components < k:
            continue
        true_positives = sum(truth for _, truth in ranked[:k])
        precision = true_positives / k
        p_at_k.append(
            {
                "k": k,
                "true_positives": true_positives,
                "precision": round(precision, 4),
                "lift": round(precision / base_rate, 2) if base_rate > 0 else 0.0,
            }
        )
    if not p_at_k:
        return None
    return {
        "n_components": n_components,
        "n_positive_components": n_positive,
        "component_base_rate": round(base_rate, 6),
        "p_at_k": p_at_k,
    }


# ---------------------------------------------------------------------------
# Feature selection loader and renderer
# ---------------------------------------------------------------------------


def _load_feature_selection(model_out_dir: str | Path) -> dict[str, Any] | None:
    """Load feature_selection.json from a model directory if it exists."""
    if not model_out_dir:
        return None
    try:
        # Build the path directly from MODEL_OUTPUTS_ROOT + the final directory
        # name rather than going through _model_output_dir_parts, which uses
        # an absolute-path prefix check that can fail when the working directory
        # differs between environments (e.g. local dev vs Render deployment).
        stem = Path(str(model_out_dir)).name  # just "lgb_6m_full_cleaned_time"
        target = MODEL_OUTPUTS_ROOT / stem / "feature_selection.json"
        if not target.exists():
            return None
        return json.loads(target.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------------------
# Structured model picker
# ---------------------------------------------------------------------------


def _load_plugin_advisories(plugin_id: str) -> list[dict[str, Any]]:
    """Load advisory records for a plugin from the local advisory JSONL file."""
    stem = plugin_id.replace("/", "_").replace(" ", "_")
    target = ADVISORY_DATA_ROOT / f"{stem}.advisories.real.jsonl"
    if not target.exists():
        return []
    try:
        records = [
            json.loads(line)
            for line in target.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        return sorted(records, key=lambda r: r.get("published_date") or "")
    except Exception:  # noqa: BLE001
        return []


def _advisories_in_window(
    plugin_id: str,
    after_date: str,
    before_date: str,
) -> list[dict[str, Any]]:
    """Return advisory records for plugin_id that fall within (after_date, before_date]."""
    records = _load_plugin_advisories(plugin_id)
    return [r for r in records if after_date < (r.get("published_date") or "") <= before_date]


# (id, after_date, before_date) -> advisory records published inside the window.
AdvisoryLookup = Callable[[str, str, str], list[dict[str, Any]]]


def _label_window_end(obs_month: str) -> str:
    """Last day of the label window that opens at ``obs_month`` (``YYYY-MM``):
    the end of the sixth calendar month after it, matching the positional
    ``label_advisory_within_6m`` label (months t+1 to t+6). Empty on bad
    input."""
    from datetime import datetime as _dt
    from datetime import timedelta as _td

    try:
        obs_dt = _dt.strptime(obs_month, "%Y-%m")
    except ValueError:
        return ""
    em = obs_dt.month + 6
    ey = obs_dt.year + (em - 1) // 12
    em = ((em - 1) % 12) + 1
    end_dt = (_dt(ey, em, 1) + _td(days=32)).replace(day=1) - _td(days=1)
    return end_dt.strftime("%Y-%m-%d")


def _enrich_prediction_row(
    row: dict[str, Any],
    rank: int,
    obs_date: str,
    window_end: str,
    lookup: AdvisoryLookup | None = None,
) -> dict[str, Any]:
    """
    One case-study row: the prediction joined with the highest-severity
    advisory published for the plugin inside (obs_date, window_end]. A row
    is confirmed when such an advisory exists or the stored label is
    positive (the label can be positive when the local advisory files are
    incomplete). ``lookup`` finds the advisories for an id inside a window;
    the Jenkins advisory files are the default.
    """
    from datetime import datetime as _dt

    lookup = lookup or _advisories_in_window
    pid = row["plugin_id"]
    advisories = lookup(pid, obs_date, window_end) if obs_date and window_end else []
    confirmed = bool(advisories) or row["y_true"] == 1
    adv_date = adv_sev = adv_url = ""
    adv_cvss: float | None = None
    sec_ids: list[str] = []
    if advisories:
        best = max(
            advisories,
            key=lambda a: (a.get("severity_summary") or {}).get("max_cvss_base_score") or 0,
        )
        adv_date = best.get("published_date", "")
        sev_sum = best.get("severity_summary") or {}
        adv_sev = (sev_sum.get("max_severity_label") or "").title()
        adv_cvss = sev_sum.get("max_cvss_base_score")
        adv_url = best.get("url", "")
        sec_ids = best.get("security_warning_ids") or []
    days_to_adv: int | None = None
    if adv_date and obs_date:
        try:
            days_to_adv = (
                _dt.strptime(adv_date, "%Y-%m-%d") - _dt.strptime(obs_date, "%Y-%m")
            ).days
        except ValueError:
            pass
    return {
        "rank": rank,
        "plugin_id": pid,
        "month": row.get("month", obs_date),
        "score": row["y_prob"],
        "confirmed": confirmed,
        "adv_date": adv_date,
        "adv_sev": adv_sev,
        "adv_cvss": adv_cvss,
        "adv_url": adv_url,
        "sec_ids": sec_ids,
        "days_to_adv": days_to_adv,
    }


def _load_cs_prediction_rows(
    model_out_dir: str,
    metrics: dict[str, Any] | None,
    n_top: int = 25,
) -> tuple[str, str, list[dict[str, Any]], list[dict[str, Any]]]:
    """
    Load and enrich top-N case study predictions for a model directory.

    Returns (obs_date, window_end, confirmed_rows, unconfirmed_rows).
    Each row dict includes: rank, plugin_id, score, adv_sev, adv_cvss,
    adv_date, adv_url, days_to_adv, confirmed.
    """
    import csv as _csv

    stem = Path(model_out_dir).name
    pred_path = MODEL_OUTPUTS_ROOT / stem / "test_predictions.csv"
    if not pred_path.exists():
        return "", "", [], []

    rows: list[dict[str, Any]] = []
    try:
        reader = _csv.DictReader(pred_path.read_text(encoding="utf-8").splitlines())
        for row in reader:
            rows.append(
                {
                    "plugin_id": row.get("plugin_id", ""),
                    "month": row.get("month", ""),
                    "y_true": int(row.get("y_true", 0)),
                    "y_prob": float(row.get("y_prob", 0.0)),
                }
            )
        rows.sort(key=lambda r: r["y_prob"], reverse=True)
    except Exception:  # noqa: BLE001
        return "", "", [], []

    obs_date = (metrics or {}).get("test_start_month") or (
        min(r["month"] for r in rows) if rows else ""
    )
    window_end = _label_window_end(obs_date) if obs_date else ""

    # Deduplicate by plugin_id
    seen: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for row in rows:
        if row["plugin_id"] not in seen:
            seen.add(row["plugin_id"])
            deduped.append(row)

    enriched = [
        _enrich_prediction_row(row, rank, obs_date, window_end)
        for rank, row in enumerate(deduped[:n_top], start=1)
    ]

    confirmed_rows = [r for r in enriched if r["confirmed"]]
    unconfirmed_rows = [r for r in enriched if not r["confirmed"]]
    return obs_date, window_end, confirmed_rows, unconfirmed_rows


def _load_rolling_backtests(root: Path | None = None) -> list[dict[str, Any]]:
    """
    Load every rolling-backtest result under ROLLING_RESULTS_ROOT for the
    Honest-evaluation tab.

    Each run directory produced by tools/rolling_backtest.py contains a
    rolling_backtest.json with per-fold metrics, an across-fold summary, and
    (when the fold test windows do not overlap) pooled metrics over every
    fold's test predictions. Directories with "INVALID" in the name are
    skipped (quarantined runs), as are directories with "REBUILT" in the
    name (integrity-gate reruns that must reproduce a frozen run exactly and
    would otherwise appear as duplicate rows). Embargoed runs sort before
    stored-label (leaky) runs; within each group, best pooled ROC-AUC first.
    """
    runs: list[dict[str, Any]] = []
    root = ROLLING_RESULTS_ROOT if root is None else root
    if not root.exists():
        return runs
    for run_dir in sorted(root.iterdir()):
        name_upper = run_dir.name.upper()
        if not run_dir.is_dir() or "INVALID" in name_upper or "REBUILT" in name_upper:
            continue
        payload_path = run_dir / "rolling_backtest.json"
        if not payload_path.exists():
            continue
        try:
            payload = json.loads(payload_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.warning("Skipping unreadable rolling backtest result: %s", payload_path)
            continue
        if not isinstance(payload, dict) or not isinstance(payload.get("summary"), dict):
            continue
        payload["run_name"] = run_dir.name
        payload["window_kind"] = _rolling_window_kind(payload)
        payload["sensitivity"] = run_dir.name.endswith(SENSITIVITY_RUN_SUFFIX)
        runs.append(payload)

    kind_rank = {"development": 0, "out_of_time": 1, "mixed": 2}

    def _sort_key(run: dict[str, Any]) -> tuple[bool, int, bool, float]:
        pooled = run.get("pooled") or {}
        roc = pooled.get("roc_auc")
        return (
            not bool(run.get("embargo")),
            kind_rank.get(str(run.get("window_kind")), 3),
            bool(run.get("sensitivity")),
            -(float(roc) if roc is not None else -1.0),
        )

    runs.sort(key=_sort_key)
    return runs


def _rolling_window_kind(payload: dict[str, Any]) -> str:
    """Classify a rolling run by where its fold test windows sit relative to
    the protocol's development-era boundary: "development" (all folds at or
    before it), "out_of_time" (all folds after it) or "mixed" (a curve that
    crosses it). ``YYYY-MM`` strings compare correctly as text."""
    starts = [
        str(f.get("test_start_month"))
        for f in payload.get("folds") or []
        if isinstance(f, dict) and f.get("test_start_month")
    ]
    if not starts:
        return "development"
    after = [m > OOT_BOUNDARY_MONTH for m in starts]
    if all(after):
        return "out_of_time"
    if any(after):
        return "mixed"
    return "development"


def _load_honest_viz(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Chart inputs for the Honest-evaluation tab (see canary.web.honest_viz):
    the per-configuration fold timeline, gain / ROC curves for every primary
    out-of-time run (in the run table's order), and the stored-label vs
    embargoed pairs across the time-split and rolling layers and ecosystems.
    """
    curves: list[dict[str, Any]] = []
    for run in runs:
        if (
            run.get("embargo")
            and not run.get("sensitivity")
            and run.get("window_kind") == "out_of_time"
        ):
            payload = honest_viz.load_curves(ROLLING_RESULTS_ROOT / str(run.get("run_name")))
            if payload:
                curves.append({"run": run, "curves": payload})
    pairs = (
        honest_viz.time_split_leakage_pairs(
            MODEL_OUTPUTS_ROOT, HONEST_VIZ_TIME_SPLIT_STEMS, "Jenkins"
        )
        + honest_viz.rolling_leakage_pairs(ROLLING_RESULTS_ROOT, "Jenkins")
        + honest_viz.rolling_leakage_pairs(PYPI_ROLLING_RESULTS_ROOT, "PyPI")
    )
    ladders = [
        {"title": "Jenkins plugins", "items": honest_viz.family_ladder(runs, "Jenkins")},
        {
            "title": "PyPI packages",
            "items": honest_viz.family_ladder(
                _load_rolling_backtests(PYPI_ROLLING_RESULTS_ROOT), "PyPI"
            ),
        },
    ]
    uncertainty: dict[str, Any] | None = None
    try:
        if HONEST_UNCERTAINTY_PATH.exists():
            uncertainty = json.loads(HONEST_UNCERTAINTY_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        uncertainty = None
    return {
        "timeline": honest_viz.timeline_series(runs),
        "criterion": H2_ROC_CRITERION,
        "boundary_month": OOT_BOUNDARY_MONTH,
        "curves": curves,
        "pairs": pairs,
        "ladders": ladders,
        "uncertainty": uncertainty,
    }


def _primary_oot_runs(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The recorded out-of-time runs (embargoed, not sensitivity), best first."""
    return [
        r
        for r in runs
        if r.get("embargo") and not r.get("sensitivity") and r.get("window_kind") == "out_of_time"
    ]


def _champion_run_dirs(runs: list[dict[str, Any]]) -> tuple[list[Path], dict[str, Any] | None]:
    """
    Fold directories of the leading pre-registered configuration: its
    development run followed by its out-of-time run (the first series of the
    Honest tab's timeline). Returns ([], None) when no rolling run exists.
    """
    series = honest_viz.timeline_series(runs)
    if not series:
        return [], None
    lead = series[0]
    return [ROLLING_RESULTS_ROOT / name for name in lead["run_names"] if name], lead


@lru_cache(maxsize=4)
def _load_latest_forecast_cached(path: str, mtime_ns: int, size: int) -> dict[str, Any] | None:
    del mtime_ns, size  # part of the cache key only
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return (
        payload if isinstance(payload, dict) and isinstance(payload.get("scores"), dict) else None
    )


def _load_latest_forecast() -> dict[str, Any] | None:
    """The forecast file written by tools/latest_forecast.py, if present."""
    path = LATEST_FORECAST_PATH
    if not path.is_file():
        return None
    try:
        st = path.stat()
    except OSError:
        return None
    return _load_latest_forecast_cached(str(path), st.st_mtime_ns, st.st_size)


def _load_plugin_forecast(plugin_id: str) -> dict[str, Any] | None:
    """One plugin's entry from the latest forecast, with the run's context."""
    payload = _load_latest_forecast()
    if not payload:
        return None
    entry = payload["scores"].get(plugin_id)
    if not isinstance(entry, dict):
        return None
    return {
        "plugin_id": plugin_id,
        "month": str(payload.get("month") or ""),
        "run_name": str(payload.get("run_name") or ""),
        "fold": str(payload.get("fold") or ""),
        "model_name": str(payload.get("model_name") or ""),
        "include_prefixes": list(payload.get("include_prefixes") or []),
        "train_end_month": payload.get("train_end_month"),
        "label_as_of_month": payload.get("label_as_of_month"),
        "generated_at": str(payload.get("generated_at") or ""),
        "n_plugins": int(payload.get("n_plugins") or 0),
        **entry,
    }


def _load_plugin_track(plugin_id: str) -> dict[str, Any] | None:
    """
    A plugin's honest track record: its percentile rank at every forecast
    date the champion configuration was scored on (development folds and the
    out-of-time holdout), with the advisory that followed where the label
    was positive. None when the plugin was never in a scored panel.
    """
    runs = _load_rolling_backtests()
    run_dirs, lead = _champion_run_dirs(runs)
    if not run_dirs or lead is None:
        return None
    index = honest_viz.ranked_index(run_dirs)
    if index is None:
        return None
    rows = honest_viz.plugin_track(index, plugin_id)
    if not rows:
        return None
    return _track_payload(plugin_id, rows, lead, boundary_month=OOT_BOUNDARY_MONTH)


def _track_payload(
    plugin_id: str,
    rows: list[dict[str, Any]],
    lead: dict[str, Any],
    *,
    boundary_month: str,
    lookup: AdvisoryLookup | None = None,
) -> dict[str, Any]:
    """
    Annotate month-ranked rows with their window and the first advisory that
    followed a positive month, and summarise them for the track-record card.
    An empty ``boundary_month`` means every month is a development fold.
    """
    lookup = lookup or _advisories_in_window
    for row in rows:
        row["window"] = (
            "out_of_time" if boundary_month and row["month"] > boundary_month else "development"
        )
        row["adv_date"] = ""
        row["adv_id"] = ""
        row["adv_url"] = ""
        if row["y_true"]:
            hits = lookup(plugin_id, row["month"], _label_window_end(row["month"]))
            if hits:
                first = min(hits, key=lambda a: a.get("published_date") or "")
                row["adv_date"] = first.get("published_date", "")
                ids = first.get("security_warning_ids") or []
                row["adv_id"] = str(ids[0]) if ids else ""
                row["adv_url"] = first.get("url", "")
    holdout = [r for r in rows if r["window"] == "out_of_time"]
    return {
        "plugin_id": plugin_id,
        "include_prefixes": lead.get("include_prefixes"),
        "in_path": lead.get("in_path", ""),
        "model_name": lead.get("model_name"),
        "run_names": lead.get("run_names"),
        "boundary_month": boundary_month,
        "rows": rows,
        "n_months": len(rows),
        "n_positive": sum(r["y_true"] for r in rows),
        "mean_percentile": sum(r["percentile"] for r in rows) / len(rows),
        "holdout_mean_percentile": (
            sum(r["percentile"] for r in holdout) / len(holdout) if holdout else None
        ),
    }


def _case_study_folds(
    run: dict[str, Any],
    only_fold: str | None = None,
    *,
    root: Path | None = None,
    lookup: AdvisoryLookup | None = None,
) -> list[dict[str, Any]]:
    """
    Per-fold case-study panels for a rolling run: the top-25 plugins of each
    fold (or of ``only_fold``) joined with the advisories that followed.
    ``root`` is the results root the run lives under (Jenkins by default) and
    ``lookup`` the ecosystem's advisory lookup.
    """
    run_dir = (ROLLING_RESULTS_ROOT if root is None else root) / str(run["run_name"])
    index = honest_viz.ranked_index([run_dir])
    folds: list[dict[str, Any]] = []
    if index is None:
        return folds
    for fold_meta in run.get("folds") or []:
        fold = str(fold_meta.get("test_start_month") or "")
        if only_fold and fold != only_fold:
            continue
        top = honest_viz.fold_top_n(index, fold)
        if not top:
            continue
        # The window closes at the end of the label month's horizon: a
        # positive label can come from the fold's second month while the
        # higher score, and the row's date, came from the first.
        enriched = [
            _enrich_prediction_row(
                row,
                row["rank"],
                row["month"],
                _label_window_end(row.get("label_month") or row["month"]),
                lookup,
            )
            for row in top
        ]
        n_pos = int(fold_meta.get("test_positive_count") or 0)
        n_rows = int(fold_meta.get("test_row_count") or 0)
        folds.append(
            {
                "fold": fold,
                "test_end_month": str(fold_meta.get("test_end_month") or fold),
                "label_as_of_month": str(fold_meta.get("label_as_of_month") or ""),
                "roc_auc": fold_meta.get("roc_auc"),
                "n_positive": n_pos,
                "n_rows": n_rows,
                "base_rate": n_pos / n_rows if n_rows else 0.0,
                "confirmed_rows": [r for r in enriched if r["confirmed"]],
                "unconfirmed_rows": [r for r in enriched if not r["confirmed"]],
            }
        )
    return folds


# The Explore tab's layers, in picker order: (key, label, source, blurb).
# Source "out_of_time" / "development" selects rolling runs by fold window;
# "time" / "gt" select single-split model directories by their name suffix.
EXPLORE_LAYERS: tuple[tuple[str, str, str, str], ...] = (
    (
        "holdout",
        "Layer 4 · Pre-registered out-of-time holdout",
        "out_of_time",
        "Configurations frozen before the holdout labels were built, run once. "
        "The official test: nothing here was chosen after seeing the result.",
    ),
    (
        "rolling",
        "Layer 3 · Embargoed rolling backtest (development sweep)",
        "development",
        "Thirteen forecast dates from 2023 to 2025, training labels rebuilt at each one. "
        "The sweep the champion was chosen on.",
    ),
    (
        "group",
        "Layer 2 · Group time split (stored labels)",
        "gt",
        "One cut in time with whole plugins withheld from training: the cold-start question. "
        "Stored labels, so a training label can be set by an advisory inside the test window.",
    ),
    (
        "time",
        "Layer 1 · Chronological time split (stored labels)",
        "time",
        "One training/test cut where the same plugins appear on both sides. Where the project "
        "started, and where the label leak was found: the official configuration's ROC-AUC 0.93 "
        "falls to 0.48 once the labels are rebuilt.",
    ),
)
# Curated single-split configurations per layer (directory stem, label).
# Only stems that exist on disk are offered; every other model directory is
# reachable through the "all historical configurations" picker.
EXPLORE_SINGLE_SPLIT_STEMS: dict[str, tuple[tuple[str, str], ...]] = {
    "time": (
        ("xgb_6m_advisory_swh_no_window_time", "Official reporting configuration (stored labels)"),
        ("xgb_6m_advisory_swh_no_window_time_embargo", "Official configuration, embargoed retrain"),
        ("xgb_6m_advisory_only_time", "Advisory history only (stored labels)"),
        ("xgb_6m_advisory_only_time_embargo", "Advisory history only, embargoed retrain"),
        ("logistic_6m_full_cleaned", "All features, logistic (stored labels)"),
    ),
    "group": (
        ("xgb_6m_advisory_swh_gt", "Advisory + Software Heritage, XGBoost (stored labels)"),
        ("xgb_6m_advisory_swh_gt_embargo", "Advisory + Software Heritage, embargoed retrain"),
        (
            "xgb_6m_advisory_swh_no_window_gt_embargo",
            "Official configuration, group split, embargoed retrain",
        ),
        ("xgb_6m_advisory_only_gt", "Advisory history only (stored labels)"),
        ("xgb_6m_advisory_only_gt_embargo", "Advisory history only, embargoed retrain"),
        ("logistic_6m_full_cleaned_gt", "All features, logistic (stored labels)"),
    ),
}


def _single_split_layer_of(stem: str) -> str:
    """Which single-split layer a model directory stem belongs to."""
    return "group" if stem.endswith("_gt") or stem.endswith("_gt_embargo") else "time"


def _single_split_view(model_out_dir: str) -> dict[str, Any] | None:
    """
    The Explore panels for one single-split model directory: its metrics,
    precision-at-k scenarios, feature-selection result, single-model feature
    drivers and the top-25 case study. None when the directory has no
    metrics.json.
    """
    metrics = _load_model_metrics(model_out_dir)
    if not metrics:
        return None
    stem = Path(model_out_dir).name
    entries = list(metrics.get("top_positive_features") or []) + list(
        metrics.get("top_negative_features") or []
    )
    drivers: list[dict[str, Any]] = []
    kind = ""
    for entry in entries:
        if not isinstance(entry, dict) or not entry.get("feature"):
            continue
        if "coefficient" in entry:
            kind = kind or "coefficient"
            signed = float(entry["coefficient"])
            magnitude = abs(signed)
        elif "mean_abs_shap" in entry:
            kind = kind or "shap"
            magnitude = float(entry["mean_abs_shap"])
            signed = float(entry.get("mean_shap", 0.0) or 0.0)
        else:
            continue
        drivers.append(
            {
                "feature": str(entry["feature"]),
                "n_present": 1,
                "mean_signed": signed,
                "mean_magnitude": magnitude,
                "n_positive": int(signed > 0),
                "n_negative": int(signed < 0),
            }
        )
    drivers.sort(key=lambda d: -d["mean_magnitude"])
    obs_date, window_end, confirmed, unconfirmed = _load_cs_prediction_rows(model_out_dir, metrics)
    n_pos = int(metrics.get("test_positive_count") or 0)
    n_rows = int(metrics.get("test_row_count") or 0)
    case_study = (
        [
            {
                "fold": obs_date,
                "test_end_month": str(metrics.get("test_end_month") or obs_date),
                "label_as_of_month": str(metrics.get("label_as_of_month") or ""),
                "roc_auc": metrics.get("roc_auc"),
                "n_positive": n_pos,
                "n_rows": n_rows,
                "base_rate": n_pos / n_rows if n_rows else 0.0,
                "confirmed_rows": confirmed,
                "unconfirmed_rows": unconfirmed,
            }
        ]
        if confirmed or unconfirmed
        else []
    )
    return {
        "model_out_dir": model_out_dir,
        "stem": stem,
        "metrics": metrics,
        "embargoed": bool(metrics.get("label_as_of_month")),
        "pk": _load_precision_at_k(model_out_dir),
        "fs": _load_feature_selection(model_out_dir),
        "drivers": {"kind": kind, "n_folds": 1, "drivers": drivers} if drivers else None,
        "case_study": case_study,
    }


def _primary_runs(runs: list[dict[str, Any]], window_kind: str) -> list[dict[str, Any]]:
    return [
        r
        for r in runs
        if r.get("embargo") and not r.get("sensitivity") and r.get("window_kind") == window_kind
    ]


def _load_explore_view(
    values: dict[str, Any], model_dir_options: list[str] | None = None
) -> dict[str, Any] | None:
    """
    Everything the Explore tab renders for one layer, configuration and fold
    choice. Rolling layers (holdout, development sweep) carry the run
    payload, fold-aggregated drivers, curves and per-fold case study;
    single-split layers (group, time) carry the model directory's metrics,
    scenarios, feature selection, drivers and case study. ``layer``, ``run``,
    ``fold`` and ``model_out_dir`` come from the query and are validated
    against what exists on disk (an unknown value falls back to the first
    choice; a valid ``model_out_dir`` selects its own layer). None when no
    result of any kind exists.
    """
    runs = _load_rolling_backtests()
    model_dirs = model_dir_options or _discover_model_output_dirs()
    stems_on_disk = {Path(d).name for d in model_dirs}
    layers: list[dict[str, Any]] = []
    for key, label, source, blurb in EXPLORE_LAYERS:
        if source in ("out_of_time", "development"):
            layer_runs = _primary_runs(runs, source)
            if layer_runs:
                layers.append(
                    {
                        "key": key,
                        "label": label,
                        "blurb": blurb,
                        "kind": "rolling",
                        "runs": layer_runs,
                    }
                )
        else:
            curated = [
                {
                    "stem": stem,
                    "label": lbl,
                    "model_out_dir": str(Path(*MODEL_OUTPUTS_ROOT_PARTS, stem)),
                }
                for stem, lbl in EXPLORE_SINGLE_SPLIT_STEMS.get(key, ())
                if stem in stems_on_disk
            ]
            any_models = any(_single_split_layer_of(Path(d).name) == key for d in model_dirs)
            if curated or any_models:
                layers.append(
                    {
                        "key": key,
                        "label": label,
                        "blurb": blurb,
                        "kind": "single",
                        "models": curated,
                        "all_models": [
                            d for d in model_dirs if _single_split_layer_of(Path(d).name) == key
                        ],
                    }
                )
    if not layers:
        return None

    # A valid model directory in the query wins and implies its layer.
    chosen_model = ""
    raw_model = str(values.get("model_out_dir") or "")
    if raw_model:
        try:
            normalized = _normalize_model_output_dir(raw_model)
        except ValueError:
            normalized = ""
        if normalized and normalized in set(model_dirs):
            chosen_model = normalized
    wanted_layer = (
        _single_split_layer_of(Path(chosen_model).name)
        if chosen_model
        else str(values.get("layer") or "")
    )
    layer = next((lyr for lyr in layers if lyr["key"] == wanted_layer), layers[0])
    base = {"layers": layers, "layer": layer}

    if layer["kind"] == "single":
        if not chosen_model:
            wanted_run = str(values.get("run") or "")
            pick = next((m for m in layer["models"] if m["stem"] == wanted_run), None)
            if pick is None:
                pick = layer["models"][0] if layer["models"] else None
            chosen_model = (
                pick["model_out_dir"]
                if pick
                else (layer["all_models"][0] if layer["all_models"] else "")
            )
        single = _single_split_view(chosen_model) if chosen_model else None
        return {**base, "single": single, "run": None, "fold": "", "fold_months": []}

    wanted_run = str(values.get("run") or "")
    run = next((r for r in layer["runs"] if r.get("run_name") == wanted_run), layer["runs"][0])
    fold_months = [str(f.get("test_start_month") or "") for f in run.get("folds") or []]
    wanted_fold = str(values.get("fold") or "")
    fold = wanted_fold if wanted_fold in fold_months else ""
    run_dir = ROLLING_RESULTS_ROOT / str(run["run_name"])
    return {
        **base,
        "single": None,
        "run": run,
        "fold": fold,
        "fold_months": fold_months,
        "drivers": honest_viz.fold_drivers(run_dir),
        "curves": honest_viz.load_curves(run_dir),
        "case_study": _case_study_folds(run, fold or None),
    }


def _load_honest_case_study(values: dict[str, Any]) -> dict[str, Any] | None:
    """
    The out-of-time case study: the top-25 of each holdout fold of a recorded
    run joined with the advisories that followed. ``oot_run`` selects the run
    by directory name (validated against the discovered runs). None when no
    out-of-time run exists.
    """
    runs = _load_rolling_backtests()
    oot_runs = _primary_oot_runs(runs)
    if not oot_runs:
        return None
    wanted = str(values.get("oot_run") or "")
    run = next((r for r in oot_runs if r.get("run_name") == wanted), oot_runs[0])
    folds = _case_study_folds(run)
    return {"run": run, "runs": oot_runs, "folds": folds, "pred_exists": bool(folds)}


def _month_end(obs_month: str) -> str:
    """Last day of ``obs_month`` (``YYYY-MM``) as ``YYYY-MM-DD``; empty on bad input."""
    from datetime import datetime as _dt
    from datetime import timedelta as _td

    try:
        first = _dt.strptime(obs_month, "%Y-%m")
    except ValueError:
        return ""
    return ((first + _td(days=32)).replace(day=1) - _td(days=1)).strftime("%Y-%m-%d")


def _label_window_advisories(
    plugin_id: str, obs_month: str, lookup: AdvisoryLookup | None = None
) -> list[dict[str, Any]]:
    """
    The advisories that make a plugin-month's label positive: those published
    in the six calendar months after ``obs_month`` (months t+1 to t+6). An
    advisory published during the scored month itself is outside the window.
    """
    start, end = _month_end(obs_month), _label_window_end(obs_month)
    if not start or not end:
        return []
    return (lookup or _advisories_in_window)(plugin_id, start, end)


def _outcome_advisory(record: dict[str, Any]) -> dict[str, Any]:
    """An advisory record reduced to what the outcomes page shows: its date,
    its page and the SECURITY issues it lists for the plugin."""
    issues = [
        {
            "id": str(v.get("security_warning_id") or ""),
            "url": str(v.get("url_fragment") or record.get("url") or ""),
        }
        for v in record.get("vulnerabilities") or []
        if isinstance(v, dict) and v.get("security_warning_id")
    ]
    if not issues:
        issues = [
            {"id": str(i), "url": str(record.get("url") or "")}
            for i in record.get("security_warning_ids") or []
        ]
    severity = record.get("severity_summary") or {}
    published = str(record.get("published_date") or "")
    return {
        "advisory_id": str(record.get("advisory_id") or published),
        "published_date": published,
        "url": str(record.get("url") or ""),
        "issues": issues,
        "max_severity": str(severity.get("max_severity_label") or "").title(),
        "max_cvss": severity.get("max_cvss_base_score"),
    }


def _load_holdout_outcomes(values: dict[str, Any]) -> dict[str, Any] | None:
    """
    Every positive row of a recorded out-of-time run joined with the
    advisories behind its label: the "advisory outcomes" the holdout metrics
    are computed over, one row per plugin-month. ``oot_run`` selects the
    configuration whose ranks are shown (the labels, and so the rows, are the
    same for every configuration) and ``sort`` the row order. None when no
    out-of-time run exists.
    """
    oot_runs = _primary_oot_runs(_load_rolling_backtests())
    if not oot_runs:
        return None
    wanted = str(values.get("oot_run") or "")
    run = next((r for r in oot_runs if r.get("run_name") == wanted), oot_runs[0])
    index = honest_viz.ranked_index([ROLLING_RESULTS_ROOT / str(run["run_name"])])
    rows: list[dict[str, Any]] = []
    for row in honest_viz.positive_rows(index) if index else []:
        advisories = [
            _outcome_advisory(a) for a in _label_window_advisories(row["plugin_id"], row["month"])
        ]
        rows.append(
            {
                "fold": row["fold"],
                "plugin_id": row["plugin_id"],
                "month": row["month"],
                "rank": row["rank"],
                "n": row["n"],
                "advisories": advisories,
            }
        )
    sort = str(values.get("sort") or "")
    if sort not in OUTCOME_SORTS:
        sort = OUTCOME_SORTS[0]
    if sort == "rank":
        rows.sort(key=lambda r: (r["rank"], r["fold"], r["month"], r["plugin_id"]))
    elif sort == "plugin":
        rows.sort(key=lambda r: (r["plugin_id"].lower(), r["month"]))
    folds = []
    for fold_meta in run.get("folds") or []:
        fold = str(fold_meta.get("test_start_month") or "")
        fold_rows = [r for r in rows if r["fold"] == fold]
        folds.append(
            {
                "fold": fold,
                "test_end_month": str(fold_meta.get("test_end_month") or fold),
                "n_rows": len(fold_rows),
                "n_plugins": len({r["plugin_id"] for r in fold_rows}),
                "n_expected": int(fold_meta.get("test_positive_count") or 0),
            }
        )
    advisories_seen = [a for r in rows for a in r["advisories"]]
    return {
        "run": run,
        "runs": oot_runs,
        "rows": rows,
        "folds": folds,
        "sort": sort,
        "n_rows": len(rows),
        "n_expected": int((run.get("summary") or {}).get("total_test_positives") or 0),
        "n_plugins": len({r["plugin_id"] for r in rows}),
        "n_advisories": len({a["advisory_id"] for a in advisories_seen}),
        "n_issues": len({i["id"] for a in advisories_seen for i in a["issues"]}),
        "n_unmatched": sum(1 for r in rows if not r["advisories"]),
    }


# ---------------------------------------------------------------------------
# PyPI cross-check tab: the same protocol on a second ecosystem
# ---------------------------------------------------------------------------


def _osv_advisory_record(rec: dict[str, Any]) -> dict[str, Any]:
    """An OSV advisory line (crossval/pypi) in the shape the case-study
    enrichment reads from the Jenkins advisory files."""
    adv_id = str(rec.get("advisory_id") or "")
    cvss = rec.get("cvss")
    return {
        "published_date": str(rec.get("published_date") or "")[:10],
        "url": f"https://osv.dev/vulnerability/{adv_id}" if adv_id else "",
        "security_warning_ids": [adv_id] if adv_id else [],
        "cve_ids": [str(c) for c in rec.get("cve_ids") or []],
        "severity_summary": {
            "max_severity_label": str(rec.get("severity") or ""),
            "max_cvss_base_score": float(cvss) if isinstance(cvss, int | float) else None,
        },
    }


def _file_key(path: Path) -> tuple[str, int, int] | None:
    """(path, mtime, size) cache key for a file, None when it is missing."""
    try:
        st = path.stat()
    except OSError:
        return None
    return str(path), st.st_mtime_ns, st.st_size


def _iter_jsonl_records(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(rec, dict):
                    records.append(rec)
    except OSError:
        return []
    return records


@lru_cache(maxsize=2)
def _pypi_advisory_index_cached(
    path: str, mtime_ns: int, size: int
) -> dict[str, list[dict[str, Any]]]:
    del mtime_ns, size  # part of the cache key only
    index: dict[str, list[dict[str, Any]]] = {}
    for rec in _iter_jsonl_records(Path(path)):
        pid = str(rec.get("package_id") or "")
        if pid:
            index.setdefault(pid, []).append(_osv_advisory_record(rec))
    for records in index.values():
        records.sort(key=lambda r: r["published_date"])
    return index


def _pypi_advisory_index() -> dict[str, list[dict[str, Any]]]:
    """OSV advisories per PyPI package, date-ordered (empty when absent)."""
    key = _file_key(PYPI_ADVISORIES_PATH)
    return _pypi_advisory_index_cached(*key) if key else {}


def _pypi_advisories_in_window(
    package_id: str, after_date: str, before_date: str
) -> list[dict[str, Any]]:
    """PyPI counterpart of ``_advisories_in_window``: OSV advisories for the
    package published inside (after_date, before_date]."""
    return [
        r
        for r in _pypi_advisory_index().get(package_id, [])
        if after_date < r["published_date"] <= before_date
    ]


@lru_cache(maxsize=2)
def _pypi_universe_cached(path: str, mtime_ns: int, size: int) -> dict[str, dict[str, Any]]:
    del mtime_ns, size  # part of the cache key only
    universe: dict[str, dict[str, Any]] = {}
    for rec in _iter_jsonl_records(Path(path)):
        pid = str(rec.get("package_id") or "")
        if pid:
            universe[pid] = {
                "github_url": str(rec.get("github_url") or ""),
                "downloads_rank": rec.get("downloads_rank"),
                "monthly_downloads": rec.get("monthly_downloads"),
            }
    return universe


def _pypi_universe() -> dict[str, dict[str, Any]]:
    """The download-ranked package universe the PyPI panel was built from."""
    key = _file_key(PYPI_UNIVERSE_PATH)
    return _pypi_universe_cached(*key) if key else {}


def _pypi_primary_runs(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in runs if r.get("embargo") and not r.get("sensitivity")]


def _load_pypi_package_track(run: dict[str, Any], package_id: str) -> dict[str, Any] | None:
    """A PyPI package's rank at every fold of ``run``, with the OSV advisory
    that followed each positive month; None when it was never scored."""
    index = honest_viz.ranked_index([PYPI_ROLLING_RESULTS_ROOT / str(run["run_name"])])
    if index is None:
        return None
    rows = honest_viz.plugin_track(index, package_id)
    if not rows:
        return None
    lead = {
        "include_prefixes": list(run.get("include_prefixes") or []),
        "in_path": str(run.get("in_path") or ""),
        "model_name": str(run.get("model_name") or ""),
        "run_names": [str(run.get("run_name") or "")],
    }
    track = _track_payload(
        package_id, rows, lead, boundary_month="", lookup=_pypi_advisories_in_window
    )
    track.update(_pypi_universe().get(package_id) or {})
    track["n_advisories_total"] = len(_pypi_advisory_index().get(package_id, []))
    track["pypi_url"] = f"https://pypi.org/project/{urllib.parse.quote(package_id)}/"
    return track


def _load_pypi_view(values: dict[str, Any]) -> dict[str, Any] | None:
    """
    Everything the PyPI tab renders: the embargoed PyPI runs with the chosen
    one's curves and per-fold case study, the Jenkins advisory-only twin for
    the side-by-side timeline, the stored-vs-embargoed pairs of both
    ecosystems, and the looked-up package's track record. ``pypi_run``
    selects the run by directory name, ``pypi_fold`` the case-study fold
    (``all`` for every fold; the newest fold by default) and ``package`` the
    package to look up. None when no embargoed PyPI run exists.
    """
    runs = _pypi_primary_runs(_load_rolling_backtests(PYPI_ROLLING_RESULTS_ROOT))
    if not runs:
        return None
    wanted = str(values.get("pypi_run") or "")
    run = next((r for r in runs if r.get("run_name") == wanted), runs[0])
    run_dir = PYPI_ROLLING_RESULTS_ROOT / str(run["run_name"])

    fold_months = [
        str(f.get("test_start_month") or "")
        for f in run.get("folds") or []
        if isinstance(f, dict) and f.get("test_start_month")
    ]
    fold_wanted = str(values.get("pypi_fold") or "")
    if fold_wanted == "all":
        fold: str | None = None
    elif fold_wanted in fold_months:
        fold = fold_wanted
    else:
        fold = fold_months[-1] if fold_months else None
    case_study = _case_study_folds(
        run, fold, root=PYPI_ROLLING_RESULTS_ROOT, lookup=_pypi_advisories_in_window
    )

    twin = next(
        (r for r in _load_rolling_backtests() if r.get("run_name") == JENKINS_ADVISORY_ONLY_RUN),
        None,
    )
    timeline = [honest_viz.run_series(r, ecosystem="PyPI") for r in runs]
    if twin is not None:
        timeline.append(honest_viz.run_series(twin, ecosystem="Jenkins"))
    pairs = honest_viz.rolling_leakage_pairs(PYPI_ROLLING_RESULTS_ROOT, "PyPI") + [
        p
        for p in honest_viz.rolling_leakage_pairs(ROLLING_RESULTS_ROOT, "Jenkins")
        if p.get("run_name") == JENKINS_ADVISORY_ONLY_RUN
    ]

    package = str(values.get("package") or "").strip().lower()
    track = _load_pypi_package_track(run, package) if package else None
    advisory_index = _pypi_advisory_index()
    pooled = run.get("pooled") or {}
    return {
        "run": run,
        "runs": runs,
        "twin": twin,
        "fold": fold if fold is not None else "all",
        "fold_months": fold_months,
        "case_study": {"run": run, "folds": case_study, "pred_exists": bool(case_study)},
        "curves": honest_viz.load_curves(run_dir),
        "timeline": timeline,
        "pairs": pairs,
        "criterion": H2_ROC_CRITERION,
        "package": package,
        "track": track,
        "n_universe": len(_pypi_universe()),
        "n_packages_with_advisory": len(advisory_index),
        "n_advisories": sum(len(v) for v in advisory_index.values()),
        "n_rows": pooled.get("n_rows"),
        "n_positive": pooled.get("n_positive"),
        "base_rate": pooled.get("base_rate"),
        "n_folds": len(fold_months),
        "start": str(run.get("start") or ""),
        "end": str(run.get("end") or ""),
    }


def _load_case_study_view(values: dict[str, Any]) -> dict[str, Any] | None:
    """
    Assemble everything the case-study tab renders: model metrics, the
    enriched top-N prediction rows, and ecosystem context numbers.

    Returns None when no model is selected. This is the seam between data
    loading (here, in webapp) and presentation (_render_case_study_tab in ui).
    """
    model_out_dir = values.get("model_out_dir") or ""
    if not model_out_dir:
        return None
    stem = Path(model_out_dir).name
    pred_exists = (MODEL_OUTPUTS_ROOT / stem / "test_predictions.csv").exists()
    metrics = _load_model_metrics(model_out_dir)
    obs_date = window_end = ""
    confirmed: list[dict[str, Any]] = []
    unconfirmed: list[dict[str, Any]] = []
    if pred_exists:
        obs_date, window_end, confirmed, unconfirmed = _load_cs_prediction_rows(
            model_out_dir, metrics
        )
    n_pos = (metrics or {}).get("test_positive_count", 0)
    n_test = (metrics or {}).get("test_row_count", 1)
    return {
        "stem": stem,
        "pred_exists": pred_exists,
        "metrics": metrics,
        "obs_date": obs_date,
        "window_end": window_end,
        "confirmed_rows": confirmed,
        "unconfirmed_rows": unconfirmed,
        "base_rate": n_pos / n_test if n_test > 0 else 0.0,
        "n_pos": n_pos,
        "n_test_plugins": (metrics or {}).get("test_unique_plugin_count"),
    }


@lru_cache(maxsize=2)
def _jenkins_advisories_through_cached(root: str, mtime_ns: int, n_files: int) -> str:
    del mtime_ns, n_files  # part of the cache key only
    latest = ""
    for path in Path(root).glob("*.advisories.real.jsonl"):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            date = str((rec or {}).get("published_date") or "")[:10]
            if date > latest:
                latest = date
    return latest


def _jenkins_advisories_through() -> str:
    """Newest publication date across the local Jenkins advisory files
    (cached on the directory's modification time and file count)."""
    root = ADVISORY_DATA_ROOT
    try:
        st = root.stat()
        n_files = sum(1 for _ in root.glob("*.advisories.real.jsonl"))
    except OSError:
        return ""
    return _jenkins_advisories_through_cached(str(root), st.st_mtime_ns, n_files)


def _data_as_of() -> dict[str, Any]:
    """
    The provenance line at the foot of every page: how far the Jenkins
    panel, the recorded holdout, the local advisory files, the forecast and
    the PyPI snapshot reach. Every field is optional; the footer prints the
    ones that exist.
    """
    forecast = _load_latest_forecast() or {}
    runs = _load_rolling_backtests()
    oot = _primary_oot_runs(runs)
    pypi_index = _pypi_advisory_index()
    pypi_through = max(
        (r["published_date"] for recs in pypi_index.values() for r in recs), default=""
    )
    panel = forecast.get("panel_months") or []
    return {
        "panel_start": str(panel[0]) if len(panel) == 2 else "",
        "panel_end": str(panel[1]) if len(panel) == 2 else "",
        "forecast_month": str(forecast.get("month") or ""),
        "forecast_generated": str(forecast.get("generated_at") or "")[:10],
        "holdout_start": str(oot[0].get("start") or "") if oot else "",
        "holdout_end": str(oot[0].get("end") or "") if oot else "",
        "jenkins_advisories_through": _jenkins_advisories_through(),
        "pypi_advisories_through": pypi_through,
        "pypi_packages": len(_pypi_universe()),
        "boundary_month": OOT_BOUNDARY_MONTH,
    }


def render_page(
    values: dict[str, Any],
    *,
    plugin_options: list[str] | None = None,
    score_result: dict[str, Any] | None = None,
    score_error: str | None = None,
    latest_metrics: dict[str, Any] | None = None,
    model_dir_options: list[str] | None = None,
    ai_result: str | None = None,
    ai_error: str | None = None,
    rate_limited: bool = False,
    ml_ai_result: str | None = None,
    ml_ai_error: str | None = None,
    ml_rate_limited: bool = False,
    cs_ai_result: str | None = None,
    cs_ai_error: str | None = None,
    cs_rate_limited: bool = False,
) -> str:
    values = {**DEFAULTS, **values}
    plugin_options = plugin_options or []
    model_dir_options = model_dir_options or []
    active_tab = values.get("active_tab") or LANDING_TAB
    if active_tab not in VALID_TABS:
        active_tab = LANDING_TAB
    tabs = [
        ("honest", "Results", "The leak, the embargoed backtests, the holdout"),
        ("score", "Score a plugin", "Score, rationale and honest track record"),
        ("explore", "Explore", "Metrics, feature drivers and case study, by validation layer"),
        ("pypi", "PyPI cross-check", "The same protocol on a second ecosystem"),
        ("about", "About", "What CANARY is and how its numbers were validated"),
    ]
    tab_links = "".join(
        f'<a href="/?tab={_escape(tab_key)}" class="tab-link {"is-active" if tab_key == active_tab else ""}" data-tab-link="{_escape(tab_key)}"><strong>{_escape(title)}</strong><span>{_escape(subtitle)}</span></a>'
        for tab_key, title, subtitle in tabs
    )
    active_panel_html = ""
    if active_tab == "score":
        plugin_track = _load_plugin_track(score_result["plugin"]) if score_result else None
        forecast = _load_plugin_forecast(score_result["plugin"]) if score_result else None
        active_panel_html = _render_score_section(
            values,
            plugin_options,
            score_result,
            score_error,
            model_dir_options,
            ai_result=ai_result,
            ai_error=ai_error,
            rate_limited=rate_limited,
            plugin_track=plugin_track,
            forecast=forecast,
            forecast_available=_load_latest_forecast() is not None,
        )
    elif active_tab == "about":
        active_panel_html = _render_about_tab()
    elif active_tab == "honest":
        honest_runs = _load_rolling_backtests()
        active_panel_html = _render_honest_tab(honest_runs, viz=_load_honest_viz(honest_runs))
    elif active_tab == "explore":
        active_panel_html = _render_explore_tab(
            values, _load_explore_view(values, model_dir_options), model_dir_options
        )
    elif active_tab == "pypi":
        active_panel_html = _render_pypi_tab(_load_pypi_view(values))
    elif active_tab == "outcomes":
        active_panel_html = _render_outcomes_tab(_load_holdout_outcomes(values))
    elif active_tab == "casestudy":
        # Legacy Layer 1 case study (stored-label single-split models); the
        # honest case study lives on the Explore tab.
        active_panel_html = _render_case_study_tab(
            values,
            model_dir_options or [],
            cs_view=_load_case_study_view(values),
            cs_ai_result=cs_ai_result,
            cs_ai_error=cs_ai_error,
            cs_rate_limited=cs_rate_limited,
        )
    else:
        _ml_dir = values.get("model_out_dir") or ""
        active_panel_html = _render_ml_tab(
            values,
            latest_metrics,
            model_dir_options,
            pk_data=_load_precision_at_k(_ml_dir) if _ml_dir else None,
            fs_data=_load_feature_selection(_ml_dir) if _ml_dir else None,
            ml_ai_result=ml_ai_result,
            ml_ai_error=ml_ai_error,
            ml_rate_limited=ml_rate_limited,
        )
    offline_pill = (
        ' <span class="pill pill--warn" style="vertical-align:middle;font-size:.7rem">offline mode</span>'
        if web_offline()
        else ""
    )
    return f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>CANARY Web Console</title>
    <link rel="icon" type="image/x-icon" href="/static/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="/static/favicon.png">
    <style>{CSS}</style>
  </head>
  <body>
    <header class="hero">
      <div class="hero__inner">
        <div class="hero__brand">
          <div class="hero__logo-wrap">
            <img class="hero__logo" src="/static/canary-logo.png" alt="CANARY logo">
          </div>
          <div>
            <p class="eyebrow">Web interface</p>
            <h1>CANARY Web Console{offline_pill}</h1>
          </div>
        </div>
        <p class="hero__copy">
          Security-advisory forecasting for Jenkins plugins from public signals, evaluated
          honestly: four validation layers, one pre-registered criterion, and every number
          on this site traceable to the layer that produced it.
        </p>
      </div>
    </header>
    <main class="page-shell">
      <nav class="tabs">{tab_links}</nav>
      <section class="tab-panel is-active" data-tab-panel="{_escape(active_tab)}">
        {active_panel_html}
      </section>
      {_render_data_footer(_data_as_of())}
    </main>
    {_validation_script(plugin_options, active_tab)}
  </body>
</html>"""


def _serve_static_asset(asset_name: str, start_response: Any) -> list[bytes]:
    asset_path = (STATIC_DIR / asset_name).resolve()
    if STATIC_DIR.resolve() not in asset_path.parents and asset_path != STATIC_DIR.resolve():
        start_response("404 Not Found", [("Content-Type", "text/plain; charset=utf-8")])
        return [b"Not found"]
    if not asset_path.exists() or not asset_path.is_file():
        start_response("404 Not Found", [("Content-Type", "text/plain; charset=utf-8")])
        return [b"Not found"]
    content_type = mimetypes.guess_type(asset_path.name)[0] or "application/octet-stream"
    start_response(
        "200 OK", [("Content-Type", content_type), ("Cache-Control", "public, max-age=3600")]
    )
    return [asset_path.read_bytes()]


def parse_form(environ: dict[str, Any]) -> dict[str, str]:
    try:
        size = int(environ.get("CONTENT_LENGTH", "0") or "0")
    except ValueError:
        size = 0
    body = environ["wsgi.input"].read(size).decode("utf-8") if size else ""
    parsed = urllib.parse.parse_qs(body, keep_blank_values=True)
    return {key: values[-1] if values else "" for key, values in parsed.items()}


def _prepare_request_state(
    values: dict[str, Any],
) -> tuple[list[str], dict[str, Any] | None, list[str]]:
    active_tab = values.get("active_tab") or LANDING_TAB
    if active_tab not in VALID_TABS:
        active_tab = LANDING_TAB
        values["active_tab"] = active_tab
    plugin_options = _load_plugin_choices(values["registry_path"]) if active_tab == "score" else []
    latest_metrics = None
    # Always discover model dirs — needed by both the ML tab and the Score tab dropdown
    model_dir_options: list[str] = _discover_model_output_dirs()
    if active_tab == "ml" and values.get("model_out_dir"):
        try:
            values["model_out_dir"] = _normalize_model_output_dir(
                values.get("model_out_dir") or DEFAULT_MODEL_DIR
            )
            latest_metrics = _load_model_metrics(values["model_out_dir"])
        except ValueError:
            values["model_out_dir"] = DEFAULT_MODEL_DIR
    return plugin_options, latest_metrics, model_dir_options


def _client_ip(environ: dict[str, Any]) -> str:
    """Client IP used for rate limiting: first X-Forwarded-For hop, else REMOTE_ADDR."""
    forwarded = environ.get("HTTP_X_FORWARDED_FOR", "")
    return forwarded.split(",")[0].strip() or environ.get("REMOTE_ADDR", "unknown")


def _score_with_ml(plugin: str, score_model_dir: str) -> dict[str, Any]:
    """
    Run the baseline scorer, refresh the live-commit signal, and attach the
    ML score when a trained model is available (score_result["ml"], else None).
    """
    score_result = _score_payload(
        score_plugin_baseline(plugin, real=True),
        score_model_dir=score_model_dir,
    )
    score_result = _inject_live_commit_signal(score_result, plugin)
    _ml_scorer = _get_ml_scorer(score_model_dir) if score_model_dir else None
    if _ml_scorer is not None:
        try:
            score_result["ml"] = _ml_score_payload(score_plugin_ml(plugin, scorer=_ml_scorer))
        except Exception as _ml_exc:  # noqa: BLE001
            logger.warning("ML scoring failed for %s: %s", plugin, _ml_exc)
            score_result["ml"] = None
    else:
        score_result["ml"] = None
    return score_result


def _handle_ml_explain(
    environ: dict[str, Any], values: dict[str, Any]
) -> tuple[str | None, str | None, bool]:
    """
    GET ?ml_explain=1 — in-page AI explanation for the ML tab.

    Returns (ai_result, ai_error, rate_limited) and pins the active tab.
    """
    ai_result: str | None = None
    ai_error: str | None = None
    rate_limited = False
    model_dir = values["model_out_dir"]
    metrics = _load_model_metrics(model_dir)
    pk_data = _load_precision_at_k(model_dir)
    fs_data = _load_feature_selection(model_dir)
    if metrics:
        if not _check_explain_rate_limit(_client_ip(environ)):
            rate_limited = True
        else:
            try:
                prompt = _build_ml_explain_prompt(metrics, pk_data, fs_data, model_dir)
                ai_result = _call_anthropic_explain(prompt)
            except Exception as exc:  # noqa: BLE001
                logger.warning("ML explain call failed: %s", exc)
                ai_error = "AI explanation unavailable — use Copy or Open buttons below."
    values["active_tab"] = "ml"
    return ai_result, ai_error, rate_limited


def _handle_cs_explain(
    environ: dict[str, Any], values: dict[str, Any]
) -> tuple[str | None, str | None, bool]:
    """
    GET ?cs_explain=1 — in-page AI explanation for the case-study tab.

    Returns (ai_result, ai_error, rate_limited) and pins the active tab.
    """
    ai_result: str | None = None
    ai_error: str | None = None
    rate_limited = False
    model_dir = values["model_out_dir"]
    metrics = _load_model_metrics(model_dir)
    if metrics:
        if not _check_explain_rate_limit(_client_ip(environ)):
            rate_limited = True
        else:
            try:
                obs_date, window_end, confirmed, unconfirmed = _load_cs_prediction_rows(
                    model_dir, metrics
                )
                train_start = metrics.get("train_start_month") or ""
                stem = Path(model_dir).name
                n_total = len(confirmed) + len(unconfirmed)
                n_confirmed = len(confirmed)
                n_pos = metrics.get("test_positive_count", 0)
                n_test = metrics.get("test_row_count") or metrics.get("test_unique_plugin_count", 1)
                base_rate = n_pos / n_test if n_test > 0 else 0.0
                lift = (n_confirmed / n_total) / base_rate if n_total > 0 and base_rate > 0 else 0.0
                prompt = _build_cs_explain_prompt(
                    metrics=metrics,
                    confirmed_rows=confirmed,
                    unconfirmed_rows=unconfirmed,
                    obs_date=obs_date,
                    window_end=window_end,
                    n_total=n_total,
                    n_confirmed=n_confirmed,
                    lift=lift,
                    base_rate=base_rate,
                    train_start=train_start,
                    stem=stem,
                )
                ai_result = _call_anthropic_explain(prompt)
            except Exception as exc:  # noqa: BLE001
                logger.warning("CS explain call failed: %s", exc)
                ai_error = "AI explanation unavailable — use Copy or Open buttons below."
    values["active_tab"] = "casestudy"
    return ai_result, ai_error, rate_limited


def _handle_score_explain(
    environ: dict[str, Any], values: dict[str, Any]
) -> tuple[dict[str, Any] | None, str | None, str | None, str | None, bool]:
    """
    GET ?explain=1 — score the plugin, then add an in-page AI explanation.

    Returns (score_result, score_error, ai_result, ai_error, rate_limited).
    """
    score_result: dict[str, Any] | None = None
    score_error: str | None = None
    ai_result: str | None = None
    ai_error: str | None = None
    rate_limited = False
    plugin = values["plugin"].strip()
    score_model_dir = values.get("score_model_dir") or ""
    try:
        score_result = _score_with_ml(plugin, score_model_dir)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Score failed during GET explain for %s: %s", plugin, exc)
        score_error = "Unable to score the requested plugin right now."
    if score_result is not None:
        if not _check_explain_rate_limit(_client_ip(environ)):
            rate_limited = True
        else:
            try:
                prompt = _build_explain_prompt(plugin, score_result, score_result.get("ml"))
                ai_result = _call_anthropic_explain(prompt)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Anthropic explain call failed: %s", exc)
                ai_error = "AI explanation unavailable — use Copy or Open buttons below."
    if score_model_dir:
        values["score_model_dir"] = score_model_dir
    return score_result, score_error, ai_result, ai_error, rate_limited


def _handle_get_scoring(values: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """
    GET ?tab=score&plugin=... — baseline + ML scoring for the score tab.

    Returns (score_result, score_error).
    """
    score_result: dict[str, Any] | None = None
    score_error: str | None = None
    plugin = values["plugin"].strip()
    try:
        if not _plugin_known(plugin, values["registry_path"]):
            raise ValueError("Please choose a plugin ID from the current registry list.")
        # A Layer 1 model attaches only when the query names one; the forecast
        # card (frozen champion, latest panel month) is the default headline.
        score_model_dir = values.get("score_model_dir") or values.get("model_dir") or ""
        score_result = _score_with_ml(plugin, score_model_dir)
    except ValueError as exc:
        logger.warning("Rejected GET score request for %s: %s", plugin, exc)
        score_error = (
            "The scoring request could not be completed. Check the plugin ID and try again."
        )
    except Exception:  # pragma: no cover
        logger.exception("Unhandled error during GET scoring for %s", plugin)
        score_error = "Something went wrong while processing your request."
    return score_result, score_error


def app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
    method = environ.get("REQUEST_METHOD", "GET").upper()
    path = environ.get("PATH_INFO", "/")

    if path == "/health":
        start_response("200 OK", [("Content-Type", "application/json; charset=utf-8")])
        return [b'{"status": "ok"}']

    if path.startswith("/static/"):
        asset_name = path.removeprefix("/static/")
        return _serve_static_asset(asset_name, start_response)

    query = urllib.parse.parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True)
    values = _merge_defaults(
        {
            "active_tab": query.get("tab", [DEFAULTS["active_tab"]])[-1],
            "model_out_dir": query.get("model_out_dir", [""])[-1],
            "plugin": query.get("plugin", [""])[-1],
            "score_model_dir": query.get("score_model_dir", [""])[-1],
            "oot_run": query.get("oot_run", [""])[-1],
            "layer": query.get("layer", [""])[-1],
            "run": query.get("run", [""])[-1],
            "fold": query.get("fold", [""])[-1],
            "package": query.get("package", [""])[-1],
            "pypi_run": query.get("pypi_run", [""])[-1],
            "pypi_fold": query.get("pypi_fold", [""])[-1],
            "sort": query.get("sort", [""])[-1],
        }
    )
    _get_explain = query.get("explain", [""])[-1] == "1"
    _get_ml_explain = query.get("ml_explain", [""])[-1] == "1"
    _get_cs_explain = query.get("cs_explain", [""])[-1] == "1"
    plugin_options, latest_metrics, model_dir_options = _prepare_request_state(values)
    score_result = None
    score_error = None
    ai_result: str | None = None
    ai_error: str | None = None
    rate_limited: bool = False
    ml_ai_result: str | None = None
    ml_ai_error: str | None = None
    ml_rate_limited: bool = False
    cs_ai_result: str | None = None
    cs_ai_error: str | None = None
    cs_rate_limited: bool = False

    # /run and /train are disabled in the public deployment
    if path in {"/run", "/train"}:
        start_response("404 Not Found", [("Content-Type", "text/plain; charset=utf-8")])
        return [b"Not found"]

    # /score, /explain, /ml_explain redirects — corporate firewalls block POST;
    # redirect to GET equivalents so everything works as normal page navigation.
    if path == "/ml_explain":
        qs = urllib.parse.urlencode(
            {
                "tab": "ml",
                "model_out_dir": values.get("model_out_dir") or "",
                "ml_explain": "1",
            }
        )
        start_response("302 Found", [("Location", f"/?{qs}"), ("Content-Type", "text/plain")])
        return [b""]

    if path == "/explain":
        qs = urllib.parse.urlencode(
            {
                "tab": "score",
                "plugin": values.get("plugin") or "",
                "score_model_dir": values.get("score_model_dir") or "",
                "explain": "1",
            }
        )
        start_response("302 Found", [("Location", f"/?{qs}"), ("Content-Type", "text/plain")])
        return [b""]

    if path == "/score":
        qs = urllib.parse.urlencode(
            {
                "tab": "score",
                "plugin": values.get("plugin") or "",
                "score_model_dir": values.get("score_model_dir") or "",
            }
        )
        start_response("302 Found", [("Location", f"/?{qs}"), ("Content-Type", "text/plain")])
        return [b""]

    # GET ml_explain — AI explanation for the ML tab
    if method == "GET" and _get_ml_explain and values.get("model_out_dir"):
        ml_ai_result, ml_ai_error, ml_rate_limited = _handle_ml_explain(environ, values)

    # GET cs_explain — AI explanation for the case-study tab
    if method == "GET" and _get_cs_explain and values.get("model_out_dir"):
        cs_ai_result, cs_ai_error, cs_rate_limited = _handle_cs_explain(environ, values)

    # GET explain — score + AI explanation (GET so corporate firewalls don't block it)
    if method == "GET" and _get_explain and values.get("plugin"):
        score_result, score_error, ai_result, ai_error, rate_limited = _handle_score_explain(
            environ, values
        )

    # GET scoring — tab=score with a plugin in the query string
    if (
        method == "GET"
        and values.get("active_tab") == "score"
        and values.get("plugin")
        and not _get_explain
    ):
        score_result, score_error = _handle_get_scoring(values)

    html_body = render_page(
        values,
        plugin_options=plugin_options,
        score_result=score_result,
        score_error=score_error,
        latest_metrics=latest_metrics,
        model_dir_options=model_dir_options,
        ai_result=ai_result,
        ai_error=ai_error,
        rate_limited=rate_limited,
        ml_ai_result=ml_ai_result,
        ml_ai_error=ml_ai_error,
        ml_rate_limited=ml_rate_limited,
        cs_ai_result=cs_ai_result,
        cs_ai_error=cs_ai_error,
        cs_rate_limited=cs_rate_limited,
    )
    start_response("200 OK", [("Content-Type", "text/html; charset=utf-8")])
    return [html_body.encode("utf-8")]


def main() -> None:
    host = os.getenv("CANARY_WEB_HOST", "127.0.0.1")
    try:
        port = int(os.getenv("PORT", os.getenv("CANARY_WEB_PORT", "8000")))
    except ValueError:
        port = 8000
    try:
        threads = int(os.getenv("CANARY_WEB_THREADS", "8"))
    except ValueError:
        threads = 8
    try:
        connection_limit = int(os.getenv("CANARY_WEB_CONNECTION_LIMIT", "200"))
    except ValueError:
        connection_limit = 200

    print(f"CANARY web console running on http://{host}:{port}")
    if waitress_serve is not None:
        print(f"Using waitress with threads={threads} and connection_limit={connection_limit}")
        waitress_serve(
            app, host=host, port=port, threads=threads, connection_limit=connection_limit
        )
        return

    print("Waitress is not installed; falling back to wsgiref.simple_server")
    with make_server(host, port, app) as httpd:
        httpd.serve_forever()


if __name__ == "__main__":
    main()
