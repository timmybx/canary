# ruff: noqa: E501
"""Presentation layer for the CANARY web console: CSS and HTML renderers.

Extracted move-only from canary/webapp.py; behavior is unchanged.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, cast

from canary.scoring.baseline import ScoreResult
from canary.scoring.ml import MLScoreResult
from canary.web import charts
from canary.web.services import _EXPLAIN_RATE_MAX, web_offline

CSS = """
:root {
  --bg: #09111d;
  --bg2: #0d1727;
  --panel: rgba(17, 26, 43, .92);
  --panel2: #172338;
  --panel3: #0f192b;
  --text: #e8eefb;
  --muted: #a8b3c8;
  --line: #24324b;
  --accent: #6fb1ff;
  --accent2: #9fd0ff;
  --good: #8df0bc;
  --warn: #ffd87a;
  --error-bg: #3a1820;
  --error-line: #7f3142;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: Inter, Segoe UI, Roboto, sans-serif;
  background: linear-gradient(180deg, var(--bg) 0%, var(--bg2) 100%);
  color: var(--text);
}
.hero {
  padding: 2.2rem 1.25rem 1.75rem;
  border-bottom: 1px solid rgba(255,255,255,.06);
  background:
    radial-gradient(circle at top left, rgba(111,177,255,.22), transparent 32%),
    radial-gradient(circle at top right, rgba(159,208,255,.12), transparent 24%);
}
.hero__inner, .page-shell { max-width: 1240px; margin: 0 auto; }
.hero__brand { display:flex; align-items:center; gap:1rem; }
.hero__logo-wrap {
  width: 88px; height: 88px; display:grid; place-items:center;
  border-radius: 24px; background: linear-gradient(180deg, rgba(255,255,255,.05), rgba(255,255,255,.02));
  border: 1px solid rgba(255,255,255,.08); box-shadow: 0 16px 40px rgba(0,0,0,.24);
}
.hero__logo { width:72px; height:72px; object-fit:contain; }
.hero__copy { color:var(--muted); max-width:68rem; font-size:1.02rem; margin-top:.75rem; }
.page-shell { padding: 1.25rem 1.25rem 3rem; }
.tabs {
  display:flex; gap:.75rem; flex-wrap:wrap; margin-bottom:1rem;
}
.tab-link {
  text-decoration:none; color:var(--text); padding:.85rem 1rem; border-radius:16px;
  background: rgba(255,255,255,.04); border:1px solid var(--line); min-width: 180px;
}
.tab-link strong { display:block; }
.tab-link span { display:block; color:var(--muted); font-size:.9rem; margin-top:.2rem; }
.tab-link.is-active {
  background: linear-gradient(180deg, rgba(111,177,255,.18), rgba(111,177,255,.08));
  border-color: rgba(111,177,255,.45);
  box-shadow: 0 12px 30px rgba(0,0,0,.2);
}
.tab-panel { display:none; }
.tab-panel.is-active { display:block; }
.grid { display:grid; grid-template-columns:1fr; gap:1rem; }
.grid--score { display:grid; grid-template-columns:1fr; gap:1rem; }
.grid--two { display:grid; grid-template-columns:1fr; gap:1rem; }
@media (min-width: 1040px) {
  .grid--score { grid-template-columns: 1.08fr .92fr; }
  .grid--two { grid-template-columns: 1fr 1fr; }
}
.card {
  background: var(--panel); border:1px solid var(--line); border-radius:20px; padding:1.2rem;
  box-shadow: 0 16px 40px rgba(0,0,0,.22);
}
.card__header, .score-banner, .metrics-row, .two-up, .button-row, .helper-row {
  display:flex; gap:1rem; flex-wrap:wrap;
}
.card__header, .score-banner { justify-content:space-between; align-items:flex-start; }
.eyebrow { text-transform:uppercase; letter-spacing:.08em; font-size:.75rem; color:var(--accent2); margin:0 0 .35rem; }
h1,h2,h3,h4 { margin:0 0 .45rem; }
p { margin:.35rem 0 0; }
.pill {
  padding:.35rem .7rem; background:rgba(111,177,255,.16); border:1px solid rgba(111,177,255,.3);
  border-radius:999px; color:var(--accent2); font-size:.85rem;
}
.pill--muted { background:rgba(255,255,255,.05); border-color:rgba(255,255,255,.08); color:var(--muted); }
.pill--warn  { background:rgba(230,160,30,.15);  border-color:rgba(230,160,30,.35);  color:#e6a01e; }
.pill--danger{ background:rgba(220,80,60,.15);   border-color:rgba(220,80,60,.35);   color:#e05c5c; }
.pill--good  { background:rgba(141,240,188,.12); border-color:rgba(141,240,188,.35); color:var(--good); }
.form-grid {
  display:grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap:.9rem; margin-top:1rem;
}
.form-grid--dense { grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); }
label { display:grid; gap:.4rem; font-weight:600; color:var(--muted); }
input, select, button, textarea {
  border-radius: 12px; border:1px solid var(--line); background:var(--panel2); color:var(--text);
  padding:.8rem .9rem; font:inherit;
}
textarea { min-height: 120px; resize: vertical; }
button {
  background: linear-gradient(180deg, var(--accent), #4d95e6); color:#071423; font-weight:700; cursor:pointer; align-self:end;
}
button:hover { filter: brightness(1.05); }
button.secondary {
  background: rgba(255,255,255,.06); color: var(--text); border-color: var(--line);
}
button[disabled] { cursor:not-allowed; opacity:.65; }
input[readonly] { color:var(--muted); background:rgba(255,255,255,.04); cursor:not-allowed; }
.checkbox-row {
  display:flex; align-items:center; gap:.65rem; padding:.8rem .9rem; border:1px solid var(--line);
  border-radius:12px; background:var(--panel2); color:var(--text);
}
.checkbox-row input { width:18px; height:18px; margin:0; }
.notice {
  margin-top: 1rem; padding:.9rem 1rem; border-radius:14px; border:1px solid var(--error-line); background:var(--error-bg);
}
.field-note { display:block; font-size:.82rem; color:var(--muted); font-weight:500; }
.result-stack { display:grid; gap:1rem; margin-top:1rem; }
.score-output { display:grid; gap:1rem; align-content:start; }
details > summary { cursor:pointer; font-weight:600; color:var(--muted); font-size:.9rem; padding:.3rem 0; }
details[open] > summary { color:var(--text); }
details pre { margin-top:.6rem; }
.score-number { font-size:2.6rem; font-weight:800; }
.score-number span { font-size:1rem; color:var(--muted); margin-left:.2rem; }
.metric, .panel, .action-card {
  background: var(--panel3); border:1px solid var(--line); border-radius:16px; padding:1rem;
}
.metrics-row { margin-top:.2rem; }
.metric { min-width: 145px; flex: 1 1 145px; }
.metric--details {
  min-width: 145px; flex: 1 1 145px;
}
.metric--details summary {
  list-style: none; cursor: pointer;
}
.metric--details summary::-webkit-details-marker { display: none; }
.metric--details[open] {
  border-color: rgba(111,177,255,.45);
  box-shadow: inset 0 0 0 1px rgba(111,177,255,.12);
}
.metric--details:hover { filter: brightness(1.05); }
.metric__label { display:block; color:var(--muted); font-size:.9rem; }
.metric__value { display:block; margin-top:.35rem; font-size:1.4rem; font-weight:700; }
.metric__value--good { color: var(--good); }
.metric__value--warn { color: var(--warn); }
.metric__hint { display:block; margin-top:.45rem; color:var(--accent2); font-size:.82rem; font-weight:600; }
.bullet-list { margin:0; padding-left:1.2rem; }
.feature-list {
  margin: 0; padding-left: 1.2rem;
}
.feature-list li { break-inside: avoid; margin-bottom: .35rem; }
.feature-list-wrap {
  margin-top: .9rem; padding-top: .85rem; border-top: 1px solid rgba(255,255,255,.08);
}
.muted { color:var(--muted); }
.code-block, pre {
  white-space: pre-wrap; word-break: break-word; margin:0; padding:1rem; border-radius:14px;
  background:#0b1322; border:1px solid rgba(255,255,255,.06); color:#dbe5fb; overflow-x:auto;
}
code { background:rgba(255,255,255,.05); padding:.15rem .35rem; border-radius:6px; }
.kicker { color: var(--muted); margin-top:.15rem; }
.action-grid { display:grid; grid-template-columns:1fr; gap:1rem; margin-top:1rem; }
@media (min-width: 980px) { .action-grid { grid-template-columns: 1fr 1fr; } }
.action-card h3 { margin-bottom:.2rem; }
.action-card p { color: var(--muted); margin-bottom:.9rem; }
.tab-summary { margin-bottom: 1rem; }
.small { font-size: .9rem; }
.hidden { display:none; }
.matrix-wrap { margin-top: .2rem; }
.matrix-axis { color: var(--muted); font-size: .85rem; margin-bottom: .55rem; }
.matrix-grid { width: 100%; border-collapse: separate; border-spacing: .5rem; table-layout: fixed; }
.matrix-grid th { color: var(--muted); font-weight: 600; font-size: .9rem; text-align: center; }
.matrix-grid th.corner { text-align: left; }
.matrix-grid td { background: #0b1322; border: 1px solid rgba(255,255,255,.08); border-radius: 14px; padding: .9rem .7rem; text-align: center; vertical-align: middle; }
.matrix-grid td.matrix-cell--tn, .matrix-grid td.matrix-cell--tp { background: rgba(141,240,188,.08); border-color: rgba(141,240,188,.24); }
.matrix-grid td.matrix-cell--fp, .matrix-grid td.matrix-cell--fn { background: rgba(255,216,122,.08); border-color: rgba(255,216,122,.24); }
.matrix-count { display: block; font-size: 1.5rem; font-weight: 800; color: var(--text); }
.matrix-label { display: block; margin-top: .25rem; color: var(--muted); font-size: .85rem; }
.matrix-label.tip { border-bottom: none; text-decoration: underline dotted var(--muted); text-underline-offset: 2px; }
.matrix-side { min-width: 5.5rem; text-align: left; }

/* ── Tooltip ─────────────────────────────────────────────────── */
.tip { position:relative; display:inline-block; cursor:help; border-bottom:1px dashed var(--muted); }
.tip::after {
  content: attr(data-tip);
  position: absolute; bottom: calc(100% + 6px); left: 50%; transform: translateX(-50%);
  background: #111c30; color: var(--text); border: 1px solid var(--line);
  border-radius: 10px; padding: .55rem .75rem; font-size: .82rem; font-weight: 400;
  white-space: normal; width: 240px; z-index: 99; pointer-events: none; text-align: left;
  opacity: 0; transition: opacity .15s; line-height: 1.5;
  box-shadow: 0 8px 24px rgba(0,0,0,.35);
}
.tip:hover::after { opacity: 1; }
/* Honest-tab variant: opens below the label (the table sits near the top of the
   page, so an upward tooltip would clip) and is wide enough for a family description. */
.tip.tip--below::after { bottom: auto; top: calc(100% + 6px); width: 320px; text-align: left; }
.tip.tip--below { border-bottom: none; text-decoration: underline dotted var(--muted); text-underline-offset: 3px; }
.tip.tip--plain { border-bottom: none; text-decoration: none; }

/* ── Model badge ─────────────────────────────────────────────── */
.model-badge {
  display:inline-flex; align-items:center; gap:.45rem;
  padding:.3rem .8rem; border-radius:999px; font-size:.82rem; font-weight:700;
  background:rgba(111,177,255,.13); border:1px solid rgba(111,177,255,.3); color:var(--accent2);
}
.model-badge--xgb { background:rgba(159,208,255,.1); border-color:rgba(159,208,255,.28); color:#b8e4ff; }
.model-badge--lgb { background:rgba(141,240,188,.1); border-color:rgba(141,240,188,.28); color:var(--good); }

/* ── Base rate bar ───────────────────────────────────────────── */
.baserate-row { display:flex; align-items:center; gap:.75rem; margin-top:.5rem; flex-wrap:wrap; }
.baserate-label { font-size:.85rem; color:var(--muted); white-space:nowrap; }
.baserate-track { flex:1; min-width:120px; height:8px; background:rgba(255,255,255,.08); border-radius:99px; overflow:hidden; }
.baserate-fill { height:100%; border-radius:99px; background: linear-gradient(90deg, var(--accent), #4d95e6); }
.baserate-val { font-size:.85rem; font-weight:700; color:var(--accent2); white-space:nowrap; }

/* ── Ranking metrics row ─────────────────────────────────────── */
.ranking-row { display:flex; gap:.6rem; flex-wrap:wrap; margin-top:.2rem; }
.rank-cell {
  flex:1; min-width:110px; background:var(--panel3); border:1px solid var(--line);
  border-radius:14px; padding:.75rem .9rem; text-align:center;
}
.rank-cell__k { font-size:.8rem; color:var(--muted); font-weight:600; }
.rank-cell__val { font-size:1.3rem; font-weight:800; margin-top:.2rem; }
.rank-cell__lift { font-size:.78rem; color:var(--muted); margin-top:.15rem; }
.rank-cell__val--good { color:var(--good); }
.rank-cell__val--warn { color:var(--warn); }
.rank-cell__val--muted { color:var(--muted); }

/* ── Class report panel ──────────────────────────────────────── */
.cls-table { width:100%; border-collapse:separate; border-spacing:.35rem; margin-top:.5rem; font-size:.88rem; }
.cls-table th { color:var(--muted); font-weight:600; text-align:right; padding:.3rem .5rem; }
.cls-table th:first-child { text-align:left; }
.cls-table td { background:#0b1322; border:1px solid rgba(255,255,255,.06); border-radius:8px; padding:.4rem .6rem; text-align:right; }
.cls-table td:first-child { text-align:left; font-weight:600; color:var(--accent2); }
"""


def _escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _plugin_picker(
    name: str, label: str, value: Any, plugin_options: list[str], *, note_mode: str = "strict"
) -> str:
    datalist_id = f"{name}-list"
    options_html = "".join(
        f'<option value="{_escape(plugin)}"></option>' for plugin in plugin_options
    )
    attrs = [
        'type="text"',
        f'name="{_escape(name)}"',
        f'value="{_escape(value)}"',
        'placeholder="cucumber-reports"',
        f'list="{_escape(datalist_id)}"',
        'autocomplete="off"',
        'spellcheck="false"',
        'data-plugin-input="true"',
    ]
    if plugin_options and note_mode == "strict":
        note = '<span class="field-note">Autocomplete is populated from the current registry file. Unknown plugin IDs are blocked.</span>'
    elif plugin_options:
        note = '<span class="field-note">Autocomplete is populated from the current registry file.</span>'
    else:
        note = '<span class="field-note">No registry plugin list was found yet, so free text is still allowed.</span>'
    return (
        f"<label>{_escape(label)}"
        f"<input {' '.join(attrs)}>"
        f'<datalist id="{_escape(datalist_id)}">{options_html}</datalist>'
        f"{note}</label>"
    )


def _input_text(
    name: str,
    label: str,
    value: Any,
    placeholder: str = "",
    *,
    readonly: bool = False,
    input_type: str = "text",
) -> str:
    attrs = [
        f'type="{_escape(input_type)}"',
        f'name="{_escape(name)}"',
        f'value="{_escape(value)}"',
        f'placeholder="{_escape(placeholder)}"',
    ]
    if readonly:
        attrs.append("readonly")
    note = '<span class="field-note">Shown for reference only.</span>' if readonly else ""
    return f"<label>{_escape(label)}<input {' '.join(attrs)}>{note}</label>"


def _checkbox(name: str, label: str, checked: bool) -> str:
    return (
        '<label class="checkbox-row">'
        f'<input type="checkbox" name="{_escape(name)}" {"checked" if checked else ""}>'
        f"{_escape(label)}</label>"
    )


def _select(name: str, label: str, current: str, options: list[tuple[str, str]]) -> str:
    rendered = []
    for value, display in options:
        selected = " selected" if current == value else ""
        rendered.append(f'<option value="{_escape(value)}"{selected}>{_escape(display)}</option>')
    return f'<label>{_escape(label)}<select name="{_escape(name)}">{"".join(rendered)}</select></label>'


def _validation_script(plugin_options: list[str], active_tab: str) -> str:
    if not plugin_options:
        plugin_payload = "[]"
    else:
        plugin_payload = json.dumps(plugin_options, ensure_ascii=False)
    return f"""
<script>
(() => {{
  const allowed = new Set({plugin_payload});
  for (const form of document.querySelectorAll('form')) {{
    const pluginInput = form.querySelector('[data-plugin-input="true"]');
    const strict = form.dataset.pluginStrict === 'true';
    const button = form.querySelector('button[type="submit"]');
    if (pluginInput && strict && allowed.size > 0) {{
      const sync = () => {{
        const value = pluginInput.value.trim();
        const valid = value.length > 0 && allowed.has(value);
        pluginInput.setCustomValidity(valid ? '' : 'Choose a plugin ID from the registry list.');
        if (button) button.disabled = !valid;
      }};
      pluginInput.addEventListener('input', sync);
      pluginInput.addEventListener('change', sync);
      sync();
    }}
  }}

}})();
</script>
"""


def _score_payload(result: ScoreResult, score_model_dir: str = "") -> dict[str, Any]:
    payload = result.to_dict()
    payload["pretty_json"] = json.dumps(payload, indent=2, ensure_ascii=False)
    payload["pretty_features"] = json.dumps(payload["features"], indent=2, ensure_ascii=False)
    payload["score_model_dir"] = score_model_dir  # preserved for explain round-trip
    return payload


def _ml_score_payload(result: MLScoreResult) -> dict:
    """Serialize an MLScoreResult for template rendering."""
    payload = result.to_dict()
    payload["probability_pct"] = f"{result.probability * 100:.1f}%"
    payload["pretty_json"] = json.dumps(
        {k: v for k, v in payload.items() if k != "feature_vector"},
        indent=2,
        ensure_ascii=False,
    )
    return payload


def _render_command_result(result: dict[str, Any] | None, title: str) -> str:
    if not result:
        return ""
    return (
        '<div class="result-stack">'
        f'<div class="panel"><h4>{_escape(title)} preview</h4><pre>{_escape(result["command"])}</pre></div>'
        '<div class="metrics-row">'
        f'<div class="metric"><span class="metric__label">Exit code</span><span class="metric__value">{_escape(result["exit_code"])}</span></div>'
        "</div>"
        f'<div class="panel"><h4>Console output</h4><pre>{_escape(result["output"] or "No stdout captured.")}</pre></div>'
        "</div>"
    )


def _render_ml_score_panel(ml: dict[str, Any]) -> str:
    """Render the ML score panel that sits below the heuristic score card."""
    risk_colors = {"Low": "pill--muted", "Medium": "pill--warn", "High": "pill--danger"}
    risk_pill_cls = risk_colors.get(ml.get("risk_category", ""), "pill--muted")

    drivers_html = ""
    # Filter out drivers where the feature value is None — these were imputed
    # to the training mean by the pipeline, so showing "n/a" gives the analyst
    # nothing actionable. Fill from the next-ranked drivers that have real values.
    all_drivers = ml.get("drivers") or []
    drivers = [d for d in all_drivers if d.get("value") is not None]
    # If fewer than 8 visible drivers remain, pad with null-value ones marked as such
    if len(drivers) < 5 and len(all_drivers) > len(drivers):
        null_drivers = [d for d in all_drivers if d.get("value") is None]
        drivers = drivers + null_drivers[: max(0, 5 - len(drivers))]

    for d in drivers:
        direction = d.get("direction", "neutral")
        icon = (
            "▲"
            if direction == "increases_risk"
            else ("▼" if direction == "decreases_risk" else "—")
        )
        color = (
            "color:#e05c5c"
            if direction == "increases_risk"
            else ("color:#5ce0a0" if direction == "decreases_risk" else "")
        )
        val = d.get("value")
        feat_nm = d.get("name", "")
        val_str = _fmt_driver_value(val, feat_nm)
        feat_tip = _FEATURE_TIPS.get(feat_nm, "")
        name_html = (
            f'<span class="tip" data-tip="{_escape(feat_tip)}"><code>{_escape(feat_nm)}</code></span>'
            if feat_tip
            else f"<code>{_escape(feat_nm)}</code>"
        )
        drivers_html += (
            f'<li style="display:flex;justify-content:space-between;padding:.3rem 0;border-bottom:1px solid rgba(255,255,255,.05)">'
            f'<span><span style="{color};font-weight:700;margin-right:.4rem">{_escape(icon)}</span>{name_html}</span>'
            f'<span class="muted" style="font-size:.85rem">{_escape(val_str)}</span>'
            f"</li>"
        )

    model_badge_html = _render_model_badge(ml.get("model_name") or "")

    return (
        '<div class="result-stack">'
        '<div class="score-banner">'
        f'<div><p class="eyebrow">ML Score (experimental)</p><h3>{_escape(ml["plugin"])}</h3></div>'
        f'<div style="display:flex;align-items:center;gap:.75rem">'
        f"{model_badge_html}"
        f'<div class="score-number">{_escape(ml["probability_pct"])}<span> advisory risk</span></div>'
        f'<span class="pill {risk_pill_cls}">{_escape(ml.get("risk_category", "?"))}</span>'
        "</div></div>"
        '<div class="metrics-row">'
        f'<div class="metric"><span class="metric__label">Probability</span><span class="metric__value">{_escape(str(ml["probability"]))}</span></div>'
        f'<div class="metric"><span class="metric__label">Risk category</span><span class="metric__value">{_escape(ml.get("risk_category", "?"))}</span></div>'
        f'<div class="metric"><span class="metric__label">Top drivers</span><span class="metric__value">{len(ml.get("drivers") or [])}</span></div>'
        "</div>"
        f'<div class="panel"><h4>Top contributing features</h4>'
        f'<p style="font-size:.78rem;color:var(--muted);margin:.2rem 0 .6rem">'
        f'<span style="color:#e05c5c;font-weight:700">▲</span> increases risk &nbsp;&nbsp;'
        f'<span style="color:#5ce0a0;font-weight:700">▼</span> decreases risk &nbsp;&nbsp;'
        f"Hover a feature name for details.</p>"
        f'<ul style="list-style:none;padding:0;margin:0">{drivers_html}</ul></div>'
        f'<div class="panel"><h4>ML result (JSON)</h4><pre>{_escape(ml["pretty_json"])}</pre></div>'
        "</div>"
    )


def _fmt_driver_value(val: float | int | str | None, feature_name: str = "") -> str:
    """
    Format a driver feature value for human display.

    Rules:
    - None / missing  → "n/a"
    - Days features   → "X days" or "X.X years" for large values
    - Fraction/rate   → 2 decimal places as percentage where appropriate
    - Count features  → integer with comma separator
    - Small floats    → 3 significant figures, no scientific notation
    - Large floats    → comma-separated integer
    """
    if val is None:
        return "n/a"
    try:
        v = float(val)
    except (TypeError, ValueError):
        return str(val)

    name = feature_name.lower()

    # Days features — convert large values to years
    if "days" in name or "age_days" in name:
        days = int(round(v))
        if abs(days) >= 730:
            years = days / 365.25
            return f"{years:.1f} yrs"
        return f"{days:,} days"

    # Fraction / rate features (0-1 range) — show as decimal, not %
    # (These are model feature values, not probabilities shown to users)
    if any(k in name for k in ("fraction", "ratio", "rate")):
        return f"{v:.3f}"

    # Count features — integer with commas
    if any(k in name for k in ("count", "events", "visits", "days_active")):
        return f"{int(round(v)):,}"

    # Month staleness features — "X months"
    if "months_since" in name:
        months = int(round(v))
        if months >= 24:
            years = months / 12
            return f"{years:.1f} yrs"
        return f"{months} mo"

    # Small values (< 1000) — 3 sig figs, no sci notation
    if abs(v) < 1000:
        # Avoid showing e.g. "4.00" for integers
        if v == int(v):
            return f"{int(v):,}"
        return f"{v:.3g}"

    # Large values — comma-separated integer
    return f"{int(round(v)):,}"


def _build_explain_prompt(
    plugin: str,
    score_result: dict[str, Any],
    ml: dict[str, Any] | None,
) -> str:
    """Assemble a structured LLM prompt from the score data."""
    lines: list[str] = [
        "You are a cybersecurity analyst assistant. A tool called CANARY has just "
        "assessed the near-term advisory risk for a Jenkins plugin. Please explain "
        "the results below in plain English for a software security analyst who is "
        "not familiar with machine learning. Focus on:",
        "  1. What the overall risk level means practically",
        "  2. The two or three most important reasons driving the score",
        "  3. What concrete actions the analyst should consider",
        "  4. Any caveats or limitations worth mentioning",
        "",
        "Keep the explanation concise — three to five short paragraphs.",
        "",
        "=" * 60,
        f"CANARY ASSESSMENT — Plugin: {plugin}",
        "=" * 60,
        "",
    ]

    reasons = score_result.get("reasons", [])
    if reasons:
        lines.append("SUPPORTING SIGNALS (maintenance, governance, dependency risk):")
        for r in reasons:
            lines.append(f"  * {r}")
        lines.append("")

    if ml:
        prob = ml.get("probability", "?")
        risk_cat = ml.get("risk_category", "?")
        model_nm = ml.get("model_name", "")
        model_dr = (ml.get("model_dir") or "").split("/")[-1]
        try:
            prob_pct = f"{float(prob) * 100:.1f}%"
        except (TypeError, ValueError):
            prob_pct = str(prob)
        lines.append(
            f"ML ADVISORY RISK SCORE: {prob} ({prob_pct} probability of "
            "a security advisory within six months)"
        )
        lines.append(f"Risk category: {risk_cat}")
        if model_nm:
            lines.append(f"Model: {model_nm} ({model_dr})")
        lines.append("")
        drivers = ml.get("drivers") or []
        if drivers:
            lines.append("Top contributing features (from ML model):")
            for d in drivers[:8]:
                name = d.get("name", "")
                val = d.get("value")
                dirn = d.get("direction", "")
                arrow = (
                    "increases risk"
                    if dirn == "increases_risk"
                    else "decreases risk"
                    if dirn == "decreases_risk"
                    else "neutral"
                )
                val_s = _fmt_driver_value(val, name)
                lines.append(f"  * {name} = {val_s}  [{arrow}]")
            lines.append("")

    lines += ["=" * 60, "Please provide your plain-English explanation now."]
    return "\n".join(lines)


_OFFLINE_NOTE = (
    "<span class='pill pill--muted' style='font-size:.8rem'>In-page AI explanation off "
    "(offline mode)</span>"
)


def _offline_or(button_html: str) -> str:
    """The in-page AI button, or a muted note when the console runs offline."""
    return _OFFLINE_NOTE if web_offline() else button_html


def _render_explain_card(
    plugin: str,
    score_result: dict[str, Any],
    ai_result: str | None = None,
    ai_error: str | None = None,
    rate_limited: bool = False,
) -> str:
    """
    Render the Explain with AI card.
    Shows copy-prompt buttons plus an optional in-page AI response panel.
    """
    import urllib.parse as _up

    ml = score_result.get("ml")
    prompt = _build_explain_prompt(plugin, score_result, ml)

    claude_url = "https://claude.ai/new?q=" + _up.quote(prompt, safe="")
    chatgpt_url = "https://chatgpt.com/?q=" + _up.quote(prompt, safe="")

    btn_copy = (
        '<button type="button"'
        ' onclick="(function(b){navigator.clipboard.writeText('
        "document.getElementById('ep').value)"
        ".then(function(){var o=b.textContent;b.textContent='Copied!';"
        "setTimeout(function(){b.textContent=o;},2000);})"
        ".catch(function(){document.getElementById('ep').select();"
        "document.execCommand('copy');});})(this)\""
        ' style="background:var(--accent);border:none;color:#fff;'
        "padding:.45rem .9rem;border-radius:8px;cursor:pointer;"
        'font-weight:600;font-size:.85rem">Copy prompt</button>'
    )
    btn_claude = (
        f'<a href="{claude_url}" target="_blank" rel="noopener noreferrer"'
        ' style="display:inline-flex;align-items:center;'
        "background:rgba(204,153,51,.15);border:1px solid rgba(204,153,51,.3);"
        "color:#cc9933;padding:.45rem .9rem;border-radius:8px;"
        'text-decoration:none;font-weight:600;font-size:.85rem">Open in Claude</a>'
    )
    btn_chatgpt = (
        f'<a href="{chatgpt_url}" target="_blank" rel="noopener noreferrer"'
        ' style="display:inline-flex;align-items:center;'
        "background:rgba(16,163,127,.12);border:1px solid rgba(16,163,127,.3);"
        "color:#10a37f;padding:.45rem .9rem;border-radius:8px;"
        'text-decoration:none;font-weight:600;font-size:.85rem">Open in ChatGPT</a>'
    )

    # In-page "Explain now" button — uses GET so corporate firewalls don't block it
    _explain_model_dir = _escape(score_result.get("score_model_dir") or "")
    _explain_plugin = _escape(plugin)
    btn_inpage = (
        '<form method="get" action="/" style="display:inline">'
        '<input type="hidden" name="tab" value="score">'
        f'<input type="hidden" name="plugin" value="{_explain_plugin}">'
        f'<input type="hidden" name="score_model_dir" value="{_explain_model_dir}">'
        '<input type="hidden" name="explain" value="1">'
        '<button type="submit"'
        ' style="background:rgba(120,80,220,.2);border:1px solid rgba(120,80,220,.4);'
        "color:#a78bfa;padding:.45rem .9rem;border-radius:8px;cursor:pointer;"
        'font-weight:600;font-size:.85rem">Explain now (AI)</button>'
        "</form>"
    )
    btn_inpage = _offline_or(btn_inpage)

    textarea = (
        '<details style="margin-top:.6rem">'
        '<summary style="cursor:pointer;font-size:.82rem;color:var(--muted);'
        'padding:.25rem 0">Show / edit raw prompt</summary>'
        '<textarea id="ep" readonly'
        ' style="width:100%;min-height:160px;margin-top:.4rem;'
        "background:var(--panel2);border:1px solid var(--line);"
        "border-radius:8px;padding:.6rem;font-family:var(--mono);"
        "font-size:.75rem;line-height:1.5;color:var(--text);"
        'resize:vertical;box-sizing:border-box">'
        f"{_escape(prompt)}</textarea>"
        "</details>"
    )

    # In-page AI result panel
    ai_panel = ""
    if rate_limited:
        ai_panel = (
            '<div style="margin-top:.8rem;padding:.7rem .9rem;'
            "background:rgba(220,80,60,.1);border:1px solid rgba(220,80,60,.3);"
            'border-radius:8px;font-size:.88rem;color:#e05c5c">'
            "Rate limit reached — you can request up to "
            f"{_EXPLAIN_RATE_MAX} AI explanations per hour. "
            "Use the Copy or Open buttons to continue in your own AI session."
            "</div>"
        )
    elif ai_error:
        ai_panel = (
            '<div style="margin-top:.8rem;padding:.7rem .9rem;'
            "background:rgba(220,80,60,.1);border:1px solid rgba(220,80,60,.3);"
            'border-radius:8px;font-size:.88rem;color:#e05c5c">'
            f"AI explanation error: {_escape(ai_error)}"
            "</div>"
        )
    elif ai_result:
        # Render the AI response — convert newlines to <p> tags
        def _md_to_html(text: str) -> str:
            """Convert basic markdown to HTML for AI response display."""
            import re as _re

            # Escape HTML first
            t = _escape(text)
            # ## Heading → bold header
            t = _re.sub(r"^##\s+(.+)$", r"<strong>\1</strong>", t, flags=_re.MULTILINE)
            # **bold** → <strong>
            t = _re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
            # *italic* → <em>
            t = _re.sub(r"\*(.+?)\*", r"<em>\1</em>", t)
            # Numbered list items
            t = _re.sub(r"^\d+\.\s+", r"&nbsp;&nbsp;• ", t, flags=_re.MULTILINE)
            return t

        paras = "".join(
            f"<p style='margin:.5rem 0'>{_md_to_html(p.strip())}</p>"
            for p in ai_result.split("\n\n")
            if p.strip()
        )
        ai_panel = (
            '<div style="margin-top:.8rem;padding:.8rem 1rem;'
            "background:rgba(120,80,220,.08);border:1px solid rgba(120,80,220,.25);"
            'border-radius:10px">'
            '<p style="font-size:.78rem;color:#a78bfa;font-weight:600;margin:0 0 .5rem">'
            "AI explanation (Claude)</p>"
            f"{paras}"
            "</div>"
        )

    tip = (
        '<p style="font-size:.76rem;color:var(--muted);margin-top:.5rem">'
        '"Explain now" uses the server API key (max 3/hr). '
        '"Open in" buttons use your own account with no limits. AI-generated explanations are provided for informational purposes only, may contain inaccuracies or omissions, and should not be relied upon as authoritative security guidance.'
        "</p>"
    )

    # ── "Bring your own AI" collapsible section ──────────────────────────────
    byoai_section = (
        '<details style="margin-top:.9rem;border-top:1px solid var(--line);padding-top:.8rem">'
        '<summary style="cursor:pointer;font-size:.88rem;font-weight:600;color:var(--muted);'
        'padding:.2rem 0">Bring your own AI</summary>'
        '<p style="font-size:.82rem;color:var(--muted);margin:.5rem 0 .7rem">Copy the prompt '
        "below and paste it into Claude, ChatGPT, or any other AI assistant. "
        "You control what gets shared.</p>"
        '<div style="display:flex;gap:.6rem;flex-wrap:wrap;margin-bottom:.6rem">'
        + btn_copy
        + btn_claude
        + btn_chatgpt
        + "</div>"
        + textarea
        + "</details>"
    )

    return (
        '<section class="card" style="align-self:start">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">AI explanation</p>'
        "<h2>Explain this score</h2>"
        "</div></div>"
        # Primary action — in-page explanation
        '<div style="margin:.6rem 0">'
        + btn_inpage
        + "</div>"
        + ai_panel
        + byoai_section
        + tip
        + "</section>"
    )


def _render_score_section(
    values: dict[str, Any],
    plugin_options: list[str],
    score_result: dict[str, Any] | None,
    score_error: str | None,
    model_dir_options: list[str] | None = None,
    ai_result: str | None = None,
    ai_error: str | None = None,
    rate_limited: bool = False,
    plugin_track: dict[str, Any] | None = None,
    forecast: dict[str, Any] | None = None,
    forecast_available: bool = False,
) -> str:
    # ── Left column: form card ────────────────────────────────────────────────
    form_card = "".join(
        [
            '<section class="card" style="align-self:start">',
            '<div class="card__header"><div>'
            '<p class="eyebrow">Plugin scoring</p>'
            "<h2>Score a plugin</h2>"
            '<p class="kicker">Review the CANARY score, rationale, and supporting evidence.</p>'
            '</div><span class="pill">Core workflow</span></div>',
            '<form method="get" action="/" data-plugin-strict="true">',
            '<input type="hidden" name="tab" value="score">',
            '<div style="display:grid;gap:.9rem">',
            _plugin_picker("plugin", "Plugin ID", values["plugin"], plugin_options),
            "</div>",
            (
                f'<input type="hidden" name="score_model_dir" value="{_escape(values.get("score_model_dir", ""))}">'
                if values.get("score_model_dir")
                else ""
            ),
            '<button type="submit" style="margin-top:.8rem">Score plugin</button></form>',
            "<p style='color:var(--muted);font-size:.82rem;margin:.6rem 0 0'>The forecast comes "
            "from the frozen champion configuration applied to the newest panel month; the "
            "signals beneath it describe the plugin's current state and are not part of the "
            "validated forecast.</p>",
            f'<div class="notice">{_escape(score_error)}</div>' if score_error else "",
            "</section>",
            # Explain card always shown in left column after scoring
            _render_explain_card(
                score_result["plugin"],
                score_result,
                ai_result=ai_result,
                ai_error=ai_error,
                rate_limited=rate_limited,
            )
            if score_result
            else "",
        ]
    )

    # ── Right column: output cards stacked vertically ─────────────────────────
    output_parts: list[str] = []

    if score_result:
        # ── The forecast FIRST: frozen champion on the newest panel month ────
        output_parts.append(
            _render_forecast_card(score_result["plugin"], forecast, forecast_available)
        )

        # ── Legacy Layer 1 model score, only when a model was named ─────────
        ml = score_result.get("ml")
        if ml:
            output_parts.append(
                '<section class="card">'
                '<div class="card__header"><div>'
                '<p class="eyebrow">Layer 1 model score</p>'
                f"<h2>{_escape(score_result['plugin'])}</h2>"
                '<p class="kicker">Probability from the single-split model named in the query. '
                "Stored labels unless the model is an embargoed retrain; not the validated "
                "forecast.</p>"
                '</div><span class="pill pill--warn">Stored labels · diagnostic</span></div>'
                + _render_ml_score_panel(ml)
                + "</section>"
            )

        # ── Honest track record (rolling-backtest ranks) ─────────────────────
        if plugin_track:
            output_parts.append(_render_plugin_track_card(plugin_track))

        # ── Current-state signals (heuristic, not validated) ─────────────────
        reasons_html = "".join(f"<li>{_escape(r)}</li>" for r in score_result["reasons"])
        output_parts.append(
            '<section class="card">'
            '<div class="card__header"><div>'
            '<p class="eyebrow">Current-state context</p>'
            "<h2>Supporting signals</h2>"
            '<p class="kicker">Maintenance history, governance artifacts, SLSA provenance and '
            "known advisories in dependencies, read from the plugin's current public state. "
            "A practitioner's dashboard, not part of the validated forecast.</p>"
            '</div><span class="pill pill--muted">Heuristic · not validated</span></div>'
            f'<div class="panel" style="margin-top:.8rem">'
            "<h4>Key risk signals</h4>"
            f'<ul class="bullet-list">{reasons_html}</ul></div>'
            '<div style="margin-top:.8rem;display:grid;gap:.6rem">'
            f"<details><summary>Feature details ({len(score_result['features'])} keys)</summary>"
            f"<pre>{_escape(score_result['pretty_features'])}</pre></details>"
            f"<details><summary>JSON payload</summary>"
            f"<pre>{_escape(score_result['pretty_json'])}</pre></details>"
            "</div>"
            "</section>"
        )
    else:
        output_parts.append(
            '<section class="card">'
            '<p class="muted" style="padding:.4rem 0">Choose a plugin and click '
            "<strong>Score plugin</strong> to see its forecast, its honest track record and "
            "its current-state signals here.</p>"
            "</section>"
        )

    right_col = '<div class="score-output">' + "".join(output_parts) + "</div>"

    left_col = '<div class="score-output">' + form_card + "</div>"

    return '<div class="grid--score">' + left_col + right_col + "</div>"


def _render_forecast_card(
    plugin: str, forecast: dict[str, Any] | None, forecast_available: bool
) -> str:
    """
    The headline of the Score tab: the frozen champion fold model applied to
    the newest month of the panel. Rank and share-of-panel are the honest
    units (the model's probabilities are not calibrated to the base rate);
    the drivers are coefficient × value contributions for this plugin.
    """
    if forecast is None:
        body = (
            f"<p class='muted' style='padding:.6rem 0'>No forecast entry for "
            f"<code>{_escape(plugin)}</code> in the latest forecast month"
            + (
                "."
                if forecast_available
                else ": no forecast file has been generated yet. Run "
                "<code>tools/latest_forecast.py</code> and refresh."
            )
            + "</p>"
        )
        return (
            '<section class="card">'
            '<div class="card__header"><div>'
            '<p class="eyebrow">CANARY forecast</p>'
            f"<h2>{_escape(plugin)}</h2>"
            '</div><span class="pill pill--muted">Not available</span></div>'
            f"{body}</section>"
        )
    pct = float(forecast.get("percentile") or 0.0)
    rank = int(forecast.get("rank") or 0)
    n = int(forecast.get("n") or forecast.get("n_plugins") or 0)
    share = _top_share(pct)
    label = _honest_config_text(forecast)
    drivers = forecast.get("drivers") or []

    def _driver(d: dict[str, Any]) -> str:
        feat = str(d.get("feature") or "")
        contrib = float(d.get("contribution") or 0.0)
        color = "var(--warn)" if contrib > 0 else "var(--accent)"
        arrow = "▲" if contrib > 0 else "▼"
        tip = _FEATURE_TIPS.get(feat, "")
        name = (
            f'<span class="tip tip--below" data-tip="{_escape(tip)}"><code>{_escape(feat)}</code></span>'
            if tip
            else f"<code>{_escape(feat)}</code>"
        )
        value = _fmt_driver_value(d.get("value"), feat)
        return (
            f"<li style='margin:.2rem 0'><span style='color:{color};font-weight:700'>{arrow}</span> "
            f"{name} <span style='color:var(--muted);font-size:.85rem'>= {_escape(value)}</span></li>"
        )

    drivers_html = (
        "<div class='panel' style='margin-top:.8rem'><h4>What drives this forecast</h4>"
        "<p style='color:var(--muted);font-size:.82rem;margin:.2rem 0 .4rem'>Largest "
        "contributions to this plugin's score (▲ raises, ▼ lowers), from the model's "
        "coefficients and this plugin's feature values.</p>"
        f"<ul style='list-style:none;padding:0;margin:0'>{''.join(_driver(d) for d in drivers)}</ul></div>"
        if drivers
        else ""
    )
    trained = (
        f"trained on months before {_escape(forecast.get('train_end_month'))}"
        if forecast.get("train_end_month")
        else "trained under the pre-registered protocol"
    )
    labels = (
        f", labels as known {_escape(forecast.get('label_as_of_month'))}"
        if forecast.get("label_as_of_month")
        else ""
    )
    return (
        '<section class="card">'
        '<div class="card__header"><div>'
        f'<p class="eyebrow">CANARY forecast · as of {_escape(forecast.get("month"))}</p>'
        f"<h2>{_escape(plugin)}</h2>"
        f'<p class="kicker">{_escape(label)}: the frozen champion fold model '
        f"(<code>{_escape(forecast.get('run_name'))}/fold_{_escape(forecast.get('fold'))}</code>, "
        f"{trained}{labels}) applied to the newest month of the panel. Inference only; no "
        "outcome for this month is known yet.</p>"
        '</div><span class="pill pill--good">Validated lineage</span></div>'
        "<div class='metrics-row'>"
        f"<div class='metric'><span class='metric__label'>Share of panel</span>"
        f"<span class='metric__value'>top {_escape(share)}</span></div>"
        f"<div class='metric'><span class='metric__label'>Rank</span>"
        f"<span class='metric__value'>{rank:,} of {n:,}</span></div>"
        f"<div class='metric'><span class='metric__label'>{_tip('Score')}</span>"
        f"<span class='metric__value'>{float(forecast.get('prob') or 0.0):.1%}</span></div>"
        "</div>"
        f"{drivers_html}"
        "<p style='color:var(--muted);font-size:.82rem;margin:.8rem 0 0'>Read the rank, not the "
        "score. The score is the model's raw output and is not a probability: on the holdout the "
        "champion's mean score is about 0.5 against an observed advisory rate of 1 percent. Across the "
        "pre-registered holdout, reviewing the top fifth of plugins by this ranking caught about "
        "half of the advisories that followed.</p>"
        "</section>"
    )


def _top_share(percentile: float) -> str:
    """'top 0.5%' style label for a percentile rank (100 = highest score)."""
    share = max(0.0, 100.0 - percentile)
    if share < 1:
        return f"{share:.2f}%"
    return f"{share:.1f}%" if share < 10 else f"{share:.0f}%"


def _render_plugin_track_card(
    track: dict[str, Any],
    *,
    unit: str = "plugin",
    table: str = "holdout",
    extra_html: str = "",
) -> str:
    """
    Score-tab card: the plugin's percentile rank at every forecast date the
    champion configuration was scored on under the label embargo, with the
    holdout months tabulated. The rows come from recorded rolling-backtest
    predictions, so nothing here is re-scored for the page. ``unit`` names
    the scored thing ("plugin" or "package"); ``table`` tabulates the
    holdout months or, for a run without a holdout, every month ("all").
    """
    rows = track.get("rows") or []
    if not rows:
        return ""
    label = _honest_config_text(track)
    boundary = str(track.get("boundary_month") or "")
    svg = charts.svg_plugin_track(rows, boundary_month=boundary)
    holdout = [r for r in rows if r.get("window") == "out_of_time"]
    n_pos = int(track.get("n_positive") or 0)
    mean_pct = float(track.get("mean_percentile") or 0.0)
    hold_pct = track.get("holdout_mean_percentile")
    summary = (
        f"Scored at {len(rows)} forecast dates; on average in the top "
        f"{_top_share(mean_pct)} of {unit}s"
        + (
            f" (top {_top_share(float(hold_pct))} across the holdout)"
            if hold_pct is not None
            else ""
        )
        + ". "
        + (
            f"An advisory followed within six months of {n_pos} of those dates."
            if n_pos
            else "No advisory followed any of those dates within six months."
        )
    )

    def _row(r: dict[str, Any]) -> str:
        if r.get("y_true"):
            if r.get("adv_id") and r.get("adv_url"):
                outcome = (
                    f'<a href="{_escape(r["adv_url"])}" target="_blank" rel="noopener noreferrer" '
                    f'style="color:var(--warn)">{_escape(r["adv_id"])}</a>'
                    f" <span style='color:var(--muted)'>{_escape(r.get('adv_date') or '')}</span>"
                )
            else:
                outcome = "<span style='color:var(--warn)'>advisory within six months</span>"
        else:
            outcome = "<span style='color:var(--muted)'>none within six months</span>"
        return (
            "<tr>"
            f"<td style='padding:.35rem .6rem;white-space:nowrap'>{_escape(r['month'])}</td>"
            f"<td style='padding:.35rem .6rem;text-align:right'>{float(r['y_prob']):.1%}</td>"
            f"<td style='padding:.35rem .6rem;text-align:right;white-space:nowrap'>"
            f"{_escape(r['rank'])} of {int(r['n']):,}</td>"
            f"<td style='padding:.35rem .6rem;text-align:right;white-space:nowrap'>"
            f"top {_top_share(float(r['percentile']))}</td>"
            f"<td style='padding:.35rem .6rem;white-space:nowrap'>{outcome}</td>"
            "</tr>"
        )

    table_rows = rows if table == "all" else holdout
    table_html = ""
    if table_rows:
        table_html = (
            "<table style='width:100%;border-collapse:collapse;font-size:.88rem;margin-top:.6rem'>"
            "<thead><tr>"
            f"<th style='text-align:left;padding:.35rem .6rem'>"
            f"{'Forecast date' if table == 'all' else 'Holdout month'}</th>"
            f"<th style='text-align:right;padding:.35rem .6rem'>{_tip('Score')}</th>"
            "<th style='text-align:right;padding:.35rem .6rem'>Rank</th>"
            "<th style='text-align:right;padding:.35rem .6rem'>Share of panel</th>"
            "<th style='text-align:left;padding:.35rem .6rem'>What followed</th>"
            "</tr></thead>"
            f"<tbody>{''.join(_row(r) for r in table_rows)}</tbody></table>"
        )
    shading = " Shaded months are the pre-registered holdout." if boundary else ""
    return (
        '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">Honest track record</p>'
        f"<h2>Where {_escape(track.get('plugin_id'))} ranked before each window</h2>"
        f'<p class="kicker">{_escape(label)}, embargoed rolling backtest: the rank this '
        f"{_escape(unit)} held among every scored {_escape(unit)} at each forecast date, using "
        f"only what was knowable then.{shading}</p>"
        '</div><span class="pill pill--good">Recorded, not re-scored</span></div>'
        f"<p style='color:var(--muted);font-size:.9rem;margin:.2rem 0 .6rem'>{_escape(summary)}</p>"
        f"{extra_html}{svg}{table_html}"
        "</section>"
    )


def _metric_value(value: Any, *, digits: int = 3) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def _float_or_none(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _render_feature_columns_panel(feature_columns: Any) -> str:
    if not isinstance(feature_columns, list):
        return ""
    items = [item for item in feature_columns if isinstance(item, str) and item.strip()]
    if not items:
        return ""

    def _feature_li(feat: str) -> str:
        tip = _FEATURE_TIPS.get(feat, "")
        if tip:
            return (
                f'<li><span class="tip" data-tip="{_escape(tip)}">'
                f"<code>{_escape(feat)}</code>"
                f"</span></li>"
            )
        return f"<li><code>{_escape(feat)}</code></li>"

    list_html = "".join(_feature_li(item) for item in items)
    return (
        '<div class="feature-list-wrap">'
        "<h4>All feature columns</h4>"
        f'<ul class="feature-list">{list_html}</ul>'
        "</div>"
    )


_METRIC_TIPS: dict[str, str] = {
    # --- Score tab ---
    "Score": (
        "The model's raw output in [0, 1], used only to rank plugins. It is not a probability: "
        "on the honest layer the champion's mean score is about 0.5 against an observed advisory "
        "rate of about 1 percent (negative Brier skill; tools/honest_uncertainty.py). Read the rank."
    ),
    "95% interval": (
        "Percentile interval from a bootstrap that resamples plugins (not rows) with replacement, "
        "2,000 draws, so a plugin's months stay together. Computed from the recorded predictions "
        "by tools/honest_uncertainty.py; nothing is retrained."
    ),
    "Brier skill": (
        "1 minus Brier score over the Brier score of always predicting the base rate. Positive "
        "means the scores carry probability information beyond the base rate; strongly negative "
        "means the scores are far from the observed rates and must be read as ranks only."
    ),
    "ECE": (
        "Expected calibration error: the average gap between mean score and observed advisory "
        "rate over ten equal-count score deciles. 0 is perfect calibration."
    ),
    # --- Honest-evaluation tab (rolling backtests) ---
    "Pooled ROC-AUC": (
        "ROC-AUC computed once over the concatenated test predictions of every fold, rather than "
        "averaged fold by fold. With 13 folds that is 53,378 plugin-months and 760 advisory "
        "outcomes behind one number instead of 20-130 positives per fold. 0.5 is chance; the "
        "praxis's H2 criterion is 0.55. This is the headline metric for the honest layer."
    ),
    "Pooled AP": (
        "Average precision over the concatenated fold predictions: the area under the "
        "precision-recall curve, i.e. how much of the ranking's top is occupied by plugins that "
        "did go on to receive an advisory. Read it against the pooled base rate (~1.4%) — the "
        "lift column does that for you."
    ),
    "AP lift": (
        "Pooled average precision divided by the pooled base rate. 1.0x means the ranking is no "
        "better than picking plugins at random; 2.0x means advisory-bound plugins are twice as "
        "concentrated at the top of the list as chance would put them. Under the honest protocol "
        "lifts are modest (roughly 1.3-2.2x) — CANARY is a triage signal, not a detector."
    ),
    "Fold ROC mean (range)": (
        "The plain average of the per-fold ROC-AUC values, with the weakest and strongest fold in "
        "brackets. Folds differ a lot (the 2025 folds are the hardest for every model), so the "
        "range shows stability where the pooled number shows overall separation. A fold below "
        "0.5 means the model ranked that window's advisory-bound plugins below the rest."
    ),
    "Folds": (
        "Number of rolling-origin folds. Each fold trains on every observation month before its "
        "test window (expanding window) and scores a two-month test window; test starts advance "
        "in two-month steps so the windows never overlap and pooled metrics are valid."
    ),
    "Positives": (
        "Total advisory-positive plugin-months across all fold test windows: observations whose "
        "plugin received a Jenkins security advisory within the following six months. The "
        "denominator for the pooled base rate is the total number of test rows."
    ),
    "Protocol": (
        "Embargoed: at every fold the training labels are rebuilt using only advisories "
        "published before that fold's scoring date, so no training label can depend on an "
        "advisory the model is later tested on. Stored labels: the historical labels as saved, "
        "which is the standard (leaky) chronological protocol — shown for contrast only."
    ),
    "Test window": (
        "The two observation months scored in this fold. Each observation month is scored as of "
        "the first day of the following month, using only what was knowable then."
    ),
    "Labels as-of": (
        "The month whose first day is the fold's scoring date. Training labels were rebuilt with "
        "every advisory published before this date and nothing after it (test start + 1 month, "
        "the deployment-realistic embargo)."
    ),
    "Feature set": (
        "The feature families the run was allowed to see, named in plain language — hover a "
        "family for what it is made of. The grey line beneath is the run directory under "
        "data/processed/results/rolling_backtest/, which is how the run is cited in the "
        "protocol and the praxis."
    ),
    "Model": (
        "The estimator family. Hover the badge for its settings. Every model uses the frozen "
        "registry defaults: nothing was tuned on these folds."
    ),
    "Embargoed": (
        "At every fold the training labels were rebuilt using only advisories published "
        "before that fold's scoring date, so no training label can depend on an advisory the "
        "model is later tested on. This is the deployment-honest protocol and the basis of "
        "every reported number."
    ),
    "Stored labels": (
        "The historical labels as saved, without the embargo — the standard chronological "
        "protocol of the literature. Shown only for contrast: on this task it lets training "
        "labels share advisory events with the test window and inflates the numbers."
    ),
    "Development window": (
        "Every fold's test window lies at or before 2025-06, the protocol's development "
        "boundary. These are the folds the champion configurations were selected on, so their "
        "numbers are development-era results, not a holdout."
    ),
    "Out-of-time window": (
        "Every fold's test window lies after the development boundary, in months whose labels no "
        "modelling decision ever saw. The configuration was frozen before the labels for these "
        "months were built and run exactly once; the first recorded run is the result, whatever "
        "it showed."
    ),
    "Dev + out-of-time window": (
        "One rolling curve that crosses the development boundary, so its pooled number mixes "
        "development and out-of-time folds. Reported for the fold-by-fold trajectory, not as a "
        "headline."
    ),
    "Sensitivity run": (
        "The same configuration re-run with one corrected feature encoding, declared in the "
        "protocol before it was run. It is reported beside the primary result to show how much "
        "the correction moves the number; it never replaces the primary."
    ),
    "Development ROC-AUC": (
        "The same configuration's pooled ROC-AUC on the 13 development folds (2023-05 → "
        "2025-05), the number it was selected on. Compare it with the out-of-time value to the "
        "left: similar or higher means the signal generalised to months the model never saw; "
        "lower would be a temporal-stability finding."
    ),
    "Out-of-time ROC-AUC": (
        "Pooled ROC-AUC over the three out-of-time folds (July–December 2025, 127 advisory "
        "outcomes), the pre-registered holdout. 0.5 is chance; the praxis's H2 criterion is "
        "0.55. Fewer positives than the development sweep, so expect wider uncertainty."
    ),
    "Positives / rows": (
        "Advisory-positive plugin-months in this fold's test window over all plugin-months "
        "scored in it. Each fold scores every plugin for two months (2 × 2,053 = 4,106 rows); "
        "the positives are the plugins that received an advisory within six months of the "
        "observation month."
    ),
    "Window": (
        "Development: every fold's test window lies at or before the protocol's development "
        "boundary (observation months through 2025-06), the folds on which the champion was "
        "selected. Out-of-time: every fold lies after it — months no modelling decision ever "
        "saw, run once under the pre-registered protocol. Dev + out-of-time: one curve across "
        "the boundary. Sensitivity: the same configuration re-run with a corrected feature "
        "encoding, declared before running and reported beside the primary result."
    ),
    "Fold ROC range": (
        "The weakest and strongest single-fold ROC-AUC. The pooled number above is the headline; "
        "the range tells you how much a single two-month window can differ from it."
    ),
    "ROC AUC": (
        "Area Under the ROC Curve. Measures how well the model ranks positive cases above negative ones. "
        "0.5 = no better than random; 1.0 = perfect separation. "
        "When the positive class is rare, the Precision-Recall curve (Average Precision) is generally more informative."
    ),
    "Average Precision": (
        "Area under the Precision-Recall curve, summarising model quality across all classification thresholds. "
        "Preferred over ROC AUC when positive examples are a small fraction of the dataset, "
        "because it focuses on the model's ability to identify true positives without being inflated by the large number of true negatives."
    ),
    "Precision@K": (
        "Of the top K components ranked by predicted risk score, what fraction were actually labeled positive "
        "(i.e., received an advisory within the prediction horizon)? "
        "Directly measures triage utility: if a security team can only review K components per cycle, "
        "Precision@K tells them how often that review effort will be well-placed."
    ),
    "Base rate": (
        "The fraction of observations in the test set that are labeled positive (i.e., an advisory occurred "
        "within the prediction horizon). This is the baseline: a model that randomly flags components "
        "would achieve this precision by chance. Precision@K values should be interpreted relative to the base rate."
    ),
    "Recall (positive)": (
        "Of all components that actually received an advisory during the test window, "
        "what fraction did the model flag as high-risk? "
        "High recall means fewer missed advisories; lower recall means more vulnerable components go undetected."
    ),
    "Precision (positive)": (
        "Of all components the model predicted as high-risk, what fraction actually received an advisory? "
        "High precision means fewer false alarms; lower precision means more wasted review effort."
    ),
    "F1 (positive)": (
        "The harmonic mean of precision and recall for the positive class. "
        "Balances the trade-off between catching true advisories and avoiding false alarms. "
        "Can be misleading when classes are heavily imbalanced — "
        "a model that rarely predicts positive may have misleadingly high precision."
    ),
    "Support": (
        "The number of actual observations in this class within the test set. "
        "For the positive class this is the count of plugin-month records that received an advisory; "
        "for the negative class it is the count that did not. "
        "Support is fixed by the data — it does not depend on model predictions."
    ),
    "Positive coefficient": (
        "This feature's weight in the logistic regression model. "
        "A positive coefficient means the model associates higher values of this feature "
        "with a higher predicted probability of advisory occurrence. "
        "Magnitude indicates relative influence within the model."
    ),
    "Negative coefficient": (
        "This feature's weight in the logistic regression model. "
        "A negative coefficient means the model associates higher values of this feature "
        "with a lower predicted probability of advisory occurrence. "
        "Direction and magnitude should be interpreted alongside other features — "
        "correlated features can shift each other's coefficients."
    ),
    "XGBoost importance": (
        "Gain-based feature importance from the XGBoost model. "
        "Measures the average improvement in the loss function brought by splits on this feature, "
        "weighted by the number of observations affected. "
        "Higher importance means the feature contributed more to the model's splitting decisions. "
        "Unlike logistic coefficients, this does not indicate direction (higher or lower risk)."
    ),
    "Train rows": (
        "Total number of plugin-month records used to train the model. "
        "Each row represents one plugin observed in one calendar month. "
        "Rows from months before the test start date are used for training."
    ),
    "Test rows": (
        "Total number of plugin-month records in the held-out test set. "
        "These are records from months at or after the test start date "
        "and were not seen by the model during training. "
        "All evaluation metrics are computed on this set."
    ),
    "True negative": (
        "The model predicted 'not vulnerable' and the component was indeed not associated "
        "with an advisory during the prediction horizon. A correct negative prediction."
    ),
    "False positive": (
        "The model predicted 'vulnerable' but no advisory was published for this component "
        "during the prediction horizon. Also called a false alarm — "
        "a security team acting on this would review a component that turned out to be fine."
    ),
    "False negative": (
        "The model predicted 'not vulnerable' but an advisory was actually published "
        "during the prediction horizon. A missed detection — "
        "the riskiest type of error for a proactive risk-scoring use case."
    ),
    "True positive": (
        "The model predicted 'vulnerable' and an advisory was indeed published "
        "for this component during the prediction horizon. A correct positive prediction — "
        "the model successfully flagged a component that warranted attention."
    ),
}

_MODEL_LABELS: dict[str, tuple[str, str]] = {
    "logistic": ("Logistic Regression", ""),
    "xgboost": ("XGBoost", "model-badge--xgb"),
    "lightgbm": ("LightGBM", "model-badge--lgb"),
}

_FEATURE_TIPS: dict[str, str] = {
    # ── Advisory history ────────────────────────────────────────────────────
    "advisories_last_365d": (
        "Count of Jenkins security advisories published for this plugin in the 365 days prior to the observation date. "
        "Included because recent advisory history is a direct measure of past security exposure, "
        "which the vulnerability recidivism literature (e.g. Ozment & Schechter, 2006) links to future risk."
    ),
    "advisories_present_any": (
        "Binary indicator: has this plugin ever appeared in a Jenkins security advisory before the observation date? "
        "Included to capture whether a plugin has any prior security disclosure history at all, "
        "independent of frequency."
    ),
    "advisory_count_to_date": (
        "Cumulative count of Jenkins security advisories for this plugin up to the observation date. "
        "Included because prior advisory frequency is a standard predictor in vulnerability recidivism research "
        "(Ozment & Schechter, 2006; Frei et al., 2010)."
    ),
    "advisory_cve_count_to_date": (
        "Count of CVE identifiers associated with this plugin's advisories up to the observation date. "
        "Included to distinguish advisories that resulted in formal CVE assignments, "
        "which may indicate more severe or externally verified vulnerabilities."
    ),
    "advisory_cvss_ge_7_count_to_date": (
        "Count of advisories with a CVSS base score of 7.0 or higher up to the observation date. "
        "Included to capture exposure to high-severity vulnerabilities, "
        "following CVSS severity thresholds used in NVD classification."
    ),
    "advisory_days_since_first_to_date": (
        "Days between the plugin's first ever Jenkins security advisory and the observation date. "
        "Included as a proxy for how long a plugin has been in the advisory-publication ecosystem; "
        "longer exposure windows provide more historical signal."
    ),
    "advisory_days_since_latest_to_date": (
        "Days since the most recent Jenkins security advisory for this plugin, as of the observation date. "
        "Included to capture recency of security activity; "
        "recent advisories may indicate ongoing maintenance attention to security issues."
    ),
    "advisory_max_cvss_to_date": (
        "Highest CVSS base score observed across all advisories for this plugin up to the observation date. "
        "Included because maximum severity may reflect the attack surface or code complexity "
        "that could predispose a plugin to future vulnerabilities."
    ),
    "advisory_mean_cvss_to_date": (
        "Mean CVSS base score across all advisories for this plugin up to the observation date. "
        "Included to characterise the typical severity of past vulnerabilities, "
        "complementing the maximum severity measure."
    ),
    "advisory_span_days_to_date": (
        "Number of days between the first and most recent advisory for this plugin, up to the observation date. "
        "Included to measure how long a plugin has had an ongoing security disclosure history; "
        "a longer span may indicate sustained vulnerability introduction over time."
    ),
    # ── Advisory recurrence (advhist_, enrichment layer) ────────────────────
    "advhist_has_history": (
        "Binary indicator: does this plugin have any in-panel advisory history as of the observation month? "
        "Included as the explicit companion flag for the capped advhist_ recency values, "
        "so a no-history plugin is never confused with a recently affected one."
    ),
    "advhist_months_since_last": (
        "Months since the plugin's most recent in-panel advisory, capped at 120 when there is no history. "
        "Included because prior vulnerability exposure is among the strongest predictors of future advisories "
        "(Ozment & Schechter, 2006), and recency sharpens the recurrence signal."
    ),
    "advhist_months_since_first": (
        "Months since the plugin's earliest in-panel advisory, capped at 120 when there is no history. "
        "Included as a measure of how long the plugin has had a known security history."
    ),
    "advhist_advisory_months_to_date": (
        "Number of distinct months in which this plugin received at least one advisory, up to the observation month. "
        "Included to distinguish recurring exposure across time from a single multi-advisory incident."
    ),
    "advhist_advisory_count_to_date": (
        "Total advisories to date from the panel's advisory calendar; a multi-advisory month counts each advisory. "
        "Included as the panel-consistent counterpart of advisory_count_to_date."
    ),
    "advhist_months_with_advisory_last_12m": (
        "Number of months with at least one advisory in the trailing 12 months. "
        "Included to capture recent recurrence, the sharpest form of the recurrence signal."
    ),
    "advhist_months_with_advisory_last_24m": (
        "Number of months with at least one advisory in the trailing 24 months. "
        "Included alongside the 12-month window to distinguish sustained recurrence from a recent one-off."
    ),
    "advhist_mean_gap_months": (
        "Mean gap in months between consecutive advisory months, capped at 120 when fewer than two exist. "
        "Included because short gaps indicate a steady drumbeat of disclosures rather than isolated incidents."
    ),
    "advhist_latest_batch_size": (
        "Number of plugins ecosystem-wide that received an advisory in the same month as this plugin's latest advisory "
        "(0 when there is no history). Included because Jenkins advisories often cover many plugins at once; "
        "being last hit as part of a large sweep may carry a different risk profile than an individual report."
    ),
    "advhist_recency_decay": (
        "Exponential decay of the recurrence clock, exp(-months_since_last / 6), in [0, 1] with 0 meaning no history. "
        "Included as a bounded transform of advisory recency that behaves well in linear models."
    ),
    # ── GH Archive: activity volume ─────────────────────────────────────────
    "gharchive_events_total": (
        "Total GitHub event count for this repository in the current observation month, derived from GH Archive. "
        "Included as a broad measure of project activity level, motivated by MSR research "
        "linking activity signals to software health (Gousios et al., 2014)."
    ),
    "gharchive_events_total_trailing_3m": (
        "Total GitHub events in the three months prior to the observation month. "
        "Included to capture short-term activity trends that may not be visible in single-month counts."
    ),
    "gharchive_events_total_trailing_6m": (
        "Total GitHub events in the six months prior to the observation month. "
        "Included alongside the 3-month window to distinguish sustained activity from recent bursts."
    ),
    "gharchive_human_events": (
        "GitHub events attributed to human (non-bot) actors in the current observation month. "
        "Included to separate genuine developer activity from automated processes, "
        "following Jordan & Chen (2025) on developer telemetry."
    ),
    "gharchive_human_events_trailing_3m": (
        "Human-attributed GitHub events in the three months prior to the observation month."
    ),
    "gharchive_human_events_trailing_6m": (
        "Human-attributed GitHub events in the six months prior to the observation month."
    ),
    "gharchive_bot_events": (
        "GitHub events attributed to bots in the current observation month. "
        "Included to measure automation activity such as dependency updates and CI, "
        "which Alfadel et al. (2023) link to reduced vulnerability exposure windows."
    ),
    "gharchive_bot_events_trailing_3m": (
        "Bot-attributed GitHub events in the three months prior to the observation month."
    ),
    "gharchive_bot_events_trailing_6m": (
        "Bot-attributed GitHub events in the six months prior to the observation month."
    ),
    "gharchive_bot_event_ratio_3m": (
        "Fraction of recent events attributed to bots over the trailing 3 months. "
        "Included to characterise how much of a project's activity is automated vs. human-driven."
    ),
    # ── GH Archive: staleness / recency ─────────────────────────────────────
    "ghclock_days_since_human_push": (
        "Days since the last push by a non-bot actor, measured at the end of the observation month "
        "(3650 = never observed; see ghclock_has_events). "
        "Included as the purest staleness clock — a repository where only bots push may be effectively "
        "abandoned by human maintainers."
    ),
    "ghclock_days_since_any_push": (
        "Days since any push event, bots included, at the end of the observation month (3650 = never observed). "
        "Included alongside the human-push clock to separate automation-only activity from human maintenance."
    ),
    "ghclock_days_since_release": (
        "Days since the last GitHub release publication, at the end of the observation month (3650 = never observed). "
        "Included because code that is committed but never released does not deliver fixes to users."
    ),
    "ghclock_days_since_pr_opened": (
        "Days since a pull request was last opened, at the end of the observation month (3650 = never observed). "
        "Included as a measure of inbound contribution recency."
    ),
    "ghclock_days_since_pr_merged": (
        "Days since a pull request was last merged, at the end of the observation month (3650 = never observed). "
        "Included to capture how recently proposed work actually landed in the codebase."
    ),
    "ghclock_days_since_pr_review": (
        "Days since the last pull request review event, at the end of the observation month (3650 = never observed). "
        "Included as a recency measure of code scrutiny, complementing the review-volume features."
    ),
    "ghclock_days_since_issue_opened": (
        "Days since an issue was last opened, at the end of the observation month (3650 = never observed). "
        "Included to capture how recently user-reported problems reached the tracker."
    ),
    "ghclock_days_since_tag_create": (
        "Days since the last Git tag creation, at the end of the observation month (3650 = never observed). "
        "Included as a release-discipline signal for projects that tag without publishing GitHub releases."
    ),
    "ghclock_has_events": (
        "Binary indicator: has any qualifying GitHub event ever been observed for this plugin as of this month? "
        "Included as the explicit companion flag for the capped ghclock_ values, so a never-active plugin "
        "is never confused with a recently active one."
    ),
    # ── GH Archive: security-vocabulary text signals ────────────────────────
    "ghtext_days_since_security_mention": (
        "Days since a GitHub event's text (PR/issue/commit text) last matched the security vocabulary "
        "(CVE/CWE ids, 'vulnerability', 'XSS', 'injection', …), at the end of the observation month "
        "(3650 = never; see ghtext_has_security_mentions). "
        "Included as the most direct probe of security attention arriving at a project."
    ),
    "ghtext_security_mentions_90d": (
        "GitHub events whose text matched the security vocabulary in the trailing 90 days. "
        "Included to capture short bursts of security-related discussion."
    ),
    "ghtext_security_mentions_365d": (
        "GitHub events whose text matched the security vocabulary in the trailing 365 days. "
        "Included as the longer-window companion to the 90-day count."
    ),
    "ghtext_days_since_cve_mention": (
        "Days since an event's text last contained an explicit CVE identifier, at the end of the "
        "observation month (3650 = never). "
        "Included because a named CVE is the sharpest form of security attention a repository receives."
    ),
    "ghtext_cve_mentions_365d": (
        "GitHub events whose text contained a CVE identifier in the trailing 365 days."
    ),
    "ghtext_has_security_mentions": (
        "Binary indicator: has any event text ever matched the security vocabulary as of this month? "
        "Companion flag for the capped ghtext_ recency values."
    ),
    "ghtext_has_cve_mentions": (
        "Binary indicator: has any event text ever contained a CVE identifier as of this month?"
    ),
    # ── Shared-maintainer contagion graph ───────────────────────────────────
    "contagion_active_maintainers": (
        "Human actors who pushed, merged a pull request, or cut a release on this plugin within the "
        "trailing 24 months. The maintainer graph is rebuilt as-of each observation month from event "
        "actors, so no future maintainer knowledge leaks into early rows."
    ),
    "contagion_shared_maintainers": (
        "How many of this plugin's active maintainers are also active maintainers of at least one "
        "other plugin. Included because shared maintainership is the edge along which risk exposure "
        "could plausibly travel."
    ),
    "contagion_neighbor_count": (
        "Plugins sharing at least one active maintainer with this one, as-of the observation month. "
        "Included as the size of the plugin's maintainer-graph neighborhood."
    ),
    "contagion_neighbors_hit_12m": (
        "Neighboring plugins (shared active maintainer) that received a security advisory in the "
        "trailing 12 months. Included to test whether advisories cluster along the maintainer graph."
    ),
    "contagion_neighbors_hit_24m": (
        "Neighboring plugins that received a security advisory in the trailing 24 months. "
        "Longer-window companion to the 12-month count."
    ),
    "contagion_months_since_neighbor_advisory": (
        "Months since any neighboring plugin's most recent advisory, as-of the observation month "
        "(120 = never; see contagion_has_neighbor_advisory)."
    ),
    "contagion_has_neighbors": (
        "Binary indicator: does this plugin share an active maintainer with any other plugin this month?"
    ),
    "contagion_has_neighbor_advisory": (
        "Binary indicator: has any current neighbor ever received an in-panel advisory as of this month? "
        "Companion flag for the capped neighbor-advisory recency."
    ),
    # ── Contributor dynamics (turnover / churn / concentration) ─────────────
    "ghdyn_active_actors_3m": (
        "Distinct human (non-bot) actors with any GitHub event on this plugin in the trailing 3 months."
    ),
    "ghdyn_active_actors_12m": (
        "Distinct human actors with any GitHub event on this plugin in the trailing 12 months. "
        "Included as the size of the currently engaged contributor pool."
    ),
    "ghdyn_new_actors_12m": (
        "Actors in the trailing 12 months whose first-ever observed activity on this plugin also falls "
        "within that window. Included because onboarding of unfamiliar contributors changes review dynamics."
    ),
    "ghdyn_departed_actors_12m": (
        "Actors active in the year before last (months 13-24 back) who show no activity in the trailing "
        "12 months. Included as a contributor-loss signal."
    ),
    "ghdyn_turnover_rate_12m": (
        "Fraction of the prior year's contributors who departed (departed / prior-year actors; 0 when "
        "there were none). Included as the normalized churn rate — knowledge loss is a documented "
        "software-quality risk."
    ),
    "ghdyn_events_12m": (
        "Total human-attributed GitHub events on this plugin in the trailing 12 months."
    ),
    "ghdyn_top_actor_share_12m": (
        "Share of the trailing 12 months' human events contributed by the single most active actor "
        "(0 when there were no events). Included as a bus-factor / concentration measure."
    ),
    "ghdyn_single_actor_12m": (
        "Binary indicator: exactly one human actor was active in the trailing 12 months — "
        "the classic single-maintainer situation."
    ),
    "ghdyn_has_actors": (
        "Binary indicator: has any human actor ever been observed on this plugin as of this month? "
        "Companion flag for the ghdyn_ counts."
    ),
    # ── Software Heritage: visit-to-visit deltas ────────────────────────────
    "swhdelta_visits_to_date": (
        "Software Heritage archive visits recorded for this plugin up to the end of the observation month."
    ),
    "swhdelta_days_since_last_visit": (
        "Days since the most recent Software Heritage visit, at the end of the observation month "
        "(3650 = never visited; see swhdelta_has_visits). Included as a measurement-staleness clock: "
        "SWH-derived snapshot features age between visits."
    ),
    "swhdelta_days_between_last_visits": (
        "Days between the two most recent visits as-of this month (3650 = fewer than two visits). "
        "The denominator for the delta rates."
    ),
    "swhdelta_commits_delta": (
        "Change in total commit count between the two most recent visits (0 when unknown). "
        "Included as observed development volume between archive snapshots."
    ),
    "swhdelta_commit_rate_per_month": (
        "Commit delta normalized to a 30-day rate over the inter-visit interval. "
        "Included so plugins with different visit spacing remain comparable."
    ),
    "swhdelta_security_fix_commits_delta": (
        "Change in the count of security-fix-labeled commits between the two most recent visits. "
        "Included as a direct, if sparse, remediation-activity signal."
    ),
    "swhdelta_governance_adds": (
        "Governance or tooling files adopted between the two most recent visits (SECURITY.md, "
        "Dependabot config, GitHub Actions, tests directory, …: a False-to-True flip of a has_* flag)."
    ),
    "swhdelta_governance_drops": (
        "Governance or tooling files removed between the two most recent visits (True-to-False flips)."
    ),
    "swhdelta_days_since_governance_add": (
        "Days since the most recent visit at which any governance file flipped on, at the end of the "
        "observation month (3650 = never observed; see swhdelta_has_governance_add). "
        "Included because governance adoption often follows — or invites — security attention."
    ),
    "swhdelta_has_visits": (
        "Binary indicator: at least one Software Heritage visit exists as of this month. "
        "Companion flag for the capped swhdelta_ recency values."
    ),
    "swhdelta_has_prior_visit": (
        "Binary indicator: at least two visits exist as of this month, so the delta features are "
        "actual deltas rather than defaults."
    ),
    "swhdelta_has_governance_add": (
        "Binary indicator: any governance-file adoption has ever been observed between visits as of this month."
    ),
    # ── Jenkins install statistics (stats.jenkins.io monthly history) ───────
    "installs_count": (
        "Reported Jenkins installations of this plugin at the most recent stats month available "
        "at scoring time (month T uses stats through T-1, since a month's figures publish after it ends). "
        "Included as the demand-side exposure measure: install base draws both attackers and security researchers."
    ),
    "installs_log10_count": (
        "log10(installations + 1) — the same scale measure on the log scale, "
        "for models that benefit from compressed dynamic range."
    ),
    "installs_pct": (
        "Share of reporting Jenkins instances with this plugin installed (percent), from the same stats month. "
        "Normalizes the raw count by the ecosystem's own reporting population."
    ),
    "installs_rank_pct": (
        "Percentile of this plugin's install count among all plugins with stats that month (0-1). "
        "Included as a growth-invariant popularity measure — ranks stay comparable across years."
    ),
    "installs_growth_3m": (
        "Relative change in install count vs. three months earlier (capped at +1000%; 0 when unknown). "
        "Short-horizon adoption momentum."
    ),
    "installs_growth_12m": (
        "Relative change in install count vs. twelve months earlier (capped at +1000%; 0 when unknown). "
        "A shrinking install base is an abandonment-adjacent signal the activity clocks cannot see."
    ),
    "installs_peak_ratio": (
        "Current install count divided by the plugin's historical peak (0-1]. "
        "Low values on a still-large base mark the legacy-decay archetype: widely deployed, fading attention."
    ),
    "installs_rank_delta_12m": (
        "Change in install-count percentile vs. twelve months earlier. "
        "Falling rank means the ecosystem is moving away from this plugin even if raw installs are stable."
    ),
    "installs_months_of_data": (
        "Number of monthly install-stats observations available for this plugin as of this month."
    ),
    "installs_has_data": (
        "Binary indicator: stats.jenkins.io has at least one install-stats month for this plugin "
        "as of scoring time; companion flag for the zero-filled installs_ values."
    ),
    "gharchive_days_active": (
        "Number of distinct days with any GitHub activity in the current observation month. "
        "Included as a regularity signal — evenly distributed activity may indicate consistent maintenance."
    ),
    "gharchive_days_active_trailing_3m": ("Distinct active days over the trailing 3-month window."),
    "gharchive_days_active_trailing_6m": ("Distinct active days over the trailing 6-month window."),
    "gharchive_active_month_ratio_3m": (
        "Fraction of the past 3 months in which any GitHub activity was observed. "
        "Included as a maintenance regularity proxy — gaps may indicate reduced oversight."
    ),
    "gharchive_active_month_ratio_6m": (
        "Fraction of the past 6 months in which any GitHub activity was observed. "
        "Included alongside the 3-month window to capture longer-term maintenance patterns."
    ),
    "gharchive_activity_burstiness_6m": (
        "Ratio of peak-month activity to average monthly activity over the past 6 months. "
        "Included to detect sprint-then-stall development patterns, "
        "which may indicate irregular maintenance (Prana et al., 2021)."
    ),
    "gharchive_months_since_any_activity": (
        "Months elapsed since any GitHub event was observed for this repository. "
        "Included as a staleness indicator; prolonged inactivity may signal project abandonment "
        "(Panter & Eisty, 2026; Xu et al., 2025)."
    ),
    "gharchive_months_since_push": (
        "Months since the last push event. "
        "Included because push frequency is a core maintenance signal; "
        "infrequent pushes are cited as a risk indicator in Prana et al. (2021)."
    ),
    "gharchive_months_since_release": (
        "Months since the last GitHub release event. "
        "Included because release cadence is linked to patch delivery timeliness, "
        "a key factor in vulnerability remediation research (Alexopoulos et al., 2022)."
    ),
    "gharchive_months_since_release_tag": (
        "Months since the last tag-create event associated with a release. "
        "Included as a complementary release recency signal using tag-based versioning."
    ),
    "gharchive_months_since_issue": (
        "Months since the last issue-related event. "
        "Included to capture responsiveness to user-reported problems."
    ),
    "gharchive_months_since_pr": (
        "Months since the last pull request event. "
        "Included as a proxy for how recently the project has undergone code review activity."
    ),
    "gharchive_source_window_count": (
        "Number of calendar months for which GH Archive data is available for this repository. "
        "Included to account for data coverage — repositories with sparse archival may appear inactive."
    ),
    "gharchive_sample_percent": (
        "Estimated fraction of GH Archive data available for this repository and window. "
        "Included as a data quality indicator; low values may indicate incomplete event coverage."
    ),
    "gharchive_present": (
        "Binary indicator: was any GH Archive data found for this repository? "
        "Included to distinguish repositories with no archival coverage from those with measured zero activity."
    ),
    # ── GH Archive: contributors / actors ───────────────────────────────────
    "gharchive_unique_actors": (
        "Distinct GitHub actor identities (human and bot) observed in the current observation month. "
        "Included as a contributor breadth measure; "
        "contributor diversity is linked to both software quality and defect introduction (Meneely et al., 2014)."
    ),
    "gharchive_unique_actors_trailing_3m": (
        "Distinct GitHub actors over the trailing 3-month window."
    ),
    "gharchive_unique_actors_trailing_6m": (
        "Distinct GitHub actors over the trailing 6-month window."
    ),
    "gharchive_unique_human_actors": (
        "Distinct human (non-bot) GitHub actors in the current observation month. "
        "Included to measure genuine developer participation separate from automation."
    ),
    "gharchive_unique_human_actors_trailing_3m": (
        "Distinct human GitHub actors over the trailing 3-month window."
    ),
    "gharchive_unique_human_actors_trailing_6m": (
        "Distinct human GitHub actors over the trailing 6-month window. "
        "Included because sustained contributor diversity over a longer window "
        "may reflect a project's ongoing community engagement."
    ),
    "gharchive_actors_per_active_day_3m": (
        "Average number of distinct actors per active day over the trailing 3 months. "
        "Included as a density measure — high values may indicate concentrated burst activity."
    ),
    "gharchive_actors_per_active_day_6m": (
        "Average number of distinct actors per active day over the trailing 6 months."
    ),
    "gharchive_owner_push_fraction": (
        "Fraction of push events attributed to the most active single human pusher. "
        "Included as a key-person risk (bus factor) indicator; "
        "high concentration is linked to project fragility (Yamashita et al., 2015)."
    ),
    "gharchive_events_per_active_month_6m": (
        "Average events per active month over the trailing 6-month window. "
        "Included to normalise total activity by the number of active months, "
        "distinguishing sustained activity from single-month bursts."
    ),
    # ── GH Archive: pull requests ────────────────────────────────────────────
    "gharchive_pull_request_events": (
        "Pull request events in the current observation month. "
        "Included as a measure of code review workflow activity; "
        "PR-based development is associated with higher code review discipline (Thompson, 2017)."
    ),
    "gharchive_pull_request_events_trailing_3m": (
        "Pull request events over the trailing 3-month window."
    ),
    "gharchive_pull_request_events_trailing_6m": (
        "Pull request events over the trailing 6-month window."
    ),
    "gharchive_pull_request_events_trailing_3m_delta_prev_3m": (
        "Change in PR event volume between the most recent 3-month window and the prior 3-month window. "
        "Included to detect trends in review activity — rising or falling PR rates may signal process changes."
    ),
    "gharchive_pull_request_closed_events": (
        "Pull requests closed in the current observation month. "
        "Included as a throughput indicator for the code review and integration process."
    ),
    "gharchive_pull_request_closed_events_trailing_3m": (
        "Pull requests closed over the trailing 3-month window."
    ),
    "gharchive_pull_request_closed_events_trailing_6m": (
        "Pull requests closed over the trailing 6-month window."
    ),
    "gharchive_pull_request_merged_events": (
        "Pull requests merged in the current observation month. "
        "Included to measure accepted code integration, distinct from closed-without-merge."
    ),
    "gharchive_pull_request_merged_events_trailing_3m": (
        "Pull requests merged over the trailing 3-month window."
    ),
    "gharchive_pull_request_merged_events_trailing_6m": (
        "Pull requests merged over the trailing 6-month window."
    ),
    "gharchive_pull_request_review_events": (
        "PR review events in the current observation month. "
        "Included as a direct measure of code review activity; "
        "review intensity is linked to defect and vulnerability outcomes (Meneely et al., 2014)."
    ),
    "gharchive_pull_request_review_events_trailing_3m": (
        "PR review events over the trailing 3-month window."
    ),
    "gharchive_pull_request_review_events_trailing_6m": (
        "PR review events over the trailing 6-month window."
    ),
    "gharchive_pr_close_rate_3m": (
        "Fraction of opened pull requests that were closed over the trailing 3 months. "
        "Included as a triage efficiency indicator."
    ),
    "gharchive_pr_close_rate_6m": (
        "Fraction of opened pull requests that were closed over the trailing 6 months."
    ),
    "gharchive_merge_rate_3m": (
        "Fraction of closed pull requests that were merged over the trailing 3 months. "
        "Included to distinguish accepted code changes from rejected or abandoned PRs."
    ),
    "gharchive_merge_rate_6m": (
        "Fraction of closed pull requests that were merged over the trailing 6 months."
    ),
    "gharchive_pr_review_intensity_3m": (
        "Average review events per pull request over the trailing 3 months. "
        "Included as a proxy for depth of code scrutiny per change."
    ),
    "gharchive_pr_review_intensity_6m": (
        "Average review events per pull request over the trailing 6 months."
    ),
    "gharchive_prs_per_push_3m": (
        "Ratio of PR events to push events over the trailing 3 months. "
        "Included to characterise how much of the project's code flow is review-gated vs. direct."
    ),
    "gharchive_prs_per_push_6m": ("Ratio of PR events to push events over the trailing 6 months."),
    "gharchive_pr_merge_time_p50_hours": (
        "Median time in hours from PR open to merge. "
        "Included because review latency is linked to code integration quality (Zhang et al., 2021)."
    ),
    "gharchive_pr_merge_time_p90_hours": (
        "90th-percentile time from PR open to merge. "
        "Included to capture the slow tail of the review process — long delays may indicate bottlenecks."
    ),
    # ── GH Archive: pushes ───────────────────────────────────────────────────
    "gharchive_push_events": (
        "Push events in the current observation month. "
        "Included as a measure of code change volume; "
        "code churn is one of the earliest proposed vulnerability predictors (Shin et al., 2011)."
    ),
    "gharchive_push_events_trailing_3m": ("Push events over the trailing 3-month window."),
    "gharchive_push_events_trailing_6m": ("Push events over the trailing 6-month window."),
    "gharchive_push_events_trailing_3m_delta_prev_3m": (
        "Change in push event volume between the most recent 3-month window and the prior 3-month window. "
        "Included to detect acceleration or deceleration in code change activity."
    ),
    # ── GH Archive: issues ───────────────────────────────────────────────────
    "gharchive_issues_events": (
        "Issue-related events in the current observation month. "
        "Included as a measure of community engagement and bug/feature intake."
    ),
    "gharchive_issues_events_trailing_3m": ("Issue events over the trailing 3-month window."),
    "gharchive_issues_events_trailing_6m": ("Issue events over the trailing 6-month window."),
    "gharchive_issues_closed_events": (
        "Issues closed in the current observation month. "
        "Included as a responsiveness indicator — how quickly reported problems are addressed."
    ),
    "gharchive_issues_closed_events_trailing_3m": (
        "Issues closed over the trailing 3-month window."
    ),
    "gharchive_issues_closed_events_trailing_6m": (
        "Issues closed over the trailing 6-month window."
    ),
    "gharchive_issue_close_rate_3m": (
        "Fraction of issues closed relative to opened over the trailing 3 months. "
        "Included as a maintainer responsiveness measure."
    ),
    "gharchive_issue_close_rate_6m": (
        "Fraction of issues closed relative to opened over the trailing 6 months."
    ),
    "gharchive_issue_close_time_p50_hours": (
        "Median time from issue open to close. "
        "Included because issue resolution latency reflects maintainer responsiveness."
    ),
    "gharchive_issue_close_time_p90_hours": (
        "90th-percentile issue resolution time. "
        "Included to capture slow-tail responsiveness — some issues may remain open very long."
    ),
    # ── GH Archive: releases / tags ─────────────────────────────────────────
    "gharchive_release_events": (
        "GitHub release publication events in the current observation month. "
        "Included because release cadence is linked to patch delivery (Alexopoulos et al., 2022)."
    ),
    "gharchive_release_events_trailing_3m": ("Release events over the trailing 3-month window."),
    "gharchive_release_events_trailing_6m": ("Release events over the trailing 6-month window."),
    "gharchive_release_events_trailing_3m_delta_prev_3m": (
        "Change in release event volume between the most recent and prior 3-month windows."
    ),
    "gharchive_releases_per_active_month_6m": (
        "Average release events per active month over the trailing 6 months. "
        "Included to normalise release frequency by actual activity, not calendar time."
    ),
    "gharchive_tag_create_events": (
        "Tag-create events in the current observation month. "
        "Included as a complementary versioning signal to formal GitHub releases."
    ),
    "gharchive_tag_create_events_trailing_3m": (
        "Tag-create events over the trailing 3-month window."
    ),
    "gharchive_tag_create_events_trailing_6m": (
        "Tag-create events over the trailing 6-month window."
    ),
    # ── GH Archive: branches ─────────────────────────────────────────────────
    "gharchive_branch_create_events": (
        "Branch creation events in the current observation month. "
        "Included as an indicator of parallel development activity."
    ),
    "gharchive_branch_create_events_trailing_3m": (
        "Branch creation events over the trailing 3-month window."
    ),
    "gharchive_branch_create_events_trailing_6m": (
        "Branch creation events over the trailing 6-month window."
    ),
    # ── GH Archive: forks / stars ────────────────────────────────────────────
    "gharchive_fork_events": (
        "Fork events in the current observation month. "
        "Included as a proxy for downstream adoption; "
        "widely-forked projects may have larger exposure surfaces."
    ),
    "gharchive_fork_events_trailing_3m": ("Fork events over the trailing 3-month window."),
    "gharchive_fork_events_trailing_6m": ("Fork events over the trailing 6-month window."),
    "gharchive_forks_trailing_6m": ("Cumulative fork count over the trailing 6-month window."),
    "gharchive_watch_events": (
        "Watch/star events in the current observation month. "
        "Included as a community interest proxy; Siavvas et al. (2018) examined popularity as a risk signal."
    ),
    "gharchive_watch_events_trailing_3m": ("Watch/star events over the trailing 3-month window."),
    "gharchive_watch_events_trailing_6m": ("Watch/star events over the trailing 6-month window."),
    "gharchive_watch_events_trailing_3m_delta_prev_3m": (
        "Change in watch/star events between the most recent and prior 3-month windows."
    ),
    "gharchive_stars_trailing_6m": (
        "Cumulative star count over the trailing 6-month window. "
        "Included as a popularity measure complementing watch events."
    ),
    # ── GH Archive: security / dependency keywords ───────────────────────────
    "gharchive_security_keyword_events": (
        "PR and issue events containing security-related keywords in the current observation month. "
        "Included because security-related textual cues in development artifacts "
        "can precede formal vulnerability disclosure (Goldman & Kadkoda, 2023)."
    ),
    "gharchive_security_keyword_events_trailing_3m": (
        "Security-keyword events over the trailing 3-month window."
    ),
    "gharchive_security_keyword_events_trailing_6m": (
        "Security-keyword events over the trailing 6-month window."
    ),
    "gharchive_security_keyword_events_trailing_3m_delta_prev_3m": (
        "Change in security-keyword event volume between the most recent and prior 3-month windows."
    ),
    "gharchive_security_keyword_rate_3m": (
        "Security-keyword events as a fraction of total PR and issue events over the trailing 3 months. "
        "Included to normalise security discussion by overall activity level."
    ),
    "gharchive_months_since_security_keyword": (
        "Months elapsed since the last security-keyword PR or issue event. "
        "Included to capture recency of visible security-related discussion."
    ),
    "gharchive_hotfix_keyword_events": (
        "PR and issue events containing hotfix-related keywords in the current observation month. "
        "Included to detect emergency patch activity, which may signal unplanned security responses."
    ),
    "gharchive_hotfix_keyword_events_trailing_3m": (
        "Hotfix-keyword events over the trailing 3-month window."
    ),
    "gharchive_hotfix_keyword_events_trailing_6m": (
        "Hotfix-keyword events over the trailing 6-month window."
    ),
    "gharchive_dependency_bump_events": (
        "PR and issue events related to dependency version updates in the current observation month. "
        "Included because proactive dependency management is linked to reduced vulnerability exposure "
        "(Alfadel et al., 2023; Prana et al., 2021)."
    ),
    "gharchive_dependency_bump_events_trailing_3m": (
        "Dependency update events over the trailing 3-month window."
    ),
    "gharchive_dependency_bump_events_trailing_6m": (
        "Dependency update events over the trailing 6-month window."
    ),
    # ── Software Heritage: repository structure / governance ─────────────────
    "swh_origin_found": (
        "Whether a Software Heritage origin record was found for this repository. "
        "Included to distinguish repositories with archival coverage from those without, "
        "since missing records may indicate an unrecognised or very new repository."
    ),
    "swh_has_snapshot_to_date": (
        "Whether at least one Software Heritage snapshot exists for this repository "
        "as of the observation date. "
        "Included to confirm that archival coverage is present for the historical window being studied."
    ),
    "swh_present_any": (
        "Whether any Software Heritage data was retrieved for this repository. "
        "Included as a data availability flag; absence may indicate the repository was not crawled."
    ),
    "swh_visit_count_to_date": (
        "Number of Software Heritage archival visits recorded for this repository up to the observation date. "
        "Included as a proxy for how frequently the archive has crawled this project."
    ),
    "swh_visits_last_365d": (
        "Number of Software Heritage visits in the 365 days prior to the observation date. "
        "Included to capture recent archival activity."
    ),
    "swh_visits_this_month": (
        "Software Heritage visits recorded in the observation month. "
        "Included as a recency indicator of archival coverage."
    ),
    "swh_archive_age_days_to_date": (
        "Days since the first Software Heritage visit, up to the observation date. "
        "Included as a proxy for how long this repository has been publicly visible and archived."
    ),
    "swh_top_level_entry_count": (
        "Number of entries (files and directories) at the root of the archived repository. "
        "Included as a rough proxy for project structure complexity."
    ),
    "swh_has_readme": (
        "Whether a README file is present in the archived repository root. "
        "Included because basic documentation presence is an indicator of project maturity "
        "and contributor onboarding (Ayala et al., 2025)."
    ),
    "swh_has_security_md": (
        "Whether a SECURITY.md file is present, indicating a formal security disclosure policy. "
        "Included because security contact visibility is a recommended OSS security practice "
        "(OpenSSF Scorecard; Zahan et al., 2023)."
    ),
    "swh_has_contributing_md": (
        "Whether a CONTRIBUTING.md file is present, documenting contribution guidelines. "
        "Included as an indicator of governance maturity and contributor onboarding process."
    ),
    "swh_has_changelog": (
        "Whether a changelog file is present. "
        "Included because explicit change tracking is associated with release discipline "
        "and transparency in software projects."
    ),
    "swh_has_dot_github": (
        "Whether a .github/ directory is present, typically containing issue templates, "
        "PR templates, or workflow configurations. "
        "Included as an indicator of GitHub-native project governance tooling adoption."
    ),
    "swh_has_github_actions": (
        "Whether GitHub Actions workflow configuration is present. "
        "Included because CI/CD adoption is a security best practice measured by frameworks "
        "such as OpenSSF Scorecard (Zahan et al., 2023)."
    ),
    "swh_has_dependabot": (
        "Whether Dependabot configuration is present, enabling automated dependency update PRs. "
        "Included because automated dependency management is linked to shorter vulnerability "
        "exposure windows (Alfadel et al., 2023)."
    ),
    "swh_has_jenkinsfile": (
        "Whether a Jenkinsfile is present, indicating CI pipeline configuration via Jenkins. "
        "Included because build pipeline definition is a proxy for build reproducibility and automation maturity."
    ),
    "swh_has_travis_yml": (
        "Whether a Travis CI configuration file is present. "
        "Included as an indicator of CI adoption; predates GitHub Actions and common in older OSS projects."
    ),
    "swh_has_pom_xml": (
        "Whether a Maven pom.xml build file is present. "
        "Included because Maven is the standard build system for Jenkins plugins; "
        "presence indicates adherence to ecosystem conventions."
    ),
    "swh_has_build_gradle": (
        "Whether a Gradle build file is present. "
        "Included as an alternative build tooling indicator; "
        "some Jenkins plugins use Gradle instead of or alongside Maven."
    ),
    "swh_has_mvn_wrapper": (
        "Whether a Maven wrapper (mvnw) is present. "
        "Included as a proxy for build reproducibility — "
        "the wrapper pins the Maven version used to build the project."
    ),
    "swh_has_dockerfile": (
        "Whether a Dockerfile is present. "
        "Included as a proxy for containerisation and reproducible environment practices."
    ),
    "swh_has_tests_directory": (
        "Whether a test directory is present in the archived repository. "
        "Included because the presence of automated tests is associated with software quality "
        "and defect detection (Bassi & Singh, 2025)."
    ),
    "swh_has_sonar_config": (
        "Whether a SonarQube/SonarCloud configuration file is present. "
        "Included as a proxy for static analysis tooling adoption, "
        "which is associated with proactive quality and security checking."
    ),
    "swh_has_snyk_config": (
        "Whether a Snyk configuration file is present, indicating dependency vulnerability scanning. "
        "Included because dependency scanning tools are part of recommended supply-chain security practices."
    ),
    # ── Software Heritage: commit-level signals ───────────────────────────────
    "swh_commit_count": (
        "Total number of commits visible in the archived repository snapshot. "
        "Included as a proxy for project maturity and accumulated change history."
    ),
    "swh_days_since_last_commit": (
        "Days between the most recent commit in the archived snapshot and the archive visit date. "
        "Included because commit staleness is a primary maintenance health signal "
        "(Panter & Eisty, 2026)."
    ),
    "swh_author_committer_lag_p50_hours": (
        "Median time in hours between the commit author date and the committer date across all commits. "
        "Included as a proxy for the review or integration lag in the development pipeline; "
        "a gap may indicate that commits pass through a separate integration step (Zhang et al., 2021)."
    ),
    "swh_author_committer_lag_p90_hours": (
        "90th-percentile author-to-committer lag across commits. "
        "Included to capture the slow tail of the integration pipeline."
    ),
    "swh_author_committer_mismatch_rate": (
        "Fraction of commits where the author and committer identities differ. "
        "Included as a heuristic indicator of a review or merge workflow where "
        "someone other than the original author integrates the change."
    ),
    "swh_timezone_diversity": (
        "Number of distinct UTC offset values observed across commit authors. "
        "Included as a proxy for geographic distribution of contributors; "
        "distributed teams may have different coordination dynamics (Claes et al., 2018)."
    ),
    "swh_weekend_commit_fraction": (
        "Fraction of commits authored on weekends. "
        "Included because work timing patterns may reflect volunteer vs. institutional development dynamics; "
        "Claes et al. (2018) and Eyolfson et al. (2011) examine timing as a process signal."
    ),
    "swh_late_night_commit_fraction": (
        "Fraction of commits authored during late-night hours. "
        "Included as an exploratory process signal; "
        "Eyolfson et al. (2011) found timing patterns correlated with commit bugginess in some contexts."
    ),
    "swh_merge_commit_fraction": (
        "Fraction of commits that are merge commits. "
        "Included as a proxy for PR-based or branch-based integration workflows."
    ),
    "swh_conventional_commit_fraction": (
        "Fraction of commit messages following the Conventional Commits specification. "
        "Included as a commit discipline indicator; "
        "structured commit messages are associated with changelog quality and release tooling adoption."
    ),
    "swh_issue_reference_rate": (
        "Fraction of commit messages containing an issue number reference (e.g., #123). "
        "Included as a traceability signal — linking commits to issues indicates structured change management "
        "(Li & Ahmed, 2023)."
    ),
    "swh_empty_message_rate": (
        "Fraction of commits with empty or near-empty commit messages. "
        "Included because low commit message quality is associated with reduced traceability "
        "and weaker peer review practices (Li & Ahmed, 2023)."
    ),
    "swh_security_fix_commit_count": (
        "Count of commits whose messages contain security-fix-related keywords (e.g., 'CVE', 'security fix', 'patch'). "
        "Included because security-fix language in commit history may indicate prior vulnerability remediation activity "
        "(Goldman & Kadkoda, 2023; Sabetta & Bezzi, 2018)."
    ),
    # ── Window / temporal ────────────────────────────────────────────────────
    "window_index": (
        "Sequential integer index of the observation month across the full dataset timeline. "
        "Included to allow the model to account for temporal trends across the observation period."
    ),
    "window_month": (
        "Calendar month number (1–12) of the observation window. "
        "Included to capture potential seasonal patterns in advisory publication or repository activity."
    ),
    "window_year": (
        "Calendar year of the observation window. "
        "Included to allow the model to account for year-over-year trends in the Jenkins ecosystem."
    ),
}


def _tip(label: str, tip_key: str | None = None) -> str:
    """Wrap a label in a tooltip span if a tip exists for it."""
    tip = _METRIC_TIPS.get(tip_key or label, "")
    if not tip:
        return _escape(label)
    return f'<span class="tip" data-tip="{_escape(tip)}">{_escape(label)}</span>'


def _render_model_badge(model_name: str | None) -> str:
    if not model_name:
        return ""
    label, extra_class = _MODEL_LABELS.get(model_name.lower(), (model_name.upper(), ""))
    return f'<span class="model-badge {extra_class}">{_escape(label)}</span>'


def _render_base_rate_bar(test_positive: int | None, test_total: int | None) -> str:
    if not test_positive or not test_total:
        return ""
    rate = test_positive / test_total
    pct = rate * 100
    fill_pct = min(pct * 8, 100)  # scale up so ~2% is visible
    return (
        '<div class="baserate-row">'
        f'<span class="baserate-label">{_tip("Base rate", "Base rate")} (test set)</span>'
        '<div class="baserate-track">'
        f'<div class="baserate-fill" style="width:{fill_pct:.1f}%"></div>'
        "</div>"
        f'<span class="baserate-val">{pct:.2f}% ({test_positive:,} of {test_total:,})</span>'
        "</div>"
    )


def _render_ranking_row(ranking: dict[str, Any], base_rate: float) -> str:
    ks = [10, 25, 50, 100]
    cells = []
    for k in ks:
        val = _float_or_none(ranking.get(f"precision_at_{k}"))
        if val is None:
            continue
        lift = (val / base_rate) if base_rate > 0 else 0
        if val >= 0.5:
            cls = "rank-cell__val--good"
        elif val > base_rate * 2:
            cls = "rank-cell__val--warn"
        else:
            cls = "rank-cell__val--muted"
        lift_str = f"{lift:.1f}× base rate" if lift >= 1 else "≤ base rate"
        cells.append(
            f'<div class="rank-cell">'
            f'<div class="rank-cell__k">{_tip("Precision@K", "Precision@K")} @ {k}</div>'
            f'<div class="rank-cell__val {cls}">{val:.0%}</div>'
            f'<div class="rank-cell__lift">{lift_str}</div>'
            "</div>"
        )
    if not cells:
        return ""
    return (
        "<div>"
        '<h4 style="margin-bottom:.5rem">Ranking precision (top-K, observation-level)</h4>'
        f'<div class="ranking-row">{"".join(cells)}</div>'
        '<p style="font-size:.82rem;color:var(--muted);margin-top:.5rem">'
        "Of the top K plugin-month observations ranked by predicted risk, what fraction "
        "received an advisory in the test window? A plugin can appear in more than one test "
        "month; component-level (deduplicated) values are shown under Operational scenario "
        "analysis."
        "</p>"
        "</div>"
    )


def _render_class_report(report: dict[str, Any] | None, is_xgb: bool) -> str:
    if not report:
        return ""
    pos_raw = report.get("1")
    neg_raw = report.get("0")
    pos: dict[str, Any] = cast("dict[str, Any]", pos_raw) if isinstance(pos_raw, dict) else {}
    neg: dict[str, Any] = cast("dict[str, Any]", neg_raw) if isinstance(neg_raw, dict) else {}

    def fmt(v: Any) -> str:
        value = _float_or_none(v)
        if value is None:
            return "—"
        return f"{value:.3f}"

    def fmt_support(v: Any) -> str:
        value = _int_or_none(v)
        if value is None:
            return "—"
        return f"{value:,}"

    rows = [
        (
            "Not vulnerable (0)",
            neg.get("precision"),
            neg.get("recall"),
            neg.get("f1-score"),
            neg.get("support"),
        ),
        (
            "Vulnerable (1)",
            pos.get("precision"),
            pos.get("recall"),
            pos.get("f1-score"),
            pos.get("support"),
        ),
    ]
    tbody = "".join(
        f"<tr>"
        f"<td>{_escape(str(label))}</td>"
        f"<td>{fmt(p)}</td>"
        f"<td>{fmt(r)}</td>"
        f"<td>{fmt(f1)}</td>"
        f"<td>{fmt_support(sup)}</td>"
        "</tr>"
        for label, p, r, f1, sup in rows
    )
    note = (
        '<p style="font-size:.82rem;color:var(--muted);margin-top:.5rem">'
        "Focus on the <strong>Vulnerable (1)</strong> row — the negative class metrics look good because the model mostly predicts 'not vulnerable' by default."
        "</p>"
    )
    return (
        f'<div class="panel"><h4>Per-class classification report</h4>'
        f'<table class="cls-table">'
        f"<thead><tr>"
        f"<th>Class</th>"
        f"<th>{_tip('Precision', 'Precision (positive)')}</th>"
        f"<th>{_tip('Recall', 'Recall (positive)')}</th>"
        f"<th>{_tip('F1', 'F1 (positive)')}</th>"
        f"<th>{_tip('Support', 'Support')}</th>"
        f"</tr></thead>"
        f"<tbody>{tbody}</tbody>"
        f"</table>"
        f"{note}"
        f"</div>"
    )


def _render_feature_item(item: dict[str, Any], is_xgb: bool) -> str:
    feat = str(item.get("feature") or "")
    feat_tip = _FEATURE_TIPS.get(feat, "")
    feat_display = (
        f'<span class="tip" data-tip="{_escape(feat_tip)}"><code>{_escape(feat)}</code></span>'
        if feat_tip
        else f"<code>{_escape(feat)}</code>"
    )
    if is_xgb:
        # Prefer mean_abs_shap (new SHAP-based) over legacy importance
        mag = _float_or_none(item.get("mean_abs_shap")) or _float_or_none(item.get("importance"))
        val_str = f"{mag:.4f}" if mag is not None else "—"
        tip_key = "XGBoost importance"
    else:
        val = _float_or_none(item.get("coefficient"))
        val_str = f"{val:+.3f}" if val is not None else "—"
        tip_key = "Positive coefficient" if val is None or val >= 0 else "Negative coefficient"
    return (
        f"<li>{feat_display} "
        f'<span class="tip" data-tip="{_escape(_METRIC_TIPS.get(tip_key, ""))}">'
        f"({val_str})"
        f"</span></li>"
    )


def _render_operational_panel(pk: dict[str, Any]) -> str:
    """
    Render the operational scenario analysis panel.

    Shows results in plain English: "if your team reviews X plugins per cycle,
    CANARY identifies Y of Z future advisory plugins with P% precision."
    This directly answers the question a security manager would actually ask.
    """
    n_pos = pk.get("n_positive", 0)
    n_test = pk.get("n_test", 0)
    base_rate = pk.get("base_rate", 0.0)
    scenarios = pk.get("scenarios") or []
    targets = pk.get("recall_targets") or []
    split = pk.get("split_strategy", "time")

    if not scenarios:
        return ""

    # Context note about evaluation strategy
    split_label = "time split" if split == "time" else "group-time split"
    context = (
        f'<p style="font-size:.84rem;color:var(--muted);margin:.4rem 0 .9rem">'
        f"Based on {n_test:,} plugin-month test observations, {n_pos} positive observations, "
        f"base rate {base_rate * 100:.2f}% &mdash; evaluated under <strong>{split_label}</strong>. "
        + (
            "Time-split results represent continuous monitoring of a known plugin inventory."
            if split == "time"
            else "Group-time results represent scoring plugins the model never trained on."
        )
        + "</p>"
    )

    # Component-level (deduplicated) precision — the primary triage view.
    # Present when the model directory has test_predictions.csv; each plugin
    # is ranked once, by its highest-scored test observation.
    component = pk.get("component_level") or {}
    component_rows = component.get("p_at_k") or []
    component_html = ""
    if component_rows:
        n_comp = component.get("n_components", 0)
        n_comp_pos = component.get("n_positive_components", 0)
        comp_cells = ""
        for c in component_rows:
            c_prec = c.get("precision", 0.0)
            if c_prec >= 0.5:
                c_cls = "rank-cell__val--good"
            elif c_prec >= 0.2:
                c_cls = "rank-cell__val--warn"
            else:
                c_cls = "rank-cell__val--muted"
            comp_cells += (
                f'<div class="rank-cell">'
                f'<div class="rank-cell__k">P@{c.get("k", 0)} (distinct plugins)</div>'
                f'<div class="rank-cell__val {c_cls}">{c_prec:.0%}</div>'
                f'<div class="rank-cell__lift">{c.get("true_positives", 0)} of '
                f"{n_comp_pos} &middot; {c.get('lift', 0.0):.1f}&times; base rate</div>"
                f"</div>"
            )
        component_html = (
            '<div style="margin-bottom:1rem">'
            "<h4>Component-level precision (distinct plugins)</h4>"
            f'<p style="font-size:.84rem;color:var(--muted);margin:.4rem 0 .6rem">'
            f"Primary triage view: each of the {n_comp:,} plugins is ranked once, by its "
            f"highest-scored test observation; {n_comp_pos} plugins received an advisory in "
            f"the window. The scenario table below is observation-level (plugin-months)."
            f"</p>"
            f'<div class="ranking-row">{comp_cells}</div>'
            "</div>"
        )

    # Scenario table
    rows_html = ""
    for s in scenarios:
        k = s.get("k", 0)
        tp = s.get("true_positives", 0)
        prec = s.get("precision", 0.0)
        rec = s.get("recall", 0.0)
        lift = s.get("lift", 0.0)
        label = _escape(s.get("label", ""))
        if prec >= 0.90:
            prec_color = "color:#5ce0a0;font-weight:700"
        elif prec >= 0.60:
            prec_color = "color:#e6a01e;font-weight:700"
        else:
            prec_color = "color:var(--text)"
        rows_html += (
            f"<tr>"
            f"<td style='padding:.5rem .75rem;font-size:.88rem'>{label}</td>"
            f"<td style='padding:.5rem .75rem;text-align:right;font-size:.88rem'>{k}</td>"
            f"<td style='padding:.5rem .75rem;text-align:right;font-size:.88rem'>"
            f"{tp} of {n_pos}</td>"
            f"<td style='padding:.5rem .75rem;text-align:right;{prec_color}'>"
            f"{prec:.0%}</td>"
            f"<td style='padding:.5rem .75rem;text-align:right;font-size:.88rem'>"
            f"{rec:.0%}</td>"
            f"<td style='padding:.5rem .75rem;text-align:right;font-size:.88rem;"
            f"color:var(--muted)'>{lift:.1f}x</td>"
            f"</tr>"
        )

    table_html = (
        '<table style="width:100%;border-collapse:collapse">'
        "<thead><tr>"
        + "".join(
            f"<th style='text-align:{align};padding:.4rem .75rem;"
            f"font-size:.8rem;color:var(--muted);font-weight:600'>{h}</th>"
            for h, align in [
                ("Scenario", "left"),
                ("Review", "right"),
                ("Catch", "right"),
                ("Precision", "right"),
                ("Recall", "right"),
                ("vs. random", "right"),
            ]
        )
        + "</tr></thead>"
        f"<tbody>{rows_html}</tbody>"
        "</table>"
    )

    # Recall target callouts
    callout_parts = []
    for t in targets:
        rec_pct = int(t.get("target_recall", 0) * 100)
        k_need = t.get("plugins_to_review", 0)
        pct_eco = t.get("pct_of_ecosystem")
        tp_t = t.get("true_positives", 0)
        prec_t = t.get("precision", 0.0)
        eco_str = f" ({pct_eco:.1f}% of ecosystem)" if pct_eco is not None else ""
        callout_parts.append(
            f'<div style="padding:.5rem .75rem;background:var(--panel2);'
            f'border-radius:8px;font-size:.84rem">'
            f"<strong>{rec_pct}% recall</strong><br>"
            f'<span style="color:var(--muted)">Review top {k_need}{eco_str} → '
            f"catch {tp_t}/{n_pos} ({prec_t:.0%} precision)</span>"
            f"</div>"
        )
    callouts_html = (
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));'
        f'gap:.5rem;margin-top:.75rem">{"".join(callout_parts)}</div>'
        if callout_parts
        else ""
    )

    # Key headline finding (best scenario)
    best = scenarios[2] if len(scenarios) > 2 else (scenarios[-1] if scenarios else None)
    headline = ""
    if best:
        headline = (
            '<div style="margin-bottom:.75rem;padding:.7rem .9rem;'
            "background:rgba(82,196,26,.08);border:1px solid rgba(82,196,26,.25);"
            'border-radius:10px;font-size:.9rem">'
            f"<strong>As recorded for this split:</strong> reviewing the top "
            f"<strong>{best['k']}</strong> highest-scored plugins "
            f"({best['k'] / n_test * 100:.1f}% of the ecosystem) identifies "
            f"<strong>{best['true_positives']} of {n_pos}</strong> future advisory "
            f"plugins with <strong>{best['precision']:.0%} precision</strong> "
            f"&mdash; a <strong>{best['lift']:.0f}x</strong> improvement over random selection."
            "</div>"
        )

    return (
        "<div>"
        "<h4>Operational scenario analysis</h4>"
        + context
        + component_html
        + headline
        + table_html
        + callouts_html
        + '<p style="font-size:.78rem;color:var(--muted);margin-top:.6rem">'
        "Precision = fraction of flagged plugins that had a future advisory. "
        "Recall = fraction of all future advisory plugins that were flagged. "
        "vs. random = improvement over baseline rate of selecting plugins at random. "
        "Scenario rows rank plugin-month observations; the component-level cells above "
        "deduplicate to distinct plugins."
        "</p>"
        "</div>"
    )


def _render_confusion_matrix(confusion: Any) -> str:
    if not isinstance(confusion, list) or len(confusion) != 2:
        return f"<pre>{_escape(json.dumps(confusion, indent=2))}</pre>"
    rows: list[list[int]] = []
    for row in confusion:
        if not isinstance(row, list) or len(row) != 2:
            return f"<pre>{_escape(json.dumps(confusion, indent=2))}</pre>"
        try:
            rows.append([int(row[0]), int(row[1])])
        except (TypeError, ValueError):
            return f"<pre>{_escape(json.dumps(confusion, indent=2))}</pre>"

    tn, fp = rows[0]
    fn, tp = rows[1]
    return (
        '<div class="matrix-wrap">'
        '<div class="matrix-axis">Rows = actual class, columns = predicted class.</div>'
        '<table class="matrix-grid" aria-label="Confusion matrix">'
        "<thead>"
        '<tr><th class="corner">Actual vs Predicted</th><th>Negative</th><th>Positive</th></tr>'
        "</thead>"
        "<tbody>"
        f'<tr><th class="matrix-side">Negative</th><td class="matrix-cell--tn"><span class="matrix-count">{tn}</span><span class="matrix-label tip" data-tip="{_escape(_METRIC_TIPS["True negative"])}">True negative</span></td><td class="matrix-cell--fp"><span class="matrix-count">{fp}</span><span class="matrix-label tip" data-tip="{_escape(_METRIC_TIPS["False positive"])}">False positive</span></td></tr>'
        f'<tr><th class="matrix-side">Positive</th><td class="matrix-cell--fn"><span class="matrix-count">{fn}</span><span class="matrix-label tip" data-tip="{_escape(_METRIC_TIPS["False negative"])}">False negative</span></td><td class="matrix-cell--tp"><span class="matrix-count">{tp}</span><span class="matrix-label tip" data-tip="{_escape(_METRIC_TIPS["True positive"])}">True positive</span></td></tr>'
        "</tbody>"
        "</table>"
        "</div>"
    )


def _render_feature_selection_panel(fs: dict[str, Any]) -> str:
    """Render the feature selection results as a card body."""
    full_n = fs.get("full_model_feature_count", "?")
    full_ap = fs.get("full_model_average_precision")
    h3_ok = fs.get("h3_satisfied", False)
    h3_info = fs.get("h3_smallest_qualifying_subset")
    results = fs.get("subset_results", [])
    ranking = fs.get("feature_ranking", [])

    if h3_ok and h3_info:
        verdict_cls = "pill pill--warn"
        verdict = (
            f"H3 SATISFIED &#x2014; {h3_info['size']}-feature model retains "
            f"{h3_info['ap_retention'] * 100:.1f}% of full AP "
            f"({h3_info['average_precision']:.4f})"
        )
    else:
        verdict_cls = "pill pill--muted"
        verdict = "H3 not satisfied at evaluated subset sizes"

    rows_html = ""
    for res in results:
        label = _escape(res.get("subset_label", "?"))
        n = res.get("actual_feature_count", "?")
        ap = res.get("average_precision")
        ret = res.get("ap_retention_vs_full")
        h3_flag = res.get("meets_h3_threshold")
        ap_str = f"{ap:.4f}" if ap is not None else "n/a"
        ret_str = f"{ret * 100:.1f}%" if ret is not None else "—"
        h3_cell = (
            '<span style="color:#5ce0a0;font-weight:700">&#x2713;</span>'
            if h3_flag is True
            else ('<span style="color:var(--muted)">&#x2014;</span>' if h3_flag is False else "")
        )
        is_full = "full" in str(res.get("subset_label", ""))
        row_style = 'style="background:rgba(255,255,255,.04)"' if is_full else ""
        rows_html += (
            f"<tr {row_style}>"
            f"<td><code>{label}</code></td>"
            f"<td style='text-align:right'>{n}</td>"
            f"<td style='text-align:right'>{ap_str}</td>"
            f"<td style='text-align:right'>{ret_str}</td>"
            f"<td style='text-align:center'>{h3_cell}</td>"
            f"</tr>"
        )

    table_html = (
        '<table style="width:100%;border-collapse:collapse;font-size:.9rem;margin-top:.6rem">'
        "<thead><tr>"
        "<th style='text-align:left;padding:.3rem .5rem;color:var(--muted)'>Subset</th>"
        "<th style='text-align:right;padding:.3rem .5rem;color:var(--muted)'>Features</th>"
        "<th style='text-align:right;padding:.3rem .5rem;color:var(--muted)'>Avg Precision</th>"
        "<th style='text-align:right;padding:.3rem .5rem;color:var(--muted)'>% of Full</th>"
        "<th style='text-align:center;padding:.3rem .5rem;color:var(--muted)'>H3 &#x2265;90%</th>"
        "</tr></thead>"
        f"<tbody>{rows_html}</tbody>"
        "</table>"
    )

    all_features_html = ""
    if ranking:
        max_score = ranking[0].get("mean_abs_shap", 1.0) or 1.0
        for item in ranking:
            rank = item.get("rank", "")
            feat = str(item.get("feature", ""))
            score = item.get("mean_abs_shap", 0.0)
            bar_w = max(4, int(score / max_score * 180))
            feat_tip = _FEATURE_TIPS.get(feat, "")
            name_html = (
                f'<span class="tip" data-tip="{_escape(feat_tip)}">'
                f'<code style="flex:1;font-size:.82rem">{_escape(feat)}</code></span>'
                if feat_tip
                else f'<code style="flex:1;font-size:.82rem">{_escape(feat)}</code>'
            )
            # Items beyond 10 are hidden by default; JS toggles visibility
            # Use a single consistent style — JS overrides display only
            is_hidden = bool(rank and int(rank) > 10)
            li_style = (
                "display:none;align-items:center;gap:.5rem;padding:.25rem 0;"
                "border-bottom:1px solid rgba(255,255,255,.04)"
                if is_hidden
                else "display:flex;align-items:center;gap:.5rem;padding:.25rem 0;"
                "border-bottom:1px solid rgba(255,255,255,.04)"
            )
            all_features_html += (
                f'<li data-rank="{rank}" style="{li_style}">'
                f'<span style="color:var(--muted);width:1.6rem;text-align:right;font-size:.8rem">{rank}</span>'
                f"{name_html}"
                f'<span style="width:{bar_w}px;height:6px;background:#3266ad;'
                f'border-radius:3px;flex-shrink:0"></span>'
                f'<span style="color:var(--muted);font-size:.8rem;width:4.5rem;'
                f'text-align:right">{score:.5f}</span>'
                f"</li>"
            )

    # Show-more button controls — only rendered when there are more than 10 features
    n_features = len(ranking) if ranking else 0
    show_controls = ""
    if n_features > 10:
        steps = [s for s in [10, 15, 20, 30, 50, n_features] if s <= n_features]
        # deduplicate while preserving order
        seen: set[int] = set()
        steps = [s for s in steps if not (s in seen or seen.add(s))]  # type: ignore[func-returns-value]
        btn_style = (
            "background:none;border:1px solid var(--line);color:var(--muted);"
            "padding:.25rem .7rem;border-radius:6px;cursor:pointer;font-size:.8rem;"
            "margin:.1rem"
        )
        btns = "".join(
            f'<button type="button" style="{btn_style}" '
            f'onclick="fsShowTop(this,{s})">'
            f"{'All' if s == n_features else f'Top {s}'}"
            f"</button>"
            for s in steps
        )
        show_controls = (
            f'<div style="margin-top:.5rem;display:flex;align-items:center;'
            f'flex-wrap:wrap;gap:.2rem">'
            f'<span style="font-size:.78rem;color:var(--muted);margin-right:.3rem">Show:</span>'
            f"{btns}"
            f"</div>"
            f"<script>"
            f"function fsShowTop(btn,n){{"
            f'var ul=btn.closest(".panel").querySelector("ul");'
            f'ul.querySelectorAll("li[data-rank]").forEach(function(li){{'
            f'var r=parseInt(li.getAttribute("data-rank"));'
            f'li.style.display=r<=n?"flex":"none";}});'
            f'btn.closest("div").querySelectorAll("button")'
            f'.forEach(function(b){{b.style.fontWeight=b===btn?"700":"normal";}});'
            f'var h=btn.closest(".panel").querySelector("#fs-feat-title");'
            f'if(h){{h.firstChild.textContent=(n>={n_features}?"All "+{n_features}:"Top "+n)+" features by importance";}}'
            f"}}"
            f"</script>"
        )

    features_panel = (
        (
            f'<div class="panel" style="margin-top:.6rem">'
            f'<h4 id="fs-feat-title">Top {min(10, n_features)} features by importance'
            f'<span style="font-weight:normal;color:var(--muted);font-size:.82rem"> — hover a name for details</span></h4>'
            f'<ul style="list-style:none;padding:0;margin:0">{all_features_html}</ul>'
            f"{show_controls}"
            f"</div>"
        )
        if all_features_html
        else ""
    )

    return (
        f'<span class="{verdict_cls}" style="margin-bottom:.6rem;display:inline-block">'
        f"{verdict}</span>"
        f'<div class="metrics-row" style="margin:.6rem 0">'
        f'<div class="metric"><span class="metric__label">Full model features</span>'
        f'<span class="metric__value">{full_n}</span></div>'
        f'<div class="metric"><span class="metric__label">Full model AP</span>'
        f'<span class="metric__value">{f"{full_ap:.4f}" if full_ap is not None else "n/a"}</span></div>'
        f'<div class="metric"><span class="metric__label">H3 satisfied</span>'
        f'<span class="metric__value">{"Yes" if h3_ok else "No"}</span></div>'
        f"</div>"
        f'<div class="panel" style="margin-top:.6rem">'
        f"<h4>AP retention by feature subset</h4>{table_html}</div>" + features_panel
    )


_ALGO_LABELS: dict[str, str] = {
    "logistic": "Logistic Regression",
    "xgb": "XGBoost",
    "lgb": "LightGBM",
    "rf": "Random Forest",
}

_FEATURE_LABELS: dict[str, str] = {
    "advisory_only": "Advisory history only",
    "gharchive_only": "GHArchive only",
    "swh_only": "Software Heritage only",
    "advisory_gharchive": "Advisory + GHArchive",
    "advisory_swh": "Advisory + SWH",
    "gharchive_swh": "GHArchive + SWH",
    "full_no_time": "Full (no window features)",
    "full_cleaned": "Full (all features)",
}

_SPLIT_LABELS: dict[str, str] = {
    "time": "Time split",
    "gt": "Group-time split",
}

_ALGO_ORDER = ["logistic", "xgb", "lgb", "rf"]

_FEATURE_ORDER = [
    "advisory_only",
    "gharchive_only",
    "swh_only",
    "advisory_gharchive",
    "advisory_swh",
    "gharchive_swh",
    "full_no_time",
    "full_cleaned",
]

_SPLIT_ORDER = ["time", "gt"]


def _parse_model_dir(name: str) -> tuple[str, str, str] | None:
    """Parse a directory name into (algo, feature_set, split) or None."""
    stem = Path(name).name
    for algo in _ALGO_LABELS:
        prefix = f"{algo}_6m_"
        if not stem.startswith(prefix):
            continue
        rest = stem[len(prefix) :]
        for feat in _FEATURE_LABELS:
            if rest == feat:
                return (algo, feat, "time")
            if rest == f"{feat}_time":
                return (algo, feat, "time")
            if rest == f"{feat}_gt":
                return (algo, feat, "gt")
    return None


def _build_model_index(model_dir_options: list[str]) -> dict[tuple[str, str, str], str]:
    """Map (algo, feature_set, split) → directory path."""
    index: dict[tuple[str, str, str], str] = {}
    for d in model_dir_options:
        parsed = _parse_model_dir(d)
        if parsed is not None:
            index[parsed] = d
    return index


def _render_model_picker(values: dict[str, Any], model_dir_options: list[str]) -> str:
    """Three cascading dropdowns that resolve to a model directory."""
    index = _build_model_index(model_dir_options)
    current = values.get("model_out_dir") or ""
    parsed_current = _parse_model_dir(current)
    cur_algo = parsed_current[0] if parsed_current else ""
    cur_feature = parsed_current[1] if parsed_current else ""
    cur_split = parsed_current[2] if parsed_current else ""

    def _opt(val: str, label: str, selected: str) -> str:
        sel = " selected" if val == selected else ""
        return f'<option value="{_escape(val)}"{sel}>{_escape(label)}</option>'

    algo_opts = '<option value="">— choose —</option>' + "".join(
        _opt(a, _ALGO_LABELS[a], cur_algo) for a in _ALGO_ORDER
    )
    feat_opts = '<option value="">— choose —</option>' + "".join(
        _opt(f, _FEATURE_LABELS[f], cur_feature) for f in _FEATURE_ORDER
    )
    split_opts = '<option value="">— choose —</option>' + "".join(
        _opt(s, _SPLIT_LABELS[s], cur_split) for s in _SPLIT_ORDER
    )

    js_map = json.dumps(
        {f"{a}|{f}|{s}": d for (a, f, s), d in index.items()},
        ensure_ascii=False,
    )
    resolved_label = Path(current).name if current else ""
    resolved_html = (
        f'<code style="color:var(--accent)">{_escape(resolved_label)}</code>'
        if current
        else '<span style="color:var(--muted)">— select all three dimensions —</span>'
    )

    return (
        '<div class="form-grid" style="margin-top:.8rem">'
        f'<label>Algorithm<select id="pick-algo" onchange="updatePicker()">{algo_opts}</select></label>'
        f'<label>Feature set<select id="pick-feat" onchange="updatePicker()">{feat_opts}</select></label>'
        f'<label>Evaluation<select id="pick-split" onchange="updatePicker()">{split_opts}</select></label>'
        "</div>"
        '<div style="margin:.75rem 0;padding:.6rem .8rem;background:var(--panel2);'
        'border:1px solid var(--line);border-radius:10px;font-size:.9rem">'
        f'<span style="color:var(--muted)">Resolved model: </span>'
        f'<span id="pick-resolved">{resolved_html}</span></div>'
        f'<input type="hidden" id="pick-model-dir" name="model_out_dir" value="{_escape(current)}">'
        f"<script>const _PICKER_MAP={js_map};"
        "function updatePicker(){{"
        'const a=document.getElementById("pick-algo").value;'
        'const f=document.getElementById("pick-feat").value;'
        'const s=document.getElementById("pick-split").value;'
        'const key=a+"|"+f+"|"+s;'
        'const dir=_PICKER_MAP[key]||"";'
        'document.getElementById("pick-model-dir").value=dir;'
        'const lbl=dir?dir.split("/").pop():"";'
        'document.getElementById("pick-resolved").innerHTML=dir'
        '?`<code style="color:var(--accent)">${lbl}</code>`'
        ':`<span style="color:var(--muted)">— combination not yet available —</span>`;}}'
        "</script>"
    )


def _build_cs_explain_prompt(
    metrics: dict[str, Any],
    confirmed_rows: list[dict[str, Any]],
    unconfirmed_rows: list[dict[str, Any]],
    obs_date: str,
    window_end: str,
    n_total: int,
    n_confirmed: int,
    lift: float,
    base_rate: float,
    train_start: str,
    stem: str,
) -> str:
    """Build a focused LLM prompt for the case study explain feature."""
    prec = n_confirmed / n_total if n_total > 0 else 0.0
    lines: list[str] = [
        "You are a cybersecurity analyst assistant. The following are validated "
        "case study results for CANARY, a tool that predicts near-term Jenkins plugin "
        "advisory risk using publicly observable project signals. Please explain what "
        "these results mean for a security manager evaluating whether to use CANARY "
        "to prioritize plugin reviews in their Jenkins environment. Focus on:",
        "  1. What the precision and lift numbers mean in plain English",
        "  2. What the lead time results mean for proactive security planning",
        "  3. What the unconfirmed predictions represent and why they matter",
        "  4. Any important caveats about interpreting these results",
        "",
        "Keep the explanation to 3-5 short paragraphs. Write in plain prose — "
        "no markdown headers or bullet lists.",
        "",
        "=" * 60,
        f"MODEL: {stem}",
        f"Trained from: {train_start}  |  Observation date: {obs_date}",
        f"Prediction window: {obs_date} → {window_end}",
        "=" * 60,
        "",
        "CASE STUDY RESULTS:",
        f"  Top-{n_total} precision: {n_confirmed}/{n_total} ({prec:.0%})",
        f"  Lift vs random:         {lift:.1f}x",
        f"  Base rate:              {base_rate * 100:.2f}% of scored plugins",
        "",
    ]
    if confirmed_rows:
        lines.append(f"CONFIRMED PREDICTIONS ({len(confirmed_rows)}):")
        for r in confirmed_rows[:10]:
            sev = r.get("adv_sev") or ""
            lead = f"{r['days_to_adv']} days lead" if r.get("days_to_adv") else ""
            score = r.get("score", 0)
            lines.append(f"  {r['plugin_id']:<35} score={score:.1%}  {sev}  {lead}")
        if len(confirmed_rows) > 10:
            lines.append(f"  ... and {len(confirmed_rows) - 10} more confirmed")
        lines.append("")
    if unconfirmed_rows:
        lines.append(f"UNCONFIRMED / FORWARD-LOOKING ({len(unconfirmed_rows)}):")
        for r in unconfirmed_rows:
            score = r.get("score", 0)
            lines.append(f"  {r['plugin_id']:<35} score={score:.1%}")
        lines.append("")
    lines += ["=" * 60, "Please provide your plain-English explanation now."]
    return "\n".join(lines)


def _render_cs_explain_card(
    values: dict[str, Any],
    metrics: dict[str, Any] | None,
    confirmed_rows: list[dict[str, Any]],
    unconfirmed_rows: list[dict[str, Any]],
    obs_date: str,
    window_end: str,
    n_total: int,
    n_confirmed: int,
    lift: float,
    base_rate: float,
    train_start: str,
    stem: str,
    ai_result: str | None = None,
    ai_error: str | None = None,
    rate_limited: bool = False,
) -> str:
    """Render the AI explanation card for the case study tab."""
    import urllib.parse as _up

    if not metrics:
        return ""

    prompt = _build_cs_explain_prompt(
        metrics,
        confirmed_rows,
        unconfirmed_rows,
        obs_date,
        window_end,
        n_total,
        n_confirmed,
        lift,
        base_rate,
        train_start,
        stem,
    )
    claude_url = "https://claude.ai/new?q=" + _up.quote(prompt, safe="")
    chatgpt_url = "https://chatgpt.com/?q=" + _up.quote(prompt, safe="")

    _mdir_esc = _escape(values.get("model_out_dir") or "")
    _obs_esc = _escape(obs_date)
    btn_inpage = (
        '<form method="get" action="/" style="display:inline">'
        '<input type="hidden" name="tab" value="casestudy">'
        f'<input type="hidden" name="model_out_dir" value="{_mdir_esc}">'
        f'<input type="hidden" name="cs_obs_date" value="{_obs_esc}">'
        '<input type="hidden" name="cs_explain" value="1">'
        '<button type="submit"'
        ' style="background:rgba(120,80,220,.2);border:1px solid rgba(120,80,220,.4);'
        "color:#a78bfa;padding:.45rem .9rem;border-radius:8px;cursor:pointer;"
        'font-weight:600;font-size:.85rem">Explain now (AI)</button>'
        "</form>"
    )
    btn_inpage = _offline_or(btn_inpage)
    btn_copy = (
        '<button type="button"'
        ' onclick="(function(b){navigator.clipboard.writeText('
        "document.getElementById('csep').value)"
        ".then(function(){var o=b.textContent;b.textContent='Copied!';"
        "setTimeout(function(){b.textContent=o;},2000);})"
        ".catch(function(){document.getElementById('csep').select();"
        "document.execCommand('copy');});})(this)\""
        ' style="background:var(--accent);border:none;color:#fff;'
        "padding:.45rem .9rem;border-radius:8px;cursor:pointer;"
        'font-weight:600;font-size:.85rem">Copy prompt</button>'
    )
    btn_claude = (
        f'<a href="{claude_url}" target="_blank" rel="noopener noreferrer"'
        ' style="display:inline-flex;align-items:center;'
        "background:rgba(204,153,51,.15);border:1px solid rgba(204,153,51,.3);"
        "color:#cc9933;padding:.45rem .9rem;border-radius:8px;"
        'text-decoration:none;font-weight:600;font-size:.85rem">Open in Claude</a>'
    )
    btn_chatgpt = (
        f'<a href="{chatgpt_url}" target="_blank" rel="noopener noreferrer"'
        ' style="display:inline-flex;align-items:center;'
        "background:rgba(16,163,127,.12);border:1px solid rgba(16,163,127,.3);"
        "color:#10a37f;padding:.45rem .9rem;border-radius:8px;"
        'text-decoration:none;font-weight:600;font-size:.85rem">Open in ChatGPT</a>'
    )

    ai_panel = ""
    if rate_limited:
        ai_panel = (
            '<div style="margin-top:.8rem;padding:.7rem .9rem;'
            "background:rgba(220,80,60,.1);border:1px solid rgba(220,80,60,.3);"
            'border-radius:8px;font-size:.88rem;color:#e05c5c">'
            f"Rate limit reached — max {_EXPLAIN_RATE_MAX} AI explanations per hour. "
            "Use Copy or Open buttons to continue in your own AI session."
            "</div>"
        )
    elif ai_error:
        ai_panel = (
            '<div style="margin-top:.8rem;padding:.7rem .9rem;'
            "background:rgba(220,80,60,.1);border:1px solid rgba(220,80,60,.3);"
            'border-radius:8px;font-size:.88rem;color:#e05c5c">'
            f"AI explanation error: {_escape(ai_error)}"
            "</div>"
        )
    elif ai_result:

        def _md_simple(text: str) -> str:
            import re as _re

            t = _escape(text)
            t = _re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
            return t

        paras = "".join(
            f"<p style='margin:.5rem 0'>{_md_simple(p.strip())}</p>"
            for p in ai_result.split("\n\n")
            if p.strip()
        )
        ai_panel = (
            '<div style="margin-top:.8rem;padding:.8rem 1rem;'
            "background:rgba(120,80,220,.08);border:1px solid rgba(120,80,220,.25);"
            'border-radius:10px">'
            '<p style="font-size:.78rem;color:#a78bfa;font-weight:600;margin:0 0 .5rem">'
            "AI explanation (Claude)</p>"
            f"{paras}"
            "</div>"
        )

    byoai = (
        '<details style="margin-top:.9rem;border-top:1px solid var(--line);padding-top:.8rem">'
        '<summary style="cursor:pointer;font-size:.88rem;font-weight:600;color:var(--muted);'
        'padding:.2rem 0">Bring your own AI</summary>'
        '<p style="font-size:.82rem;color:var(--muted);margin:.5rem 0 .7rem">'
        "Copy the prompt and paste into any AI assistant.</p>"
        '<div style="display:flex;gap:.6rem;flex-wrap:wrap;margin-bottom:.6rem">'
        + btn_copy
        + btn_claude
        + btn_chatgpt
        + "</div>"
        '<textarea id="csep" readonly'
        ' style="width:100%;min-height:140px;background:var(--panel2);'
        "border:1px solid var(--line);border-radius:8px;padding:.6rem;"
        "font-family:var(--mono);font-size:.75rem;line-height:1.5;"
        'color:var(--text);resize:vertical;box-sizing:border-box">'
        f"{_escape(prompt)}</textarea>"
        "</details>"
    )
    tip = (
        '<p style="font-size:.76rem;color:var(--muted);margin-top:.5rem">'
        '"Explain now" uses the server API key (max 3/hr). '
        '"Open in" buttons use your own account with no limits. '
        "AI-generated explanations are provided for informational purposes only, "
        "may contain inaccuracies or omissions, and should not be relied upon as "
        "authoritative security guidance."
        "</p>"
    )

    return (
        '<section class="card" style="align-self:start">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">AI explanation</p>'
        "<h2>Explain these results</h2>"
        '<p class="kicker">Get a plain-English summary of what these '
        "case study results mean operationally.</p>"
        '</div><span class="pill pill--muted">Bring your own AI</span></div>'
        '<div style="display:flex;gap:.6rem;flex-wrap:wrap;margin:.7rem 0">'
        + btn_inpage
        + "</div>"
        + ai_panel
        + byoai
        + tip
        + "</section>"
    )


def _fmt_metric(value: Any, digits: int = 4) -> str:
    if value is None:
        return "—"
    try:
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return "—"


def _honest_run_label(run: dict[str, Any]) -> str:
    prefixes = run.get("include_prefixes")
    if prefixes:
        return ", ".join(str(p).rstrip("_") for p in prefixes)
    return "all features in dataset"


# Plain-language descriptions of the feature families that make up a
# rolling-backtest run name.  Keys are the family prefixes passed to
# ``tools/rolling_backtest.py --include-prefixes`` (trailing underscore
# stripped); values are (display name, what the family is composed of).
# Every family in ``canary.build.enrich_monthly.ALL_FAMILIES`` must have an
# entry — ``tests/test_webapp_honest.py`` guards that.
_HONEST_FAMILY_TIPS: dict[str, tuple[str, str]] = {
    "ghclock": (
        "Activity-recency clocks",
        "ghclock_ — nine day-resolution clocks from GH Archive events, measured at month end: "
        "days since the last human push, any push (bots included), release, pull request "
        "opened, PR merged, PR review, issue opened and tag created, plus a has-events flag. "
        "'Never' is encoded as a 3,650-day cap plus the flag, so a missing history can never "
        "look like recent activity.",
    ),
    "ghdyn": (
        "Contributor dynamics",
        "ghdyn_ — nine columns on who is doing the work, from GH Archive actors over trailing "
        "windows: active contributors in the last 3 and 12 months, newcomers and departures over "
        "12 months, turnover rate, event count, the top contributor's share of activity, a "
        "single-maintainer flag and a has-actors flag. Bot accounts are excluded.",
    ),
    "installs": (
        "Install base",
        "installs_ — ten columns from stats.jenkins.io monthly installation history: install "
        "count (raw and log10), share of all Jenkins installs, ecosystem percentile rank, 3- and "
        "12-month growth (clamped), ratio to the plugin's own peak, 12-month rank change, months "
        "of data and a has-data flag. Month T uses figures published through T-1 — what was "
        "knowable at scoring time.",
    ),
    "advhist": (
        "Advisory recurrence",
        "advhist_ — ten columns from the plugin's own advisory calendar: months since the last "
        "and first advisory, advisory months and advisory count to date, advisory months in the "
        "trailing 12 and 24 months, mean gap between advisories, size of the ecosystem batch the "
        "latest advisory arrived in, an exponential recency decay and a has-history flag.",
    ),
    "ghtext": (
        "Security vocabulary in project text",
        "ghtext_ — seven columns from the text of commits, pull requests and issues in GH "
        "Archive: days since the last security-vocabulary mention (CVE/CWE ids, 'vulnerability', "
        "XSS, CSRF, sanitize, disclosure, ...) and since the last CVE id, mention counts over 90 "
        "and 365 days, and has-mention flags. Generic 'fix' / 'bug' words are excluded.",
    ),
    "contagion": (
        "Shared-maintainer contagion",
        "contagion_ — eight columns from a maintainer graph rebuilt as-of each month from GH "
        "Archive actors (push, PR merge, release; trailing 24 months): the plugin's active "
        "maintainers, maintainers shared with other plugins, number of neighbouring plugins, "
        "neighbours with an advisory in the last 12 and 24 months, months since the latest "
        "neighbour advisory, and has-neighbour flags.",
    ),
    "swhdelta": (
        "Software Heritage visit deltas",
        "swhdelta_ — twelve columns comparing consecutive Software Heritage archive visits: "
        "visits to date, days since and between visits, commits added and commit rate per month, "
        "security-fix commits added, governance/tooling files adopted or dropped (SECURITY.md, "
        "Dependabot, GitHub Actions, Jenkinsfile, tests, ...), days since the last adoption, and "
        "presence flags. Changes between visits, not levels.",
    ),
    "advisory": (
        "Advisory history (base panel)",
        "advisory_ — the advisory columns built into the monthly panel: count to date, count this "
        "month, CVE count, maximum and mean CVSS to date, count with CVSS >= 7, days since the "
        "first and latest advisory, and advisory span.",
    ),
    "advisories": (
        "Advisory presence flags (base panel)",
        "advisories_ — whether the plugin has ever had an advisory and whether it had one in "
        "the trailing 365 days.",
    ),
    "gharchive": (
        "GH Archive activity (base panel)",
        "gharchive_ — the ~100 month-granularity GitHub activity columns of the base panel: "
        "event, push, pull-request, issue, release, tag, fork and watch counts over trailing 3- "
        "and 6-month windows, human vs bot splits, unique actors, PR merge and issue close "
        "rates and times, months since the last activity of each kind, and security / hotfix / "
        "dependency-bump keyword counts.",
    ),
    "swh": (
        "Software Heritage snapshot (base panel)",
        "swh_ — the ~37 archive-visit columns of the base panel, as of the most recent visit "
        "before the observation month: visit counts and archive age, commit count and days "
        "since the last commit, commit-hygiene rates (merge, conventional-commit, issue-reference, "
        "empty-message, weekend / late-night fractions), security-fix commit count, and the "
        "presence of governance and build files (README, SECURITY.md, Dependabot, GitHub "
        "Actions, Jenkinsfile, tests directory, ...).",
    ),
}

_HONEST_MODEL_TIPS: dict[str, str] = {
    "logistic": (
        "Logistic regression: inputs standardised, class-balanced weights, L2 regularisation "
        "(scikit-learn defaults, lbfgs solver). A linear model — each feature contributes a "
        "fixed, interpretable amount to the log-odds."
    ),
    "xgboost": (
        "XGBoost gradient-boosted trees: 500 trees, depth 6, no early stopping; registry "
        "defaults, not tuned on these folds. Captures interactions and thresholds."
    ),
    "lightgbm": (
        "LightGBM gradient-boosted trees with the registry defaults, not tuned on these folds. "
        "Included as a second tree family to check the result is not model-specific."
    ),
    "random_forest": (
        "Random forest: 500 trees, class-balanced, minimum 5 samples per leaf (registry defaults)."
    ),
}


def _honest_family_html(prefix: str) -> str:
    """Render one family prefix as a plain-language name with a hover description."""
    key = str(prefix).rstrip("_")
    entry = _HONEST_FAMILY_TIPS.get(key)
    if entry is None:
        return f"<code>{_escape(key)}</code>"
    name, tip = entry
    return f'<span class="tip tip--below" data-tip="{_escape(tip)}">{_escape(name)}</span>'


def _honest_run_label_html(run: dict[str, Any]) -> str:
    """HTML counterpart of _honest_run_label: family names with hover descriptions."""
    prefixes = run.get("include_prefixes")
    if prefixes:
        return " + ".join(_honest_family_html(str(p)) for p in prefixes)
    in_path = str(run.get("in_path") or "")
    dataset = in_path.replace("\\", "/").rsplit("/", 1)[-1] or "the input dataset"
    tip = (
        "No family filter was applied: every feature column present in "
        f"{dataset} was used (the base panel families plus any enrichment columns it carries)."
    )
    return f'<span class="tip tip--below" data-tip="{_escape(tip)}">all features in dataset</span>'


def _honest_model_html(model_name: Any) -> str:
    """The console's model badge (same colours as the ML tab) with a hover description."""
    name = str(model_name or "?")
    badge = _render_model_badge(name)
    tip = _HONEST_MODEL_TIPS.get(name)
    if not tip:
        return badge
    return f'<span class="tip tip--below tip--plain" data-tip="{_escape(tip)}">{badge}</span>'


def _render_honest_family_legend() -> str:
    """Collapsible legend listing every feature family (hover is not available on touch)."""
    items = "".join(
        f"<li style='margin:.25rem 0'><strong>{_escape(name)}</strong> "
        f"<code style='font-size:.8rem'>{_escape(key)}_</code>"
        f"<span style='color:var(--muted)'> — {_escape(tip.split(' — ', 1)[-1])}</span></li>"
        for key, (name, tip) in _HONEST_FAMILY_TIPS.items()
    )
    return (
        "<details style='margin:.6rem 0 0'>"
        "<summary style='cursor:pointer;color:var(--muted);font-size:.9rem'>"
        "What the feature-set names mean</summary>"
        f"<ul style='font-size:.88rem;margin:.5rem 0 0;padding-left:1.2rem'>{items}</ul>"
        "</details>"
    )


def _pill_with_tip(label: str, cls: str, tip_key: str) -> str:
    """A status pill wrapped in the console's hover description (no underline)."""
    pill = f"<span class='pill {cls}'>{_escape(label)}</span>"
    tip = _METRIC_TIPS.get(tip_key, "")
    if not tip:
        return pill
    return f'<span class="tip tip--below tip--plain" data-tip="{_escape(tip)}">{pill}</span>'


def _honest_window_pill(run: dict[str, Any]) -> str:
    """Pill for where a run's folds sit relative to the out-of-time boundary."""
    kind = str(run.get("window_kind") or "development")
    label, cls, tip_key = {
        "out_of_time": ("out-of-time", "pill--good", "Out-of-time window"),
        "mixed": ("dev + out-of-time", "pill--good", "Dev + out-of-time window"),
    }.get(kind, ("development", "pill--muted", "Development window"))
    html_out = _pill_with_tip(label, cls, tip_key)
    if run.get("sensitivity"):
        html_out += " " + _pill_with_tip("sensitivity", "pill--warn", "Sensitivity run")
    return html_out


def _is_primary_run(run: dict[str, Any], kind: str) -> bool:
    return (
        bool(run.get("embargo"))
        and not run.get("sensitivity")
        and str(run.get("window_kind") or "development") == kind
        and bool((run.get("pooled") or {}).get("roc_auc"))
    )


def _render_honest_oot_card(runs: list[dict[str, Any]]) -> str:
    """The pre-registered out-of-time result: every primary OOT run, with the
    development-era number of the same configuration beside it."""
    oot = [r for r in runs if _is_primary_run(r, "out_of_time")]
    if not oot:
        return ""

    def _config(r: dict[str, Any]) -> tuple[tuple[str, ...], str]:
        return (tuple(str(p) for p in r.get("include_prefixes") or ()), str(r.get("model_name")))

    dev_by_config = {_config(r): r for r in runs if _is_primary_run(r, "development")}
    rows = []
    for r in oot:
        pooled = r.get("pooled") or {}
        roc = (r.get("summary") or {}).get("roc_auc") or {}
        dev = dev_by_config.get(_config(r))
        dev_roc = _fmt_metric(((dev or {}).get("pooled") or {}).get("roc_auc"), 3) if dev else "—"
        rows.append(
            "<tr>"
            f"<td style='padding:.4rem .6rem'><strong>{_honest_run_label_html(r)}</strong>"
            f"<br><span style='color:var(--muted);font-size:.82rem'>{_escape(r.get('run_name'))}</span></td>"
            f"<td style='padding:.4rem .6rem;white-space:nowrap'>{_honest_model_html(r.get('model_name'))}</td>"
            f"<td style='padding:.4rem .6rem;text-align:right'><strong>{_fmt_metric(pooled.get('roc_auc'), 3)}</strong></td>"
            f"<td style='padding:.4rem .6rem;text-align:right'>{dev_roc}</td>"
            f"<td style='padding:.4rem .6rem;text-align:right'>{_fmt_metric(pooled.get('ap_lift_over_base_rate'), 2)}×</td>"
            f"<td style='padding:.4rem .6rem;text-align:right'>{_fmt_metric(roc.get('min'), 3)} – {_fmt_metric(roc.get('max'), 3)}</td>"
            "</tr>"
        )
    first = oot[0]
    summary = first.get("summary") or {}
    n_pos = f"{summary.get('total_test_positives') or 0:,}"
    n_rows = f"{summary.get('total_test_rows') or 0:,}"
    return (
        "<div class='card' style='margin-bottom:1rem'>"
        "<p class='eyebrow'>Pre-registered out-of-time result</p>"
        "<p style='color:var(--muted);font-size:.92rem;margin:.1rem 0 .6rem'>Configurations frozen "
        "before the holdout labels were built, each run once on months whose labels no modelling "
        f"decision ever saw ({_escape(summary.get('fold_count'))} folds, {_escape(n_rows)} test rows, "
        f"<a href='/?tab=outcomes' style='color:var(--accent)'>{_escape(n_pos)} advisory "
        "outcomes</a>). The first recorded run is the result; the "
        "development-era pooled ROC-AUC of the same configuration is shown for comparison.</p>"
        "<table style='width:100%;border-collapse:collapse;font-size:.92rem'>"
        "<thead><tr>"
        f"<th style='text-align:left;padding:.4rem .6rem'>{_tip('Feature set')}</th>"
        f"<th style='text-align:left;padding:.4rem .6rem'>{_tip('Model')}</th>"
        f"<th style='text-align:right;padding:.4rem .6rem'>{_tip('Out-of-time ROC-AUC')}</th>"
        f"<th style='text-align:right;padding:.4rem .6rem'>{_tip('Development ROC-AUC')}</th>"
        f"<th style='text-align:right;padding:.4rem .6rem'>{_tip('AP lift')}</th>"
        f"<th style='text-align:right;padding:.4rem .6rem'>{_tip('Fold ROC range')}</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _render_honest_uncertainty_card(
    runs: list[dict[str, Any]], uncertainty: dict[str, Any] | None
) -> str:
    """Bootstrap intervals and calibration for the honest-layer runs, from
    results/honest_uncertainty.json (tools/honest_uncertainty.py). Nothing here is
    retrained; the point estimates are the recorded pooled values."""
    if not uncertainty or not uncertainty.get("runs"):
        return ""
    by_name = {str(r.get("run_name")): r for r in runs}
    rows = []
    for item in uncertainty["runs"]:
        run = by_name.get(str(item.get("run")))
        label = _honest_run_label_html(run) if run else _escape(item.get("run"))
        model = _honest_model_html(run.get("model_name")) if run else ""
        kind = "holdout" if str(item.get("run", "")).startswith("oot_") else "development"
        point = item.get("point") or {}
        boot = item.get("bootstrap") or {}
        cal = item.get("calibration") or {}
        roc_ci = boot.get("roc_auc") or {}
        lift_ci = boot.get("ap_lift_over_base_rate") or {}
        rows.append(
            "<tr>"
            f"<td style='padding:.4rem .6rem'><strong>{label}</strong> {model}"
            f"<br><span style='color:var(--muted);font-size:.82rem'>{_escape(item.get('run'))} · {kind}, "
            f"{int(item.get('n_rows') or 0):,} rows, {int(item.get('n_positive') or 0)} positives</span></td>"
            f"<td style='padding:.4rem .6rem;text-align:right'><strong>{_fmt_metric(point.get('roc_auc'), 3)}</strong></td>"
            f"<td style='padding:.4rem .6rem;text-align:right;white-space:nowrap'>{_fmt_metric(roc_ci.get('ci95_low'), 3)} – {_fmt_metric(roc_ci.get('ci95_high'), 3)}</td>"
            f"<td style='padding:.4rem .6rem;text-align:right'>{_fmt_metric(point.get('ap_lift_over_base_rate'), 2)}×</td>"
            f"<td style='padding:.4rem .6rem;text-align:right;white-space:nowrap'>{_fmt_metric(lift_ci.get('ci95_low'), 2)} – {_fmt_metric(lift_ci.get('ci95_high'), 2)}</td>"
            f"<td style='padding:.4rem .6rem;text-align:right;white-space:nowrap'>{_fmt_metric(cal.get('mean_predicted'), 2)} / {_fmt_metric(cal.get('observed_rate'), 3)}</td>"
            f"<td style='padding:.4rem .6rem;text-align:right'>{_fmt_metric(cal.get('brier_skill_score'), 1)}</td>"
            f"<td style='padding:.4rem .6rem;text-align:right'>{_fmt_metric(cal.get('ece_quantile_bins'), 2)}</td>"
            "</tr>"
        )
    return (
        "<div class='card' style='margin-bottom:1rem'>"
        "<p class='eyebrow'>Uncertainty and calibration</p>"
        "<p style='color:var(--muted);font-size:.92rem;margin:.1rem 0 .6rem'>Intervals come from a "
        "bootstrap that resamples plugins with replacement over the recorded test predictions "
        f"({int(uncertainty.get('resamples') or 0):,} draws); nothing is retrained. On the development "
        "folds every declared configuration's interval clears the 0.55 criterion. On the holdout, with "
        "127 positives, the intervals are wide: the champion clears 0.55, the runner-up by a hair, and "
        "the baseline's interval includes it. The scores themselves are not probabilities: balanced "
        "class weights put the champion's mean score near 0.5 against an observed rate near 0.01 "
        "(negative Brier skill), so every number on this site is a rank and the score column is "
        "shown for completeness only.</p>"
        "<table style='width:100%;border-collapse:collapse;font-size:.9rem'>"
        "<thead><tr>"
        f"<th style='text-align:left;padding:.4rem .6rem'>{_tip('Feature set')}</th>"
        f"<th style='text-align:right;padding:.4rem .6rem'>{_tip('Pooled ROC-AUC')}</th>"
        f"<th style='text-align:right;padding:.4rem .6rem'>{_tip('95% interval')}</th>"
        f"<th style='text-align:right;padding:.4rem .6rem'>{_tip('AP lift')}</th>"
        f"<th style='text-align:right;padding:.4rem .6rem'>{_tip('95% interval')}</th>"
        f"<th style='text-align:right;padding:.4rem .6rem'>mean {_tip('Score')} / observed rate</th>"
        f"<th style='text-align:right;padding:.4rem .6rem'>{_tip('Brier skill')}</th>"
        f"<th style='text-align:right;padding:.4rem .6rem'>{_tip('ECE')}</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
        "<p style='color:var(--muted);font-size:.82rem;margin:.6rem 0 0'>Produced by "
        "<code>tools/honest_uncertainty.py</code>; the reliability figure is "
        "<code>tools/make_figures.py --only honest_reliability</code>.</p>"
        "</div>"
    )


def _render_honest_fold_table(run: dict[str, Any]) -> str:
    rows = []
    for fold in run.get("folds") or []:
        rows.append(
            "<tr>"
            f"<td style='padding:.35rem .6rem'>{_escape(fold.get('test_start_month'))}"
            f" – {_escape(fold.get('test_end_month'))}</td>"
            f"<td style='padding:.35rem .6rem'>{_escape(fold.get('label_as_of_month') or '—')}</td>"
            f"<td style='padding:.35rem .6rem;text-align:right'>{_escape(fold.get('test_positive_count'))}"
            f" / {_escape(fold.get('test_row_count'))}</td>"
            f"<td style='padding:.35rem .6rem;text-align:right'>{_fmt_metric(fold.get('roc_auc'), 3)}</td>"
            f"<td style='padding:.35rem .6rem;text-align:right'>{_fmt_metric(fold.get('average_precision'))}</td>"
            f"<td style='padding:.35rem .6rem;text-align:right'>{_fmt_metric(fold.get('ap_lift_over_base_rate'), 2)}×</td>"
            "</tr>"
        )
    if not rows:
        return ""
    return (
        "<details style='margin:.4rem 0 .8rem'>"
        f"<summary style='cursor:pointer;color:var(--muted);font-size:.9rem'>"
        f"Per-fold detail ({len(run.get('folds') or [])} folds)</summary>"
        "<table style='width:100%;border-collapse:collapse;font-size:.88rem;margin-top:.5rem'>"
        "<thead><tr>"
        f"<th style='text-align:left;padding:.35rem .6rem'>{_tip('Test window')}</th>"
        f"<th style='text-align:left;padding:.35rem .6rem'>{_tip('Labels as-of')}</th>"
        f"<th style='text-align:right;padding:.35rem .6rem'>{_tip('Positives / rows')}</th>"
        f"<th style='text-align:right;padding:.35rem .6rem'>{_tip('ROC-AUC', 'ROC AUC')}</th>"
        f"<th style='text-align:right;padding:.35rem .6rem'>{_tip('Avg precision', 'Average Precision')}</th>"
        f"<th style='text-align:right;padding:.35rem .6rem'>{_tip('AP lift')}</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></details>"
    )


def _honest_config_text(run: dict[str, Any]) -> str:
    """Plain-text (SVG-safe) configuration label: family names and model.

    A run with no family filter was trained on a pre-filtered dataset, so the
    dataset's family suffix (``plugins.monthly.labeled.<family>.jsonl``) or
    an explicit ``label`` names it instead of "all features"."""
    model = str(run.get("model_name") or "?")
    model_label = _MODEL_LABELS.get(model.lower(), (model, ""))[0]
    if run.get("label"):
        return f"{run['label']} · {model_label}"
    prefixes = run.get("include_prefixes")
    if prefixes:
        families = " + ".join(
            _HONEST_FAMILY_TIPS.get(str(p).rstrip("_"), (str(p).rstrip("_"), ""))[0]
            for p in prefixes
        )
    else:
        dataset = str(run.get("in_path") or "").replace("\\", "/").rsplit("/", 1)[-1]
        stem = dataset.removesuffix(".jsonl").removeprefix("plugins.monthly.labeled").strip(".")
        family = stem.removesuffix("_only")
        if stem.endswith("_only") and family in _HONEST_FAMILY_TIPS:
            families = _HONEST_FAMILY_TIPS[family][0]
        else:
            families = stem.replace("_", " ").replace(".", " ") or "all features"
    return f"{families} · {model_label}"


def _render_honest_leakage_card(
    pairs: list[dict[str, Any]],
    *,
    eyebrow: str = "The turning point",
    title: str = "Same features, same test months, honest labels",
    intro: str = "",
) -> str:
    """Before-and-after of the label leak: the same configuration on the same
    test data, scored with stored labels and with the embargo applied.
    ``intro`` is trusted HTML placed before the standard explanation."""
    if not pairs:
        return ""

    def _items(metric: str) -> list[dict[str, Any]]:
        items = []
        for p in pairs:
            n_pos = (p.get("embargoed") or {}).get("n_positive")
            n_pos_str = f"{int(n_pos):,} positives" if n_pos else ""
            items.append(
                {
                    "label": f"{p.get('ecosystem')} · {_honest_config_text(p)}",
                    "sublabel": f"{p.get('layer')}, {p.get('folds')} fold"
                    f"{'s' if p.get('folds') != 1 else ''}, {n_pos_str}".rstrip(", "),
                    "stored": (p.get("stored") or {}).get(metric),
                    "embargoed": (p.get("embargoed") or {}).get(metric),
                }
            )
        return items

    roc_svg = charts.svg_paired_bars(_items("roc_auc"), metric_label="ROC-AUC", chance=0.5)
    ap_svg = charts.svg_paired_bars(_items("average_precision"), metric_label="Average precision")
    return (
        "<div class='card' style='margin-bottom:1rem'>"
        f"<p class='eyebrow'>{_escape(eyebrow)}</p>"
        f"<h3 style='margin:.1rem 0 .4rem'>{_escape(title)}</h3>"
        f"<p style='color:var(--muted);font-size:.92rem;margin:0 0 .8rem'>{intro}Each pair is one "
        "configuration scored twice on identical test data. <em>Stored labels</em> let a training "
        "label be set by an advisory published inside the test window; <em>embargoed</em> rebuilds "
        "every training label from advisories known before the fold's forecast date. The gap is "
        "the leak. Hover a bar for the value.</p>"
        f"<p style='margin:0 0 .2rem;font-size:.85rem;color:var(--muted)'>{_tip('ROC-AUC', 'ROC AUC')}"
        " — separation of advisory-bound plugins from the rest; 0.5 is chance</p>"
        f"{roc_svg}"
        f"<p style='margin:.8rem 0 .2rem;font-size:.85rem;color:var(--muted)'>{_tip('Average precision')}"
        " — concentration of advisories at the top of the ranked list</p>"
        f"{ap_svg}"
        "</div>"
    )


def _render_honest_timeline_card(viz: dict[str, Any]) -> str:
    """Per-fold ROC-AUC across the development sweep and the pre-registered holdout."""
    series = [dict(s, label=_honest_config_text(s)) for s in viz.get("timeline") or []]
    svg = charts.svg_timeline(
        series,
        criterion=float(viz.get("criterion") or 0.55),
        boundary_month=str(viz.get("boundary_month") or ""),
        width=1140,
    )
    if not svg:
        return ""
    n_folds = max((len(s.get("points") or []) for s in series), default=0)
    return (
        "<div class='card' style='margin-bottom:1rem'>"
        "<p class='eyebrow'>Every fold, one criterion</p>"
        f"<h3 style='margin:.1rem 0 .4rem'>ROC-AUC per fold across {n_folds} forecast dates</h3>"
        "<p style='color:var(--muted);font-size:.92rem;margin:0 0 .8rem'>Each point is one "
        "two-month test window scored by a model trained only on what was knowable at that "
        "date. The configurations were chosen on the development folds; the criterion was written "
        "down before the holdout labels were built; the holdout folds were run once. Larger "
        "markers are the recorded out-of-time folds. Hover a point for the fold's outcome count.</p>"
        f"{svg}</div>"
    )


def _render_honest_holdout_curves_card(
    curve_sets: list[dict[str, Any]], *, window_word: str = "holdout", unit: str = "plugin"
) -> str:
    """Cumulative gain and ROC curves over a run's fold predictions
    (``window_word`` names the folds in the prose: "holdout" or "development";
    ``unit`` the scored thing: "plugin" or "package")."""
    curve_sets = [c for c in curve_sets if (c.get("curves") or {}).get("pooled", {}).get("gain")]
    if not curve_sets:
        return ""
    gain_series = []
    for c in curve_sets:
        pooled = c["curves"]["pooled"]["gain"]
        gain_series.append(
            {
                "label": _honest_config_text(c["run"]),
                "fractions": pooled["fractions"],
                "captured": pooled["captured"],
            }
        )
    first = curve_sets[0]["curves"]
    fold_curves = [f["gain"] for f in first.get("folds") or [] if f.get("gain")]
    roc_folds = [
        {
            "label": f"{f['month']} ({f['n_positive']} outcomes)",
            "fpr": f["roc"]["fpr"],
            "tpr": f["roc"]["tpr"],
            "auc": f["roc"]["auc"],
        }
        for f in first.get("folds") or []
        if f.get("roc")
    ]
    gain_svg = charts.svg_gain(gain_series, fold_curves=fold_curves, unit=unit)
    roc_svg = charts.svg_roc(roc_folds)
    lookup = dict(zip(gain_series[0]["fractions"], gain_series[0]["captured"], strict=True))
    at_20 = lookup.get(0.2)
    headline = ""
    if at_20 is not None:
        per_fold = []
        for f in first.get("folds") or []:
            g = f.get("gain") or {}
            fold_lookup = dict(zip(g.get("fractions") or [], g.get("captured") or [], strict=True))
            if 0.2 in fold_lookup:
                per_fold.append(f"{round(fold_lookup[0.2] * 100)}%")
        per_fold_str = f" (by fold: {', '.join(per_fold)})" if per_fold else ""
        headline = (
            f"Reviewing the top 20% of {unit}s by score would have caught {round(at_20 * 100)}% "
            f"of the advisories that followed across the {window_word} folds{per_fold_str}, "
            "against a "
            f"base rate of {first.get('base_rate', 0) * 100:.1f}%. "
        )
    n_pos = f"{first.get('n_positive') or 0:,}"
    n_rows = f"{first.get('n_rows') or 0:,}"
    return (
        "<div class='card' style='margin-bottom:1rem'>"
        f"<p class='eyebrow'>What the {_escape(window_word)} ranking looks like</p>"
        f"<h3 style='margin:.1rem 0 .4rem'>Advisories caught vs {_escape(unit)}s reviewed"
        f"{', out-of-time' if window_word == 'holdout' else ''}</h3>"
        f"<p style='color:var(--muted);font-size:.92rem;margin:0 0 .8rem'>{_escape(headline)}"
        f"The thick line is the pooled ranking over every {_escape(window_word)} fold; thin lines "
        f"are the individual folds ({_escape(n_rows)} {_escape(unit)}-months, {_escape(n_pos)} advisory "
        "outcomes). The dashed diagonal is random order. Right: the ROC curve of each fold for "
        "the first configuration.</p>"
        "<div class='two-up' style='align-items:flex-start'>"
        f"<div style='flex:3 1 420px;min-width:300px'>{gain_svg}</div>"
        f"<div style='flex:2 1 300px;min-width:260px'>{roc_svg}</div>"
        "</div></div>"
    )


def _render_honest_ladder_card(viz: dict[str, Any]) -> str:
    """Which feature families survive the embargo, Jenkins beside PyPI."""
    ladders = [c for c in viz.get("ladders") or [] if c.get("items")]
    shared: set[tuple[str, ...]] = set()
    if len(ladders) > 1:
        keys = [{tuple(e["family"]) for e in c["items"]} for c in ladders]
        shared = set.intersection(*keys)
    columns = []
    for col in ladders:
        items = [
            {
                "label": _honest_config_text(e).split(" · ")[0],
                "sublabel": _MODEL_LABELS.get(
                    str(e.get("model_name") or "").lower(), (str(e.get("model_name") or ""), "")
                )[0]
                + (" · best combination" if e.get("champion") else ""),
                "value": e["roc_auc"],
                "highlight": tuple(e["family"]) in shared,
            }
            for e in col["items"]
        ]
        columns.append({"title": col.get("title", ""), "items": items})
    if not columns:
        return ""
    svg = charts.svg_family_ladder(
        columns, criterion=float(viz.get("criterion") or 0.55), width=1140
    )
    return (
        "<div class='card' style='margin-bottom:1rem'>"
        "<p class='eyebrow'>Which signals survive, by ecosystem</p>"
        "<h3 style='margin:.1rem 0 .4rem'>Pooled embargoed ROC-AUC per feature set</h3>"
        "<p style='color:var(--muted);font-size:.92rem;margin:0 0 .8rem'>Best model per feature "
        "set on the thirteen development folds, training labels rebuilt at every fold. Bars at "
        "or below chance are shown on purpose: knowing which signals do not carry forward is part "
        "of the result. The same advisory-history features sit at the bottom of the Jenkins "
        "ladder and at the top of the PyPI one (outlined bars are the family present in both), "
        "which is why the method is the contribution rather than any one feature family.</p>"
        f"{svg}</div>"
    )


def _render_honest_tab(runs: list[dict[str, Any]], viz: dict[str, Any] | None = None) -> str:
    """
    Render the Honest-evaluation tab: rolling-origin backtest results with
    the label embargo applied at every fold — the deployment-honest numbers,
    as opposed to the historical/diagnostic metrics on the ML tab.
    """
    intro = (
        "<div class='card' style='margin-bottom:1rem'>"
        "<h2 style='margin-top:0'>Honest evaluation — embargoed rolling backtests</h2>"
        "<p style='color:var(--muted)'>The metrics on the Machine-learning tab are "
        "<strong>historical / diagnostic</strong>: they use the standard chronological protocol, "
        "which lets training labels share advisory events with the test window and inflates "
        "apparent performance. The numbers below are <strong>deployment-honest</strong>: the same "
        "evaluation is repeated at many points in time (an expanding-window rolling backtest), and "
        "at every fold the training labels are rebuilt using only advisories published before that "
        "fold's scoring date (the label embargo). No training label ever depends on an advisory "
        "the model is later tested on. Pooled metrics combine every fold's test predictions — "
        "hundreds of advisory outcomes across 2023–2025 rather than one two-month window.</p>"
        "<p style='color:var(--muted);font-size:.9rem'>Runs marked <em>stored labels</em> use the "
        "historical (leaky) labels on the same folds, shown for contrast. Produced by "
        "<code>tools/rolling_backtest.py</code>.</p>"
        "<p style='color:var(--muted);font-size:.9rem;margin-bottom:0'>Feature-set names are the feature <em>families</em> a run was allowed to see — hover a name for what the family is made of, or expand the legend.</p>"
        + _render_honest_family_legend()
        + "</div>"
    )

    if not runs:
        return intro + (
            "<div class='card'><p style='color:var(--muted)'>No rolling backtest results found. "
            "Run <code>tools/rolling_backtest.py</code> and refresh this page.</p></div>"
        )

    champion = next((r for r in runs if _is_primary_run(r, "development")), None)
    champion_html = ""
    if champion:
        pooled = champion.get("pooled") or {}
        summary = champion.get("summary") or {}
        roc = summary.get("roc_auc") or {}
        champ_rows_str = f"{summary.get('total_test_rows') or 0:,}"
        champ_pos_str = f"{summary.get('total_test_positives') or 0:,}"
        champion_html = (
            "<div class='card' style='margin-bottom:1rem'>"
            "<p class='eyebrow'>Best embargoed development result</p>"
            f"<h3 style='margin:.1rem 0 .5rem'>{_honest_run_label_html(champion)} "
            f"<span style='color:var(--muted);font-weight:normal'>({_honest_model_html(champion.get('model_name'))})</span></h3>"
            "<div class='metrics-row'>"
            f"<div class='metric'><span class='metric__label'>{_tip('Pooled ROC-AUC')}</span>"
            f"<span class='metric__value'>{_fmt_metric(pooled.get('roc_auc'), 3)}</span></div>"
            f"<div class='metric'><span class='metric__label'>{_tip('Pooled avg precision', 'Pooled AP')}</span>"
            f"<span class='metric__value'>{_fmt_metric(pooled.get('average_precision'))}</span></div>"
            f"<div class='metric'><span class='metric__label'>{_tip('Lift over base rate', 'AP lift')}</span>"
            f"<span class='metric__value'>{_fmt_metric(pooled.get('ap_lift_over_base_rate'), 2)}×</span></div>"
            f"<div class='metric'><span class='metric__label'>{_tip('Fold ROC range')}</span>"
            f"<span class='metric__value'>{_fmt_metric(roc.get('min'), 3)} – {_fmt_metric(roc.get('max'), 3)}</span></div>"
            "</div>"
            f"<p style='color:var(--muted);font-size:.9rem;margin-bottom:0'>"
            f"{_escape(summary.get('fold_count'))} folds, "
            f"{_escape(champ_rows_str)} test rows, "
            f"{_escape(champ_pos_str)} advisory outcomes.</p>"
            "</div>"
        )

    body_rows = []
    for run in runs:
        pooled = run.get("pooled") or {}
        summary = run.get("summary") or {}
        roc = summary.get("roc_auc") or {}
        embargoed = bool(run.get("embargo"))
        positives_str = f"{summary.get('total_test_positives') or 0:,}"
        protocol = (
            _pill_with_tip("embargoed", "pill--muted", "Embargoed")
            if embargoed
            else _pill_with_tip("stored labels", "pill--warn", "Stored labels")
        )
        body_rows.append(
            "<tr>"
            f"<td style='padding:.45rem .6rem'><strong>{_honest_run_label_html(run)}</strong>"
            f"<br><span style='color:var(--muted);font-size:.82rem'>{_escape(run.get('run_name'))}</span></td>"
            f"<td style='padding:.45rem .6rem;white-space:nowrap'>{_honest_model_html(run.get('model_name'))}</td>"
            f"<td style='padding:.45rem .6rem'>{protocol}</td>"
            f"<td style='padding:.45rem .6rem;white-space:nowrap'>{_honest_window_pill(run)}</td>"
            f"<td style='padding:.45rem .6rem;text-align:right'>{_escape(summary.get('fold_count'))}</td>"
            f"<td style='padding:.45rem .6rem;text-align:right'>{_escape(positives_str)}</td>"
            f"<td style='padding:.45rem .6rem;text-align:right'><strong>{_fmt_metric(pooled.get('roc_auc'), 3)}</strong></td>"
            f"<td style='padding:.45rem .6rem;text-align:right'>{_fmt_metric(pooled.get('average_precision'))}</td>"
            f"<td style='padding:.45rem .6rem;text-align:right'>{_fmt_metric(pooled.get('ap_lift_over_base_rate'), 2)}×</td>"
            f"<td style='padding:.45rem .6rem;text-align:right'>{_fmt_metric(roc.get('mean'), 3)} "
            f"<span style='color:var(--muted);font-size:.82rem'>({_fmt_metric(roc.get('min'), 3)}–{_fmt_metric(roc.get('max'), 3)})</span></td>"
            "</tr>"
            f"<tr><td colspan='10' style='padding:0 .6rem'>{_render_honest_fold_table(run)}</td></tr>"
        )

    table = (
        "<div class='card' style='margin-bottom:1rem'>"
        "<h3 style='margin-top:0'>All rolling backtest runs</h3>"
        "<table style='width:100%;border-collapse:collapse;font-size:.92rem'>"
        "<thead><tr>"
        f"<th style='text-align:left;padding:.45rem .6rem'>{_tip('Feature set')}</th>"
        f"<th style='text-align:left;padding:.45rem .6rem'>{_tip('Model')}</th>"
        f"<th style='text-align:left;padding:.45rem .6rem'>{_tip('Protocol')}</th>"
        f"<th style='text-align:left;padding:.45rem .6rem'>{_tip('Window')}</th>"
        f"<th style='text-align:right;padding:.45rem .6rem'>{_tip('Folds')}</th>"
        f"<th style='text-align:right;padding:.45rem .6rem'>{_tip('Positives')}</th>"
        f"<th style='text-align:right;padding:.45rem .6rem'>{_tip('Pooled ROC-AUC')}</th>"
        f"<th style='text-align:right;padding:.45rem .6rem'>{_tip('Pooled AP')}</th>"
        f"<th style='text-align:right;padding:.45rem .6rem'>{_tip('AP lift')}</th>"
        f"<th style='text-align:right;padding:.45rem .6rem'>{_tip('Fold ROC mean (range)')}</th>"
        "</tr></thead>"
        f"<tbody>{''.join(body_rows)}</tbody></table></div>"
    )

    caveats = (
        "<div class='card'>"
        "<h3 style='margin-top:0'>How to read these numbers</h3>"
        "<p style='color:var(--muted);font-size:.92rem'>ROC-AUC measures how well the model "
        "separates advisory-bound plugins from the rest across all thresholds; 0.5 is chance. "
        "Average-precision lift compares ranking concentration against random selection at the "
        "~1.4% pooled base rate. Under the honest protocol the separation signal is real and "
        "consistent across model families, while top-of-list concentration remains modest — "
        "CANARY is a triage signal, not proof that a component is vulnerable. Feature sets whose "
        "pooled ROC-AUC sits at or below 0.5 (for example advisory-recurrence features) are shown "
        "deliberately: measuring which signals do <em>not</em> survive an honest evaluation is "
        "part of the research contribution.</p>"
        "</div>"
    )

    viz = viz or {}
    return (
        intro
        + _render_honest_leakage_card(viz.get("pairs") or [])
        + champion_html
        + _render_honest_timeline_card(viz)
        + _render_honest_oot_card(runs)
        + _render_honest_uncertainty_card(runs, viz.get("uncertainty"))
        + _render_honest_holdout_curves_card(viz.get("curves") or [])
        + _render_honest_ladder_card(viz)
        + table
        + caveats
    )


def _render_about_tab() -> str:
    """Render the About / Help tab — lightweight context for new visitors."""
    github_url = "https://github.com/timmybx/canary"

    signal_rows = "".join(
        f"<tr><td style='padding:.4rem .75rem;font-size:.88rem'><code>{sig}</code></td>"
        f"<td style='padding:.4rem .75rem;font-size:.88rem;color:var(--muted)'>{desc}</td></tr>"
        for sig, desc in [
            (
                "Activity-recency clocks",
                "Days since the last human push, any push, release, pull request, review, "
                "issue and tag, from GitHub Archive events. The strongest honest family.",
            ),
            (
                "Contributor dynamics",
                "Active, new and departed contributors over trailing windows; how "
                "concentrated the work is. Recent human attention raises advisory risk; "
                "bot-only activity does not.",
            ),
            (
                "Install base",
                "Jenkins install statistics: how many instances run the plugin and how "
                "that is trending.",
            ),
            (
                "Advisory history",
                "Previous Jenkins advisories. Below chance as a forward signal in Jenkins, "
                "strong in PyPI: ecosystem specific.",
            ),
            (
                "Governance and maintenance context",
                "SECURITY.md, Dependabot, changelog, CI workflows and dependency advisories, "
                "shown as supporting signals beside the score.",
            ),
        ]
    )

    return (
        '<div style="max-width:860px;margin:0 auto;display:grid;gap:1.2rem">'
        # ── What is CANARY ────────────────────────────────────────────────────
        '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">About this tool</p>'
        "<h2>What is CANARY?</h2>"
        "</div></div>"
        '<p style="margin-top:.6rem;line-height:1.7">CANARY (<em>Component Analytics &amp; '
        "Near-term Advisory Risk Yardstick</em>) predicts near-term security advisory risk for "
        "Jenkins plugins using publicly observable project signals. Rather than waiting for a "
        "vulnerability to be disclosed, CANARY estimates the likelihood that a plugin will "
        "appear in a Jenkins security advisory within the next six months — giving security "
        "teams a proactive prioritization signal.</p>"
        '<p style="margin-top:.6rem;line-height:1.7">This is a research prototype developed '
        "as part of a Doctor of Engineering praxis at "
        "<strong>The George Washington University</strong>. It is intended as a "
        "decision-support tool, not a replacement for security review.</p>"
        "</section>"
        # ── Quick start ───────────────────────────────────────────────────────
        '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">Getting started</p>'
        "<h2>Score a plugin in 30 seconds</h2>"
        "</div></div>"
        '<ol style="margin:.6rem 0 0;padding-left:1.4rem;line-height:2;font-size:.95rem">'
        "<li>Click the <strong>Score a plugin</strong> tab.</li>"
        "<li>Type a Jenkins plugin name in the <strong>Plugin ID</strong> field "
        "(autocomplete is populated from the live registry).</li>"
        "<li>Click <strong>Score plugin</strong>.</li>"
        "<li>Review the score, its feature drivers, and the plugin's <strong>honest track "
        "record</strong>: where it ranked at every past forecast date and whether an advisory "
        "followed. Use <strong>Explain now (AI)</strong> for a plain-English summary.</li>"
        "</ol>"
        "</section>"
        # ── Score meanings ────────────────────────────────────────────────────
        '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">Interpreting results</p>'
        "<h2>What the forecast means</h2>"
        "</div></div>"
        '<p style="margin-top:.4rem;font-size:.9rem;color:var(--muted)">'
        "The <strong>CANARY forecast</strong> is the frozen champion configuration applied to "
        "the newest month of the panel. Read it as a <strong>rank</strong>: where the plugin "
        "sits among every scored plugin, and what share of the panel scores above it. The score "
        "itself is the model's raw output, shown for completeness; it is a ranking value and not a "
        "probability (the honest-layer scores are not calibrated: see the uncertainty and "
        "calibration card on the Results tab). Across the pre-registered holdout, reviewing the top fifth of "
        "plugins by this ranking would have caught about half of the advisories that followed, "
        "so a high rank is a reason to look, not a finding that something is wrong.</p>"
        '<p style="margin-top:.6rem;font-size:.9rem;color:var(--muted)">'
        "Beneath the forecast, the <strong>honest track record</strong> shows the plugin's rank "
        "at every past forecast date and whether an advisory followed, and the "
        "<strong>current-state signals</strong> (maintenance, governance, SLSA, dependency "
        "advisories) describe the plugin today. Those signals are a practitioner's dashboard "
        "and are not part of the validated forecast.</p>"
        "</section>"
        # ── Signals ───────────────────────────────────────────────────────────
        '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">How it works</p>'
        "<h2>Key signals used</h2>"
        "</div></div>"
        '<p style="margin-top:.4rem;font-size:.9rem;color:var(--muted)">'
        "CANARY uses only publicly observable data — no private telemetry or credentials "
        "are required. Under honest evaluation the signals that carry forward are about "
        "<em>recency of human attention</em>: activity clocks and contributor dynamics from "
        "GitHub Archive events, and the plugin's install base. Repository-snapshot and "
        "advisory-history signals, which looked strongest under the original protocol, did "
        "not survive the label embargo in Jenkins.</p>"
        '<table style="width:100%;border-collapse:collapse;margin-top:.8rem">'
        "<thead><tr>"
        "<th style='text-align:left;padding:.4rem .75rem;color:var(--muted);font-size:.85rem'>Signal</th>"
        "<th style='text-align:left;padding:.4rem .75rem;color:var(--muted);font-size:.85rem'>What it captures</th>"
        "</tr></thead>"
        f"<tbody>{signal_rows}</tbody>"
        "</table>"
        "</section>"
        # ── Validation layers ─────────────────────────────────────────────────
        '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">How the numbers were validated</p>'
        "<h2>Four layers, one criterion</h2>"
        "</div></div>"
        '<p style="margin-top:.6rem;line-height:1.7;font-size:.95rem">'
        "Every number on this site comes from one of four evaluation layers, and the tabs are "
        "organized around them. The pre-registered success criterion is the same at every "
        "layer: pooled ROC-AUC of at least 0.55 with training labels rebuilt from advisories "
        "known before each forecast date (the <em>label embargo</em>). 0.50 is chance.</p>"
        '<ol style="margin:.6rem 0 0;padding-left:1.4rem;line-height:1.9;font-size:.95rem">'
        "<li><strong>Layer 1, chronological time split.</strong> One training/test cut with "
        "stored labels. This is where the project started and where a label leak inflated "
        "the headline (ROC-AUC 0.93 that fell to 0.48 once the labels were rebuilt). Kept on "
        "the <strong>Layer 1 diagnostics</strong> tab as the historical record.</li>"
        "<li><strong>Layer 2, group time split.</strong> Whole plugins withheld from training, "
        "the cold-start question. Also a Layer 1-era, stored-label result.</li>"
        "<li><strong>Layer 3, embargoed rolling backtest.</strong> Thirteen forecast dates "
        "from 2023 to 2025, training labels rebuilt at each one; the sweep on which the "
        "configurations were chosen. On the <strong>Results</strong> and <strong>Explore</strong> "
        "tabs.</li>"
        "<li><strong>Layer 4, pre-registered out-of-time holdout.</strong> Three later forecast "
        "dates whose labels had not been built when the configurations and the criterion "
        "were frozen; each run once, the first recorded run is the result. The official test, "
        "on the <strong>Results</strong> and <strong>Explore</strong> tabs.</li>"
        "</ol>"
        '<p style="margin-top:.6rem;line-height:1.7;font-size:.95rem">'
        "The honest result is <strong>weak but measurable discrimination</strong>: the champion "
        "configuration held ROC-AUC 0.670 on the holdout, and reviewing the top fifth of plugins "
        "by score would have caught about half the advisories that followed. That is a triage "
        "signal, not proof that a component is vulnerable.</p>"
        "</section>"
        # ── Limitations ───────────────────────────────────────────────────────
        '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">Limitations</p>'
        "<h2>What CANARY is not</h2>"
        "</div></div>"
        '<ul style="margin:.6rem 0 0;padding-left:1.4rem;line-height:2;font-size:.95rem">'
        "<li>CANARY is scoped to the <strong>Jenkins plugin ecosystem</strong> only — "
        "it does not score npm, PyPI, Maven, or other package registries. The "
        "<strong>PyPI cross-check</strong> tab replicates the validation protocol on PyPI to "
        "test whether the method travels; it is not a PyPI risk model.</li>"
        "<li>Scores reflect <strong>near-term advisory likelihood</strong>, not exploitability "
        "or severity in your specific environment.</li>"
        "<li>A low score does not mean a plugin is safe — it means CANARY sees no strong "
        "signal of an imminent advisory based on publicly observable data.</li>"
        "<li>Data is updated periodically, not in real time. "
        "Always consult the official "
        '<a href="https://www.jenkins.io/security/advisories/" target="_blank" '
        'rel="noopener noreferrer" style="color:var(--accent)">Jenkins security advisories</a> '
        "for the authoritative source.</li>"
        "</ul>"
        "</section>"
        # ── Learn more ────────────────────────────────────────────────────────
        '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">Learn more</p>'
        "<h2>Going deeper</h2>"
        "</div></div>"
        '<p style="margin-top:.6rem;line-height:1.7;font-size:.95rem">'
        "The full source code, data pipeline, and research documentation are available "
        "on GitHub. The praxis document provides a detailed description of the methodology, "
        "ablation results, and future research directions.</p>"
        '<div style="display:flex;gap:.75rem;flex-wrap:wrap;margin-top:.8rem">'
        f'<a href="{github_url}" target="_blank" rel="noopener noreferrer" '
        'style="display:inline-flex;align-items:center;gap:.5rem;'
        "background:rgba(111,177,255,.12);border:1px solid rgba(111,177,255,.3);"
        "color:var(--accent);padding:.55rem 1.1rem;border-radius:10px;"
        'text-decoration:none;font-weight:600;font-size:.92rem">'
        "&#128279; View on GitHub"
        "</a>"
        '<a href="https://www.jenkins.io/security/advisories/" target="_blank" '
        'rel="noopener noreferrer" '
        'style="display:inline-flex;align-items:center;gap:.5rem;'
        "background:rgba(255,255,255,.05);border:1px solid var(--line);"
        "color:var(--muted);padding:.55rem 1.1rem;border-radius:10px;"
        'text-decoration:none;font-weight:600;font-size:.92rem">'
        "Jenkins Security Advisories"
        "</a>"
        "</div>"
        "</section>"
        "</div>"
    )


# ---------------------------------------------------------------------------
# ML tab renderers (pure presentation; callers load and pass all data)
# ---------------------------------------------------------------------------


def _build_ml_explain_prompt(
    metrics: dict[str, Any],
    pk_data: dict[str, Any] | None,
    fs_data: dict[str, Any] | None,
    model_out_dir: str,
) -> str:
    """Build a focused LLM prompt from ML metrics for the ML tab explain feature."""
    parsed = _parse_model_dir(model_out_dir)
    algo = _ALGO_LABELS.get(parsed[0], parsed[0]) if parsed else "Unknown"
    feat_set = _FEATURE_LABELS.get(parsed[1], parsed[1]) if parsed else "Unknown"
    split = _SPLIT_LABELS.get(parsed[2], parsed[2]) if parsed else "Unknown"

    roc = metrics.get("roc_auc")
    ap = metrics.get("average_precision")
    n_test = metrics.get("test_row_count", 0)
    n_pos = metrics.get("test_positive_count", 0)
    base = n_pos / n_test if n_test > 0 else 0.0
    feat_cnt = metrics.get("feature_count", 0)
    model_nm = metrics.get("model_name", algo)

    ranking = metrics.get("ranking_metrics") or {}
    p10 = ranking.get("precision_at_10")
    p25 = ranking.get("precision_at_25")
    p50 = ranking.get("precision_at_50")
    p100 = ranking.get("precision_at_100")

    top_pos = metrics.get("top_positive_features") or []

    lines: list[str] = [
        "You are a cybersecurity analyst assistant. The following are machine learning "
        "evaluation results for CANARY, a tool that predicts near-term Jenkins plugin "
        "advisory risk. Please explain what these results mean for a security manager "
        "deciding whether to deploy this model in their Jenkins environment. Focus on:",
        "  1. Whether the model is reliable enough to act on",
        "  2. What the precision-at-K results mean for team sizing and workload",
        "  3. What the top features reveal about what drives advisory risk",
        "  4. Any important caveats about the evaluation design",
        "",
        "Keep the explanation to 3-5 short paragraphs. Write in plain prose — "
        "no markdown headers or bullet lists.",
        "",
        "=" * 60,
        f"MODEL: {model_nm} | Feature set: {feat_set} | Evaluation: {split}",
        f"Features used: {feat_cnt}",
        "=" * 60,
        "",
        "CORE METRICS:",
        f"  ROC-AUC:           {roc:.4f}" if roc else "  ROC-AUC:           n/a",
        f"  Average Precision: {ap:.4f}" if ap else "  Average Precision: n/a",
        f"  Test set:          {n_test:,} observations, {n_pos} advisory plugins",
        f"  Base rate:         {base * 100:.2f}% (random selection benchmark)",
        "",
    ]

    if p10 is not None or p25 is not None:
        lines.append("PRECISION AT K (top-K plugins reviewed per cycle):")
        for k, v in [("10", p10), ("25", p25), ("50", p50), ("100", p100)]:
            if v is not None:
                lift = v / base if base > 0 else 0
                lines.append(f"  Top {k:>3}: {v:.0%} precision  ({lift:.1f}x vs random)")
        lines.append("")

    if top_pos:
        lines.append("TOP RISK-INCREASING FEATURES (SHAP importance):")
        for item in top_pos[:5]:
            name = item.get("feature") or item.get("name", "")
            score = item.get("mean_abs_shap") or item.get("importance", 0.0)
            lines.append(f"  {name}: {score:.5f}")
        lines.append("")

    if pk_data:
        scenarios = pk_data.get("scenarios") or []
        best = next((s for s in scenarios if s.get("k") == 50), None)
        if best:
            lines.append(
                f"OPERATIONAL FINDING: reviewing the top {best['k']} plugins "
                f"({best['k'] / n_test * 100:.1f}% of ecosystem) catches "
                f"{best['true_positives']} of {n_pos} future advisory plugins "
                f"with {best['precision']:.0%} precision — "
                f"a {best['lift']:.0f}x improvement over random."
            )
            lines.append("")

    if fs_data:
        h3_ok = fs_data.get("h3_satisfied", False)
        h3_info = fs_data.get("h3_smallest_qualifying_subset")
        full_ap = fs_data.get("full_model_average_precision")
        if h3_ok and h3_info:
            lines.append(
                f"FEATURE SELECTION (H3): a {h3_info['size']}-feature subset retains "
                f"{h3_info['ap_retention'] * 100:.1f}% of full-model AP "
                f"({h3_info['average_precision']:.4f} vs {full_ap:.4f}) — "
                "H3 is satisfied."
            )
        else:
            lines.append(
                "FEATURE SELECTION (H3): no evaluated subset reached 90% of full-model AP — "
                "H3 is not satisfied at tested subset sizes."
            )
        lines.append("")

    lines += ["=" * 60, "Please provide your plain-English explanation now."]
    return "\n".join(lines)


def _render_ml_explain_card(
    values: dict[str, Any],
    metrics: dict[str, Any] | None,
    pk_data: dict[str, Any] | None,
    fs_data: dict[str, Any] | None,
    ai_result: str | None = None,
    ai_error: str | None = None,
    rate_limited: bool = False,
) -> str:
    """Render the AI explanation card for the ML tab."""
    import urllib.parse as _up

    model_out_dir = values.get("model_out_dir") or ""
    if not metrics or not model_out_dir:
        return ""

    prompt = _build_ml_explain_prompt(metrics, pk_data, fs_data, model_out_dir)
    claude_url = "https://claude.ai/new?q=" + _up.quote(prompt, safe="")
    chatgpt_url = "https://chatgpt.com/?q=" + _up.quote(prompt, safe="")

    _mdir_esc = _escape(model_out_dir)
    btn_inpage = (
        '<form method="get" action="/" style="display:inline">'
        '<input type="hidden" name="tab" value="ml">'
        f'<input type="hidden" name="model_out_dir" value="{_mdir_esc}">'
        '<input type="hidden" name="ml_explain" value="1">'
        '<button type="submit"'
        ' style="background:rgba(120,80,220,.2);border:1px solid rgba(120,80,220,.4);'
        "color:#a78bfa;padding:.45rem .9rem;border-radius:8px;cursor:pointer;"
        'font-weight:600;font-size:.85rem">Explain now (AI)</button>'
        "</form>"
    )
    btn_inpage = _offline_or(btn_inpage)
    btn_copy = (
        '<button type="button"'
        ' onclick="(function(b){navigator.clipboard.writeText('
        "document.getElementById('mlep').value)"
        ".then(function(){var o=b.textContent;b.textContent='Copied!';"
        "setTimeout(function(){b.textContent=o;},2000);})"
        ".catch(function(){document.getElementById('mlep').select();"
        "document.execCommand('copy');});})(this)\""
        ' style="background:var(--accent);border:none;color:#fff;'
        "padding:.45rem .9rem;border-radius:8px;cursor:pointer;"
        'font-weight:600;font-size:.85rem">Copy prompt</button>'
    )
    btn_claude = (
        f'<a href="{claude_url}" target="_blank" rel="noopener noreferrer"'
        ' style="display:inline-flex;align-items:center;'
        "background:rgba(204,153,51,.15);border:1px solid rgba(204,153,51,.3);"
        "color:#cc9933;padding:.45rem .9rem;border-radius:8px;"
        'text-decoration:none;font-weight:600;font-size:.85rem">Open in Claude</a>'
    )
    btn_chatgpt = (
        f'<a href="{chatgpt_url}" target="_blank" rel="noopener noreferrer"'
        ' style="display:inline-flex;align-items:center;'
        "background:rgba(16,163,127,.12);border:1px solid rgba(16,163,127,.3);"
        "color:#10a37f;padding:.45rem .9rem;border-radius:8px;"
        'text-decoration:none;font-weight:600;font-size:.85rem">Open in ChatGPT</a>'
    )

    # AI result panel
    ai_panel = ""
    if rate_limited:
        ai_panel = (
            '<div style="margin-top:.8rem;padding:.7rem .9rem;'
            "background:rgba(220,80,60,.1);border:1px solid rgba(220,80,60,.3);"
            'border-radius:8px;font-size:.88rem;color:#e05c5c">'
            f"Rate limit reached — max {_EXPLAIN_RATE_MAX} AI explanations per hour. "
            "Use Copy or Open buttons to continue in your own AI session."
            "</div>"
        )
    elif ai_error:
        ai_panel = (
            '<div style="margin-top:.8rem;padding:.7rem .9rem;'
            "background:rgba(220,80,60,.1);border:1px solid rgba(220,80,60,.3);"
            'border-radius:8px;font-size:.88rem;color:#e05c5c">'
            f"AI explanation error: {_escape(ai_error)}"
            "</div>"
        )
    elif ai_result:

        def _md_simple(text: str) -> str:
            import re as _re

            t = _escape(text)
            t = _re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
            return t

        paras = "".join(
            f"<p style='margin:.5rem 0'>{_md_simple(p.strip())}</p>"
            for p in ai_result.split("\n\n")
            if p.strip()
        )
        ai_panel = (
            '<div style="margin-top:.8rem;padding:.8rem 1rem;'
            "background:rgba(120,80,220,.08);border:1px solid rgba(120,80,220,.25);"
            'border-radius:10px">'
            '<p style="font-size:.78rem;color:#a78bfa;font-weight:600;margin:0 0 .5rem">'
            "AI explanation (Claude)</p>"
            f"{paras}"
            "</div>"
        )

    byoai = (
        '<details style="margin-top:.9rem;border-top:1px solid var(--line);padding-top:.8rem">'
        '<summary style="cursor:pointer;font-size:.88rem;font-weight:600;color:var(--muted);'
        'padding:.2rem 0">Bring your own AI</summary>'
        '<p style="font-size:.82rem;color:var(--muted);margin:.5rem 0 .7rem">'
        "Copy the prompt and paste into any AI assistant.</p>"
        '<div style="display:flex;gap:.6rem;flex-wrap:wrap;margin-bottom:.6rem">'
        + btn_copy
        + btn_claude
        + btn_chatgpt
        + "</div>"
        '<textarea id="mlep" readonly'
        ' style="width:100%;min-height:140px;background:var(--panel2);'
        "border:1px solid var(--line);border-radius:8px;padding:.6rem;"
        "font-family:var(--mono);font-size:.75rem;line-height:1.5;"
        'color:var(--text);resize:vertical;box-sizing:border-box">'
        f"{_escape(prompt)}</textarea>"
        "</details>"
    )
    tip = (
        '<p style="font-size:.76rem;color:var(--muted);margin-top:.5rem">'
        '"Explain now" uses the server API key (max 3/hr). '
        '"Open in" buttons use your own account with no limits. AI-generated explanations are provided for informational purposes only, may contain inaccuracies or omissions, and should not be relied upon as authoritative security guidance.'
        "</p>"
    )

    return (
        '<section class="card" style="align-self:start">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">AI explanation</p>'
        "<h2>Explain these results</h2>"
        '<p class="kicker">Get a plain-English summary of what these ML results '
        "mean operationally.</p>"
        '</div><span class="pill pill--muted">Bring your own AI</span></div>'
        '<div style="display:flex;gap:.6rem;flex-wrap:wrap;margin:.7rem 0">'
        + btn_inpage
        + "</div>"
        + ai_panel
        + byoai
        + tip
        + "</section>"
    )


def _render_ml_metrics(
    metrics: dict[str, Any] | None, pk_data: dict[str, Any] | None = None
) -> str:
    if not metrics:
        return '<p class="muted">Train a baseline or load metrics from an existing model run to surface results here.</p>'

    raw_ranking = metrics.get("ranking_metrics")
    ranking = raw_ranking if isinstance(raw_ranking, dict) else {}
    raw_positive = metrics.get("top_positive_features")
    positive = (
        [item for item in raw_positive if isinstance(item, dict)]
        if isinstance(raw_positive, list)
        else []
    )
    raw_negative = metrics.get("top_negative_features")
    negative = (
        [item for item in raw_negative if isinstance(item, dict)]
        if isinstance(raw_negative, list)
        else []
    )
    model_name = str(metrics.get("model_name") or "")
    is_xgb = model_name.lower() in {"xgboost", "lightgbm"}
    test_positive = _int_or_none(metrics.get("test_positive_count"))
    test_total = _int_or_none(metrics.get("test_row_count"))
    train_positive = _int_or_none(metrics.get("train_positive_count"))
    train_total = _int_or_none(metrics.get("train_row_count"))
    base_rate = (test_positive / test_total) if test_positive and test_total else 0.0

    feature_panel = _render_feature_columns_panel(metrics.get("feature_columns"))
    features_metric = (
        '<details class="metric metric--details">'
        "<summary>"
        '<span class="metric__label">Features</span>'
        f'<span class="metric__value">{_metric_value(metrics.get("feature_count"), digits=0)}</span>'
        '<span class="metric__hint">Click to show all</span>'
        "</summary>"
        f"{feature_panel}"
        "</details>"
        if feature_panel
        else f'<div class="metric"><span class="metric__label">Features</span><span class="metric__value">{_metric_value(metrics.get("feature_count"), digits=0)}</span></div>'
    )

    # Positive / negative feature lists with per-feature tooltips
    # XGBoost/LightGBM: positive = mean_shap > 0 (raises risk),
    #                    negative = mean_shap < 0 (lowers risk)
    # Logistic: positive coefficient vs negative coefficient
    pos_label = "Top risk-raising features" if is_xgb else "Top positive features"
    has_shap_direction = is_xgb and bool(negative)
    positive_items = (
        "".join(_render_feature_item(item, is_xgb) for item in positive[:10])
        or "<li>No features found.</li>"
    )
    negative_items = "".join(_render_feature_item(item, is_xgb) for item in negative[:10]) or (
        "<li>Retrain this model to generate SHAP direction data.</li>"
        if is_xgb
        else "<li>No negative coefficients found.</li>"
    )
    # Proxy panel for models trained before SHAP direction was added
    protective_note = (
        '<p class="small muted" style="margin-bottom:.5rem">'
        "Retrain this model to generate true SHAP direction data. "
        "Until then, lower-importance features are shown as a proxy.</p>"
        if is_xgb and not has_shap_direction
        else ""
    )

    # Train/test class balance note
    train_pct = (
        f"{train_positive / train_total * 100:.2f}%" if train_positive and train_total else "—"
    )
    test_pct = f"{base_rate * 100:.2f}%" if test_positive and test_total else "—"
    balance_note = (
        f'<p class="small muted" style="margin-top:.35rem">'
        f"Train positives: {train_positive:,} / {train_total:,} ({train_pct}) &nbsp;·&nbsp; "
        f"Test positives: {test_positive:,} / {test_total:,} ({test_pct})"
        f"</p>"
        if train_positive and train_total and test_positive and test_total
        else ""
    )

    target_label = (
        (metrics.get("target_col") or "")
        .replace("label_advisory_within_", "")
        .replace("m", " month")
    )
    test_month = metrics.get("test_start_month") or ""

    header_meta = (
        '<div style="display:flex;align-items:center;gap:.75rem;flex-wrap:wrap;margin-bottom:.9rem">'
        f"{_render_model_badge(model_name)}"
        + (
            f'<span class="small muted">Target: advisory within <strong>{_escape(target_label)}</strong></span>'
            if target_label
            else ""
        )
        + (
            f'<span class="small muted">Test from: <strong>{_escape(test_month)}</strong></span>'
            if test_month
            else ""
        )
        + (
            f'<span class="small muted">Trained from: <strong>{_escape(metrics.get("train_start_month") or "")}</strong></span>'
            if metrics.get("train_start_month")
            else (
                f'<span class="small muted">Train rows: <strong>{_metric_value(metrics.get("train_row_count"), digits=0)}</strong></span>'
                if metrics.get("train_row_count")
                else ""
            )
        )
        + "</div>"
    )

    operational_panel_html = (
        f'<div class="panel">{_render_operational_panel(pk_data)}</div>' if pk_data else ""
    )

    return (
        '<div class="result-stack">'
        f"{header_meta}"
        # Core metric tiles
        '<div class="metrics-row">'
        f'<div class="metric"><span class="metric__label">{_tip("ROC AUC")}</span><span class="metric__value metric__value--good">{_metric_value(metrics.get("roc_auc"))}</span></div>'
        f'<div class="metric"><span class="metric__label">{_tip("Average Precision")}</span><span class="metric__value metric__value--good">{_metric_value(metrics.get("average_precision"))}</span></div>'
        f'<div class="metric"><span class="metric__label">{_tip("Train rows", "Train rows")}</span><span class="metric__value">{_metric_value(metrics.get("train_row_count"), digits=0)}</span></div>'
        f'<div class="metric"><span class="metric__label">{_tip("Test rows", "Test rows")}</span><span class="metric__value">{_metric_value(metrics.get("test_row_count"), digits=0)}</span></div>'
        f"{features_metric}"
        "</div>"
        f"{balance_note}"
        f"{_render_base_rate_bar(test_positive, test_total)}"
        # Ranking precision
        f'<div class="panel">{_render_ranking_row(ranking, base_rate)}</div>'
        f"{operational_panel_html}"
        # Feature importance columns — two columns with distinct content
        '<div class="grid--two">'
        f'<div class="panel"><h4>{_escape(pos_label)}</h4>'
        f'<p class="small muted" style="margin-bottom:.5rem">Features whose higher values '
        "the model associates with <em>increased</em> near-term advisory risk. "
        "Sorted by SHAP magnitude.</p>"
        f'<ul class="bullet-list">{positive_items}</ul></div>'
        + (
            f'<div class="panel"><h4>Risk-reducing features</h4>'
            f"{protective_note}"
            f'<p class="small muted" style="margin-bottom:.5rem">'
            + (
                "Features where higher values are associated with <em>lower</em> advisory risk "
                "— governance artifacts, active maintenance signals, and hygiene indicators. "
                "Sorted by SHAP magnitude."
                if has_shap_direction
                else "Features whose higher values the model associates with <em>lower</em> predicted risk. "
                "For logistic regression, the direction reflects the signed coefficient. "
                "Correlated features can shift each other's signs."
            )
            + f'</p><ul class="bullet-list">{negative_items}</ul></div>'
        )
        + "</div>"
        # Classification report
        + _render_class_report(metrics.get("classification_report"), is_xgb)
        # Confusion matrix
        + f'<div class="panel"><h4>Confusion matrix</h4>{_render_confusion_matrix(metrics.get("confusion_matrix"))}</div>'
        "</div>"
    )


def _render_ml_tab(
    values: dict[str, Any],
    latest_metrics: dict[str, Any] | None,
    model_dir_options: list[str],
    pk_data: dict[str, Any] | None = None,
    fs_data: dict[str, Any] | None = None,
    ml_ai_result: str | None = None,
    ml_ai_error: str | None = None,
    ml_rate_limited: bool = False,
) -> str:
    """Read-only ML results tab — model selector + metrics display + feature selection.

    Pure presentation: precision@k (pk_data) and feature-selection (fs_data)
    payloads are loaded by the caller and passed in.
    """
    metrics = latest_metrics

    # ── Left column: structured model picker (GET form) ──────────────────────
    selector_card = "".join(
        [
            '<section class="card" style="align-self:start">',
            '<div class="card__header"><div>',
            '<p class="eyebrow">ML / evaluation</p>',
            "<h2>Select a model</h2>",
            '<p class="kicker">Choose algorithm, feature set, and evaluation strategy '
            "to view pre-computed metrics, feature importance, and feature selection results.</p>",
            '</div><span class="pill pill--muted">Results viewer</span></div>',
            '<form method="get" action="/">',
            '<input type="hidden" name="tab" value="ml">',
            _render_model_picker(values, model_dir_options),
            '<div style="margin-top:.9rem">',
            '<button type="submit">Load metrics</button>',
            "</div>",
            "</form>",
            "</section>",
        ]
    )

    # AI explain card — only shown when a model is selected
    ml_explain_card = _render_ml_explain_card(
        values,
        latest_metrics,
        pk_data,
        fs_data,
        ai_result=ml_ai_result,
        ai_error=ml_ai_error,
        rate_limited=ml_rate_limited,
    )
    left_col = '<div class="score-output">' + selector_card + ml_explain_card + "</div>"

    # ── Right column: metrics + feature selection ─────────────────────────────
    output_parts: list[str] = []

    status_text = '<p class="muted">Select a model directory on the left to view results.</p>'
    if metrics:
        source = str(Path(values["model_out_dir"]) / "metrics.json")
        status_text = f'<p class="small muted">Metrics source: <code>{_escape(source)}</code></p>'

    output_parts.append(
        '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">Model performance</p>'
        "<h2>Readable metrics</h2>"
        '</div><span class="pill pill--muted">Metrics view</span></div>'
        + status_text
        + _render_ml_metrics(metrics, pk_data=pk_data)
        + "</section>"
    )

    # Feature selection panel — shown when feature_selection.json exists
    model_dir_for_fs = values.get("model_out_dir") or ""
    if fs_data:
        output_parts.append(
            '<section class="card">'
            '<div class="card__header"><div>'
            '<p class="eyebrow">Feature selection</p>'
            "<h2>Principled feature selection (H3)</h2>"
            '<p class="kicker">SHAP-ranked feature subsets — smallest set retaining '
            "&#x2265;90% of full-model average precision.</p>"
            '</div><span class="pill pill--muted">Empirical H3 test</span></div>'
            + _render_feature_selection_panel(fs_data)
            + "</section>"
        )
    elif model_dir_for_fs:
        # Determine if this is a single-family model where selection isn't meaningful
        parsed = _parse_model_dir(model_dir_for_fs)
        single_family = parsed is not None and parsed[1] in {
            "advisory_only",
            "gharchive_only",
            "swh_only",
        }
        if single_family:
            fs_msg = (
                "Feature selection is not applicable for single-family feature sets — "
                "the model is already restricted to one signal family and there is "
                "nothing to select down from. Choose a multi-family or full-feature "
                "model to view feature selection results."
            )
        else:
            fs_msg = (
                "Feature selection has not yet been run for this model. "
                "Run <strong>canary train feature-select --model-dir "
                + _escape(model_dir_for_fs)
                + "</strong> to generate the H3 report."
            )
        output_parts.append(
            '<section class="card">'
            '<div class="card__header"><div>'
            '<p class="eyebrow">Feature selection</p>'
            "<h2>Principled feature selection (H3)</h2>"
            '</div><span class="pill pill--muted">'
            + ("Not applicable" if single_family else "Not yet run")
            + "</span></div>"
            f'<p class="muted" style="padding:.6rem 0">{fs_msg}</p>'
            "</section>"
        )

    right_col = '<div class="score-output">' + "".join(output_parts) + "</div>"

    return _LAYER1_BANNER + '<div class="grid--score">' + left_col + right_col + "</div>"


_LAYER1_BANNER = (
    "<div class='card' style='margin-bottom:1rem;border-color:rgba(230,160,30,.35)'>"
    "<p class='eyebrow' style='color:#e6a01e'>Layer 1 · stored labels · diagnostic</p>"
    "<p style='color:var(--muted);font-size:.92rem;margin:.2rem 0 0'>These models were trained "
    "and scored with the standard chronological split, where a training label can be set by an "
    "advisory published inside the test window. The headline numbers here do not survive the "
    "label embargo (the official configuration falls from ROC-AUC 0.93 to 0.48 on the same test "
    "months) and are kept as the historical record of how the leak was found. The deployment-"
    "honest results are on the <a href='/?tab=honest' style='color:var(--accent)'>Honest "
    "evaluation</a> tab.</p></div>"
)


# ---------------------------------------------------------------------------
# Case-study tab renderer (pure presentation; caller passes cs_view)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Explore tab: one layer, one configuration, the panels people ask for
# ---------------------------------------------------------------------------


def _render_explore_picker(view: dict[str, Any], model_dir_options: list[str]) -> str:
    layer = view["layer"]
    single = view.get("single")
    layer_opts = "".join(
        f'<option value="{_escape(lyr["key"])}"{" selected" if lyr is layer else ""}>'
        f"{_escape(lyr['label'])}</option>"
        for lyr in view["layers"]
    )
    label_css = (
        "font-size:.85rem;font-weight:600;color:var(--muted);display:block;margin:.6rem 0 .3rem"
    )
    sel_css = 'style="width:100%;max-width:100%"'
    if layer["kind"] == "rolling":
        run = view["run"]
        config_opts = "".join(
            f'<option value="{_escape(r.get("run_name"))}"{" selected" if r is run else ""}>'
            f"{_escape(_honest_config_text(r))}</option>"
            for r in layer["runs"]
        )
        fold_opts = '<option value="">All folds</option>' + "".join(
            f'<option value="{_escape(m)}"{" selected" if m == view["fold"] else ""}>'
            f"Fold {_escape(m)}</option>"
            for m in view["fold_months"]
        )
        third = (
            f'<div><label for="pick-fold" style="{label_css}">Fold</label>'
            f'<select id="pick-fold" name="fold" {sel_css}>{fold_opts}</select></div>'
        )
        note = (
            "Changing the layer reloads the configuration list; the fold filter applies to "
            "the case study below."
        )
        expander = ""
        pill = '<span class="pill pill--good">Embargoed labels at every fold</span>'
    else:
        current_stem = (single or {}).get("stem", "")
        curated = layer.get("models") or []
        config_opts = "".join(
            f'<option value="{_escape(m["stem"])}"{" selected" if m["stem"] == current_stem else ""}>'
            f"{_escape(m['label'])}</option>"
            for m in curated
        )
        if current_stem and current_stem not in {m["stem"] for m in curated}:
            config_opts += (
                f'<option value="{_escape(current_stem)}" selected>{_escape(current_stem)}</option>'
            )
        third = ""
        note = (
            "The configurations listed are the ones the praxis reports. Every other model "
            "directory in the historical sweep is reachable below."
        )
        picker_values = {"model_out_dir": (single or {}).get("model_out_dir", "")}
        expander = (
            "<details style='margin-top:.8rem'>"
            "<summary style='cursor:pointer;color:var(--muted);font-size:.9rem'>Browse all "
            f"{len(layer.get('all_models') or [])} historical configurations of this layer "
            "(algorithm × feature set × split)</summary>"
            '<form method="get" action="/">'
            '<input type="hidden" name="tab" value="explore">'
            + _render_model_picker(picker_values, model_dir_options)
            + '<div style="margin-top:.6rem"><button type="submit">Show this model</button></div>'
            "</form></details>"
        )
        pill = '<span class="pill pill--warn">Stored labels · diagnostic</span>'
    return (
        '<section class="card" style="margin-bottom:1rem">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">Explore</p>'
        "<h2>Pick a validation layer and a configuration</h2>"
        f'<p class="kicker">{_escape(layer["blurb"])}</p>'
        f"</div>{pill}</div>"
        '<form method="get" action="/" style="display:grid;grid-template-columns:'
        'repeat(auto-fit,minmax(240px,1fr));gap:.6rem 1rem;align-items:end">'
        '<input type="hidden" name="tab" value="explore">'
        f'<div><label for="pick-layer" style="{label_css}">Validation layer</label>'
        f'<select id="pick-layer" name="layer" {sel_css} onchange="this.form.submit()">'
        f"{layer_opts}</select></div>"
        f'<div><label for="pick-run" style="{label_css}">Configuration</label>'
        f'<select id="pick-run" name="run" {sel_css}>{config_opts}</select></div>'
        f"{third}"
        '<div><button type="submit" style="margin-top:.6rem">Show</button></div>'
        "</form>"
        f"<p style='color:var(--muted);font-size:.82rem;margin:.6rem 0 0'>{_escape(note)}</p>"
        f"{expander}"
        "</section>"
    )


def _render_explore_single_metrics_card(single: dict[str, Any]) -> str:
    """Readable metrics for one single-split model directory."""
    m = single["metrics"]
    n_pos = int(m.get("test_positive_count") or 0)
    n_rows = int(m.get("test_row_count") or 0)
    base_rate = n_pos / n_rows if n_rows else 0.0
    ap = _float_or_none(m.get("average_precision"))
    lift = (ap / base_rate) if (ap is not None and base_rate > 0) else None
    label_pill = (
        '<span class="pill pill--good">embargoed retrain</span>'
        if single.get("embargoed")
        else '<span class="pill pill--warn">stored labels</span>'
    )
    split = str(m.get("split_strategy") or "")
    window = (
        f"test from {_escape(m.get('test_start_month'))}"
        + (f" to {_escape(m['test_end_month'])}" if m.get("test_end_month") else "")
        + (
            f", labels as of {_escape(m['label_as_of_month'])}"
            if m.get("label_as_of_month")
            else ""
        )
    )
    ranking = m.get("ranking_metrics") or {}
    return (
        '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">Readable metrics</p>'
        f"<h2><code>{_escape(single['stem'])}</code></h2>"
        f'<p class="kicker">{_render_model_badge(str(m.get("model_name") or ""))} '
        f"{_escape(_SPLIT_LABELS.get(split, split))}, {window}; {n_rows:,} test rows, "
        f"{n_pos:,} advisory outcomes ({base_rate:.1%} base rate), "
        f"{_escape(m.get('feature_count'))} features.</p>"
        f"</div>{label_pill}</div>"
        "<div class='metrics-row'>"
        f"<div class='metric'><span class='metric__label'>{_tip('ROC-AUC', 'ROC AUC')}</span>"
        f"<span class='metric__value'>{_fmt_metric(m.get('roc_auc'), 3)}</span></div>"
        f"<div class='metric'><span class='metric__label'>{_tip('Avg precision', 'Average Precision')}</span>"
        f"<span class='metric__value'>{_fmt_metric(ap)}</span></div>"
        f"<div class='metric'><span class='metric__label'>{_tip('Lift over base rate', 'AP lift')}</span>"
        f"<span class='metric__value'>{_fmt_metric(lift, 2)}×</span></div>"
        "</div>"
        f"<div style='margin-top:.8rem'>{_render_ranking_row(ranking, base_rate)}</div>"
        "</section>"
    )


def _render_explore_metrics_card(view: dict[str, Any]) -> str:
    run = view["run"]
    pooled = run.get("pooled") or {}
    summary = run.get("summary") or {}
    roc = summary.get("roc_auc") or {}
    n_rows = f"{summary.get('total_test_rows') or 0:,}"
    n_pos = f"{summary.get('total_test_positives') or 0:,}"
    outcomes = f"{_escape(n_pos)} advisory outcomes"
    if (
        run.get("window_kind") == "out_of_time"
        and run.get("embargo")
        and not run.get("sensitivity")
    ):
        # The recorded holdout's outcomes are listed row by row on their own page.
        outcomes = (
            f"<a href='/?tab=outcomes&amp;oot_run={_escape(run.get('run_name'))}' "
            f"style='color:var(--accent)'>{outcomes}</a>"
        )
    return (
        '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">Readable metrics</p>'
        f"<h2>{_honest_run_label_html(run)} "
        f"<span style='color:var(--muted);font-weight:normal'>({_honest_model_html(run.get('model_name'))})</span></h2>"
        f'<p class="kicker"><code>{_escape(run.get("run_name"))}</code> · '
        f"{_escape(summary.get('fold_count'))} folds, {_escape(n_rows)} test rows, "
        f"{outcomes}; pooled metrics combine every fold's predictions.</p>"
        "</div></div>"
        "<div class='metrics-row'>"
        f"<div class='metric'><span class='metric__label'>{_tip('Pooled ROC-AUC')}</span>"
        f"<span class='metric__value'>{_fmt_metric(pooled.get('roc_auc'), 3)}</span></div>"
        f"<div class='metric'><span class='metric__label'>{_tip('Pooled avg precision', 'Pooled AP')}</span>"
        f"<span class='metric__value'>{_fmt_metric(pooled.get('average_precision'))}</span></div>"
        f"<div class='metric'><span class='metric__label'>{_tip('Lift over base rate', 'AP lift')}</span>"
        f"<span class='metric__value'>{_fmt_metric(pooled.get('ap_lift_over_base_rate'), 2)}×</span></div>"
        f"<div class='metric'><span class='metric__label'>{_tip('Fold ROC range')}</span>"
        f"<span class='metric__value'>{_fmt_metric(roc.get('min'), 3)} – {_fmt_metric(roc.get('max'), 3)}</span></div>"
        "</div>" + _render_honest_fold_table(run) + "</section>"
    )


def _render_explore_drivers_card(view: dict[str, Any]) -> str:
    drivers = view.get("drivers")
    if not drivers:
        return ""
    kind = str(drivers.get("kind") or "")
    n_folds = int(drivers.get("n_folds") or 0)
    rows = drivers.get("drivers") or []
    max_mag = max((float(d["mean_magnitude"]) for d in rows), default=0.0) or 1.0
    is_linear = kind == "coefficient"

    def _row(d: dict[str, Any]) -> str:
        feat = str(d["feature"])
        tip = _FEATURE_TIPS.get(feat, "")
        name = (
            f'<span class="tip tip--below" data-tip="{_escape(tip)}"><code>{_escape(feat)}</code></span>'
            if tip
            else f"<code>{_escape(feat)}</code>"
        )
        mag = float(d["mean_magnitude"])
        width = round(100 * mag / max_mag)
        if is_linear:
            signed = float(d["mean_signed"])
            color = "var(--warn)" if signed > 0 else "var(--accent)"
            agree = max(int(d["n_positive"]), int(d["n_negative"]))
            direction = (
                f"<span style='color:{color}'>{'raises' if signed > 0 else 'lowers'} risk</span>"
            )
            if n_folds > 1:
                direction += (
                    f" <span style='color:var(--muted);font-size:.82rem'>in {agree} of "
                    f"{d['n_present']} folds</span>"
                )
            value = f"{signed:+.2f}"
        else:
            color = "var(--accent)"
            direction = (
                f"<span style='color:var(--muted);font-size:.82rem'>present in {d['n_present']} of "
                f"{n_folds} folds</span>"
                if n_folds > 1
                else "<span style='color:var(--muted);font-size:.82rem'>magnitude only</span>"
            )
            value = f"{mag:.3f}"
        return (
            "<tr>"
            f"<td style='padding:.35rem .6rem'>{name}</td>"
            f"<td style='padding:.35rem .6rem;width:34%'><span style='display:inline-block;height:10px;"
            f"width:{width}%;background:{color};border-radius:4px;vertical-align:middle'></span></td>"
            f"<td style='padding:.35rem .6rem;text-align:right;white-space:nowrap'>{value}</td>"
            f"<td style='padding:.35rem .6rem;white-space:nowrap'>{direction}</td>"
            "</tr>"
        )

    single = n_folds <= 1
    if is_linear and single:
        blurb = (
            "Logistic-regression coefficients on standardized features for this one split; "
            "the bar is the magnitude. Features are hover-documented."
        )
        value_head = "Coefficient"
    elif is_linear:
        blurb = (
            f"Logistic-regression coefficients on standardized features, averaged over the "
            f"{n_folds} folds; the bar is the mean magnitude and the last column says how many "
            "folds agreed on the sign. A driver that flips sign between folds is not a stable "
            "signal. Features are hover-documented."
        )
        value_head = "Mean coefficient"
    elif single:
        blurb = (
            "Mean |SHAP| per feature for this one split: how much each feature moved "
            "predictions, not which way. For tree models the signed mean SHAP over a panel that "
            "is mostly zeros is an averaging artifact, so direction is deliberately not shown."
        )
        value_head = "Mean |SHAP|"
    else:
        blurb = (
            f"Mean |SHAP| per feature, averaged over the {n_folds} folds: how much each feature "
            "moved predictions, not which way. For tree models the signed mean SHAP over a panel "
            "that is mostly zeros is an averaging artifact, so direction is deliberately not shown."
        )
        value_head = "Mean |SHAP|"
    return (
        '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">Feature drivers</p>'
        "<h2>What moved the score, and how consistently</h2>"
        f'<p class="kicker">{_escape(blurb)}</p>'
        "</div></div>"
        "<table style='width:100%;border-collapse:collapse;font-size:.9rem;margin-top:.4rem'>"
        "<thead><tr>"
        "<th style='text-align:left;padding:.35rem .6rem'>Feature</th>"
        "<th style='text-align:left;padding:.35rem .6rem'>Magnitude</th>"
        f"<th style='text-align:right;padding:.35rem .6rem'>{_escape(value_head)}</th>"
        "<th style='text-align:left;padding:.35rem .6rem'>Direction</th>"
        "</tr></thead>"
        f"<tbody>{''.join(_row(d) for d in rows[:20])}</tbody></table>"
        + (
            f"<p style='color:var(--muted);font-size:.82rem;margin:.5rem 0 0'>Showing the top 20 of "
            f"{len(rows)} features by mean magnitude.</p>"
            if len(rows) > 20
            else ""
        )
        + "</section>"
    )


def _render_explore_tab(
    values: dict[str, Any],
    view: dict[str, Any] | None,
    model_dir_options: list[str] | None = None,
) -> str:
    """
    The Explore tab: a layer + configuration (+ fold) picker, then the panels
    the historical model viewer used to offer. Rolling layers show readable
    metrics with the per-fold table, feature drivers aggregated across
    folds, gain and ROC curves, and the case study of each fold's top-25
    against the advisories that followed. Single-split layers show the model
    directory's metrics and top-K precision, its operational scenarios and
    feature-selection result where recorded, its drivers, and its case study.
    """
    del values  # the picker state comes from the validated view
    model_dir_options = model_dir_options or []
    if view is None:
        return (
            '<section class="card">'
            '<div class="card__header"><div>'
            '<p class="eyebrow">Explore</p>'
            "<h2>No results found</h2>"
            "</div></div>"
            "<p class='muted' style='padding:.6rem 0'>Run <code>tools/rolling_backtest.py</code> "
            "or train a model, then refresh this page.</p></section>"
        )
    picker = _render_explore_picker(view, model_dir_options)
    if view["layer"]["kind"] == "single":
        single = view.get("single")
        if not single:
            return picker + (
                "<section class='card'><p class='muted' style='padding:.6rem 0'>No model "
                "directory with a <code>metrics.json</code> is available for this layer.</p></section>"
            )
        window_word = "group split" if view["layer"]["key"] == "group" else "time split"
        pk = single.get("pk")
        fs = single.get("fs")
        extras = ""
        if pk:
            extras += '<section class="card">' + _render_operational_panel(pk) + "</section>"
        if fs:
            extras += _render_feature_selection_panel(fs)
        case_view = {
            "run": {
                "run_name": single["stem"],
                "label": single["stem"],
                "model_name": single["metrics"].get("model_name"),
            },
            "folds": single.get("case_study") or [],
            "pred_exists": bool(single.get("case_study")),
        }
        return (
            picker
            + '<div class="grid--score" style="margin-bottom:1rem">'
            + _render_explore_single_metrics_card(single)
            + _render_explore_drivers_card(single)
            + "</div>"
            + (
                f'<div class="score-output" style="margin-bottom:1rem">{extras}</div>'
                if extras
                else ""
            )
            + _render_honest_case_study(case_view, window_word=window_word)
        )
    run = view["run"]
    window_word = "holdout" if view["layer"]["key"] == "holdout" else "development"
    curves_card = ""
    if view.get("curves"):
        curves_card = _render_honest_holdout_curves_card(
            [{"run": run, "curves": view["curves"]}], window_word=window_word
        )
    case_view = {
        "run": run,
        "folds": view.get("case_study") or [],
        "pred_exists": bool(view.get("case_study")),
    }
    return (
        picker
        + '<div class="grid--score" style="margin-bottom:1rem">'
        + _render_explore_metrics_card(view)
        + _render_explore_drivers_card(view)
        + "</div>"
        + curves_card
        + _render_honest_case_study(case_view, window_word=window_word)
    )


def _case_study_pill(window_word: str) -> str:
    return {
        "holdout": "Pre-registered",
        "development": "Embargoed",
    }.get(window_word, "Stored labels unless marked embargoed")


def _case_study_eyebrow(window_word: str) -> str:
    return {
        "holdout": "Out-of-time outcomes",
        "development": "Development-fold outcomes",
        "time split": "Layer 1 outcomes",
        "group split": "Layer 2 outcomes",
    }.get(window_word, "Outcomes")


def _case_study_method(window_word: str, unit: str = "plugin") -> str:
    if window_word in ("holdout", "development"):
        return (
            f"Each {unit}'s best month inside the fold is shown; training labels were rebuilt "
            "from advisories known before the fold's forecast date, and the folds were run once."
        )
    return (
        f"Each {unit}'s best month inside the test window is shown. Unless this model is an "
        "embargoed retrain, its training labels could be set by advisories published inside "
        "the test window, which inflates what you see here."
    )


_JENKINS_CASE_STUDY_NOTE = (
    "Advisory details come from the local Jenkins advisory dataset; a confirmed row without "
    "details is one whose stored label was positive. Lead time = days from the first of the "
    "scored month to publication; the window is the six calendar months that follow, so it can "
    "exceed 180 days. Plugin names link to their score page, which shows the plugin's rank at "
    "every forecast date."
)


def _render_honest_case_study(
    view: dict[str, Any],
    *,
    window_word: str = "holdout",
    unit: str = "plugin",
    href_template: str = "/?tab=score&plugin={id}",
    source_note: str = _JENKINS_CASE_STUDY_NOTE,
) -> str:
    """
    Right column of the Case-study tab for a recorded out-of-time run: one
    panel per holdout fold with its top-25 plugins split into confirmed and
    unconfirmed, the fold's precision at 25 and lift over its base rate. The
    small hit counts are the honest picture and are shown as such. ``unit``
    names the scored thing, ``href_template`` builds each name's link from
    its ``{id}`` and ``source_note`` is the footnote on where the advisory
    details came from.
    """
    run = view.get("run") or {}
    label = _honest_config_text(run)
    if not view.get("pred_exists"):
        return (
            '<section class="card">'
            '<div class="card__header"><div>'
            '<p class="eyebrow">Out-of-time outcomes</p>'
            "<h2>No fold predictions found</h2>"
            "</div></div>"
            "<p class='muted' style='padding:.6rem 0'>The run directory "
            f"<code>{_escape(run.get('run_name'))}</code> has no <code>fold_*/test_predictions.csv</code>.</p>"
            "</section>"
        )

    def _sev_color(sev: str) -> str:
        s_ = sev.lower()
        return (
            "#e05c5c"
            if s_ in ("high", "critical")
            else ("#e6a01e" if s_ == "medium" else "var(--muted)")
        )

    def _row(r: dict[str, Any]) -> str:
        href = href_template.format(id=_escape(r["plugin_id"]))
        plugin_cell = (
            f'<a href="{href}" '
            f'style="color:var(--accent);text-decoration:none"><code>{_escape(r["plugin_id"])}</code></a>'
        )
        if r["confirmed"]:
            sev = (
                f'<span style="color:{_sev_color(r["adv_sev"])};font-weight:600">{_escape(r["adv_sev"])}'
                + (f" ({r['adv_cvss']:.1f})" if r.get("adv_cvss") is not None else "")
                + "</span>"
                if r.get("adv_sev")
                else "<span style='color:var(--muted)'>label only</span>"
            )
            adv = (
                f'<a href="{_escape(r["adv_url"])}" target="_blank" rel="noopener noreferrer" '
                f'style="color:var(--accent);font-size:.82rem">{_escape(r["sec_ids"][0])}</a>'
                if r.get("adv_url") and r.get("sec_ids")
                else "<span style='color:var(--muted)'>—</span>"
            )
            lead = f"{r['days_to_adv']} days" if r.get("days_to_adv") is not None else "—"
            outcome = (
                "<td style='padding:.4rem .6rem;text-align:center'><span style='color:#5ce0a0;font-weight:700'>&#x2713;</span></td>"
                f"<td style='padding:.4rem .6rem'>{sev}</td>"
                f"<td style='padding:.4rem .6rem;font-size:.82rem'>{_escape(r.get('adv_date') or '')}</td>"
                f"<td style='padding:.4rem .6rem;font-size:.82rem;color:var(--muted)'>{lead}</td>"
                f"<td style='padding:.4rem .6rem'>{adv}</td>"
            )
        else:
            outcome = (
                "<td style='padding:.4rem .6rem;text-align:center'><span style='color:var(--muted)'>–</span></td>"
                "<td colspan='4' style='padding:.4rem .6rem;color:var(--muted);font-size:.82rem;font-style:italic'>"
                "no advisory in the six-month window</td>"
            )
        return (
            "<tr>"
            f"<td style='padding:.4rem .6rem;text-align:right;color:var(--muted);font-size:.82rem'>{r['rank']}</td>"
            f"<td style='padding:.4rem .6rem'>{plugin_cell}</td>"
            f"<td style='padding:.4rem .6rem;font-size:.82rem;color:var(--muted)'>{_escape(r.get('month') or '')}</td>"
            f"<td style='padding:.4rem .6rem;text-align:right'><strong>{r['score']:.1%}</strong></td>"
            f"{outcome}</tr>"
        )

    thead = (
        "<thead><tr>"
        + "".join(
            f"<th style='text-align:{a};padding:.4rem .6rem;color:var(--muted);font-size:.8rem;font-weight:600'>{h}</th>"
            for h, a in [
                ("#", "right"),
                (unit.capitalize(), "left"),
                ("Scored", "left"),
                ("Score", "right"),
                ("Confirmed", "center"),
                ("Severity", "left"),
                ("Advisory date", "left"),
                ("Lead time", "left"),
                ("Advisory", "left"),
            ]
        )
        + "</tr></thead>"
    )

    panels: list[str] = []
    total_hits = total_rows = 0
    for fold in view.get("folds") or []:
        confirmed = fold["confirmed_rows"]
        unconfirmed = fold["unconfirmed_rows"]
        n_total = len(confirmed) + len(unconfirmed)
        total_hits += len(confirmed)
        total_rows += n_total
        prec = len(confirmed) / n_total if n_total else 0.0
        base = float(fold.get("base_rate") or 0.0)
        lift = prec / base if base else 0.0
        head = (
            "<div style='margin:.2rem 0 .6rem;padding:.6rem .9rem;background:rgba(141,240,188,.07);"
            "border:1px solid rgba(141,240,188,.25);border-radius:10px;font-size:.9rem'>"
            f"<strong>Scored:</strong> {_escape(fold['fold'])} and {_escape(fold['test_end_month'])}"
            f" &nbsp;|&nbsp; <strong>Labels known as of:</strong> {_escape(fold.get('label_as_of_month') or '—')}"
            f" &nbsp;|&nbsp; <strong>Fold ROC-AUC:</strong> {_fmt_metric(fold.get('roc_auc'), 3)}"
            f" &nbsp;|&nbsp; <strong>Top-{n_total} precision:</strong> {len(confirmed)}/{n_total} ({prec:.0%})"
            f" &nbsp;|&nbsp; <strong>Base rate:</strong> {base:.1%} ({lift:.1f}&#215;)"
            "</div>"
        )
        confirmed_html = (
            "<div style='overflow-x:auto'><table style='width:100%;border-collapse:collapse'>"
            + thead
            + "<tbody>"
            + "".join(_row(r) for r in confirmed)
            + "</tbody></table></div>"
            if confirmed
            else "<p style='color:var(--muted);font-size:.9rem'>None of the top "
            f"{n_total} received an advisory inside the window.</p>"
        )
        unconfirmed_html = (
            f"<details style='margin-top:.5rem'><summary style='cursor:pointer;color:var(--muted);"
            f"font-size:.9rem'>The other {len(unconfirmed)} of the top {n_total}</summary>"
            "<div style='overflow-x:auto;margin-top:.4rem'><table style='width:100%;border-collapse:collapse'>"
            + thead
            + "<tbody>"
            + "".join(_row(r) for r in unconfirmed)
            + "</tbody></table></div></details>"
            if unconfirmed
            else ""
        )
        panels.append(
            f"<div class='panel' style='margin-top:.8rem'><h4>{_escape(window_word.capitalize())} "
            f"fold {_escape(fold['fold'])}"
            f" <span style='color:#5ce0a0'>({len(confirmed)} of {n_total} confirmed)</span></h4>"
            + head
            + confirmed_html
            + unconfirmed_html
            + "</div>"
        )
    overall = (
        f"Across the {window_word} folds shown, {total_hits} of the {total_rows} top-25 slots "
        "were followed by an advisory within six months. That is the honest precision at 25 for "
        "this configuration: a ranking signal with real lift over the base rate, not an "
        "operational triage list."
    )
    return (
        '<section class="card">'
        '<div class="card__header"><div>'
        f'<p class="eyebrow">{_escape(_case_study_eyebrow(window_word))}</p>'
        f"<h2>Top-25 per {_escape(window_word)} fold vs. what followed</h2>"
        f'<p class="kicker">{_escape(label)} · <code>{_escape(run.get("run_name"))}</code>. '
        f"{_escape(_case_study_method(window_word, unit))}</p>"
        "</div>"
        f'<span class="pill pill--good">{_case_study_pill(window_word)}</span></div>'
        f"<p style='color:var(--muted);font-size:.9rem;margin:.2rem 0 .4rem'>{_escape(overall)}</p>"
        + "".join(panels)
        + f"<p style='font-size:.78rem;color:var(--muted);margin-top:.8rem'>{_escape(source_note)}"
        "</p></section>"
    )


_OUTCOME_SORT_LABELS = (("fold", "fold and month"), ("rank", "rank"), ("plugin", "plugin"))


def _render_outcomes_tab(view: dict[str, Any] | None) -> str:
    """
    The holdout's advisory outcomes, row by row: every positive plugin-month
    of a recorded out-of-time run with the advisory behind its label and the
    plugin's rank that month. Reached from the "advisory outcomes" count on
    the Results and Explore tabs; display only, read from the recorded fold
    predictions and the local advisory files.
    """
    back = (
        "<p style='margin:0 0 .6rem;font-size:.9rem'>"
        "<a href='/?tab=honest' style='color:var(--accent)'>&larr; Back to Results</a></p>"
    )
    if not view:
        return (
            back + '<section class="card">'
            '<div class="card__header"><div>'
            '<p class="eyebrow">Out-of-time outcomes</p>'
            "<h2>No out-of-time run found</h2>"
            "</div></div>"
            "<p class='muted' style='padding:.6rem 0'>The advisory outcomes are read from a "
            "recorded out-of-time run under "
            "<code>data/processed/results/rolling_backtest/</code>.</p></section>"
        )
    run = view.get("run") or {}
    run_name = str(run.get("run_name") or "")
    n_rows = int(view.get("n_rows") or 0)
    if not n_rows:
        return (
            back + '<section class="card">'
            '<div class="card__header"><div>'
            '<p class="eyebrow">Out-of-time outcomes</p>'
            "<h2>No fold predictions found</h2>"
            "</div></div>"
            "<p class='muted' style='padding:.6rem 0'>The run directory "
            f"<code>{_escape(run_name)}</code> has no positive rows in "
            "<code>fold_*/test_predictions.csv</code>.</p></section>"
        )
    sort = str(view.get("sort") or "fold")

    def _href(run_key: str, sort_key: str) -> str:
        return f"/?tab=outcomes&amp;oot_run={_escape(run_key)}&amp;sort={_escape(sort_key)}"

    def _metric(label: str, value: Any) -> str:
        return (
            f"<div class='metric'><span class='metric__label'>{_escape(label)}</span>"
            f"<span class='metric__value'>{_fmt_int(value)}</span></div>"
        )

    def _advisory_cell(row: dict[str, Any]) -> str:
        if not row["advisories"]:
            return "<span style='color:var(--muted)'>label only, no advisory record found</span>"
        parts = []
        for adv in row["advisories"]:
            date = _escape(adv["published_date"] or adv["advisory_id"])
            link = (
                f'<a href="{_escape(adv["url"])}" target="_blank" rel="noopener noreferrer" '
                f'style="color:var(--accent)">{date}</a>'
                if adv["url"]
                else date
            )
            issues = ", ".join(
                f'<a href="{_escape(i["url"])}" target="_blank" rel="noopener noreferrer" '
                f'style="color:var(--accent)">{_escape(i["id"])}</a>'
                if i["url"]
                else _escape(i["id"])
                for i in adv["issues"]
            )
            parts.append(f"{link}: {issues}" if issues else link)
        return "<br>".join(parts)

    def _severity_cell(row: dict[str, Any]) -> str:
        scored = [a for a in row["advisories"] if a.get("max_cvss") is not None]
        if not scored:
            return "<span style='color:var(--muted)'>—</span>"
        worst = max(scored, key=lambda a: a["max_cvss"])
        level = worst["max_severity"].lower()
        # Same severity colours as the case-study tables.
        color = (
            "#e05c5c"
            if level in ("high", "critical")
            else ("#e6a01e" if level == "medium" else "var(--muted)")
        )
        return (
            f'<span style="color:{color};font-weight:600">'
            f"{_escape(worst['max_severity'])} ({worst['max_cvss']:.1f})</span>"
        )

    def _row(row: dict[str, Any]) -> str:
        plugin = _escape(row["plugin_id"])
        share = 100.0 * row["rank"] / row["n"] if row["n"] else 0.0
        return (
            "<tr>"
            f"<td style='padding:.4rem .6rem;font-size:.82rem;color:var(--muted);white-space:nowrap'>"
            f"{_escape(row['fold'])}</td>"
            f"<td style='padding:.4rem .6rem'><a href='/?tab=score&amp;plugin={plugin}' "
            f"style='color:var(--accent);text-decoration:none'><code>{plugin}</code></a></td>"
            f"<td style='padding:.4rem .6rem;font-size:.82rem;white-space:nowrap'>"
            f"{_escape(row['month'])}</td>"
            f"<td style='padding:.4rem .6rem;text-align:right;white-space:nowrap'>"
            f"<strong>{_fmt_int(row['rank'])}</strong> of {_fmt_int(row['n'])} "
            f"<span style='color:var(--muted);font-size:.82rem'>(top {max(share, 0.1):.1f}%)</span></td>"
            f"<td style='padding:.4rem .6rem;font-size:.85rem'>{_advisory_cell(row)}</td>"
            f"<td style='padding:.4rem .6rem;font-size:.85rem;white-space:nowrap'>{_severity_cell(row)}</td>"
            "</tr>"
        )

    thead = (
        "<thead><tr>"
        + "".join(
            f"<th style='text-align:{align};padding:.4rem .6rem;color:var(--muted);font-size:.8rem;"
            f"font-weight:600;white-space:nowrap'>{head}</th>"
            for head, align in [
                ("Fold", "left"),
                ("Plugin", "left"),
                ("Scored month", "left"),
                ("Rank that month", "right"),
                ("Advisory and SECURITY issues", "left"),
                ("Highest severity", "left"),
            ]
        )
        + "</tr></thead>"
    )
    fold_notes = " ".join(
        f"Fold {_escape(f['fold'])} (scored {_escape(f['fold'])} and {_escape(f['test_end_month'])}): "
        f"{_fmt_int(f['n_rows'])} rows from {_fmt_int(f['n_plugins'])} plugins."
        for f in view.get("folds") or []
    )
    n_expected = int(view.get("n_expected") or 0)
    mismatch = (
        "<p style='color:var(--warn, #e6a01e);font-size:.9rem'>The run summary records "
        f"{_fmt_int(n_expected)} positives and {_fmt_int(n_rows)} positive rows were found in "
        "the fold predictions.</p>"
        if n_expected and n_expected != n_rows
        else ""
    )
    unmatched = int(view.get("n_unmatched") or 0)
    unmatched_note = (
        f" {_fmt_int(unmatched)} positive rows have no advisory record in the local files "
        "and are shown as label only."
        if unmatched
        else ""
    )
    sort_links = " · ".join(
        f"<strong>{_escape(label)}</strong>"
        if key == sort
        else f"<a href='{_href(run_name, key)}' style='color:var(--accent)'>{_escape(label)}</a>"
        for key, label in _OUTCOME_SORT_LABELS
    )
    other_runs = [r for r in view.get("runs") or [] if r.get("run_name") != run_name]
    run_links = (
        " Ranks from the other recorded configurations: "
        + ", ".join(
            f"<a href='{_href(str(r.get('run_name')), sort)}' style='color:var(--accent)'>"
            f"{_escape(_honest_config_text(r))}</a>"
            for r in other_runs
        )
        + "."
        if other_runs
        else ""
    )
    return (
        back + '<section class="card">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">Pre-registered out-of-time holdout</p>'
        "<h2>The advisory outcomes behind the holdout result</h2>"
        '<p class="kicker">Every positive row of the recorded holdout: a plugin-month that was '
        "followed by a Jenkins security advisory naming the plugin in the next six calendar "
        "months.</p>"
        "</div>"
        '<span class="pill pill--good">recorded holdout</span></div>'
        "<div class='metrics-row'>"
        + _metric("Positive plugin-months", n_rows)
        + _metric("Plugins", view.get("n_plugins"))
        + _metric("Jenkins advisories", view.get("n_advisories"))
        + _metric("SECURITY issues", view.get("n_issues"))
        + "</div>"
        + mismatch
        + "<p style='color:var(--muted);font-size:.92rem;margin:.8rem 0 .4rem'>"
        "<strong>How to read the count.</strong> The holdout scores every plugin in each of its "
        "months, two per fold. A row is positive when an advisory naming the plugin was "
        "published in the six calendar months after the scored month. One advisory can make "
        f"several rows positive, so the {_fmt_int(n_rows)} outcomes come from "
        f"{_fmt_int(view.get('n_plugins'))} plugins named in {_fmt_int(view.get('n_advisories'))} "
        f"Jenkins security advisories ({_fmt_int(view.get('n_issues'))} SECURITY issues)."
        f"{_escape(unmatched_note)}</p>"
        f"<p style='color:var(--muted);font-size:.9rem;margin:.2rem 0 .6rem'>{fold_notes}</p>"
        "<p style='font-size:.9rem;margin:.2rem 0 .6rem'>"
        f"Rank is the plugin's position among all plugins scored that month by "
        f"{_escape(_honest_config_text(run))} (<code>{_escape(run_name)}</code>); 1 is the "
        f"highest score.{run_links} Sort by: {sort_links}.</p>"
        "<div style='overflow-x:auto'><table style='width:100%;border-collapse:collapse'>"
        + thead
        + "<tbody>"
        + "".join(_row(r) for r in view["rows"])
        + "</tbody></table></div>"
        "<p style='font-size:.78rem;color:var(--muted);margin-top:.8rem'>Advisory dates and "
        "SECURITY issue numbers come from the local Jenkins advisory dataset and link to "
        "jenkins.io. The labels are the same for every configuration, so only the ranks change "
        "between them. Plugin names link to the score page, which shows the plugin's rank at "
        "every forecast date.</p></section>"
    )


def _render_case_study_tab(
    values: dict[str, Any],
    model_dir_options: list[str],
    cs_view: dict[str, Any] | None = None,
    cs_ai_result: str | None = None,
    cs_ai_error: str | None = None,
    cs_rate_limited: bool = False,
    honest_view: dict[str, Any] | None = None,
) -> str:
    """
    Dynamic case study tab — shows top-ranked test predictions alongside
    confirmed advisory outcomes drawn from the local advisory dataset.

    The model picker mirrors the ML tab.  When a model is selected the tab:
      - reads test_predictions.csv ranked by predicted probability
      - joins against local advisory JSONL files to find confirmed advisories
        within the 6-month prediction window
      - renders a ranked table split into Confirmed and Unconfirmed sections

    Pure presentation: all data is assembled by the caller via
    _load_case_study_view and passed in as *cs_view* (None = no model selected).
    """

    # ── Left column: out-of-time run picker, then the historical model picker ─
    oot_picker = ""
    if honest_view and honest_view.get("runs"):
        current = str((honest_view.get("run") or {}).get("run_name") or "")
        options = "".join(
            f'<option value="{_escape(r.get("run_name"))}"'
            f"{' selected' if r.get('run_name') == current else ''}>"
            f"{_escape(_honest_config_text(r))}</option>"
            for r in honest_view["runs"]
        )
        oot_picker = (
            '<form method="get" action="/" style="margin-bottom:1rem">'
            '<input type="hidden" name="tab" value="casestudy">'
            '<label for="pick-oot-run" style="font-size:.85rem;font-weight:600;color:var(--muted);'
            'display:block;margin-bottom:.3rem">Pre-registered out-of-time run</label>'
            f'<select id="pick-oot-run" name="oot_run">{options}</select>'
            '<div style="margin-top:.9rem"><button type="submit">Show holdout outcomes</button></div>'
            "</form>"
        )
    selector_card = "".join(
        [
            '<section class="card" style="align-self:start">',
            '<div class="card__header"><div>',
            '<p class="eyebrow">Case study</p>',
            "<h2>Validated predictions</h2>",
            '<p class="kicker">The top-ranked plugins at each forecast date, compared with the '
            "advisories Jenkins published in the six months that followed. Confirmed rows are "
            "plugins CANARY flagged that received a real advisory inside the window.</p>",
            '</div><span class="pill pill--muted">Live validation</span></div>',
            oot_picker,
            "<details" + (" open" if cs_view is not None else "") + ">"
            "<summary style='cursor:pointer;color:var(--muted);font-size:.9rem'>Historical "
            "single-split models (stored labels, diagnostic)</summary>"
            '<form method="get" action="/" style="margin-top:.6rem">',
            '<input type="hidden" name="tab" value="casestudy">',
            _render_model_picker(values, model_dir_options),
            '<div style="margin-top:.9rem">',
            '<button type="submit">Load predictions</button>',
            "</div>",
            "</form></details>",
            "</section>",
        ]
    )

    # ── The out-of-time case study is the default view; it needs the full
    #    width for its nine-column tables, so the picker sits above it. ───────
    if cs_view is None and honest_view is not None:
        return (
            '<div class="score-output">'
            + selector_card
            + _render_honest_case_study(honest_view)
            + "</div>"
        )
    if cs_view is None:
        right_col = (
            '<section class="card">'
            '<div class="card__header"><div>'
            '<p class="eyebrow">Prediction outcomes</p>'
            "<h2>Select a model to view results</h2>"
            "</div></div>"
            '<p class="muted" style="padding:.6rem 0">Choose an algorithm, '
            "feature set, and evaluation strategy on the left, then click "
            "<strong>Load predictions</strong>.</p>"
            "</section>"
        )
        return (
            '<div class="grid--score">'
            + '<div class="score-output">'
            + selector_card
            + "</div>"
            + '<div class="score-output">'
            + right_col
            + "</div>"
            + "</div>"
        )

    stem = cs_view["stem"]

    if not cs_view["pred_exists"]:
        right_html = (
            '<section class="card">'
            + '<div class="card__header"><div>'
            + '<p class="eyebrow">Prediction outcomes</p>'
            + "<h2>No predictions file found</h2>"
            + "</div></div>"
            + '<p class="muted" style="padding:.6rem 0">Could not find '
            + f"<code>test_predictions.csv</code> under <code>{_escape(stem)}</code>. "
            "Re-run training to generate predictions.</p>" + "</section>"
        )
        return (
            '<div class="grid--score">'
            + '<div class="score-output">'
            + selector_card
            + "</div>"
            + '<div class="score-output">'
            + right_html
            + "</div>"
            + "</div>"
        )

    metrics = cs_view["metrics"]
    obs_date = cs_view["obs_date"]
    window_end = cs_view["window_end"]
    confirmed_rows = cs_view["confirmed_rows"]
    unconfirmed_rows = cs_view["unconfirmed_rows"]
    base_rate = cs_view["base_rate"]
    n_pos = cs_view["n_pos"]
    n_test_plugins = cs_view["n_test_plugins"]

    def _sev_color(sev: str) -> str:
        s = sev.lower()
        return (
            "#e05c5c"
            if s in ("high", "critical")
            else ("#e6a01e" if s == "medium" else "var(--muted)")
        )

    def _row_html(r: dict[str, Any], show_outcome: bool) -> str:
        plugin_url = f"/?tab=score&plugin={_escape(r['plugin_id'])}"
        plugin_cell = (
            f'<a href="{plugin_url}" style="color:var(--accent);text-decoration:none">'
            + f"<code>{_escape(r['plugin_id'])}</code></a>"
        )
        prob_cell = f"<strong>{r['score']:.1%}</strong>"
        if show_outcome and r["confirmed"]:
            days_str = f"{r['days_to_adv']} days" if r["days_to_adv"] is not None else "—"
            sev_cell = (
                f'<span style="color:{_sev_color(r["adv_sev"])};font-weight:600">'
                + _escape(r["adv_sev"])
                + (f" ({r['adv_cvss']:.1f})" if r["adv_cvss"] is not None else "")
                + "</span>"
            )
            adv_cell = (
                (
                    f'<a href="{_escape(r["adv_url"])}" target="_blank" rel="noopener noreferrer" '
                    + f'style="color:var(--accent);font-size:.82rem">{_escape(r["sec_ids"][0])}</a>'
                    + (
                        f' <span style="color:var(--muted);font-size:.78rem">+{len(r["sec_ids"]) - 1} more</span>'
                        if len(r["sec_ids"]) > 1
                        else ""
                    )
                )
                if r["adv_url"] and r["sec_ids"]
                else '<span style="color:var(--muted)">—</span>'
            )
            outcome = (
                "<td style='padding:.45rem .6rem;text-align:center'>"
                '<span style="color:#5ce0a0;font-weight:700">&#x2713;</span></td>'
                + f"<td style='padding:.45rem .6rem'>{sev_cell}</td>"
                + f"<td style='padding:.45rem .6rem;font-size:.82rem'>{_escape(r['adv_date'])}</td>"
                + f"<td style='padding:.45rem .6rem;font-size:.82rem;color:var(--muted)'>{days_str}</td>"
                + f"<td style='padding:.45rem .6rem;font-size:.82rem'>{adv_cell}</td>"
            )
        else:
            outcome = (
                "<td style='padding:.45rem .6rem;text-align:center'>"
                '<span style="color:var(--muted)">?</span></td>'
                + "<td colspan='4' style='padding:.45rem .6rem;color:var(--muted);"
                "font-size:.82rem;font-style:italic'>No confirmed advisory in window</td>"
            )
        return (
            "<tr>"
            + f"<td style='padding:.45rem .6rem;text-align:right;color:var(--muted);font-size:.82rem'>{r['rank']}</td>"
            + f"<td style='padding:.45rem .6rem'>{plugin_cell}</td>"
            + f"<td style='padding:.45rem .6rem;text-align:right'>{prob_cell}</td>"
            + outcome
            + "</tr>"
        )

    thead = (
        "<thead><tr>"
        + "".join(
            f"<th style='text-align:{a};padding:.4rem .6rem;color:var(--muted);font-size:.8rem;font-weight:600'>{h}</th>"
            for h, a in [
                ("#", "right"),
                ("Plugin", "left"),
                ("CANARY score", "right"),
                ("Confirmed", "center"),
                ("Severity", "left"),
                ("Advisory date", "left"),
                ("Lead time", "left"),
                ("Advisory", "left"),
            ]
        )
        + "</tr></thead>"
    )

    n_confirmed = len(confirmed_rows)
    n_total = len(confirmed_rows) + len(unconfirmed_rows)
    prec = n_confirmed / n_total if n_total > 0 else 0.0
    lift = prec / base_rate if base_rate > 0 else 0.0

    # Ecosystem context line — shown when unique plugin counts are available
    eco_parts: list[str] = []
    if n_test_plugins:
        eco_parts.append(f"<strong>Plugins scored:</strong> {n_test_plugins:,}")
    n_test_rows = (metrics or {}).get("test_row_count", 0)
    if n_pos and n_test_rows:
        eco_parts.append(
            f"<strong>Advisory-positive observations:</strong> {n_pos:,} "
            f"of {n_test_rows:,} plugin-months"
        )
    eco_line = (
        '<div style="margin-bottom:.5rem;padding:.5rem .9rem;'
        + "background:rgba(92,152,224,.07);border:1px solid rgba(92,152,224,.2);"
        + 'border-radius:8px;font-size:.83rem;color:var(--muted)">'
        + '<span style="margin-right:.4rem">&#128270;</span>'
        + "<strong>Ecosystem context</strong> &nbsp;&#8212;&nbsp; "
        + " &nbsp;|&nbsp; ".join(eco_parts)
        + (
            f" &nbsp;|&nbsp; <strong>Base rate:</strong> {base_rate * 100:.1f}% "
            f"(lift = top-{n_total} precision ÷ base rate)"
            if base_rate > 0
            else ""
        )
        + "</div>"
        if eco_parts
        else ""
    )

    train_start = (metrics or {}).get("train_start_month", "")
    trained_from_str = (
        f"<strong>Trained from:</strong> {_escape(train_start)} &nbsp;|&nbsp; "
        if train_start
        else ""
    )

    headline = (
        eco_line
        + '<div style="margin-bottom:.8rem;padding:.7rem .9rem;'
        + "background:rgba(82,196,26,.08);border:1px solid rgba(82,196,26,.25);"
        + 'border-radius:10px;font-size:.9rem">'
        + trained_from_str
        + f"<strong>Observation date:</strong> {_escape(obs_date)} &nbsp;|&nbsp; "
        + f"<strong>Prediction window:</strong> {_escape(obs_date)} &#8594; {_escape(window_end)} &nbsp;|&nbsp; "
        + f"<strong>Top-{n_total} precision:</strong> {n_confirmed}/{n_total} ({prec:.0%}) &nbsp;|&nbsp; "
        + f"<strong>Lift vs random:</strong> {lift:.1f}&#215;"
        + "</div>"
    )

    confirmed_html = (
        (
            '<div class="panel" style="margin-top:.6rem">'
            + f'<h4>Confirmed predictions <span style="color:#5ce0a0">({n_confirmed} of {n_total})</span></h4>'
            + '<p style="font-size:.82rem;color:var(--muted);margin:.2rem 0 .5rem">Plugins CANARY ranked '
            + f"in its top {n_total} that received a Jenkins security advisory within the six-month window. "
            "Plugin names link to their CANARY score page.</p>"
            + '<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse">'
            + thead
            + "<tbody>"
            + "".join(_row_html(r, show_outcome=True) for r in confirmed_rows)
            + "</tbody></table></div></div>"
        )
        if confirmed_rows
        else ""
    )

    unconfirmed_html = (
        (
            '<div class="panel" style="margin-top:.6rem">'
            + f'<h4>Unconfirmed predictions <span style="color:var(--muted)">({len(unconfirmed_rows)})</span></h4>'
            + '<p style="font-size:.82rem;color:var(--muted);margin:.2rem 0 .5rem">'
            + "High-scored plugins with no confirmed advisory in the window. "
            "In a live deployment these are CANARY's current forward-looking recommendations &#8212; "
            "some may receive advisories after the window closes.</p>"
            + '<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse">'
            + thead
            + "<tbody>"
            + "".join(_row_html(r, show_outcome=False) for r in unconfirmed_rows)
            + "</tbody></table></div></div>"
        )
        if unconfirmed_rows
        else ""
    )

    right_html = (
        '<section class="card">'
        + '<div class="card__header"><div>'
        + '<p class="eyebrow">Prediction outcomes</p>'
        + f"<h2>Top-{n_total} predictions vs. confirmed advisories</h2>"
        + f'<p class="kicker">Model: <strong>{_escape(stem)}</strong></p>'
        + "</div>"
        + '<span class="pill pill--muted">Empirical validation</span></div>'
        + headline
        + confirmed_html
        + unconfirmed_html
        + '<p style="font-size:.78rem;color:var(--muted);margin-top:.8rem">'
        + "Advisory data sourced from local Jenkins advisory dataset. "
        "Lead time = days from observation date to advisory publication. "
        "Retrain on newer data and reload to see updated predictions.</p>" + "</section>"
    )

    cs_explain_card = (
        _render_cs_explain_card(
            values=values,
            metrics=metrics,
            confirmed_rows=confirmed_rows,
            unconfirmed_rows=unconfirmed_rows,
            obs_date=obs_date,
            window_end=window_end,
            n_total=n_total,
            n_confirmed=n_confirmed,
            lift=lift,
            base_rate=base_rate,
            train_start=train_start,
            stem=stem,
            ai_result=cs_ai_result,
            ai_error=cs_ai_error,
            rate_limited=cs_rate_limited,
        )
        if metrics
        else ""
    )

    return (
        '<div class="grid--score">'
        + '<div class="score-output">'
        + selector_card
        + cs_explain_card
        + "</div>"
        + '<div class="score-output">'
        + right_html
        + "</div>"
        + "</div>"
    )


# ---------------------------------------------------------------------------
# PyPI cross-check tab
# ---------------------------------------------------------------------------

_PYPI_CASE_STUDY_NOTE = (
    "Advisory details come from OSV's PyPI advisory database (PYSEC and GHSA records); a "
    "confirmed row without details is one whose stored label was positive. Lead time = days "
    "from the first of the scored month to publication; the window is the six calendar months "
    "that follow, so it can exceed 180 days. Package names link to their look-up on this tab."
)
_PYPI_LABEL = "Advisory history"


def _pypi_with_label(item: dict[str, Any]) -> dict[str, Any]:
    """The PyPI study has one feature family; name it without the Jenkins
    panel wording the family tips use."""
    return dict(item, label=_PYPI_LABEL)


def _fmt_int(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "—"


def _render_pypi_intro_card(view: dict[str, Any]) -> str:
    run = view["run"]
    twin = view.get("twin")
    pooled = run.get("pooled") or {}
    twin_roc = ((twin or {}).get("pooled") or {}).get("roc_auc")
    base = view.get("base_rate")
    label_css = (
        "font-size:.85rem;font-weight:600;color:var(--muted);display:block;margin:.6rem 0 .3rem"
    )
    sel_css = 'style="width:100%;max-width:100%"'
    run_opts = "".join(
        f'<option value="{_escape(r.get("run_name"))}"{" selected" if r is run else ""}>'
        f"{_escape(_honest_config_text(_pypi_with_label(r)))} · pooled ROC-AUC "
        f"{_fmt_metric((r.get('pooled') or {}).get('roc_auc'), 3)}</option>"
        for r in view["runs"]
    )
    fold_opts = "".join(
        f'<option value="{_escape(m)}"{" selected" if m == view["fold"] else ""}>'
        f"Fold {_escape(m)}</option>"
        for m in view["fold_months"]
    ) + (
        f'<option value="all"{" selected" if view["fold"] == "all" else ""}>'
        f"All {len(view['fold_months'])} folds</option>"
    )
    metrics = (
        "<div class='metrics-row'>"
        f"<div class='metric'><span class='metric__label'>Packages in the panel</span>"
        f"<span class='metric__value'>{_fmt_int(view.get('n_universe'))}</span>"
        "<span class='metric__hint'>download-ranked, with a resolvable GitHub repository</span></div>"
        f"<div class='metric'><span class='metric__label'>Package-months scored</span>"
        f"<span class='metric__value'>{_fmt_int(view.get('n_rows'))}</span>"
        f"<span class='metric__hint'>{view.get('n_folds')} embargoed folds, "
        f"{_escape(view.get('start'))} to {_escape(view.get('end'))}</span></div>"
        f"<div class='metric'><span class='metric__label'>Advisory outcomes</span>"
        f"<span class='metric__value'>{_fmt_int(view.get('n_positive'))}</span>"
        f"<span class='metric__hint'>base rate {base * 100:.2f}%</span></div>"
        if base is not None
        else f"<div class='metric'><span class='metric__label'>Advisory outcomes</span>"
        f"<span class='metric__value'>{_fmt_int(view.get('n_positive'))}</span></div>"
    )
    metrics += (
        f"<div class='metric'><span class='metric__label'>{_tip('Pooled ROC-AUC')}, PyPI</span>"
        f"<span class='metric__value metric__value--good'>{_fmt_metric(pooled.get('roc_auc'), 3)}</span>"
        f"<span class='metric__hint'>{_escape(_honest_config_text(_pypi_with_label(run)))}</span></div>"
    )
    if twin_roc is not None:
        same_model = next(
            (r for r in view["runs"] if r.get("model_name") == (twin or {}).get("model_name")),
            None,
        )
        same_model_note = (
            f"; PyPI with the same model: "
            f"{_fmt_metric((same_model.get('pooled') or {}).get('roc_auc'), 3)}"
            if same_model is not None and same_model is not run
            else ""
        )
        metrics += (
            f"<div class='metric'><span class='metric__label'>Same features, Jenkins</span>"
            f"<span class='metric__value metric__value--warn'>{_fmt_metric(twin_roc, 3)}</span>"
            f"<span class='metric__hint'>{_escape(_honest_config_text(_pypi_with_label(twin or {})))}"
            f"{_escape(same_model_note)}</span></div>"
        )
    metrics += "</div>"
    return (
        '<section class="card" style="margin-bottom:1rem">'
        '<div class="card__header"><div>'
        '<p class="eyebrow">PyPI cross-check</p>'
        "<h2>Does the method travel? The same protocol on a second ecosystem</h2>"
        '<p class="kicker">Every number on this tab comes from the embargoed rolling backtest '
        "re-run on PyPI: the download-ranked packages with a GitHub repository, OSV advisories "
        "as the outcome, and only each package's own advisory history as input. Same folds, "
        "same six-month horizon, same label embargo at every forecast date.</p>"
        '</div><span class="pill pill--good">Embargoed labels at every fold</span></div>'
        f"{metrics}"
        '<form method="get" action="/" style="display:grid;grid-template-columns:'
        'repeat(auto-fit,minmax(240px,1fr));gap:.6rem 1rem;align-items:end;margin-top:.8rem">'
        '<input type="hidden" name="tab" value="pypi">'
        f'<div><label for="pypi-run" style="{label_css}">Configuration</label>'
        f'<select id="pypi-run" name="pypi_run" {sel_css}>{run_opts}</select></div>'
        f'<div><label for="pypi-fold" style="{label_css}">Case-study fold</label>'
        f'<select id="pypi-fold" name="pypi_fold" {sel_css}>{fold_opts}</select></div>'
        f'<div><label for="pypi-package" style="{label_css}">Look up a package</label>'
        f'<input id="pypi-package" name="package" type="text" value="{_escape(view.get("package"))}" '
        'placeholder="e.g. vllm, langchain, urllib3" style="width:100%;max-width:100%"></div>'
        '<div><button type="submit" style="margin-top:.6rem">Show</button></div>'
        "</form>"
        "<p style='color:var(--muted);font-size:.82rem;margin:.6rem 0 0'>The package look-up "
        "shows where a package ranked at every forecast date and the OSV advisories that "
        "followed; the fold picker applies to the case study at the bottom. Try "
        "<a href='/?tab=pypi&package=vllm' style='color:var(--accent)'>vllm</a> for what "
        "advisory history cannot do: a package sits at the bottom of the ranking until its first "
        "advisory, then near the top.</p>"
        "</section>"
    )


def _render_pypi_timeline_card(view: dict[str, Any]) -> str:
    series = [
        dict(
            s,
            label=f"{s.get('ecosystem') or ''} · {_honest_config_text(_pypi_with_label(s))}",
        )
        for s in view.get("timeline") or []
    ]
    svg = charts.svg_timeline(
        series,
        criterion=float(view.get("criterion") or 0.55),
        boundary_month="9999-99",
        width=1140,
    )
    if not svg:
        return ""
    return (
        "<div class='card' style='margin-bottom:1rem'>"
        "<p class='eyebrow'>The verdict inverts</p>"
        "<h3 style='margin:.1rem 0 .4rem'>ROC-AUC per fold, PyPI beside Jenkins, "
        "advisory history only</h3>"
        "<p style='color:var(--muted);font-size:.92rem;margin:0 0 .8rem'>The same three "
        "advisory-history inputs (advisories to date, CVEs to date, worst CVSS to date) scored "
        "at the same thirteen forecast dates. On PyPI they clear the pre-registered criterion "
        "by a wide margin in every fold; on Jenkins the same inputs hover around the criterion "
        "and touch chance in some folds. Hover a point for the fold's outcome count.</p>"
        f"{svg}</div>"
    )


def _render_pypi_track(view: dict[str, Any]) -> str:
    package = str(view.get("package") or "")
    if not package:
        return ""
    track = view.get("track")
    if not track:
        return (
            '<section class="card" style="margin-bottom:1rem">'
            '<div class="card__header"><div>'
            '<p class="eyebrow">Package look-up</p>'
            f"<h2><code>{_escape(package)}</code> was not scored</h2>"
            "</div></div>"
            "<p class='muted' style='padding:.6rem 0'>The PyPI panel covers the download-ranked "
            "packages with a resolvable GitHub repository, by their PyPI name in lower case. "
            "Try one of the names in the case study below.</p></section>"
        )
    facts: list[str] = []
    if track.get("downloads_rank") is not None:
        facts.append(f"Download rank #{_fmt_int(track['downloads_rank'])} on PyPI")
    if track.get("monthly_downloads") is not None:
        facts.append(f"{_fmt_int(track['monthly_downloads'])} downloads a month")
    n_adv = int(track.get("n_advisories_total") or 0)
    facts.append(f"{n_adv} OSV advisor{'y' if n_adv == 1 else 'ies'} on record")
    links = (
        f'<a href="{_escape(track.get("pypi_url"))}" target="_blank" rel="noopener noreferrer" '
        'style="color:var(--accent)">PyPI</a>'
    )
    if track.get("github_url"):
        links += (
            f' · <a href="{_escape(track["github_url"])}" target="_blank" '
            'rel="noopener noreferrer" style="color:var(--accent)">GitHub</a>'
        )
    extra = f"<p style='font-size:.88rem;margin:0 0 .6rem'>{_escape('; '.join(facts))}. {links}</p>"
    return (
        '<div style="margin-bottom:1rem">'
        + _render_plugin_track_card(
            _pypi_with_label(track), unit="package", table="all", extra_html=extra
        )
        + "</div>"
    )


def _render_pypi_reading_card(view: dict[str, Any]) -> str:
    run = view["run"]
    twin = view.get("twin")
    pooled_roc = _fmt_metric((run.get("pooled") or {}).get("roc_auc"), 3)
    twin_roc = _fmt_metric(((twin or {}).get("pooled") or {}).get("roc_auc"), 3)
    return (
        "<div class='card' style='margin-bottom:1rem'>"
        "<p class='eyebrow'>How to read this</p>"
        "<h3 style='margin:.1rem 0 .4rem'>The mechanism replicates; the verdict on the "
        "features does not</h3>"
        "<p style='color:var(--muted);font-size:.92rem;margin:0 0 .6rem'>Two things travel "
        "from Jenkins to PyPI unchanged: the label leak, which inflates stored-label results in "
        "both ecosystems by a similar margin, and the embargoed protocol that removes it. What "
        "does not travel is the verdict on any one feature family. A package's own advisory "
        f"history is a strong signal on PyPI (pooled ROC-AUC {pooled_roc}) and barely clears the "
        f"criterion on Jenkins ({twin_roc}). The likely reason is how advisories arrive: on PyPI "
        "they recur within the same widely used packages, while Jenkins advisories often come in "
        "ecosystem-wide batches that reach plugins with no prior record. Either way, a signal "
        "has to be re-validated in each ecosystem, which is why CANARY's contribution is the "
        "validation method rather than a feature list.</p>"
        "<p style='color:var(--muted);font-size:.88rem;margin:0'>Scope of the cross-check: "
        "advisory-history inputs only (no activity clocks, contributor dynamics or install "
        "base were collected for PyPI); a download-ranked universe rather than a complete "
        "registry; and a monitoring setting, so the ranking is among packages the model has "
        "seen before, with no group split. Read the PyPI numbers as evidence that the protocol "
        "transfers, not as a PyPI risk model.</p>"
        "</div>"
    )


def _render_pypi_tab(view: dict[str, Any] | None) -> str:
    """
    The PyPI cross-check tab: the study's design and headline numbers with a
    configuration, fold and package picker; the leak replicated on PyPI
    beside its Jenkins twin; the per-fold ROC timeline of both ecosystems;
    the gain and ROC curves of the chosen PyPI run; the looked-up package's
    track record; the per-fold top-25 case study against OSV advisories; and
    the reading guide with the study's scope.
    """
    if view is None:
        return (
            '<section class="card">'
            '<div class="card__header"><div>'
            '<p class="eyebrow">PyPI cross-check</p>'
            "<h2>No PyPI results found</h2>"
            "</div></div>"
            "<p class='muted' style='padding:.6rem 0'>Run the PyPI pipeline "
            "(<code>crossval/pypi/</code>) so that "
            "<code>data/pypi/processed/results/rolling_backtest/</code> holds an embargoed run, "
            "then refresh this page.</p></section>"
        )
    run = view["run"]
    pairs = [_pypi_with_label(p) for p in view.get("pairs") or []]
    leak = _render_honest_leakage_card(
        pairs,
        eyebrow="The leak replicates",
        title="Stored labels inflate PyPI results the same way they inflated Jenkins",
        intro=(
            "The PyPI advisory-history run was scored twice, with stored labels and under the "
            "embargo, exactly as the Jenkins runs were; the Jenkins pair with the same inputs is "
            "drawn beside it. "
        ),
    )
    curves = ""
    if view.get("curves"):
        curves = _render_honest_holdout_curves_card(
            [{"run": _pypi_with_label(run), "curves": view["curves"]}],
            window_word="development",
            unit="package",
        )
    case_view = dict(view["case_study"], run=_pypi_with_label(run))
    case_study = _render_honest_case_study(
        case_view,
        window_word="development",
        unit="package",
        href_template="/?tab=pypi&package={id}",
        source_note=_PYPI_CASE_STUDY_NOTE,
    )
    return (
        _render_pypi_intro_card(view)
        + _render_pypi_track(view)
        + leak
        + _render_pypi_timeline_card(view)
        + curves
        + case_study
        + _render_pypi_reading_card(view)
    )


# ---------------------------------------------------------------------------
# Provenance footer
# ---------------------------------------------------------------------------


def _render_data_footer(info: dict[str, Any]) -> str:
    """One muted line under every tab saying how far the data reaches."""
    parts: list[str] = []
    if info.get("panel_start") and info.get("panel_end"):
        parts.append(f"Jenkins panel {info['panel_start']} to {info['panel_end']}")
    if info.get("holdout_start") and info.get("holdout_end"):
        parts.append(
            f"pre-registered holdout folds {info['holdout_start']} to {info['holdout_end']} "
            f"(development months through {info.get('boundary_month') or '?'})"
        )
    if info.get("jenkins_advisories_through"):
        parts.append(f"Jenkins advisories through {info['jenkins_advisories_through']}")
    if info.get("forecast_month"):
        gen = f", generated {info['forecast_generated']}" if info.get("forecast_generated") else ""
        parts.append(f"forecast month {info['forecast_month']}{gen}")
    if info.get("pypi_advisories_through"):
        n_pkg = (
            f"{int(info.get('pypi_packages') or 0):,} packages, "
            if info.get("pypi_packages")
            else ""
        )
        parts.append(
            f"PyPI snapshot {n_pkg}OSV advisories through {info['pypi_advisories_through']}"
        )
    if not parts:
        return ""
    return (
        "<footer style='margin:1.2rem 0 .4rem;padding:.6rem 0;border-top:1px solid var(--line);"
        "color:var(--muted);font-size:.78rem;line-height:1.5'>"
        f"<strong style='color:var(--muted)'>Data as of</strong> · {_escape(' · '.join(parts))}. "
        "Recorded results are read from disk and never recomputed for the page.</footer>"
    )
