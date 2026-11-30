"""Tab 3 "Compare the three models" of the IoTShield demo (WP-R6, step 5).

One test file, the three models side by side: the score each model promised when it was selected, the score it
gets on this file, recall per class and per phase, a bar chart and a short takeaway. Scoring uses the same functions
as tab 2 (predict.py), so both tabs always show the same numbers.
"""

import io

import matplotlib.pyplot as plt
from matplotlib.patches import Patch
import numpy as np
import pandas as pd
import streamlit as st

from predict import (BOT, DISPLAY_NAMES, LABEL, MODEL_ORDER, OLD_MODEL_KEY, SAMPLE_PRESET_ID, claimed_number,
                     fair_scores, feature_columns, has_true_labels, main_scores, per_class_recall, phase_rows,
                     predict_flows, prepare_input, recall_mark, GOOD_RECALL, WEAK_RECALL)
from style import (CHART_FONT_SIZE, show_chart, gap_css, model_color, palette, quiet_note, right_aligned,
                   style_axes, style_marks)
from test_data import SCENARIOS_KEY, SINGLE_ID, UPLOAD_ID, availability, read_scenario
from texts import fmt, t

CHART_FIG_SIZE = (6.4, 3.6)
BAR_WIDTH = 0.38
D32_PHASE = "ddos_d32"
NOT_IN_FILE = "–"
PLAIN_DDOS_SCENARIO = "ddos_multi"        # empty SYN
PAYLOAD_DDOS_SCENARIO = "ddos_multi_d32"  # same flood with the dataset's 32-byte SYN payload
TAKEAWAY_MODEL = "v2"                     # the payload comparison is about the model trained on v2
DDOS = "DDoS"


def run_model_on(raw, model_key, item, preset_id):
    """Cleans raw flows for one model and predicts them (no UI). Raises KeyError if columns are missing.

    Returns a dict: y_true, pred, phase (or None), labelled, flows read and kept, prediction time in ms.
    """
    labelled = has_true_labels(raw)
    if not labelled:
        raw = raw.copy()
        raw[LABEL] = "Unknown"   # clean() needs a Label column; scores are skipped for this file
    df = prepare_input(raw, model_key)
    missing = [c for c in feature_columns(model_key) if c not in df.columns]
    if missing:
        raise KeyError(missing[:5])
    pred, elapsed_ms, _ = predict_flows(df, model_key, item, preset_id)
    phase = df["phase"] if "phase" in df.columns else None
    return {"y_true": df[LABEL], "pred": pred, "phase": phase, "labelled": labelled,
            "read": len(raw), "kept": len(df), "ms": elapsed_ms}


@st.cache_data(show_spinner=False)
def cached_preset_run(model_key, item, preset_id, path_text):
    """run_model_on() for a preset file, cached per (model, preset, file) so switching back is instant."""
    raw = pd.read_csv(path_text, low_memory=False)
    raw.columns = raw.columns.str.strip()
    return run_model_on(raw, model_key, item, preset_id)


@st.cache_data(show_spinner=False)
def cached_upload_run(model_key, item, file_bytes):
    """run_model_on() for an uploaded file, cached per (model, file content)."""
    raw = pd.read_csv(io.BytesIO(file_bytes), low_memory=False)
    raw.columns = raw.columns.str.strip()
    return run_model_on(raw, model_key, item, UPLOAD_ID)


@st.cache_data(show_spinner=False)
def cached_scenario_run(model_key, item, scenario):
    """run_model_on() for one single-scenario recording (label set from the scenario), cached per model and file."""
    return run_model_on(read_scenario(scenario), model_key, item, SINGLE_ID)


def preset_status(preset, model_keys):
    """"ok" if the preset's file is usable for at least one model, else the status of the first model."""
    statuses = [availability(preset, key)[1] for key in model_keys]
    if "ok" in statuses or "upload" in statuses:
        return "ok"
    return statuses[0]


def compare_preset_title(preset, model_keys, lang):
    """Title of a test data choice, marked when no model has its file."""
    if preset_status(preset, model_keys) != "ok":
        return preset["title_" + lang] + t("data_missing_suffix", lang)
    return preset["title_" + lang]


def choose_compare_data(presets, model_keys, lang):
    """Test data radio of tab 3 (+ uploader). Returns (preset, uploaded bytes or None) or None if nothing to run."""
    by_id = {preset["id"]: preset for preset in presets}
    picked = st.radio(t("data_radio", lang), list(by_id), key="cmp_data", bind="query-params",
                      format_func=lambda preset_id: compare_preset_title(by_id[preset_id], model_keys, lang))
    preset = by_id[picked]
    status = preset_status(preset, model_keys)
    if preset["id"] == UPLOAD_ID:
        uploaded = st.file_uploader(t("uploader", lang), type="csv", key="cmp_upload")
        if uploaded is None:
            st.info(t("info_start", lang))
            return None
        return preset, uploaded.getvalue()
    if status == "missing":
        st.info(t("data_missing_info", lang, path=preset.get("path")))
        return None
    if status == "hash_mismatch":
        st.warning(t("data_hash_mismatch", lang, path=preset.get("path")))
        return None
    return preset, None


def run_all_models(info, model_keys, preset, uploaded_bytes, lang):
    """Runs every model on the chosen data. Returns {model key: run dict}; models without a usable file are skipped."""
    results = {}
    for key in model_keys:
        try:
            if uploaded_bytes is not None:
                results[key] = cached_upload_run(key, info[key], uploaded_bytes)
                continue
            path, status = availability(preset, key)
            if status == "ok":
                results[key] = cached_preset_run(key, info[key], preset["id"], str(path))
        except KeyError as error:
            st.error(t("cmp_error_columns", lang, model=t("model_short_" + key, lang), error=error))
    return results


def bot_without_class(results, info):
    """True if a model without a Bot class (v2) was run on a file whose true labels contain Bot rows.

    Each model is checked on its own run: on the dataset sample v1 and v2 read different files.
    """
    for key, run in results.items():
        if BOT not in info[key]["classes"] and run["labelled"] and (run["y_true"] == BOT).any():
            return True
    return False


def score_row(key, run, item, has_bot, lang):
    """One row of the main table for one model (all numbers as display text)."""
    how = t("how_random_short" if key == OLD_MODEL_KEY else "how_grouped_short", lang)
    claimed = item["claimed_score"]["macro_f1"]
    row = {t("cmp_col_model", lang): t("model_short_" + key, lang),
           t("cmp_col_how", lang): how,
           t("cmp_col_flows", lang): fmt(run["kept"], ",", lang),
           t("cmp_col_claimed", lang): fmt(claimed, "", lang)}
    if not run["labelled"]:
        return row
    # Principle 3: the gap compares like with like (v2 on a Bot file: 4 classes, as in its promise).
    accuracy, macro_f1, four_class = fair_scores(run["y_true"], run["pred"], item["classes"])
    row[t("metric_accuracy", lang)] = fmt(accuracy, ".3f", lang)
    row[t("metric_macro_f1", lang)] = fmt(macro_f1, ".3f", lang)
    row[t("cmp_col_gap", lang)] = fmt(macro_f1 - claimed_number(claimed), "+.3f", lang)
    if has_bot:
        row[t("cmp_col_scope", lang)] = t("scope_4class" if four_class else "scope_all", lang)
        row[t("cmp_col_f1_all", lang)] = fmt(main_scores(run["y_true"], run["pred"])[1], ".3f", lang)
    return row


def score_table_config(table, lang):
    """Right-aligns the number columns of the main table."""
    numbers = [t("cmp_col_flows", lang), t("cmp_col_claimed", lang), t("metric_accuracy", lang),
               t("metric_macro_f1", lang), t("cmp_col_gap", lang), t("cmp_col_f1_all", lang)]
    return right_aligned([name for name in numbers if name in table.columns])


def recall_cell(label, run, item, lang):
    """One cell of the recall table as (text, label code): ("0.99 · Found", "good"), ("no such class", "")
    or ("–", "") when the class is not in this file."""
    if label not in item["classes"]:
        return t("mark_no_class", lang), "no_class"
    if not (run["y_true"] == label).any():
        return NOT_IN_FILE, ""
    recall = per_class_recall(run["y_true"], run["pred"])[label]
    code = recall_mark(recall)
    return f"{fmt(recall, '.2f', lang)} · {t('mark_' + code, lang)}", code


def recall_table(results, info, lang):
    """Recall per class (rows) and model (columns). Returns (display table, table of label codes)."""
    present = set()
    for run in results.values():
        present.update(run["y_true"].unique())
    rows = []
    codes = []
    for label in DISPLAY_NAMES:
        if label not in present:
            continue
        row = {t("cmp_col_class", lang): DISPLAY_NAMES[label]}
        code_row = {t("cmp_col_class", lang): ""}
        for key, run in results.items():
            text, code = recall_cell(label, run, info[key], lang)
            row[t("model_short_" + key, lang)] = text
            code_row[t("model_short_" + key, lang)] = code
        rows.append(row)
        codes.append(code_row)
    return pd.DataFrame(rows), pd.DataFrame(codes)


def phase_cell(model_row, lang):
    """One cell of the phase table: "0.57 · Partly", or "No such class" when the model lacks the phase's class."""
    if model_row["mark"] == "no_class":
        return t("mark_no_class", lang)
    return f"{fmt(model_row['recall'], '.2f', lang)} · {t('mark_' + model_row['mark'], lang)}"


def phase_table(results, info, lang):
    """Recall per phase (rows) and model (columns). Returns (display table, table of label codes), or None if
    the file has no phase column."""
    runs = {key: run for key, run in results.items() if run["phase"] is not None and run["labelled"]}
    if not runs:
        return None
    rows_by_model = {}
    for key, run in runs.items():
        rows_by_model[key] = phase_rows(run["phase"], run["y_true"], run["pred"], info[key]["classes"])
    first = rows_by_model[next(iter(rows_by_model))]
    table = []
    codes = []
    for i, phase_row in enumerate(first):
        row = {t("col_phase", lang): phase_row["phase"],
               t("col_expected", lang): DISPLAY_NAMES[phase_row["expected"]],
               t("col_flows", lang): fmt(phase_row["flows"], ",", lang)}
        code_row = dict.fromkeys(row, "")
        for key, model_rows in rows_by_model.items():
            row[t("model_short_" + key, lang)] = phase_cell(model_rows[i], lang)
            code_row[t("model_short_" + key, lang)] = model_rows[i]["mark"]
        table.append(row)
        codes.append(code_row)
    return pd.DataFrame(table), pd.DataFrame(codes)


def claim_chart(results, info, lang):
    """Grouped bars per model: macro F1 promised at selection time and macro F1 measured on this file."""
    keys = [key for key, run in results.items() if run["labelled"]]
    claimed = [claimed_number(info[key]["claimed_score"]["macro_f1"]) for key in keys]
    measured = [fair_scores(results[key]["y_true"], results[key]["pred"], info[key]["classes"])[1] for key in keys]
    x = np.arange(len(keys))
    fig, ax = plt.subplots(figsize=CHART_FIG_SIZE)
    theme = palette()
    colors = [model_color(key) for key in keys]
    bars_claimed = ax.bar(x - BAR_WIDTH / 2, claimed, BAR_WIDTH, color=theme["ground"], edgecolor=colors,
                          linewidth=1.5)
    bars_measured = ax.bar(x + BAR_WIDTH / 2, measured, BAR_WIDTH, color=colors)
    for bars in (bars_claimed, bars_measured):
        ax.bar_label(bars, labels=[fmt(bar.get_height(), ".2f", lang) for bar in bars], fontsize=CHART_FONT_SIZE,
                     color=theme["ink2"], padding=2)
    ax.set_xticks(x, [t("model_short_" + key, lang) for key in keys])
    ax.set_ylim(0, 1.1)
    ax.set_ylabel(t("metric_macro_f1", lang))
    style_axes(ax)
    ax.grid(axis="x", visible=False)
    ax.grid(axis="y", color=theme["line"])
    add_claim_legend(ax, lang)
    fig.tight_layout()
    return fig


def add_claim_legend(ax, lang):
    """Legend above the chart in a neutral colour: outlined bar = promised, filled bar = measured."""
    theme = palette()
    promised = Patch(facecolor=theme["ground"], edgecolor=theme["ink"], linewidth=1.5,
                     label=t("cmp_bar_claimed", lang))
    measured = Patch(facecolor=theme["ink"], label=t("cmp_bar_measured", lang))
    ax.legend(handles=[promised, measured], fontsize=CHART_FONT_SIZE - 1, loc="lower center",
              bbox_to_anchor=(0.5, 1.0), ncol=2, frameon=False)


def takeaway_lines(results, info, lang):
    """Short auto-written takeaway: the best model on this file and how far each fell from its promise."""
    scores = {}
    four_class = {}
    for key, run in results.items():
        if run["labelled"]:
            _, scores[key], four_class[key] = fair_scores(run["y_true"], run["pred"], info[key]["classes"])
    if not scores:
        return []
    best = max(scores, key=scores.get)
    lines = [t("cmp_best", lang, model=t("model_short_" + best, lang), f1=scores[best])]
    for key, measured in scores.items():
        claimed = claimed_number(info[key]["claimed_score"]["macro_f1"])
        text_key = "cmp_change_4class" if four_class[key] else "cmp_change"
        lines.append(t(text_key, lang, model=t("model_short_" + key, lang), claimed=claimed,
                       measured=measured, gap=measured - claimed))
    return lines


def show_score_notes(results, preset, has_bot, lang):
    """Quiet notes under the main table, each shown once: sample files, leakage, a model without Bot."""
    note = t("note_label", lang)
    if preset["id"] == SAMPLE_PRESET_ID:
        quiet_note(note, t("cmp_sample_note", lang))
        if OLD_MODEL_KEY in results:
            quiet_note(note, t("warn_leak", lang, note=t("leak_note_" + OLD_MODEL_KEY, lang)))
    if has_bot:
        quiet_note(note, t("warn_v2_bot", lang))


def has_d32_phase(results):
    """True if a run's file has the ddos_d32 phase (the note sits under the phase table)."""
    for run in results.values():
        if run["phase"] is not None and (run["phase"] == D32_PHASE).any():
            return True
    return False


def show_unlabelled(results, lang):
    """For a file without true labels: share of each predicted class per model."""
    st.info(t("cmp_no_labels", lang))
    rows = []
    for label in DISPLAY_NAMES:
        row = {t("cmp_col_class", lang): DISPLAY_NAMES[label]}
        for key, run in results.items():
            row[t("model_short_" + key, lang)] = fmt((run["pred"] == label).mean(), ".1%", lang)
        rows.append(row)
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")


def show_chart_and_recall(results, info, lang):
    """Left: promised vs measured macro F1 chart. Right: recall per class and model."""
    left, right = st.columns(2)
    with left:
        st.subheader(t("cmp_chart_header", lang))
        show_chart(claim_chart, results, info, lang)
    with right:
        st.subheader(t("recall_header", lang))
        table, codes = recall_table(results, info, lang)
        st.dataframe(style_marks(table, codes), hide_index=True, width="stretch")


def expected_share(run, expected):
    """Share of a recording's flows that the model put into the scenario's class."""
    return (run["pred"] == expected).mean()


def single_cell(run, expected, lang):
    """One cell of the single-scenario table as (text, label code), e.g. ("0.00 · Missed — Probe 97%", "missed")."""
    share = expected_share(run, expected)
    code = recall_mark(share)
    top = run["pred"].value_counts(normalize=True)
    said = f"{DISPLAY_NAMES[top.index[0]]} {fmt(top.iloc[0], '.0%', lang)}"
    return f"{fmt(share, '.2f', lang)} · {t('mark_' + code, lang)} — {said}", code


def single_table(runs, scenarios, model_keys, lang):
    """Scenarios (rows) × models (columns). runs[scenario id][model key] is a run dict.
    Returns (display table, table of label codes)."""
    rows = []
    codes = []
    for scenario in scenarios:
        model_runs = runs[scenario["id"]]
        first = model_runs[model_keys[0]]
        row = {t("single_col_scenario", lang): scenario["id"],
               t("col_expected", lang): DISPLAY_NAMES[scenario["expected"]],
               t("col_flows", lang): fmt(first["kept"], ",", lang)}
        code_row = dict.fromkeys(row, "")
        for key in model_keys:
            text, code = single_cell(model_runs[key], scenario["expected"], lang)
            row[t("model_short_" + key, lang)] = text
            code_row[t("model_short_" + key, lang)] = code
        rows.append(row)
        codes.append(code_row)
    return pd.DataFrame(rows), pd.DataFrame(codes)


def single_takeaway(runs, lang):
    """One computed line: v2 on the empty-SYN flood vs the same flood with the 32-byte payload (None if absent)."""
    if PLAIN_DDOS_SCENARIO not in runs or PAYLOAD_DDOS_SCENARIO not in runs:
        return None
    plain = runs[PLAIN_DDOS_SCENARIO].get(TAKEAWAY_MODEL)
    payload = runs[PAYLOAD_DDOS_SCENARIO].get(TAKEAWAY_MODEL)
    if plain is None or payload is None:
        return None
    top = plain["pred"].value_counts(normalize=True)
    plain_said = f"{DISPLAY_NAMES[top.index[0]]} ({fmt(top.iloc[0], '.0%', lang)})"
    return t("single_takeaway", lang, model=t("model_short_" + TAKEAWAY_MODEL, lang), plain=PLAIN_DDOS_SCENARIO,
             payload=PAYLOAD_DDOS_SCENARIO, plain_pct=expected_share(plain, DDOS) * 100, plain_said=plain_said,
             payload_pct=expected_share(payload, DDOS) * 100)


def render_single_scenarios(info, model_keys, preset, lang):
    """The eight single-scenario recordings × the three models, in one table, with a computed takeaway."""
    scenarios = preset[SCENARIOS_KEY]
    st.subheader(t("single_header", lang))
    st.caption(t("single_intro", lang))
    quiet_note(t("note_label", lang), t("single_label_note", lang))
    runs = {}
    with st.spinner(t("single_running", lang)):
        for scenario in scenarios:
            runs[scenario["id"]] = {key: cached_scenario_run(key, info[key], scenario) for key in model_keys}
    table, codes = single_table(runs, scenarios, model_keys, lang)
    st.dataframe(style_marks(table, codes), hide_index=True, width="stretch",
                 column_config=right_aligned([t("col_flows", lang)]))
    st.caption(t("single_caption", lang, good=GOOD_RECALL, weak=WEAK_RECALL,
                 good_pct=GOOD_RECALL * 100, weak_pct=WEAK_RECALL * 100))
    line = single_takeaway(runs, lang)
    if line:
        st.markdown("- " + line)
    for scenario in scenarios:
        if scenario.get("note_" + lang):
            quiet_note(t("note_label", lang), f"{scenario['id']}: {scenario['note_' + lang]}")


def render_compare_tab(info, presets, lang):
    """Tab 3: one test file, the three models side by side."""
    st.caption(t("cmp_intro", lang))
    model_keys = [key for key in MODEL_ORDER if key in info]
    picked = choose_compare_data(presets, model_keys, lang)
    if picked is None:
        return
    preset, uploaded_bytes = picked
    if preset["id"] == SINGLE_ID:
        render_single_scenarios(info, model_keys, preset, lang)
        return
    with st.spinner(t("cmp_running", lang)):
        results = run_all_models(info, model_keys, preset, uploaded_bytes, lang)
    if not results:
        return
    if not all(run["labelled"] for run in results.values()):
        show_unlabelled(results, lang)
        return
    has_bot = bot_without_class(results, info)

    st.subheader(t("cmp_scores_header", lang))
    rows = [score_row(key, run, info[key], has_bot, lang) for key, run in results.items()]
    scores = pd.DataFrame(rows)
    st.dataframe(scores.style.map(gap_css, subset=[t("cmp_col_gap", lang)]), hide_index=True, width="stretch",
                 column_config=score_table_config(scores, lang))
    show_score_notes(results, preset, has_bot, lang)

    st.subheader(t("summary_header", lang))
    st.markdown("\n".join("- " + line for line in takeaway_lines(results, info, lang)))

    show_chart_and_recall(results, info, lang)

    show_phase_section(results, info, lang)


def show_phase_section(results, info, lang):
    """Recall per phase and model for the mixed captures (nothing for files without a phase column)."""
    phases = phase_table(results, info, lang)
    if phases is None:
        return
    st.subheader(t("phase_header", lang))
    table, codes = phases
    st.dataframe(style_marks(table, codes), hide_index=True, width="stretch",
                 column_config=right_aligned([t("col_flows", lang)]))
    st.caption(t("phase_caption", lang, good=GOOD_RECALL, weak=WEAK_RECALL,
                 good_pct=GOOD_RECALL * 100, weak_pct=WEAK_RECALL * 100))
    if has_d32_phase(results):
        quiet_note(t("note_label", lang), t("warn_d32", lang))
