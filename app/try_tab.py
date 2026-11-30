"""Tab 2 "Try a model" of the IoTShield demo (WP-R6, step 4).

The user picks one of the three models and one test file; the tab shows the score next to the score the model
promised when it was selected, a plain-language summary, a phase table for the Mininet mixed captures,
per-class recall, the confusion matrix and the predictions per flow.
"""

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
import streamlit as st

from predict import (BOT, DISPLAY_NAMES, LABEL, MISSED_RECALL, MODEL_ORDER, OLD_MODEL_KEY, SAMPLE_PRESET_ID,
                     GOOD_RECALL, WEAK_RECALL, benign_false_alarm_share, claimed_number, fair_scores, feature_columns,
                     has_true_labels, main_scores, missed_phases, per_class_recall, phase_rows,
                     predict_flows, prepare_input)
from style import (CHART_FONT_SIZE, show_chart, model_color, palette, quiet_note, readable_ramp, readable_text_color, right_aligned,
                   style_axes, style_marks)
from test_data import SCENARIOS_KEY, SINGLE_ID, availability, read_preset, read_scenario, scenario_path
from texts import fmt, t

CONFUSION_FIG_SIZE = (6.4, 4.6)
CONFUSION_HEIGHT_PER_ROW = 0.9       # a one-class file (single scenario) gets a short matrix
CONFUSION_MIN_HEIGHT = 2.2
BAR_FIG_HEIGHT_PER_CLASS = 0.55
BAR_FIG_WIDTH = 6.4
BAR_HEIGHT = 0.6
D32_PHASE = "ddos_d32"


def model_short_name(key, lang):
    """Short model name for the model switch ("① First model (80/20)")."""
    return t("model_short_" + key, lang)


def choose_model(info, lang):
    """Model switch: ① first model, ② v1 final, ③ v2 final (default ③), with the full description below.
    Returns the model key."""
    keys = [key for key in MODEL_ORDER if key in info]
    key = st.segmented_control(t("model_radio", lang), keys, default=keys[-1], required=True, key="try_model", bind="query-params",
                               format_func=lambda model: model_short_name(model, lang))
    st.caption(t("model_title_" + key, lang))
    return key


def model_info_lines(model_key, item, lang):
    """Lines of the "About this model" box: classes, model, how it was selected and what it promised."""
    classes = ", ".join(DISPLAY_NAMES[c] for c in item["classes"])
    lines = [t("panel_classes", lang, classes=classes)]
    if model_key == OLD_MODEL_KEY:
        lines.append(t("panel_model_rf", lang, features=item["features"]))
        lines.append(t("info_selected_by", lang, how=t("method_random", lang)))
    else:
        lines.append(t("panel_model", lang, features=item["features"]))
        lines.append(t("info_selected_by", lang, how=t("method_grouped", lang)))
    claimed = item["claimed_score"]
    promise = t("info_claimed", lang, f1=claimed["macro_f1"])
    if claimed.get("accuracy"):
        promise += t("info_claimed_acc", lang, acc=claimed["accuracy"])
    lines.append(promise)
    if model_key == OLD_MODEL_KEY:
        lines.append(t("info_use_sample_self", lang))
    else:
        lines.append(t("info_use_sample_eval", lang))
        lines.append(t("panel_sample", lang, rows=item["train_rows"], score=item["held_out_macro_f1"]))
    lines.append(t("info_use_other", lang))
    return lines


def show_model_info(model_key, item, lang):
    """Expander with the model description and, for v1/v2, the sessions held out of the fold-0 model."""
    with st.expander(t("model_info_expander", lang)):
        st.markdown("\n".join("- " + line for line in model_info_lines(model_key, item, lang)))
        if model_key == "v2":
            st.caption(t("no_bot_v2", lang))
        if "held_out_sessions" in item:
            st.caption(t("held_out_expander", lang))
            st.dataframe(pd.DataFrame(item["held_out_sessions"]), hide_index=True, width="stretch")


def preset_title(preset, model_key, lang):
    """Title of a test data choice in the current language, marked when its file is not available."""
    title = preset["title_" + lang]
    _, status = availability(preset, model_key)
    if status in ("missing", "hash_mismatch"):
        title += t("data_missing_suffix", lang)
    return title


def choose_data(presets, model_key, lang):
    """Test data radio (+ uploader). Returns (preset, raw dataframe, source name) or None if nothing to run."""
    by_id = {preset["id"]: preset for preset in presets}
    picked = st.radio(t("data_radio", lang), list(by_id), key="try_data", bind="query-params",
                      format_func=lambda preset_id: preset_title(by_id[preset_id], model_key, lang))
    preset = by_id[picked]
    path, status = availability(preset, model_key)
    if status == "upload":
        uploaded = st.file_uploader(t("uploader", lang), type="csv", key="try_upload")
        if uploaded is None:
            st.info(t("info_start", lang))
            return None
        raw = pd.read_csv(uploaded, low_memory=False)
        raw.columns = raw.columns.str.strip()
        return preset, raw, uploaded.name
    if status == "missing":
        st.info(t("data_missing_info", lang, path=preset.get("path")))
        return None
    if status == "hash_mismatch":
        st.warning(t("data_hash_mismatch", lang, path=preset.get("path")))
        return None
    if preset["id"] == SINGLE_ID:
        scenario = choose_scenario(preset, lang)
        return preset, load_scenario(scenario), scenario_path(scenario).name
    return preset, read_preset(preset, model_key), path.name


def choose_scenario(preset, lang):
    """Second choice for the single-scenario recordings, with the label note. Returns the scenario dict."""
    by_id = {scenario["id"]: scenario for scenario in preset[SCENARIOS_KEY]}
    picked = st.selectbox(t("scenario_select", lang), list(by_id), key="try_scenario", bind="query-params",
                          format_func=lambda scenario_id: by_id[scenario_id]["title_" + lang])
    scenario = by_id[picked]
    quiet_note(t("note_label", lang), t("single_label_note", lang))
    if scenario.get("note_" + lang):
        quiet_note(t("note_label", lang), scenario["note_" + lang])
    return scenario


@st.cache_data(show_spinner=False)
def load_scenario(scenario):
    """read_scenario() cached per scenario (file path and hash are part of the dict), so switching back is instant."""
    return read_scenario(scenario)


def show_source_info(model_key, item, preset_id, lang):
    """Says which model file is used for this data, and warns about leakage for the first model on the sample."""
    note = t("note_label", lang)
    if model_key == OLD_MODEL_KEY and preset_id == SAMPLE_PRESET_ID:
        quiet_note(note, t("warn_leak", lang, note=t("leak_note_" + model_key, lang)))
    elif model_key == OLD_MODEL_KEY:
        quiet_note(note, t("info_first_model_file", lang))
    elif preset_id == SAMPLE_PRESET_ID:
        quiet_note(note, t("info_eval_model", lang, score=item["held_out_macro_f1"], cv=item["cv_macro_f1"]))
    else:
        quiet_note(note, t("info_final_model", lang))


def clean_input(raw, model_key, source, lang):
    """Prepares the input for the model; shows an error and returns None if columns are missing."""
    try:
        df = prepare_input(raw, model_key)
    except KeyError as error:
        st.error(t("error_clean_columns", lang, error=error))
        return None
    missing = [c for c in feature_columns(model_key) if c not in df.columns]
    if missing:
        st.error(t("error_feature_columns", lang, n=len(missing), examples=missing[:5]))
        return None
    caption_key = "clean_caption_old" if model_key == OLD_MODEL_KEY else "clean_caption"
    st.caption(t(caption_key, lang, source=source, read=len(raw), removed=len(raw) - len(df), kept=len(df)))
    if df.empty:
        st.warning(t("warning_empty", lang))
        return None
    return df


def predict_file(raw, model_key, item, preset_id, source, lang):
    """Cleans the file, runs the chosen model and returns a dict with the results (None on a problem)."""
    labelled = has_true_labels(raw)
    if not labelled:
        raw = raw.copy()
        raw[LABEL] = "Unknown"   # clean() needs a Label column; scores are skipped for this file
    df = clean_input(raw, model_key, source, lang)
    if df is None:
        return None
    pred, elapsed_ms, confidence = predict_flows(df, model_key, item, preset_id)
    return {"df": df, "pred": pred, "labelled": labelled, "elapsed_ms": elapsed_ms, "confidence": confidence}


def show_flow_metrics(run, lang):
    """Row of four metrics: flows, predicted attacks, prediction time, time per flow."""
    n_flows = len(run["pred"])
    n_attack = int((run["pred"] != "Benign").sum())
    cols = st.columns(4)
    cols[0].metric(t("metric_flows", lang), fmt(n_flows, ",", lang))
    cols[1].metric(t("metric_attacks", lang), fmt(n_attack, ",", lang), fmt(n_attack / n_flows, ".1%", lang),
                   delta_color="off", delta_arrow="off")
    cols[2].metric(t("metric_time", lang), fmt(run["elapsed_ms"], ".0f", lang) + " ms")
    cols[3].metric(t("metric_per_flow", lang), fmt(run["elapsed_ms"] / n_flows, ".3f", lang) + " ms")


def file_has_phase(run, phase):
    """True if the file has a phase column containing this phase."""
    return "phase" in run["df"].columns and (run["df"]["phase"] == phase).any()


def show_scores(run, model_key, item, lang):
    """Accuracy and macro F1 on this file next to the promised scores, with the gap as delta.

    A model without a Bot class on a Bot file is scored on the 4 other classes, like its promise (Principle 3);
    the score with the Bot rows counted as wrong is shown beside it. Returns (accuracy, macro F1) as judged.
    """
    y_true = run["df"][LABEL]
    accuracy, macro_f1, four_class = fair_scores(y_true, run["pred"], item["classes"])
    if y_true.nunique() == 1:
        show_single_class_scores(y_true, run["pred"], lang)
        return accuracy, macro_f1
    claimed = item["claimed_score"]
    claimed_f1 = claimed_number(claimed["macro_f1"])
    claimed_acc = claimed_number(claimed.get("accuracy"))
    how = t("how_random_short" if model_key == OLD_MODEL_KEY else "how_grouped_short", lang)
    acc_delta = None if claimed_acc is None else t("delta_vs_claimed", lang, gap=accuracy - claimed_acc)

    st.subheader(t("scores_header", lang))
    cols = st.columns(4)
    # A 4-class score says so in its own label, not only in the caption below it.
    suffix = "_4class" if four_class else ""
    cols[0].metric(t("metric_accuracy" + suffix, lang), fmt(accuracy, ".3f", lang), acc_delta)
    cols[1].metric(t("metric_macro_f1" + suffix, lang), fmt(macro_f1, ".3f", lang),
                   t("delta_vs_claimed", lang, gap=macro_f1 - claimed_f1))
    cols[2].metric(t("metric_claimed", lang, how=how), fmt(claimed["macro_f1"], "", lang))
    if four_class:
        cols[3].metric(t("metric_f1_all", lang), fmt(main_scores(y_true, run["pred"])[1], ".3f", lang))
        st.caption(t("scores_scope_4class", lang, n=int((y_true != BOT).sum())))
        quiet_note(t("note_label", lang), t("warn_v2_bot", lang))
    else:
        cols[3].metric(t("metric_claimed_acc", lang), fmt(claimed.get("accuracy") or "–", "", lang))
    return accuracy, macro_f1


def show_single_class_scores(y_true, y_pred, lang):
    """Scores for a file with one true class: the recall of that class and the most frequent answer.

    Macro F1 and the gap to the promised score need several classes, so they are left out here.
    """
    label = y_true.iloc[0]
    recall = float((y_pred == label).mean())
    top = y_pred.value_counts(normalize=True)
    st.subheader(t("scores_header", lang))
    cols = st.columns(2)
    cols[0].metric(t("metric_recall_for", lang, label=DISPLAY_NAMES[label]), fmt(recall, ".3f", lang))
    cols[1].metric(t("metric_top_pred", lang), DISPLAY_NAMES[top.index[0]] + " · " + fmt(top.iloc[0], ".0%", lang))
    st.caption(t("caption_single_class", lang, label=DISPLAY_NAMES[label]))


def summary_lines(y_true, y_pred, accuracy, macro_f1, phases, model_classes, lang):
    """2-6 plain-language sentences built from the numbers (templates in texts.py).

    phases is the file's phase column or None; with it, phases the model missed completely are named too.
    A class the model does not have is described as such, never as "missed".
    """
    all_recalls = per_class_recall(y_true, y_pred)
    recalls = all_recalls[[label in model_classes for label in all_recalls.index]]
    best = recalls.index[0]
    if y_true.nunique() == 1:
        return [single_class_line(y_true, y_pred, lang)]
    lines = [
        t("summary_overall", lang, acc=accuracy, acc_pct=accuracy * 100, f1=macro_f1),
        t("summary_best", lang, label=DISPLAY_NAMES[best], recall=recalls[best], recall_pct=recalls[best] * 100),
    ]
    missed = [DISPLAY_NAMES[label] for label in recalls.index if recalls[label] < MISSED_RECALL]
    if missed:
        lines.append(t("summary_missed", lang, labels=", ".join(missed), limit=MISSED_RECALL,
                       limit_pct=MISSED_RECALL * 100))
    else:
        lines.append(t("summary_none_missed", lang, limit=MISSED_RECALL, limit_pct=MISSED_RECALL * 100))
    false_alarm = benign_false_alarm_share(y_true, y_pred)
    if false_alarm is not None:
        lines.append(t("summary_false_alarm", lang, share=false_alarm, share_pct=false_alarm * 100))
    for label in all_recalls.index:
        if label not in model_classes:
            said = y_pred[y_true == label].value_counts(normalize=True).head(2)
            lines.append(t("summary_no_class", lang, label=DISPLAY_NAMES[label], said=said_text(said, lang)))
    if phases is not None:
        missed = missed_phases(phase_rows(phases, y_true, y_pred, model_classes))
        if missed:
            lines.append(t("summary_missed_phases", lang, phases=", ".join(missed), limit=MISSED_RECALL,
                           limit_pct=MISSED_RECALL * 100))
    return lines


def single_class_line(y_true, y_pred, lang):
    """Headline for a file with one true class (a single-scenario recording): share found and what it said."""
    label = y_true.iloc[0]
    found = (y_pred == label).mean()
    said = y_pred.value_counts(normalize=True).head(2)
    return t("single_headline", lang, found_pct=found * 100, label=DISPLAY_NAMES[label], said=said_text(said, lang))


def said_text(said, lang):
    """Turns the top predicted classes of a phase into text like "Probe 99%, DoS 1%"."""
    parts = []
    for label, share in said.items():
        parts.append(f"{DISPLAY_NAMES[label]} {fmt(share, '.0%', lang)}")
    return ", ".join(parts)


def result_text(row, lang):
    """The result cell of a phase: "0.57 · Partly", or "No such class" when the model lacks the phase's class."""
    if row["mark"] == "no_class":
        return t("mark_no_class", lang)
    return f"{fmt(row['recall'], '.2f', lang)} · {t('mark_' + row['mark'], lang)}"


def show_phase_table(run, item, lang):
    """Phase table of a Mininet mixed capture (only if the file has a phase column)."""
    if "phase" not in run["df"].columns:
        return
    rows = []
    marks = []
    for row in phase_rows(run["df"]["phase"], run["df"][LABEL], run["pred"], item["classes"]):
        rows.append({
            t("col_phase", lang): row["phase"],
            t("col_expected", lang): DISPLAY_NAMES[row["expected"]],
            t("col_flows", lang): fmt(row["flows"], ",", lang),
            t("col_result", lang): result_text(row, lang),
            t("col_said", lang): said_text(row["said"], lang),
        })
        marks.append(row["mark"])
    table = pd.DataFrame(rows)
    code_table = pd.DataFrame("", index=table.index, columns=table.columns)
    code_table[t("col_result", lang)] = marks
    st.subheader(t("phase_header", lang))
    st.dataframe(style_marks(table, code_table), hide_index=True, width="stretch",
                 column_config=right_aligned([t("col_flows", lang)]))
    st.caption(t("phase_caption", lang, good=GOOD_RECALL, weak=WEAK_RECALL,
                 good_pct=GOOD_RECALL * 100, weak_pct=WEAK_RECALL * 100))
    if file_has_phase(run, D32_PHASE):
        quiet_note(t("note_label", lang), t("warn_d32", lang))


def recolor_cell_labels(ax, cell_values, cmap):
    """Sets every matrix label to ink or white by its cell colour (with readable_ramp this is always ink at 4.5:1+)."""
    # seaborn writes one text per cell in row order; its own light/dark switch put white on mid cells.
    for text, value in zip(ax.texts, cell_values):
        text.set_color(readable_text_color(cmap(value)))


def confusion_figure(y_true, y_pred, color, lang):
    """Confusion matrix (rows: true class, columns: predicted class). Cells are shaded by the row share, so a cell
    shows how much of a true class went there; each cell is annotated with its count and that share."""
    true_labels = [label for label in DISPLAY_NAMES if label in set(y_true)]
    all_labels = [label for label in DISPLAY_NAMES if label in set(y_true) or label in set(y_pred)]
    counts = pd.crosstab(y_true, y_pred).reindex(index=true_labels, columns=all_labels, fill_value=0)
    shares = counts.div(counts.sum(axis=1), axis=0)
    notes = counts.astype(str) + "\n" + shares.map(lambda share: fmt(share, ".0%", lang))
    names = [DISPLAY_NAMES[label] for label in all_labels]
    height = min(CONFUSION_FIG_SIZE[1], max(CONFUSION_MIN_HEIGHT, CONFUSION_HEIGHT_PER_ROW * len(true_labels) + 1.4))
    fig, ax = plt.subplots(figsize=(CONFUSION_FIG_SIZE[0], height))
    cmap, _ = readable_ramp(color)
    colors = palette()
    sns.heatmap(shares, annot=notes.values, fmt="", cmap=cmap, vmin=0, vmax=1,
                cbar=False, ax=ax, linewidths=1, linecolor=colors["ground"], annot_kws={"fontsize": CHART_FONT_SIZE - 1},
                xticklabels=names, yticklabels=[DISPLAY_NAMES[label] for label in true_labels])
    recolor_cell_labels(ax, shares.values.ravel(), cmap)
    ax.set_xlabel(t("axis_pred", lang), fontsize=CHART_FONT_SIZE, color=colors["ink2"])
    ax.set_ylabel(t("axis_true", lang), fontsize=CHART_FONT_SIZE, color=colors["ink2"])
    ax.tick_params(colors=colors["ink2"], labelsize=CHART_FONT_SIZE, length=0)
    ax.tick_params(axis="y", rotation=0)
    fig.tight_layout()
    return fig


def bar_figure(values, labels, color, value_texts, x_max):
    """Horizontal bars in the model colour, one per class in the matrix order, with the value at the bar end."""
    height = max(2.2, BAR_FIG_HEIGHT_PER_CLASS * len(labels) + 0.8)
    fig, ax = plt.subplots(figsize=(BAR_FIG_WIDTH, height))
    y = np.arange(len(labels))
    ax.barh(y, values, height=BAR_HEIGHT, color=color)
    for row, (value, text) in enumerate(zip(values, value_texts)):
        ax.text(value + x_max * 0.01, row, text, va="center", fontsize=CHART_FONT_SIZE, color=palette()["ink2"])
    ax.set_yticks(y, labels)
    ax.invert_yaxis()
    ax.set_xlim(0, x_max * 1.18)
    style_axes(ax)
    ax.spines["bottom"].set_visible(False)
    ax.set_xticks([])
    fig.tight_layout()
    return fig


def predicted_bars(run, color, lang):
    """Bar chart: how many flows the model put into each class."""
    labels = [label for label in DISPLAY_NAMES if (run["pred"] == label).any()]
    counts = [int((run["pred"] == label).sum()) for label in labels]
    texts = [fmt(count, ",", lang) for count in counts]
    return bar_figure(counts, [DISPLAY_NAMES[label] for label in labels], color, texts, max(counts))


def recall_bars(run, item, color, lang):
    """Bar chart: recall per true class; a class the model does not have says so instead of a bar."""
    y_true = run["df"][LABEL]
    recalls = per_class_recall(y_true, run["pred"])
    labels = [label for label in DISPLAY_NAMES if label in recalls.index]
    values = []
    texts = []
    for label in labels:
        if label in item["classes"]:
            values.append(recalls[label])
            texts.append(fmt(recalls[label], ".0%", lang))
        else:
            values.append(0)
            texts.append(t("mark_no_class", lang))
    return bar_figure(values, [DISPLAY_NAMES[label] for label in labels], color, texts, 1.0)


def show_charts(run, model_key, item, lang):
    """Predicted classes, recall per class and the confusion matrix (recall and matrix only with true labels)."""
    color = model_color(model_key)
    left, right = st.columns(2)
    with left:
        st.subheader(t("predicted_classes", lang))
        show_chart(predicted_bars, run, color, lang)
        if run["labelled"]:
            st.subheader(t("recall_header", lang))
            show_chart(recall_bars, run, item, color, lang)
    with right:
        if run["labelled"]:
            st.subheader(t("confusion_header", lang))
            show_chart(confusion_figure, run["df"][LABEL], run["pred"], color, lang)
        else:
            st.subheader(t("no_true_labels", lang))
            st.write(t("no_label_text", lang))


def show_flow_table(run, lang):
    """Predictions per flow (in an expander) with a filter and a download button."""
    df = run["df"]
    table = pd.DataFrame({"prediction": run["pred"].map(DISPLAY_NAMES)})
    if run["labelled"]:
        table.insert(0, "true_label", df[LABEL].map(DISPLAY_NAMES))
    table["confidence"] = run["confidence"]
    if "phase" in df.columns:
        table["phase"] = df["phase"]
    if "capture_complete" in df.columns:
        table["capture"] = df["capture_complete"].map({"tam": t("capture_complete", lang),
                                                       "eksik": t("capture_incomplete", lang)})
    with st.expander(t("per_flow", lang)):
        if st.toggle(t("attacks_only", lang), key="try_attacks_only"):
            table = table[table["prediction"] != "Benign"]
        st.dataframe(table, width="stretch")
        st.download_button(t("download", lang), table.to_csv().encode("utf-8"),
                           file_name="iotshield_predictions.csv", mime="text/csv")


def show_results(run, model_key, item, lang):
    """Results area, top to bottom: flow metrics, warnings, scores, summary, phase table, charts, flow table."""
    show_flow_metrics(run, lang)
    if run["labelled"]:
        accuracy, macro_f1 = show_scores(run, model_key, item, lang)
        st.subheader(t("summary_header", lang))
        phases = run["df"]["phase"] if "phase" in run["df"].columns else None
        lines = summary_lines(run["df"][LABEL], run["pred"], accuracy, macro_f1, phases, item["classes"], lang)
        st.markdown("\n".join("- " + line for line in lines))
        show_phase_table(run, item, lang)
    show_charts(run, model_key, item, lang)
    show_flow_table(run, lang)


def render_try_tab(info, presets, lang):
    """Tab 2: model choice, test data choice, then the results of the model on that data."""
    with st.container(border=True):
        left, right = st.columns(2, gap="large")
        with left:
            model_key = choose_model(info, lang)
            item = info[model_key]
            show_model_info(model_key, item, lang)
        with right:
            picked = choose_data(presets, model_key, lang)
    if picked is None:
        return
    preset, raw, source = picked
    show_source_info(model_key, item, preset["id"], lang)
    run = predict_file(raw, model_key, item, preset["id"], source, lang)
    if run is None:
        return
    show_results(run, model_key, item, lang)
