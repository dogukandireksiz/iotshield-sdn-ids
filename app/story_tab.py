"""Tab 1 "Story" of the IoTShield demo (WP-R6, step 6).

Four steps: first model (random 80/20) -> honest evaluation (session-grouped CV) -> rebuilt data (v2) -> real network
test (Mininet mixed capture), then a "promised vs measured" table and the limitations. Every number is read from the
result files in reports/ when the page is built, so the story always matches the experiments. A missing file or row
shows "n/a" instead of failing.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from compare_tab import cached_preset_run
from predict import BOT, DISPLAY_NAMES, LABEL, MODEL_ORDER, OLD_MODEL_KEY, claimed_number, fair_scores, main_scores
from test_data import availability
from style import (STEPS_KEY, show_chart, model_color, palette, big_number_html, gap_css, inline_markdown_html,
                   model_values_html, notes_html, quiet_caption, quiet_note, right_aligned, step_head_html, style_axes)
from texts import fmt, t

REPORTS = ROOT / "reports"
STRONG_PATH = REPORTS / "results_strong.csv"             # step ①: the first model (random 80/20)
FINAL_PATH = REPORTS / "results_final.csv"               # step ②: v1 final, grouped and random CV
V2_PATH = REPORTS / "v2" / "results_v2.csv"              # step ③: v2 and old data without Bot
MININET_PATH = REPORTS / "results_mininet.csv"           # step ④: Mininet mixed capture
RULE_CHECKS_PATH = REPORTS / "v2" / "results_rule_checks.csv"   # limitations: fold assignment (H4)

MININET_PRESET_ID = "mininet_mixed_4"
BOT_PRESET_ID = "mininet_mixed_5"         # second capture, with Botnet traffic (Faz 7c)
SCORE_SPEC = ".3f"
FINAL_SETUP = "B2_set_B"          # v1 final model in results_final.csv
V2_SETUP = "V2_E0"                # v2 final model in results_v2.csv
OLD_FOUR_CLASS_SETUP = "OLD4_E0"  # old data with Bot removed, same recipe
FOLD_SETUP = "H4_seed"            # 10 shuffled session-to-fold assignments
FOLD_OLD_DATA_PREFIX = "old data"
# Full width under the table: 12 in at 100 dpi is about the content width, so 11 pt shows at about body size.
CHART_FIG_SIZE = (12, 3.2)
STORY_CHART_FONT_SIZE = 11


@st.cache_data(show_spinner=False)
def read_report(path_text):
    """Reads one result CSV; None if the file does not exist."""
    if not Path(path_text).exists():
        return None
    return pd.read_csv(path_text)


def rows_where(df, equal, column=None, prefix=None):
    """Rows of df whose columns equal the values in `equal` (and whose `column` starts with `prefix`)."""
    if df is None:
        return None
    rows = df
    for name, value in equal.items():
        rows = rows[rows[name] == value]
    if column is not None:
        rows = rows[rows[column].fillna("").astype(str).str.startswith(prefix)]
    return rows


def first_value(rows, column):
    """The value of `column` in the first row, or None if there is no row."""
    if rows is None or rows.empty:
        return None
    return float(rows.iloc[0][column])


def first_model_on_mininet(info, presets):
    """Macro F1 of the first model on the Mininet mixed capture, computed here (results_mininet.csv has no row
    for it). Uses the same cached run as tab 3. None if the file is not in data/mininet/."""
    preset = next((p for p in presets if p["id"] == MININET_PRESET_ID), None)
    if preset is None or OLD_MODEL_KEY not in info:
        return None
    path, status = availability(preset, OLD_MODEL_KEY)
    if status != "ok":
        return None
    run = cached_preset_run(OLD_MODEL_KEY, info[OLD_MODEL_KEY], MININET_PRESET_ID, str(path))
    return main_scores(run["y_true"], run["pred"])[1]


def step_numbers():
    """Numbers of steps ①–③ from reports/ (None where a file or row is missing)."""
    strong = read_report(str(STRONG_PATH))
    final = read_report(str(FINAL_PATH))
    v2 = read_report(str(V2_PATH))
    first = rows_where(strong, {"model": "RandomForest", "task": "multi"}, "notes", "tuned")
    grouped = rows_where(final, {"experiment": FINAL_SETUP, "cv": "grouped"})
    v2_rows = rows_where(v2, {"experiment": V2_SETUP, "feature_set": "F_FULL", "cv": "grouped"})
    old4 = rows_where(v2, {"experiment": OLD_FOUR_CLASS_SETUP, "feature_set": "F_FULL", "cv": "grouped"})
    return {
        "first_f1": first_value(first, "macro_f1"),
        "v1_mean": first_value(grouped, "macro_f1_mean"),
        "v1_std": first_value(grouped, "macro_f1_std"),
        "v1_random": first_value(rows_where(final, {"experiment": FINAL_SETUP, "cv": "random"}), "macro_f1_mean"),
        "v2_mean": first_value(v2_rows, "macro_f1_mean"),
        "v2_std": first_value(v2_rows, "macro_f1_std"),
        "old4_mean": first_value(old4, "macro_f1_mean"),
    }


def mininet_numbers(info, presets):
    """Numbers of step ④: Mininet mixed capture (v1 and v2 from results_mininet.csv, the first model computed)."""
    mininet = read_report(str(MININET_PATH))
    java = {"tool": "java"}
    return {
        "mn_v1_random": first_model_on_mininet(info, presets),
        "mn_v1": first_value(rows_where(mininet, {**java, "model": "v1", "scenario": "mixed"}), "macro_f1"),
        "mn_v2": first_value(rows_where(mininet, {**java, "model": "v2", "scenario": "mixed"}), "macro_f1"),
        "d32": first_value(rows_where(mininet, {**java, "model": "v2", "scenario": "mixed:ddos_d32"}),
                           "recall_expected"),
        "d0": first_value(rows_where(mininet, {**java, "model": "v2", "scenario": "mixed:ddos_d0"}),
                          "recall_expected"),
    }


def fold_numbers():
    """Mean, std, min and max of v1 macro F1 over the 10 shuffled fold assignments (None if not found)."""
    rules = read_report(str(RULE_CHECKS_PATH))
    rows = rows_where(rules, {"experiment": FOLD_SETUP}, "note", FOLD_OLD_DATA_PREFIX)
    if rows is None or rows.empty:
        return None
    scores = rows["macro_f1_mean"]
    return {"mean": scores.mean(), "std": scores.std(), "min": scores.min(), "max": scores.max(),
            "count": len(scores)}


def bot_capture_line(info, presets, lang):
    """One sentence on the second Mininet capture with Botnet traffic, computed here from
    data/mininet/mixed_bot_labeled.csv (same cached runs as tab 3). None if the file is not available."""
    preset = next((p for p in presets if p["id"] == BOT_PRESET_ID), None)
    if preset is None:
        return None
    f1 = {}
    bot_found = {}
    for key in MODEL_ORDER:
        path, status = availability(preset, key)
        if key not in info or status != "ok":
            return None
        run = cached_preset_run(key, info[key], BOT_PRESET_ID, str(path))
        f1[key] = fair_scores(run["y_true"], run["pred"], info[key]["classes"])[1]
        is_bot = run["y_true"] == BOT
        bot_found[key] = (run["pred"][is_bot] == BOT).mean()
        flows = run["kept"]
    return t("story_bot_line", lang, flows=flows, f1=value_for_t(f1["v1_random"], lang),
             f2=value_for_t(f1["v1"], lang), f3=value_for_t(f1["v2"], lang),
             b1=bot_found["v1_random"], b2=bot_found["v1"],
             b1_pct=bot_found["v1_random"] * 100, b2_pct=bot_found["v1"] * 100)


def score_text(value, lang, std=None):
    """One score as text ("0.499" or "0.499 ± 0.052"), Turkish with commas; "n/a" if the value is missing."""
    if value is None:
        return t("story_na", lang)
    if std is None:
        return fmt(value, SCORE_SPEC, lang)
    return fmt(f"{value:{SCORE_SPEC}} ± {std:{SCORE_SPEC}}", "", lang)


def value_for_t(value, lang, std=None):
    """A score for a {placeholder} of t(): t() already turns numbers into the Turkish format, so the number is
    written the English way here (formatting it twice would swap the separators back)."""
    if value is None:
        return t("story_na", lang)
    return score_text(value, "en", std)


def show_step(number, big, lang, values_html=None, **values):
    """One step panel: step title, method, one big number (or a row of model numbers) and one sentence."""
    with st.container(border=True, height="stretch"):
        st.markdown(step_head_html(t("story_step" + number + "_title", lang), t("story_step" + number + "_method", lang)),
                    unsafe_allow_html=True)
        if values_html is None:
            # The metric meaning is part of the method line above, so the label is only for screen readers.
            values_html = big_number_html(big, t("story_step" + number + "_metric", lang))
        st.markdown(values_html, unsafe_allow_html=True)
        st.write(t("story_step" + number + "_why", lang, **values))


def mininet_values_html(mininet, lang):
    """Step ④: the three models' macro F1 on the Mininet capture, each in its model colour (never truncated)."""
    items = []
    for key in MODEL_ORDER:
        items.append((key, t("model_tiny_" + key, lang), score_text(mininet["mn_" + key], lang)))
    return model_values_html(items)


def show_timeline(steps, mininet, bot_line, lang):
    """The four steps in one row on wide screens; the CSS in style.py wraps them to 2 × 2 on narrower ones."""
    with st.container(key=STEPS_KEY):
        cols = st.columns(4)
    with cols[0]:
        show_step("1", score_text(steps["first_f1"], lang), lang)
    with cols[1]:
        show_step("2", score_text(steps["v1_mean"], lang, steps["v1_std"]), lang,
                  random=value_for_t(steps["v1_random"], lang))
    with cols[2]:
        show_step("3", score_text(steps["v2_mean"], lang, steps["v2_std"]), lang,
                  old4=value_for_t(steps["old4_mean"], lang), v2=value_for_t(steps["v2_mean"], lang))
    with cols[3]:
        show_step("4", None, lang, values_html=mininet_values_html(mininet, lang),
                  d32=value_for_t(mininet["d32"], lang), d0=value_for_t(mininet["d0"], lang))
    if bot_line is not None:
        # Kept under the grid so step ④ is not taller than the other panels.
        quiet_note(t("story_bot_label", lang), bot_line)


def promised_table(info, mininet, lang):
    """Table: per model, the score it promised when it was selected and the score on the Mininet capture."""
    rows = []
    for key in MODEL_ORDER:
        if key not in info:
            continue
        claimed = info[key].get("claimed_score", {}).get("macro_f1")
        measured = mininet["mn_" + key]
        promised = claimed_number(claimed)
        gap = None if measured is None or promised is None else measured - promised
        rows.append({t("story_col_model", lang): t("model_short_" + key, lang),
                     t("story_col_selected", lang): t("story_selected_" + key, lang),
                     t("story_col_promised", lang): score_text(promised, lang),
                     t("story_col_measured", lang): score_text(measured, lang),
                     t("story_col_gap", lang): "–" if gap is None else fmt(gap, "+.3f", lang)})
    return pd.DataFrame(rows)


def promised_chart(info, mininet, lang):
    """Dumbbell chart: per model the promised macro F1 (hollow) and the measured one (filled), joined by a line."""
    keys = [key for key in MODEL_ORDER if key in info and mininet["mn_" + key] is not None]
    fig, ax = plt.subplots(figsize=CHART_FIG_SIZE)
    colors = palette()
    for row, key in enumerate(reversed(keys)):
        promised = claimed_number(info[key].get("claimed_score", {}).get("macro_f1"))
        measured = mininet["mn_" + key]
        color = model_color(key)
        ax.plot([measured, promised], [row, row], color=colors["line_strong"], linewidth=2, zorder=1)
        ax.scatter(promised, row, s=90, facecolor=colors["ground"], edgecolor=color, linewidth=2, zorder=2)
        ax.scatter(measured, row, s=90, color=color, zorder=3)
        ax.annotate(fmt(measured - promised, "+.3f", lang), ((measured + promised) / 2, row + 0.18),
                    ha="center", fontsize=STORY_CHART_FONT_SIZE, color=colors["ink2"])
    ax.set_yticks(range(len(keys)), [t("model_short_" + key, lang) for key in reversed(keys)])
    ax.set_xlim(0, 1)
    ax.set_ylim(-0.6, len(keys) - 0.4)
    ax.set_xlabel(t("metric_macro_f1", lang))
    style_axes(ax, STORY_CHART_FONT_SIZE)
    add_promised_legend(ax, lang)
    fig.tight_layout()
    return fig


def add_promised_legend(ax, lang):
    """Legend above the chart in a neutral colour: hollow = promised, filled = measured."""
    colors = palette()
    promised = ax.scatter([], [], s=60, facecolor=colors["ground"], edgecolor=colors["ink"], linewidth=2,
                          label=t("chart_promised", lang))
    measured = ax.scatter([], [], s=60, color=colors["ink"], label=t("chart_measured", lang))
    ax.legend(handles=[promised, measured], fontsize=STORY_CHART_FONT_SIZE, loc="lower center",
              bbox_to_anchor=(0.5, 1.0), ncol=2, frameon=False)


def show_promised_vs_measured(info, mininet, lang):
    """The "promised vs measured" table next to its dumbbell chart, with a caption on the two columns."""
    st.subheader(t("story_promised_title", lang))
    table = promised_table(info, mininet, lang)
    gap_column = t("story_col_gap", lang)
    numbers = [t("story_col_promised", lang), t("story_col_measured", lang), gap_column]
    st.dataframe(table.style.map(gap_css, subset=[gap_column]), hide_index=True, width="stretch",
                 column_config=right_aligned(numbers))
    show_chart(promised_chart, info, mininet, lang, width="stretch")
    quiet_caption(t("story_promised_caption", lang))
    if mininet["mn_v1_random"] is None:
        quiet_caption(t("story_first_missing", lang))


def show_limitations(lang):
    """Limitations box; the fold-assignment sentence carries numbers only when the result file has them."""
    folds = fold_numbers()
    lines = [t("story_lim_bot", lang), t("story_lim_capture", lang), t("story_lim_ddos", lang)]
    if folds is None:
        lines.append(t("story_lim_folds_plain", lang))
    else:
        lines.append(t("story_lim_folds", lang, count=folds["count"],
                       score=value_for_t(folds["mean"], lang, folds["std"]),
                       low=value_for_t(folds["min"], lang), high=value_for_t(folds["max"], lang)))
    lines.append(t("story_lim_mininet", lang))
    st.subheader(t("story_lim_title", lang))
    with st.container(border=True):
        st.markdown(notes_html(lines), unsafe_allow_html=True)


def render_why_v2(compare_path, root, lang):
    """The "Why v2?" expander: the first broken row of a class next to rebuilt flows of the same second."""
    with st.expander(t("why_v2_expander", lang)):
        if not compare_path.exists():
            st.write(t("why_v2_missing", lang, path=compare_path.relative_to(root)))
            return
        st.write(t("why_v2_text", lang))
        comparison = pd.read_csv(compare_path, dtype={"Src IP": str, "Dst IP": str})
        picked = st.selectbox(t("class_select", lang), list(comparison[LABEL].unique()),
                              format_func=lambda c: DISPLAY_NAMES[c], key="story_why_v2_class")
        part = comparison[comparison[LABEL] == picked].reset_index(drop=True)
        part.index = [f"{row['data']} #{i}" if row["data"].startswith("rebuilt") else row["data"]
                      for i, row in part.iterrows()]
        st.dataframe(part.drop(columns=[LABEL]).T.astype(str), width="stretch")
        if picked == BOT:
            st.caption(t("why_v2_no_bot", lang))
        st.caption(t("why_v2_rows_note", lang))


def render_story_tab(info, presets, compare_path, root, lang):
    """Tab 1: the four steps, step ③ in detail ("Why v2?"), promised vs measured, limitations."""
    st.write(t("story_intro", lang))
    steps = step_numbers()
    mininet = mininet_numbers(info, presets)
    show_timeline(steps, mininet, bot_capture_line(info, presets, lang), lang)
    quiet_caption(t("story_sources", lang))
    st.markdown(f'<p><strong>{inline_markdown_html(t("story_step3_detail", lang))}</strong></p>',
                unsafe_allow_html=True)
    render_why_v2(compare_path, root, lang)
    show_promised_vs_measured(info, mininet, lang)
    show_limitations(lang)
    st.markdown(t("story_try_it", lang))
