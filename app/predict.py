"""Model loading, input preparation and scoring for the IoTShield demo (WP-R6, step 4).

The UI files (try_tab.py, later the compare tab) only call these functions, so every tab prepares
the input and computes the scores in the same way.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))

import time

import joblib
import pandas as pd
import streamlit as st
from sklearn.metrics import accuracy_score, f1_score

from src.config import F_FULL, FEATURE_COLS, LABEL
from src.preprocessing import clean

from old_model_input import prepare_old_model_input

OLD_MODEL_KEY = "v1_random"          # the first model: random 80/20, tuned RandomForest, old cleaning
SAMPLE_PRESET_ID = "dataset_sample"
MODEL_ORDER = ["v1_random", "v1", "v2"]
# Not features: v2 meta columns and the phase column of the Mininet mixed captures.
META_COLS = ["source_file", "source_linktype", "capture_complete", "session", "phase"]
BENIGN = "Benign"
BOT = "Bot"

# The CSV uses short label names; the demo shows the usual names.
DISPLAY_NAMES = {"Benign": "Benign", "Dos": "DoS", "DDoS": "DDoS", "Bot": "Botnet", "Prob": "Probe"}

# Phase order of the Mininet mixed captures (mininet/label_mixed.py), Bot phases from the Faz 7c prompt.
PHASE_ORDER = ["warmup", "probe", "dos_slow", "dos_slowbody", "ddos_d32", "ddos_d0", "bot_udp", "bot_tcp", "ending"]

GOOD_RECALL = 0.8                    # recall label "found" from this recall
WEAK_RECALL = 0.3                    # recall label "partly" from this recall, "missed" below
MISSED_RECALL = WEAK_RECALL          # summary uses the legend's "missed" limit, so the two cannot drift apart
TOP_PREDICTIONS = 2                  # phase table: how many predicted classes are listed


@st.cache_resource
def load_model(path):
    """Loads a saved model once per path; n_jobs=1 avoids starting threads on every small prediction."""
    # joblib uses pickle: only load model files we trained ourselves (models/).
    model = joblib.load(ROOT / path)
    model.set_params(n_jobs=1)
    return model


def model_path_for(item, model_key, preset_id):
    """Returns the model file to use for a model choice and a test data choice.

    Dataset sample + v1/v2 -> the evaluation model of CV fold 0 (honest held-out score).
    The first model has no fold model, so it always uses itself. Other data -> the final model.
    """
    if model_key == OLD_MODEL_KEY:
        return item["model"]
    if preset_id == SAMPLE_PRESET_ID:
        return item["model"]
    return item["final_model"]["model"]


def feature_columns(model_key):
    """The column list a model was trained on: 62 FEATURE_COLS for the first model, F_FULL for the others."""
    if model_key == OLD_MODEL_KEY:
        return FEATURE_COLS
    return F_FULL


def predict_flows(df, model_key, item, preset_id):
    """Runs the right model file on a cleaned dataframe.

    Returns (predictions as a Series with df's index, prediction time in ms, confidence per flow).
    """
    model = load_model(model_path_for(item, model_key, preset_id))
    features = df[feature_columns(model_key)]
    start = time.perf_counter()
    pred = pd.Series(model.predict(features), index=df.index)
    elapsed_ms = (time.perf_counter() - start) * 1000
    confidence = model.predict_proba(features).max(axis=1).round(3)
    return pred, elapsed_ms, confidence


def has_true_labels(raw):
    """True if every Label value is a class name (a fresh CICFlowMeter CSV only says "No Label")."""
    return LABEL in raw.columns and raw[LABEL].isin(list(DISPLAY_NAMES)).all()


def prepare_input(raw, model_key):
    """Cleans a raw flow dataframe the way the chosen model was trained.

    Returns a dataframe with the model's feature columns, Label and the meta columns the file has.
    Raises KeyError if the file lacks columns the cleaning step needs.
    """
    keep = [c for c in META_COLS if c in raw.columns]
    if model_key == OLD_MODEL_KEY:
        return prepare_old_model_input(raw, keep_cols=keep)
    # Same steps as training. Duplicates are kept: every uploaded flow gets a prediction.
    return clean(raw, drop_duplicates=False, keep_cols=keep)


def main_scores(y_true, y_pred):
    """Returns (accuracy, macro F1); macro F1 is averaged over the classes in y_true and y_pred."""
    return accuracy_score(y_true, y_pred), f1_score(y_true, y_pred, average="macro")


def claimed_number(text):
    """Turns a claimed score like "0.499 ± 0.052" into 0.499 (None if there is no number)."""
    if text is None:
        return None
    return float(str(text).split()[0])


def per_class_recall(y_true, y_pred):
    """Returns a Series: for each true class, the share of its flows that were predicted correctly."""
    recalls = {}
    for label in y_true.unique():
        is_label = y_true == label
        recalls[label] = (y_pred[is_label] == label).mean()
    return pd.Series(recalls).sort_values(ascending=False)


def four_class_scores(y_true, y_pred):
    """Scores without the Bot rows, for a model that has no Bot class (v2).

    Returns (accuracy, macro F1, number of rows kept).
    """
    not_bot = y_true != BOT
    accuracy, macro_f1 = main_scores(y_true[not_bot], y_pred[not_bot])
    return accuracy, macro_f1, int(not_bot.sum())


def fair_scores(y_true, y_pred, model_classes):
    """The scores a model is judged by on this file (Principle 3: promise next to a comparable measurement).

    A model without a Bot class (v2) on a file with Bot rows is scored on the other 4 classes, because its promise
    was measured on 4 classes too. Returns (accuracy, macro F1, True if the Bot rows were left out).
    """
    if BOT not in model_classes and (y_true == BOT).any():
        accuracy, macro_f1, _ = four_class_scores(y_true, y_pred)
        return accuracy, macro_f1, True
    accuracy, macro_f1 = main_scores(y_true, y_pred)
    return accuracy, macro_f1, False


def benign_false_alarm_share(y_true, y_pred):
    """Share of the true Benign flows that the model called an attack (None if the file has no Benign flow)."""
    is_benign = y_true == BENIGN
    if not is_benign.any():
        return None
    return (y_pred[is_benign] != BENIGN).mean()


def ordered_phases(phases):
    """Returns the phase names of a file in time order (known names first, unknown names after)."""
    present = list(phases.unique())
    known = [p for p in PHASE_ORDER if p in present]
    unknown = sorted(p for p in present if p not in PHASE_ORDER)
    return known + unknown


def expected_label_of_phase(true_in_phase):
    """The label a phase is about: its most common attack label, or Benign if it has no attack rows."""
    attacks = true_in_phase[true_in_phase != BENIGN]
    if attacks.empty:
        return BENIGN
    return attacks.value_counts().index[0]


def recall_mark(recall):
    """Label code of a recall: "good" (>= GOOD_RECALL), "weak" (>= WEAK_RECALL) or "missed".

    The screen shows the code as a coloured word (texts.py: mark_good / mark_weak / mark_missed; a class the
    model does not have is "no_class", set by the caller).
    """
    if recall >= GOOD_RECALL:
        return "good"
    if recall >= WEAK_RECALL:
        return "weak"
    return "missed"


def phase_rows(phases, y_true, y_pred, model_classes=None):
    """One dict per phase: expected label, evaluated flows, recall, mark and the top predicted classes.

    In an attack phase only the rows with the phase's attack label are evaluated; the normal (Benign)
    background traffic that runs at the same time is left out, so the recall is about the attack.
    A phase whose label the model does not have (v2 and Bot) gets the mark "no_class" instead of "missed".
    """
    rows = []
    for phase in ordered_phases(phases):
        in_phase = phases == phase
        expected = expected_label_of_phase(y_true[in_phase])
        evaluated = in_phase & (y_true == expected)
        said = y_pred[evaluated].value_counts(normalize=True).head(TOP_PREDICTIONS)
        recall = (y_pred[evaluated] == expected).mean()
        mark = recall_mark(recall)
        if model_classes is not None and expected not in model_classes:
            mark = "no_class"
        rows.append({"phase": phase, "expected": expected, "flows": int(evaluated.sum()),
                     "recall": recall, "mark": mark, "said": said})
    return rows


def missed_phases(rows):
    """Names of the phases in which the model missed most of the expected flows (recall < MISSED_RECALL)."""
    names = []
    for row in rows:
        if row["flows"] > 0 and row["mark"] != "no_class" and row["recall"] < MISSED_RECALL:
            names.append(row["phase"])
    return names
