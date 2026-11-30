"""IoTShield Streamlit demo (Faz 6, WP-R5: v1 / v2 selector). Run with: streamlit run app/app.py

Two models per dataset (built by app/train_demo_models.py and app/train_final_model.py):
- sample flows from the dataset -> the evaluation model of CV fold 0, trained WITHOUT the sessions the samples come from,
  so the score on screen is an honest held-out score (same as CV fold 0);
- an uploaded file (e.g. Mininet flows) -> the final model, trained once on all data.
"""

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))

import joblib
import pandas as pd
import streamlit as st
from sklearn.metrics import accuracy_score, f1_score

from src.config import F_FULL, LABEL
from src.preprocessing import clean

INFO_PATH = ROOT / "app" / "demo_models.json"
COMPARE_PATH = ROOT / "app" / "samples" / "v1_vs_v2.csv"   # written by app/train_demo_models.py
# v2 meta columns are not features; capture_complete is shown in the table when the file has it.
META_COLS = ["source_file", "source_linktype", "capture_complete", "session"]
DATASET_ORDER = ["v1", "v2"]

# The CSV uses short label names; show the usual names in the app.
DISPLAY_NAMES = {"Benign": "Benign", "Dos": "DoS", "DDoS": "DDoS", "Bot": "Botnet", "Prob": "Probe"}


@st.cache_resource
def load_model(path):
    """Loads a saved model once per path; n_jobs=1 avoids starting threads on every small prediction."""
    # joblib uses pickle: only load model files we trained ourselves (models/, from the two train scripts).
    model = joblib.load(ROOT / path)
    model.set_params(n_jobs=1)
    return model


def load_info():
    """Reads the demo model description written by app/train_demo_models.py (None if it is missing)."""
    if not INFO_PATH.exists():
        return None
    return json.loads(INFO_PATH.read_text(encoding="utf-8"))


def missing_files(info):
    """Lists the model and sample files of both datasets that are not on disk."""
    missing = []
    for name in DATASET_ORDER:
        for path in [info[name]["model"], info[name]["sample"], info[name]["final_model"]["model"]]:
            if not (ROOT / path).exists():
                missing.append(path)
    return missing


def show_model_panel(name, item):
    """Sidebar panel: what the selected dataset's two models are, which sessions were held out, and the CV score."""
    st.sidebar.markdown(f"**{item['title']}**")
    classes = ", ".join(DISPLAY_NAMES[c] for c in item["classes"])
    st.sidebar.markdown(
        f"- Classes: {classes}\n"
        f"- Model: LightGBM, default parameters, {item['features']} features (F_FULL)\n"
        f"- Session-grouped 3-fold CV: macro F1 **{item['cv_macro_f1']}**\n"
        f"- Sample flows: evaluation model of fold 0, trained on {item['train_rows']:,} flows; "
        f"its score on the held-out sessions is **{item['held_out_macro_f1']:.3f}**\n"
        f"- Uploaded files: final model, trained on all data"
    )
    if name == "v2":
        st.sidebar.caption("No Botnet class in v2: Bot traffic exists only as SDN controller captures.")
    with st.sidebar.expander("Sessions held out of training (sample flows come from these)"):
        st.dataframe(pd.DataFrame(item["held_out_sessions"]), hide_index=True, width="stretch")


st.set_page_config(page_title="IoTShield", layout="wide")
st.title("IoTShield")

info = load_info()
if info is None or missing_files(info):
    files = ", ".join(f"`{p}`" for p in missing_files(info)) if info else f"`{INFO_PATH.relative_to(ROOT)}`"
    st.error(
        f"Missing demo files: {files}. Run `.venv/bin/python app/train_final_model.py` and "
        "`.venv/bin/python app/train_demo_models.py` once (needs both dataset CSVs in `data/`)."
    )
    st.stop()

# 0) Dataset / model choice ---------------------------------------------
name = st.sidebar.radio("Dataset and model", DATASET_ORDER, index=1,
                        format_func=lambda key: info[key]["title"])
item = info[name]
show_model_panel(name, item)
classes = [DISPLAY_NAMES[c] for c in item["classes"]]

st.write(
    "Intrusion detection for SDN-IoT traffic. Upload a CICFlowMeter flow CSV "
    f"and the model predicts one of {len(classes)} classes for each flow: {', '.join(classes)}."
)

# 0b) Old vs rebuilt data -------------------------------------------------
with st.expander("Why v2? The same second in the old CSV and in the rebuilt data"):
    if not COMPARE_PATH.exists():
        st.write(f"Run `.venv/bin/python app/train_demo_models.py` to create `{COMPARE_PATH.relative_to(ROOT)}`.")
    else:
        st.write(
            "In the old CSV every Bot, DDoS and Prob row is broken: the captures are in Linux cooked (SLL) format and "
            "CICFlowMeter read the IP header 2 bytes too early, so addresses are garbled (e.g. `…192.168` at the end), "
            "ports and Protocol are 0 and the byte counts are 0. v2 converts the same captures to Ethernet first and "
            "runs the same CICFlowMeter version (commit 844e3fa). The broken rows cannot be matched flow by flow, so the "
            "table shows the first broken row of a class and the rebuilt flows of the same class in the same second."
        )
        comparison = pd.read_csv(COMPARE_PATH, dtype={"Src IP": str, "Dst IP": str})
        picked = st.selectbox("Class", list(comparison[LABEL].unique()), format_func=lambda c: DISPLAY_NAMES[c])
        part = comparison[comparison[LABEL] == picked].reset_index(drop=True)
        part.index = [f"{row['data']} #{i}" if row["data"].startswith("rebuilt") else row["data"]
                      for i, row in part.iterrows()]
        st.dataframe(part.drop(columns=[LABEL]).T.astype(str), width="stretch")
        if picked == "Bot":
            st.caption("Bot has no rebuilt flows: only SDN controller captures exist for Bot, so it is not in v2.")
        st.caption("`rows_in_this_second`: how many rows of this class the old CSV / v2 has in that second.")

# 1) Input ---------------------------------------------------------------
uploaded = st.file_uploader("Flow CSV (CICFlowMeter format)", type="csv")
use_sample = st.checkbox(
    f"Use the sample flows instead ({item['title']}: up to 200 per class, from sessions the model never saw)",
    value=uploaded is None,
)

if uploaded is not None and not use_sample:
    raw = pd.read_csv(uploaded, low_memory=False)
    source = uploaded.name
    model_path = item["final_model"]["model"]
    st.info(
        "**Final model** (trained once on all data). If this file comes from the dataset itself, "
        "the model has seen these flows and the score below is optimistic. For new traffic (e.g. Mininet), "
        "extract the flows with CICFlowMeter 844e3fa, the version that produced the dataset."
    )
elif use_sample:
    raw = pd.read_csv(ROOT / item["sample"], low_memory=False)
    source = Path(item["sample"]).name
    model_path = item["model"]
    st.info(
        "**Evaluation model of CV fold 0.** The sample flows come from sessions that were left out of its training, "
        f"so the score below is a held-out score (macro F1 on all held-out flows: {item['held_out_macro_f1']:.3f}; "
        f"over the 3 folds: {item['cv_macro_f1']})."
    )
else:
    st.info("Upload a CSV or tick the sample box to start.")
    st.stop()

model = load_model(model_path)

# 2) Clean ---------------------------------------------------------------
# clean() needs a Label column; a file without labels gets a placeholder,
# and the evaluation part below is skipped for it.
raw.columns = raw.columns.str.strip()
# A fresh CICFlowMeter CSV has a Label column that only says "No Label": count a file as labelled only if
# every value is one of the dataset's class names.
has_label = LABEL in raw.columns and raw[LABEL].isin(list(DISPLAY_NAMES)).all()
if not has_label:
    raw[LABEL] = "Unknown"
keep = [c for c in META_COLS if c in raw.columns]

# Same steps as training. Duplicates are kept: every uploaded flow gets a prediction.
try:
    df = clean(raw, drop_duplicates=False, keep_cols=keep)
except KeyError as e:
    st.error(f"The file is missing columns that the cleaning step expects: {e}")
    st.stop()

missing = [c for c in F_FULL if c not in df.columns]
if missing:
    st.error(f"The file is missing {len(missing)} feature columns, for example: {missing[:5]}")
    st.stop()

removed = len(raw) - len(df)
st.caption(
    f"**{source}**: {len(raw):,} flows read, {removed:,} removed by cleaning "
    f"(rows with NaN/inf values), {len(df):,} flows predicted. "
    "Negative duration/IAT values are set to 0, not removed."
)

if df.empty:
    st.warning("No flows left after cleaning.")
    st.stop()

# 3) Predict -------------------------------------------------------------
t0 = time.perf_counter()
pred = model.predict(df[F_FULL])
elapsed_ms = (time.perf_counter() - t0) * 1000

results = pd.DataFrame({"prediction": pd.Series(pred, index=df.index).map(DISPLAY_NAMES)})
if has_label:
    results.insert(0, "true_label", df[LABEL].map(DISPLAY_NAMES))
results["confidence"] = model.predict_proba(df[F_FULL]).max(axis=1).round(3)
if "capture_complete" in df.columns:
    results["capture"] = df["capture_complete"].map({"tam": "complete", "eksik": "incomplete"})

n_attack = int((results["prediction"] != "Benign").sum())

# 4) Summary -------------------------------------------------------------
cols = st.columns(4)
cols[0].metric("Flows", f"{len(results):,}")
cols[1].metric("Predicted attacks", f"{n_attack:,}", f"{n_attack / len(results):.1%}", delta_color="off")
cols[2].metric("Prediction time", f"{elapsed_ms:.0f} ms")
cols[3].metric("Per flow", f"{elapsed_ms / len(results):.3f} ms")

left, right = st.columns(2)
with left:
    st.subheader("Predicted classes")
    order = [n for n in classes if n in set(results["prediction"])]
    st.bar_chart(results["prediction"].value_counts().reindex(order), horizontal=True)

# 5) Evaluation (only if the file has true labels) -----------------------
with right:
    if has_label:
        st.subheader("Compared with the true labels")
        y_true, y_pred = results["true_label"], results["prediction"]
        m1, m2 = st.columns(2)
        m1.metric("Accuracy", f"{accuracy_score(y_true, y_pred):.3f}")
        m2.metric("Macro F1", f"{f1_score(y_true, y_pred, average='macro'):.3f}")
        st.write("Confusion matrix (rows: true class, columns: predicted class)")
        cm = pd.crosstab(y_true, y_pred).reindex(index=classes, columns=classes, fill_value=0)
        cm = cm.loc[cm.sum(axis=1) > 0]
        st.dataframe(cm, width="stretch")
    else:
        st.subheader("No true labels")
        st.write("The file has no `Label` column, so only predictions are shown.")

# 6) Per-flow table ------------------------------------------------------
st.subheader("Predictions per flow")
only_attacks = st.toggle("Show predicted attacks only")
table = results[results["prediction"] != "Benign"] if only_attacks else results
st.dataframe(table, width="stretch")
st.download_button(
    "Download predictions as CSV",
    table.to_csv().encode("utf-8"),
    file_name="iotshield_predictions.csv",
    mime="text/csv",
)
