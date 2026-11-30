"""Demo models: v1 (original data, 5 classes) and v2 (rebuilt data, 4 classes), with held-out sample flows.

The sample flows shown in the demo must come from sessions the model did not see during training; otherwise
the score on screen is optimistic (app/train_final_model.py trains on all data). For each dataset this script:
  1. applies clean() and builds session groups (v1: make_groups, v2: original session name),
  2. takes the evaluation folds from get_folds(); the **test sessions of fold 0** are held out,
  3. trains the model on the training rows of fold 0 (conflicting rows removed; final setup: LightGBM, F_FULL, default parameters),
  4. writes at most SAMPLE_PER_CLASS raw rows per class from the held-out sessions to a sample file,
  5. writes the model description (sessions, row counts, fold 0 score) to JSON.
It also builds the **final model** for v2 (trained on all data): models/final_lgbm_v2.joblib. The recipe is the same as in
app/train_final_model.py (clean -> drop_conflicts -> default LightGBM, F_FULL); new files uploaded in the demo (e.g. Mininet) are predicted with it.
The v1 final model comes from app/train_final_model.py (models/final_lgbm.joblib) and is not rebuilt here.
Finally, it writes the "old (broken) row / rebuilt flows" comparison table for the demo (app/samples/v1_vs_v2.csv):
the IP/port fields of broken rows are meaningless, so rows cannot be matched one to one; for each class the timestamp
(in seconds) of the first broken row in the old CSV is taken (the first second that has flows in v2), and the first
COMPARE_V2_ROWS flows of the same class in v2 in that second are placed next to it.
Because fold 0 is used, the demo score follows the same logic as the fold 0 score in CV (same model, same test sessions).

Run (from the project root, ~2 min):
    .venv/bin/python app/train_demo_models.py           # keeps model files that already exist
    .venv/bin/python app/train_demo_models.py --force   # overwrites them
A retrained LightGBM file is not byte-identical to the old one (predictions are the same), so existing model
files are kept unless --force is given; the sample files and the JSON description are still rewritten.
"""
import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier

from src.config import F_FULL, LABEL, RANDOM_STATE
from src.cv import class_list, drop_conflicts, get_folds, group_names, subset_macro_f1
from src.preprocessing import clean

DEMO_FOLD = 0            # held-out sessions = the test sessions of this fold
SAMPLE_PER_CLASS = 200   # maximum rows per class in the sample file
COMPARE_CLASSES = ["DDoS", "Prob", "Dos", "Bot"]   # classes with broken rows in the old data (Benign also has some, but these suffice for the comparison)
COMPARE_V2_ROWS = 3      # number of v2 flows shown per class in the comparison
# Source "IP"s of the junk rows measured during the v2 rebuild: rows produced from ARP (8.6.0.1 -> 8.0.6.4) and
# LLDP (137.66.2.7 -> 4.0.0.0) frames. They do not show the SLL offset, so they are excluded from the comparison.
NON_IP_JUNK_SOURCES = ["8.6.0.1", "137.66.2.7"]
COMPARE_COLS = ["Timestamp", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Flow Duration", "Tot Fwd Pkts",
                "Tot Bwd Pkts", "TotLen Fwd Pkts", "Fwd Header Len", "SYN Flag Cnt", "ACK Flag Cnt", "Init Bwd Win Byts"]
ROW_ID = "row_id"        # index of the raw row; used to map back to the raw row after clean()
V2_META_COLS = ("source_file", "source_linktype", "capture_complete", "session")

DATASETS = {
    "v1": {"csv": ROOT / "data" / "ASEADOS_SDN_IoT.csv", "groups": None, "meta": (),
           "title": "Old data (v1), 5 classes", "cv_macro_f1": "0.499 ± 0.052"},
    "v2": {"csv": ROOT / "data" / "ASEADOS_SDN_IoT_v2.csv", "groups": "session", "meta": V2_META_COLS,
           "title": "Rebuilt data (v2), 4 classes", "cv_macro_f1": "0.876 ± 0.107"},
}
MODEL_DIR = ROOT / "models"
SAMPLE_DIR = ROOT / "app" / "samples"
INFO_PATH = ROOT / "app" / "demo_models.json"
HAND_WRITTEN_FIELD = "claimed_score"   # written by hand in demo_models.json, kept on re-runs
COMPARE_PATH = SAMPLE_DIR / "v1_vs_v2.csv"
FINAL_V1_PATH = MODEL_DIR / "final_lgbm.joblib"      # produced by app/train_final_model.py
FINAL_V2_PATH = MODEL_DIR / "final_lgbm_v2.joblib"   # produced by this script


def load(name):
    """Reads the raw CSV, numbers every row and applies clean(). Returns (raw, cleaned)."""
    settings = DATASETS[name]
    raw = pd.read_csv(settings["csv"], low_memory=False)
    raw[ROW_ID] = np.arange(len(raw))
    df = clean(raw, keep_cols=settings["meta"] + (ROW_ID,))
    if name == "v2":
        # In v2 the subset is defined by incomplete capture (same as v2/01_v2_eval); Protocol == 0 in v2 is only ICMP.
        df["broken"] = df["capture_complete"] == "eksik"
    return raw, df


def held_out_table(df, groups, test_idx):
    """Returns a table of class, session and row count for the held-out sessions."""
    # In v2 the session column already looks like "Benign_12"; avoid repeating the class name that group_names prepends.
    names = df[groups] if groups is not None else group_names(df, LABEL, groups)
    names = names.iloc[test_idx]
    table = names.groupby(df[LABEL].iloc[test_idx]).value_counts().rename("rows").reset_index()
    table.columns = ["class", "session", "rows"]
    return table


def train_model(train):
    """Trains with the final setup (default LightGBM, F_FULL); conflicting rows are removed first."""
    train = drop_conflicts(train, F_FULL, LABEL)
    model = LGBMClassifier(random_state=RANDOM_STATE, verbose=-1)
    model.fit(train[F_FULL], train[LABEL])
    return model, len(train)


def sample_raw_rows(raw, test):
    """Selects at most SAMPLE_PER_CLASS held-out rows per class; returns the corresponding raw rows."""
    picked = []
    for label, part in test.groupby(LABEL):
        count = min(SAMPLE_PER_CLASS, len(part))
        picked.append(part.sample(n=count, random_state=RANDOM_STATE))
    ids = pd.concat(picked)[ROW_ID].to_numpy()
    sample = raw[raw[ROW_ID].isin(ids)].drop(columns=[ROW_ID])
    return sample


def save_model(model, path, force):
    """Writes a model file; an existing file is kept unless force is True (a refit changes the file's bytes)."""
    if path.exists() and not force:
        print(f"kept existing {path.relative_to(ROOT)} (use --force to overwrite)")
        return False
    joblib.dump(model, path)
    return True


def build_final_v2(df, force):
    """Trains the v2 final model on all data and saves it (same recipe as app/train_final_model.py); returns its description."""
    model, train_rows = train_model(df)
    save_model(model, FINAL_V2_PATH, force)
    # For comparison with a model trained by the same recipe on another machine, a file hash (SHA-256) cannot be used,
    # because multi-threaded LightGBM produces differences of ~1e-15 in leaf values (two runs: predictions 100% identical,
    # maximum probability difference 1.3e-15). Therefore the prediction counts over all v2 rows are stored.
    counts = pd.Series(model.predict(df[F_FULL])).value_counts().sort_index()
    print(f"final v2: {FINAL_V2_PATH.relative_to(ROOT)} | train rows {train_rows:,} | predictions on all rows {counts.to_dict()}")
    return {"model": str(FINAL_V2_PATH.relative_to(ROOT)), "train_rows": int(train_rows),
            "classes": [str(c) for c in model.classes_],
            "predicted_counts_all_rows": {str(k): int(v) for k, v in counts.items()}}


def build(name, force):
    """Builds the model, the sample file and the description dictionary for one dataset; returns the dictionary."""
    settings = DATASETS[name]
    print(f"===== {name}")
    raw, df = load(name)
    folds = get_folds(df, LABEL, settings["groups"])
    train_idx, test_idx = folds[DEMO_FOLD]
    held_out = held_out_table(df, settings["groups"], test_idx)
    print(held_out.to_string(index=False))

    start = time.perf_counter()
    model, train_rows = train_model(df.iloc[train_idx])
    fit_seconds = time.perf_counter() - start
    test = df.iloc[test_idx]
    # Fold F1 is computed with the same helper as run_cv: the mean over the classes present in the test fold.
    y_true = test[LABEL].to_numpy()
    fold_f1 = subset_macro_f1(y_true, model.predict(test[F_FULL]), class_list(y_true))

    sample = sample_raw_rows(raw, test)
    sample_path = SAMPLE_DIR / f"sample_flows_{name}.csv"
    sample.to_csv(sample_path, index=False)
    model_path = MODEL_DIR / f"demo_lgbm_{name}.joblib"
    save_model(model, model_path, force)
    print(f"train rows {train_rows:,} | held-out rows {len(test):,} | held-out macro F1 {fold_f1:.4f} | fit {fit_seconds:.1f} s")
    print(f"sample: {sample_path.relative_to(ROOT)} {sample.shape} {sample[LABEL].value_counts().to_dict()}")
    final = build_final_v2(df, force) if name == "v2" else {"model": str(FINAL_V1_PATH.relative_to(ROOT)),
                                                     "made_by": "app/train_final_model.py"}
    return {"final_model": final, "title": settings["title"], "model": str(model_path.relative_to(ROOT)),
            "sample": str(sample_path.relative_to(ROOT)), "classes": [str(c) for c in model.classes_],
            "train_rows": int(train_rows), "held_out_rows": int(len(test)),
            "held_out_macro_f1": round(float(fold_f1), 4), "cv_macro_f1": settings["cv_macro_f1"],
            "held_out_sessions": held_out.to_dict(orient="records"), "features": len(F_FULL)}


def read_compare_columns(path):
    """Reads only the columns needed for the comparison (whitespace in column names is stripped)."""
    wanted = set(COMPARE_COLS + [LABEL])
    frame = pd.read_csv(path, low_memory=False, usecols=lambda column: column.strip() in wanted)
    frame.columns = frame.columns.str.strip()
    return frame


def build_comparison():
    """For each class: the first broken row in the old CSV plus the first v2 flows in the same second; writes and returns the table."""
    old = read_compare_columns(DATASETS["v1"]["csv"])
    new = read_compare_columns(DATASETS["v2"]["csv"])
    parts = []
    for label in COMPARE_CLASSES:
        broken = old[(old[LABEL] == label) & (old["Protocol"] == 0) & ~old["Src IP"].isin(NON_IP_JUNK_SOURCES)]
        if broken.empty:
            continue
        # The first second that has flows in v2 is chosen (e.g. the first broken Dos row in the old data is a meaningless
        # row produced from an ARP frame; such rows are separated in v2). Bot is absent from v2: only the old row is shown.
        new_class = new[new[LABEL] == label]
        has_flows = broken["Timestamp"].isin(set(new_class["Timestamp"]))
        second = broken.loc[has_flows, "Timestamp"].iloc[0] if has_flows.any() else broken["Timestamp"].iloc[0]
        broken = broken[broken["Timestamp"] == second]
        same_second = new_class[new_class["Timestamp"] == second]
        old_row = broken.head(1).assign(data="old CSV (v1)", rows_in_this_second=len(broken))
        new_rows = same_second.head(COMPARE_V2_ROWS).assign(data="rebuilt (v2)", rows_in_this_second=len(same_second))
        parts.append(old_row)
        parts.append(new_rows)
        print(f"compare {label}: {second} | old broken rows {old_row['rows_in_this_second'].iloc[0]} | v2 flows {len(same_second)}")
    table = pd.concat(parts)[["data", LABEL, "rows_in_this_second"] + COMPARE_COLS]
    table.to_csv(COMPARE_PATH, index=False)
    return table


def keep_hand_written_fields(info):
    """Copies the hand-written parts of the existing JSON into info (changes info in place).

    The first model (v1_random) and the claimed_score fields are not built by this script; without this
    step a re-run would remove them from the demo.
    """
    if not INFO_PATH.exists():
        return
    old_info = json.loads(INFO_PATH.read_text(encoding="utf-8"))
    for name in old_info:
        if name not in info:
            info[name] = old_info[name]
        elif HAND_WRITTEN_FIELD in old_info[name]:
            info[name][HAND_WRITTEN_FIELD] = old_info[name][HAND_WRITTEN_FIELD]


def parse_args():
    """Reads the command line: --force overwrites existing model files."""
    parser = argparse.ArgumentParser(description="Build the demo models and sample files.")
    parser.add_argument("--force", action="store_true", help="overwrite model files that already exist")
    return parser.parse_args()


def main():
    """Builds the demo models and sample files for both datasets and writes their descriptions to JSON."""
    force = parse_args().force
    MODEL_DIR.mkdir(exist_ok=True)
    SAMPLE_DIR.mkdir(exist_ok=True)
    info = {}
    for name in DATASETS:
        info[name] = build(name, force)
    build_comparison()
    keep_hand_written_fields(info)
    INFO_PATH.write_text(json.dumps(info, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("written:", INFO_PATH.relative_to(ROOT))


if __name__ == "__main__":
    main()
