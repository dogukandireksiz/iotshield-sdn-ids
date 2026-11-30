"""Trains the final 4-class model once on the v2 dataset and saves it (for the Mininet test).

The recipe is the same as in app/train_final_model.py; only the data differs:
clean(raw, keep_cols=META_COLS) -> drop_conflicts(df, F_FULL) -> LGBMClassifier(random_state=42, verbose=-1), F_FULL.
This is NOT an evaluation; the score of this setup comes from session-grouped CV (reports/v2/results_v2.csv, 0.876).
Run from the project root:
    .venv/bin/python mininet/train_v2_model.py
Output: models/final_lgbm_v2.joblib and, next to it, final_lgbm_v2.joblib.sha256 (checksum file).
"""
import hashlib
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))
sys.path.append(str(ROOT / "scripts" / "pcap"))

import joblib
import pandas as pd
from lightgbm import LGBMClassifier

from src.config import F_FULL, LABEL
from src.cv import drop_conflicts
from src.preprocessing import clean
from build_v2 import META_COLS   # v2 meta columns from a single source (never used as features)

DATA_PATH = ROOT / "data" / "ASEADOS_SDN_IoT_v2.csv"
MODEL_PATH = ROOT / "models" / "final_lgbm_v2.joblib"
RANDOM_STATE = 42
EXPECTED_CLASSES = ["Benign", "DDoS", "Dos", "Prob"]   # no Bot class in v2
HASH_CHUNK_BYTES = 1024 * 1024


def load_training_data():
    """Reads the v2 CSV, cleans it and removes conflicting rows; returns the training table."""
    raw = pd.read_csv(DATA_PATH, low_memory=False)
    df = clean(raw, keep_cols=META_COLS)
    # Same as in CV: conflicting rows are removed from the training data only.
    before = len(df)
    df = drop_conflicts(df, F_FULL, LABEL)
    print(f"dropped {before - len(df)} conflicting rows, {len(df)} rows left")
    print(df[LABEL].value_counts())
    return df


def write_sha256(path):
    """Writes the file's SHA-256 digest next to it in `sha256sum -c` format; returns the digest."""
    digest = hashlib.sha256()
    with open(path, "rb") as model_file:
        chunk = model_file.read(HASH_CHUNK_BYTES)
        while chunk:
            digest.update(chunk)
            chunk = model_file.read(HASH_CHUNK_BYTES)
    hex_digest = digest.hexdigest()
    sha_path = Path(str(path) + ".sha256")
    sha_path.write_text(f"{hex_digest}  {path.name}\n")
    return hex_digest


def main():
    """Trains the model, saves it to models/final_lgbm_v2.joblib and writes the .sha256 file."""
    df = load_training_data()

    model = LGBMClassifier(random_state=RANDOM_STATE, verbose=-1)
    start = time.perf_counter()
    model.fit(df[F_FULL], df[LABEL])
    print(f"fit time: {time.perf_counter() - start:.1f} s")
    assert list(model.classes_) == EXPECTED_CLASSES, f"unexpected classes: {list(model.classes_)}"

    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    print(f"saved: {MODEL_PATH.relative_to(ROOT)}")
    print(f"classes: {list(model.classes_)}")
    print(f"sha256: {write_sha256(MODEL_PATH)}")


if __name__ == "__main__":
    main()
