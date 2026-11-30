"""Input preparation for the first model (models/best_model.joblib, tuned RandomForest from notebook 03b).

That model was trained on data/processed/train.parquet, which notebooks/archive/02_preprocessing.ipynb made
with an older cleaning than src/preprocessing.clean(). To show the model's real behaviour, the demo prepares
its input the same way as that notebook, not with clean():
1. strip column names;
2. turn inf / -inf into NaN and drop rows with NaN (in the 62 feature columns);
3. drop rows with a negative Flow Duration;
4. no clipping: other negative values (e.g. Flow IAT Min) stay as they are.
The notebook also dropped duplicate rows; the demo keeps them, so every uploaded flow gets a prediction
(the same choice as for the other models in the demo).
"""

import numpy as np

from src.config import FEATURE_COLS, LABEL


def prepare_old_model_input(raw, keep_cols=()):
    """Returns the rows of a raw CICFlowMeter dataframe that the first model can use (a copy).

    Keeps the 62 FEATURE_COLS (the column list of the first model, same order), Label if the file
    has one, and keep_cols (extra columns to carry through, e.g. phase). The index is reset, like clean() does.
    """
    df = raw.copy()
    df.columns = df.columns.str.strip()

    keep = list(FEATURE_COLS)
    if LABEL in df.columns:
        keep.append(LABEL)
    keep = keep + [c for c in keep_cols if c not in keep]
    df = df[keep]

    # Step 2 of the old notebook: inf values become NaN, then every row with NaN is removed.
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=FEATURE_COLS)

    # Step 3 of the old notebook: negative durations are removed (not set to 0).
    df = df[df["Flow Duration"] >= 0]

    df = df.reset_index(drop=True)
    print(f"old model input: {len(raw)} rows read, {len(df)} rows kept")
    return df
