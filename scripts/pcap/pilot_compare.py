"""Pilot: compares the regenerated flows with the original CSV rows.

Matching key: Src IP + Src Port + Dst IP + Dst Port + Protocol + Timestamp.
Rows whose key is unique on both sides are compared column by column.

Usage (from the project root):
    .venv/bin/python scripts/pilot_compare.py <cfm output folder> <Label> <dd/mm/yyyy>
    e.g. .venv/bin/python scripts/pilot_compare.py data/pcap/cfm_out/pilot_ether Dos 22/11/2023
"""
import glob
import os
import sys

import numpy as np
import pandas as pd

DATA_CSV = os.path.join("data", "ASEADOS_SDN_IoT.csv")
KEY_COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]
# Numbers may be written differently as text in the CSV (e.g. 1.19E8 / 119000000); therefore
# the numeric comparison uses a relative tolerance.
RELATIVE_TOLERANCE = 1e-9
N_EXAMPLES = 3


def load_original(label, date_text):
    """Reads the rows of the given class and date from the original CSV (Timestamp 'dd/mm/yyyy ...')."""
    raw = pd.read_csv(DATA_CSV, dtype=str)
    rows = (raw["Label"] == label) & raw["Timestamp"].str.startswith(date_text)
    original = raw[rows].reset_index(drop=True)
    print("Original rows:", len(original))
    return original


def load_new(folder):
    """Concatenates all *_Flow.csv files in the CICFlowMeter output folder."""
    parts = []
    for path in sorted(glob.glob(os.path.join(folder, "*_Flow.csv"))):
        part = pd.read_csv(path, dtype=str)
        print("  ", os.path.basename(path), len(part))
        parts.append(part)
    new = pd.concat(parts, ignore_index=True)
    print("New rows:", len(new))
    return new


def add_key(df):
    """Concatenates KEY_COLS into a single text key."""
    df["key"] = df[KEY_COLS[0]]
    for column in KEY_COLS[1:]:
        df["key"] = df["key"] + "|" + df[column]
    return df


def unique_key_rows(df):
    """Returns the rows whose key occurs only once in the table, indexed by key."""
    counts = df["key"].value_counts()
    single_keys = counts[counts == 1].index
    return df[df["key"].isin(single_keys)].set_index("key")


def values_equal(old_values, new_values):
    """Compares two text columns: with tolerance if both are numeric, exactly otherwise.
    Returns a True/False array for each row."""
    old_numbers = pd.to_numeric(old_values, errors="coerce")
    new_numbers = pd.to_numeric(new_values, errors="coerce")
    both_numeric = old_numbers.notna() & new_numbers.notna()
    numeric_equal = np.isclose(old_numbers, new_numbers, rtol=RELATIVE_TOLERANCE, atol=0)
    text_equal = old_values.values == new_values.values
    return np.where(both_numeric, numeric_equal, text_equal)


def compare_columns(old, new):
    """Computes the match share of each column on the rows with a common key and shows the differing columns."""
    common = old.index.intersection(new.index)
    old = old.loc[common]
    new = new.loc[common]
    print("Compared rows (key unique on both sides):", len(common))
    columns = [column for column in old.columns if column not in KEY_COLS + ["Label"]]
    results = []
    for column in columns:
        equal = values_equal(old[column], new[column])
        results.append({"column": column, "match_share": round(float(equal.mean()), 5)})
        if not equal.all():
            bad = np.where(~equal)[0][:N_EXAMPLES]
            print("  DIFF", column, "examples (original -> new):",
                  list(zip(old[column].values[bad], new[column].values[bad])))
    table = pd.DataFrame(results)
    print("Fully matching columns:", int((table["match_share"] == 1.0).sum()), "/", len(table))
    return table


def main():
    """Runs the pilot comparison."""
    folder, label, date_text = sys.argv[1], sys.argv[2], sys.argv[3]
    original = add_key(load_original(label, date_text))
    new = add_key(load_new(folder))

    print("Identical header (including order):", list(original.columns) == list(new.columns))
    print("Label values (new):", new["Label"].value_counts().to_dict())

    old_keys = set(original["key"])
    new_keys = set(new["key"])
    print("Distinct keys: original", len(old_keys), "new", len(new_keys),
          "common", len(old_keys & new_keys))
    print("Only in original:", len(old_keys - new_keys), " only in new:", len(new_keys - old_keys))

    # Additional check: are the complete rows (excluding Label) identical as text? Multiset comparison.
    value_cols = [column for column in original.columns if column not in ["Label", "key"]]
    old_rows = original[value_cols].astype(str).agg(",".join, axis=1).value_counts()
    new_rows = new[value_cols].astype(str).agg(",".join, axis=1).value_counts()
    same_rows = old_rows.align(new_rows, fill_value=0)
    print("Rows identical as text:", int(np.minimum(same_rows[0], same_rows[1]).sum()),
          "/", len(original))

    compare_columns(unique_key_rows(original), unique_key_rows(new))


if __name__ == "__main__":
    main()
