"""Validation of data/ASEADOS_SDN_IoT_v2.csv (read-only).

  1. Header: v2 = the original 84 columns (same order) + META_COLS.
  2. Value checks: Label contains only the 4 classes; no empty values in the meta columns.
  3. Row chain: v2 + excluded files = the total of the initial conversion (40 files, 1,658,938 flows).
  4. Flow counts per class x session x linktype x capture_complete (and a class x capture_complete summary).

Usage (from the project root):
    .venv/bin/python scripts/check_v2.py
"""
import glob
import os

import pandas as pd

DATA_CSV = os.path.join("data", "ASEADOS_SDN_IoT.csv")
V2_CSV = os.path.join("data", "ASEADOS_SDN_IoT_v2.csv")
META_COLS = ["source_file", "source_linktype", "capture_complete", "session"]
CLASSES = {"Benign", "Dos", "DDoS", "Prob"}
TABLE_CSV = os.path.join("data", "pcap", "v2_class_session_counts.csv")
TOTAL_BEFORE_EXCLUSIONS = 1658938   # initial conversion: 40 files, including meta-prob
# Locations of the separated flows (all were moved, none were deleted).
EXCLUDED_GLOBS = {
    "meta-prob (design decision)": [os.path.join("data", "pcap", "excluded", "prob", "*.csv")],
    "loopback": [os.path.join("data", "pcap", "excluded", "loopback", "**", "*.csv"),
                      "/mnt/D-Disc/iotshield_pcap/benign/excluded/loopback/**/*.csv"],
    "duplicate flows": [os.path.join("data", "pcap", "excluded", "duplicates", "**", "*.csv"),
                       "/mnt/D-Disc/iotshield_pcap/benign/excluded/duplicates/**/*.csv"],
    "non-IP junk": [os.path.join("data", "pcap", "excluded", "v2", "non_ip_junk.csv")],
    "out of session": [os.path.join("data", "pcap", "excluded", "v2", "out_of_session.csv")],
    "no attack traffic (hulk)": [os.path.join("data", "pcap", "excluded", "v2", "no_attack_traffic.csv")],
    "background": [os.path.join("data", "pcap", "excluded", "v2", "background.csv")],
}


def count_rows(patterns):
    """Total number of rows (excluding the header) of the CSV files matching the patterns."""
    total = 0
    for pattern in patterns:
        for path in glob.glob(pattern, recursive=True):
            total += len(pd.read_csv(path, usecols=[0]))
    return total


def main():
    """Runs the checks in order."""
    original_header = list(pd.read_csv(DATA_CSV, nrows=0).columns)
    v2_header = list(pd.read_csv(V2_CSV, nrows=0).columns)
    print("1. Header: first 84 columns identical to the original (including order):", v2_header[:84] == original_header,
          "| meta columns at the end:", v2_header[84:] == META_COLS, "| total columns:", len(v2_header))

    v2 = pd.read_csv(V2_CSV, usecols=["Label"] + META_COLS, dtype=str, keep_default_na=False)
    # keep_default_na=False: "n/a" must not be treated as missing; a truly empty cell stays "".
    print("2. Label values:", v2["Label"].value_counts().to_dict(),
          "| only 4 classes:", set(v2["Label"]) <= CLASSES)
    for column in META_COLS:
        print("   empty", column, ":", int((v2[column] == "").sum()))

    print("3. Row chain:")
    total = len(v2)
    print(f"   v2: {len(v2):>9}")
    for name, patterns in EXCLUDED_GLOBS.items():
        rows = count_rows(patterns)
        total += rows
        print(f"   {name}: {rows:>9}")
    print(f"   total: {total} | initial conversion total: {TOTAL_BEFORE_EXCLUSIONS} | matches: {total == TOTAL_BEFORE_EXCLUSIONS}")

    print("4. Class x capture_complete:")
    print(pd.crosstab(v2["Label"], v2["capture_complete"], margins=True).to_string())
    print("   Class x source_linktype:")
    print(pd.crosstab(v2["Label"], v2["source_linktype"], margins=True).to_string())
    table = v2.groupby(["Label", "session", "source_linktype", "capture_complete"]).size().rename("flows")
    table.to_csv(TABLE_CSV)
    pd.set_option("display.max_rows", 200)
    print("   Class x session x linktype x capture_complete:")
    print(table.to_string())
    print("   Number of sessions (per class):", v2.groupby("Label")["session"].nunique().to_dict())
    print("Written:", TABLE_CSV)


if __name__ == "__main__":
    main()
