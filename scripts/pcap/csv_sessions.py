"""Sessions in the original CSV (read-only).

Generates the sessions on the clean() output with make_groups(); writes the row count,
broken row count, first/last minute and number of active minutes of each session to a table.
It then compares the number of sessions and active minutes per class with the reference values.

Usage (from the project root):
    .venv/bin/python scripts/csv_sessions.py
"""
import os
import sys

import pandas as pd

# The project root is added so that the src package can be found when running from scripts/pcap/.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from src.preprocessing import clean   # noqa: E402
from src.cv import make_groups        # noqa: E402

DATA_CSV = os.path.join("data", "ASEADOS_SDN_IoT.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "csv_sessions.csv")

# Reference values from an earlier measurement: class -> (number of sessions, number of active minutes)
REFERENCE = {"Bot": (3, 6), "DDoS": (4, 11), "Prob": (6, 32),
             "Benign": (23, 653), "Dos": (23, 118)}


def minute_to_time(minute):
    """Converts minutes since 1970 to a readable time.
    Because the CSV Timestamp has no time zone, the result has no time zone either."""
    return pd.to_datetime(minute * 60, unit="s")


def session_table(df):
    """Computes rows, broken rows, first/last minute and active minutes for each (class, session).
    Returns a DataFrame with one row per session."""
    rows = []
    for session_name in df["session"].unique():
        part = df[df["session"] == session_name]
        first_minute = part["minute"].min()
        last_minute = part["minute"].max()
        rows.append({
            "class": part["Label"].iloc[0],
            "session": session_name,
            "rows": len(part),
            "broken_rows": int(part["broken"].sum()),
            "active_minutes": part["minute"].nunique(),
            "first_minute": minute_to_time(first_minute),
            "last_minute": minute_to_time(last_minute),
        })
    table = pd.DataFrame(rows)
    table = table.sort_values(["class", "first_minute"]).reset_index(drop=True)
    return table


def compare_with_reference(table):
    """Prints the number of sessions and active minutes per class side by side with REFERENCE."""
    print("class   sessions (ref)   active minutes (ref)")
    for class_name in REFERENCE:
        part = table[table["class"] == class_name]
        ref_sessions, ref_minutes = REFERENCE[class_name]
        sessions = len(part)
        minutes = int(part["active_minutes"].sum())
        status = "OK"
        if sessions != ref_sessions or minutes != ref_minutes:
            status = "DIFFERENT"
        print(f"{class_name:7} {sessions:3} ({ref_sessions:3})     {minutes:4} ({ref_minutes:4})   {status}")


def main():
    """Reads the CSV, cleans it, generates the sessions, prints the table and saves it."""
    raw = pd.read_csv(DATA_CSV, low_memory=False)
    print("Raw data:", raw.shape)
    df = clean(raw)
    df["session"] = make_groups(df)

    table = session_table(df)
    print(table.to_string(index=False))
    print()
    compare_with_reference(table)

    table.to_csv(OUTPUT_CSV, index=False)
    print("Written:", OUTPUT_CSV, table.shape)


if __name__ == "__main__":
    main()
