"""Matches the Benign PCAPs with the original Benign sessions (read-only).

The functions of scripts/pcap/match_sessions.py are reused (that file is not modified):
  1. Clock offset: coverage share of the Benign sessions for shifts of -12...+12 hours.
  2. For each session, the overlapping files, their capture types (data plane / controller) and linktypes.
  3. Active-minute coverage: how many of the session's active minutes after clean() fall into the time
     range of a data-plane file (653 active minutes in total).
  4. Broken/clean rows per session in the raw CSV and rows with an ONOS IP (same method as in match_sessions.py).
  5. Files that fall into no Benign session.

Usage (from the project root; the Benign IP summary and data/pcap/csv_sessions.csv must exist first):
    .venv/bin/python scripts/match_benign_sessions.py
"""
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from match_sessions import overlap_minutes, matching_files, onos_rows_per_session   # noqa: E402
from src.preprocessing import clean   # noqa: E402
from src.cv import make_groups        # noqa: E402

BENIGN_DIR = "/mnt/D-Disc/iotshield_pcap/benign"
INVENTORY_CSV = os.path.join(BENIGN_DIR, "benign_inventory.csv")
IP_SUMMARY_CSV = os.path.join(BENIGN_DIR, "benign_inventory_ips.csv")
OUTPUT_CSV = os.path.join(BENIGN_DIR, "benign_session_matches.csv")
SESSIONS_CSV = os.path.join("data", "pcap", "csv_sessions.csv")
DATA_CSV = os.path.join("data", "ASEADOS_SDN_IoT.csv")
OFFSET_HOURS = range(-12, 13)
ONE_MINUTE = pd.Timedelta(minutes=1)


def load_benign_files():
    """Joins the Benign inventory and the IP summary; adds the 'label' column expected by match_sessions."""
    inventory = pd.read_csv(INVENTORY_CSV, parse_dates=["start_utc", "end_utc"])
    ip_summary = pd.read_csv(IP_SUMMARY_CSV)
    files = inventory.merge(ip_summary[["file", "capture_type"]], on="file")
    files["label"] = "Benign"
    return files


def measure_benign_offset(sessions, files):
    """Prints the coverage share of the Benign session minutes for each clock offset; returns the best one."""
    best_offset = 0
    best_share = -1.0
    for offset in OFFSET_HOURS:
        covered = 0
        total = 0
        for index, session in sessions.iterrows():
            covered += overlap_minutes(session, files, offset)
            total += int((session["last_minute"] - session["first_minute"]) / ONE_MINUTE) + 1
        share = covered / total
        if abs(offset) <= 2:
            print(f"clock offset {offset:+3d} h: {covered}/{total} = {share:.3f}")
        if share > best_share:
            best_share = share
            best_offset = offset
    return best_offset


def active_minutes_per_session():
    """Returns the active minutes (list of times) of each Benign session using clean() + make_groups()."""
    cleaned = clean(pd.read_csv(DATA_CSV, low_memory=False))
    benign = cleaned[cleaned["Label"] == "Benign"].copy()
    benign["session"] = make_groups(benign)
    benign["minute_time"] = pd.to_datetime(benign["minute"] * 60, unit="s")
    minutes = {}
    for session_name in benign["session"].unique():
        minutes[session_name] = sorted(benign.loc[benign["session"] == session_name, "minute_time"].unique())
    return minutes


def covered_active_minutes(minute_list, files, capture_type):
    """How many of the active minutes fall into the time range of a file of the given capture type (e.g. data plane)."""
    chosen = files[files["capture_type"] == capture_type]
    covered = 0
    for minute in minute_list:
        for index, file_row in chosen.iterrows():
            if file_row["start_utc"] < minute + ONE_MINUTE and file_row["end_utc"] >= minute:
                covered += 1
                break
    return covered


def files_without_session(files, sessions):
    """Files that do not intersect the [first, last + 1 min) range of any Benign session."""
    names = []
    for index, file_row in files.iterrows():
        hits = (file_row["start_utc"] < sessions["last_minute"] + ONE_MINUTE) & \
               (file_row["end_utc"] >= sessions["first_minute"])
        if not hits.any():
            names.append(file_row["file"] + " [" + file_row["capture_type"] + "]")
    return names


def main():
    """Runs the matching, prints the table and saves it."""
    files = load_benign_files()
    sessions = pd.read_csv(SESSIONS_CSV, parse_dates=["first_minute", "last_minute"])
    sessions = sessions[sessions["class"] == "Benign"].reset_index(drop=True)
    print("Benign sessions:", len(sessions), " active minutes:", int(sessions["active_minutes"].sum()))

    offset = measure_benign_offset(sessions, files)
    print("Selected clock offset:", offset, "hours\n")

    minutes = active_minutes_per_session()
    rows = []
    for index, session in sessions.iterrows():
        names, types = matching_files(session, files, offset)
        rows.append({"files": names, "has_data_plane": "veri düzlemi" in types,   # capture_type data values: "data plane"
                     "has_controller": "kontrolcü" in types,   # and "controller" (kept as is)
                     "active_min_covered_by_data_plane":
                         covered_active_minutes(minutes[session["session"]], files, "veri düzlemi")})
    table = pd.concat([sessions, pd.DataFrame(rows), onos_rows_per_session(sessions)], axis=1)

    columns = ["session", "rows", "broken_rows", "broken_onos", "intact_onos", "active_minutes",
               "active_min_covered_by_data_plane", "has_data_plane", "has_controller", "files"]
    pd.set_option("display.width", 300)
    pd.set_option("display.max_colwidth", 200)
    print(table[columns].to_string(index=False))
    print("\nSessions with a data-plane capture:", int(table["has_data_plane"].sum()), "/", len(table),
          " controller only:", int((table["has_controller"] & ~table["has_data_plane"]).sum()),
          " no capture at all:", int((~table["has_controller"] & ~table["has_data_plane"]).sum()))
    print("Active minutes covered by data-plane files:",
          int(table["active_min_covered_by_data_plane"].sum()), "/", int(table["active_minutes"].sum()))
    print("Files that fall into no session:", files_without_session(files, sessions))
    table.to_csv(OUTPUT_CSV, index=False)
    print("Written:", OUTPUT_CSV, table.shape)


if __name__ == "__main__":
    main()
