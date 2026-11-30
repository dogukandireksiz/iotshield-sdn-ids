"""Matches the PCAP time ranges with the CSV sessions (read-only).

1. The clock offset is measured: for each whole-hour shift, the share of the attack-session minutes
   that fall into the time range of a PCAP of the same class is computed.
2. With the best shift, each session is listed with its overlapping PCAP files and their capture types.
3. Row level: in how many of the broken / clean rows of each session an ONOS address appears.

The outputs of pcap_inventory.py, pcap_ip_summary.py and csv_sessions.py must exist first. Usage (from the project root):
    .venv/bin/python scripts/match_sessions.py
"""
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from src.preprocessing import add_eval_columns   # noqa: E402

DATA_CSV = os.path.join("data", "ASEADOS_SDN_IoT.csv")
INVENTORY_CSV = os.path.join("data", "pcap", "inventory.csv")
IP_SUMMARY_CSV = os.path.join("data", "pcap", "inventory_ips.csv")
SESSIONS_CSV = os.path.join("data", "pcap", "csv_sessions.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "session_matches.csv")

# PCAP folder name -> CSV Label. The Benign PCAPs are handled separately (match_benign_sessions.py).
FOLDER_TO_LABEL = {"bot": "Bot", "ddos": "DDoS", "dos": "Dos", "prob": "Prob"}
OFFSET_HOURS = range(-12, 13)   # clock offsets to be tested
ONE_MINUTE = pd.Timedelta(minutes=1)
# ONOS addresses, both as written and with their 16-bit halves swapped.
ONOS_IPS = {"192.168.8.128", "192.168.8.129", "8.128.192.168", "8.129.192.168"}


def load_files():
    """Joins the inventory and IP summary tables; class, time range and capture type for each PCAP."""
    inventory = pd.read_csv(INVENTORY_CSV, parse_dates=["start_utc", "end_utc"])
    ip_summary = pd.read_csv(IP_SUMMARY_CSV)
    files = inventory.merge(ip_summary[["file", "capture_type"]], on="file")
    files["label"] = files["class"].map(FOLDER_TO_LABEL)
    return files


def overlap_minutes(session, files, offset):
    """Returns the number of minutes in which the session range [first minute, last minute + 1)
    intersects the ranges of the PCAPs of the same class (shifted by `offset` hours).
    Because files can overlap, the check is done minute by minute."""
    same_class = files[files["label"] == session["class"]]
    shift = pd.Timedelta(hours=offset)
    covered = 0
    minute = session["first_minute"]
    while minute <= session["last_minute"]:
        for index, file_row in same_class.iterrows():
            if file_row["start_utc"] + shift < minute + ONE_MINUTE and file_row["end_utc"] + shift >= minute:
                covered += 1
                break
        minute = minute + ONE_MINUTE
    return covered


def measure_offset(sessions, files):
    """Prints the share of covered minutes in the attack sessions for each clock offset.
    Returns the clock offset with the highest share."""
    attack_sessions = sessions[sessions["class"].isin(FOLDER_TO_LABEL.values())]
    best_offset = 0
    best_share = -1.0
    for offset in OFFSET_HOURS:
        covered = 0
        total = 0
        for index, session in attack_sessions.iterrows():
            covered += overlap_minutes(session, files, offset)
            total += int((session["last_minute"] - session["first_minute"]) / ONE_MINUTE) + 1
        share = covered / total
        print(f"clock offset {offset:+3d} h: covered minutes {covered}/{total} = {share:.3f}")
        if share > best_share:
            best_share = share
            best_offset = offset
    return best_offset


def matching_files(session, files, offset):
    """Lists the files of the same class that overlap the session in time as 'name [type, linktype]'."""
    same_class = files[files["label"] == session["class"]]
    shift = pd.Timedelta(hours=offset)
    names = []
    types = set()
    for index, file_row in same_class.iterrows():
        starts_before_end = file_row["start_utc"] + shift < session["last_minute"] + ONE_MINUTE
        ends_after_start = file_row["end_utc"] + shift >= session["first_minute"]
        if starts_before_end and ends_after_start:
            names.append(file_row["file"] + " [" + file_row["capture_type"] + ", " + file_row["linktype"] + "]")
            types.add(file_row["capture_type"])
    return "; ".join(names), types


def swap_halves(ip):
    """Swaps the two 16-bit halves of an IP: 'a.b.c.d' -> 'c.d.a.b'."""
    parts = str(ip).split(".")
    if len(parts) != 4:
        return str(ip)
    return parts[2] + "." + parts[3] + "." + parts[0] + "." + parts[1]


def onos_rows_per_session(sessions):
    """Assigns each row of the raw CSV to its session (by class + minute); for each session, counts how many
    of the broken and clean rows have an ONOS address as Src/Dst IP (as written or with swapped halves)."""
    raw = add_eval_columns(pd.read_csv(DATA_CSV, low_memory=False))
    raw["minute_time"] = pd.to_datetime(raw["minute"] * 60, unit="s")
    is_onos = raw["Src IP"].isin(ONOS_IPS) | raw["Dst IP"].isin(ONOS_IPS)
    raw["onos"] = is_onos
    counts = []
    for index, session in sessions.iterrows():
        in_session = (raw["Label"] == session["class"]) & \
                     (raw["minute_time"] >= session["first_minute"]) & \
                     (raw["minute_time"] <= session["last_minute"])
        part = raw[in_session]
        broken = part[part["broken"]]
        intact = part[~part["broken"]]
        counts.append({"raw_rows": len(part),
                       "broken_onos": int(broken["onos"].sum()), "broken_total": len(broken),
                       "intact_onos": int(intact["onos"].sum()), "intact_total": len(intact)})
    return pd.DataFrame(counts)


def main():
    """Measures the clock offset and writes the session-file matches and the ONOS row counts."""
    files = load_files()
    sessions = pd.read_csv(SESSIONS_CSV, parse_dates=["first_minute", "last_minute"])

    offset = measure_offset(sessions, files)
    print("Selected clock offset (CSV = PCAP UTC + offset):", offset, "hours")
    print()

    names_column = []
    has_controller = []
    has_data_plane = []
    for index, session in sessions.iterrows():
        names, types = matching_files(session, files, offset)
        names_column.append(names)
        has_controller.append("kontrolcü" in types)   # capture_type data value "controller" (kept as is)
        has_data_plane.append("veri düzlemi" in types)   # capture_type data value "data plane" (kept as is)
    sessions["files"] = names_column
    sessions["has_controller"] = has_controller
    sessions["has_data_plane"] = has_data_plane

    onos = onos_rows_per_session(sessions)
    sessions = pd.concat([sessions, onos], axis=1)

    attack = sessions[sessions["class"] != "Benign"]
    columns = ["session", "rows", "broken_rows", "broken_onos", "intact_onos",
               "has_controller", "has_data_plane", "files"]
    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 140)
    print(attack[columns].to_string(index=False))

    sessions.to_csv(OUTPUT_CSV, index=False)
    print("Written:", OUTPUT_CSV, sessions.shape)


if __name__ == "__main__":
    main()
