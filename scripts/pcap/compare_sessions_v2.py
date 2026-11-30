"""How did the flow count of each original session change from the initial conversion to v2, and why? (read-only)

Count after the initial conversion: data/pcap/session_coverage_all.csv (new_flows). Every separation in between
is counted per session: loopback, duplicate flows, non-IP junk, no attack traffic (hulk).
Out-of-session flows by definition fall into no session. For each session the identity
initial = loopback + duplicates + junk + no-attack + v2 is checked. The session is assigned with
assign_sessions from build_v2.py (class + minute range).

Usage (from the project root):
    .venv/bin/python scripts/compare_sessions_v2.py
"""
import glob
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_v2 import assign_sessions   # noqa: E402

COVERAGE_ALL_CSV = os.path.join("data", "pcap", "session_coverage_all.csv")
SESSIONS_CSV = os.path.join("data", "pcap", "csv_sessions.csv")
V2_CSV = os.path.join("data", "ASEADOS_SDN_IoT_v2.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "v2_session_changes.csv")
FOLDER_TO_LABEL = {"benign": "Benign", "dos": "Dos", "ddos": "DDoS", "prob": "Prob"}
# Loopback and duplicate separations (the class folder is part of the path)
E1_ROOTS = {"loopback": [os.path.join("data", "pcap", "excluded", "loopback"),
                         "/mnt/D-Disc/iotshield_pcap/benign/excluded/loopback"],
            "duplicates": [os.path.join("data", "pcap", "excluded", "duplicates"),
                           "/mnt/D-Disc/iotshield_pcap/benign/excluded/duplicates"]}
# Separations made while building v2 (the session column is inside the file)
F4_FILES = {"non_ip_junk": os.path.join("data", "pcap", "excluded", "v2", "non_ip_junk.csv"),
            "no_attack": os.path.join("data", "pcap", "excluded", "v2", "no_attack_traffic.csv")}


def e1_counts(roots, sessions):
    """Distributes the rows of the loopback/duplicate folders over the sessions; returns {(class, session): count}."""
    counts = {}
    for root in roots:
        for path in glob.glob(os.path.join(root, "**", "*.csv"), recursive=True):
            label = FOLDER_TO_LABEL[os.path.relpath(path, root).split(os.sep)[0]]
            flows = pd.read_csv(path, usecols=["Timestamp"], dtype=str)
            for session_name, count in assign_sessions(flows, label, sessions).value_counts().items():
                key = (label, session_name)
                counts[key] = counts.get(key, 0) + int(count)
    return counts


def file_counts(path):
    """{(class, session): count} for a file that has Label and session columns."""
    flows = pd.read_csv(path, usecols=["Label", "session"], dtype=str, keep_default_na=False)
    return flows.groupby(["Label", "session"]).size().to_dict()


def reason(row):
    """Main reason for a session with no flows left in v2; if it was also absent after the initial conversion, the capture reason."""
    if row["v2"] > 0:
        return ""
    if row["flows_3b6"] == 0:
        return "absent after initial conversion too (no capture / controller only)"
    parts = {"loopback": row["loopback"], "duplicates": row["duplicates"], "non-IP junk": row["non_ip_junk"],
             "no attack traffic (hulk)": row["no_attack"]}
    return max(parts, key=parts.get)


def main():
    """Builds, checks and prints the session table."""
    sessions = pd.read_csv(SESSIONS_CSV, parse_dates=["first_minute", "last_minute"])
    table = pd.read_csv(COVERAGE_ALL_CSV)[["class", "session", "orig_rows", "new_flows"]]
    table = table.rename(columns={"new_flows": "flows_3b6"})
    sources = {name: e1_counts(roots, sessions) for name, roots in E1_ROOTS.items()}
    for name, path in F4_FILES.items():
        sources[name] = file_counts(path)
    sources["v2"] = file_counts(V2_CSV)
    for name, counts in sources.items():
        table[name] = [counts.get((c, s), 0) for c, s in zip(table["class"], table["session"])]
    parts = ["loopback", "duplicates", "non_ip_junk", "no_attack", "v2"]
    table["check"] = table["flows_3b6"] == table[parts].sum(axis=1)
    table["dropped_because"] = table.apply(reason, axis=1)
    pd.set_option("display.width", 220)
    pd.set_option("display.max_rows", 100)
    print(table.to_string(index=False))
    print("\nPer session, initial conversion = separated + v2 holds:", bool(table["check"].all()))
    summary = table.groupby("class").agg(sessions=("session", "size"),
                                         in_3b6=("flows_3b6", lambda c: int((c > 0).sum())),
                                         in_v2=("v2", lambda c: int((c > 0).sum())))
    print(summary.to_string())
    table.to_csv(OUTPUT_CSV, index=False)
    print("Written:", OUTPUT_CSV)


if __name__ == "__main__":
    main()
