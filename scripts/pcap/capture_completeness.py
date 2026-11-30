"""Per-file capture completeness ("tam" = complete / "eksik" = incomplete) and its effect (read-only).

Rule (design decision): if the share of connections in which ANY packet of the responder (including RST)
is seen (response_direction.csv, responder_any_share) is >= 0.8, the file is "tam" (complete); if < 0.8,
it is "eksik" (incomplete); if the file contains no TCP connection, it is "n/a". (The first version used the
SYN-ACK share; because closed ports answer an nmap scan with RST, it always counted Prob as incomplete.)
If |share - 0.8| < NEAR_MARGIN, the file is flagged as near the threshold. Like source_file,
capture_complete is NEVER used as a model feature; it is written to a per-file table so that it can be
joined to the flows by file name.

Outputs:
  1. data/pcap/capture_completeness.csv (label per file)
  2. flow count and percentage per class x (complete / incomplete / no TCP); separately per tool for Dos
  3. remaining flows and original sessions per class if incomplete (and no-TCP) files are removed;
     per session for Benign and Dos

Usage (from the project root; the output of check_response_direction.py must exist first):
    .venv/bin/python scripts/pcap/capture_completeness.py
"""
import glob
import os

import pandas as pd

RESPONSE_CSV = os.path.join("data", "pcap", "response_direction.csv")
SESSIONS_CSV = os.path.join("data", "pcap", "csv_sessions.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "capture_completeness.csv")
SESSION_OUTPUT_CSV = os.path.join("data", "pcap", "capture_completeness_sessions.csv")
FLOW_DIRS = [os.path.join("data", "pcap", "flows"), "/mnt/D-Disc/iotshield_pcap/benign/flows"]
FOLDER_TO_LABEL = {"ddos": "DDoS", "dos": "Dos", "prob": "Prob", "benign": "Benign"}
TOOL_NAMES = {"hulk": "hulk", "slow": "slowhttptest", "torsh": "torshammer"}
TIMESTAMP_FORMAT = "%d/%m/%Y %I:%M:%S %p"
THRESHOLD = 0.8      # design decision
NEAR_MARGIN = 0.1    # near the threshold: between 0.7 and 0.9
COMPLETE, INCOMPLETE, NO_TCP = "tam", "eksik", "n/a"
CRITERION = "responder_any_share"   # design decision


def label_files():
    """capture_complete label and near-threshold flag per file."""
    table = pd.read_csv(RESPONSE_CSV)
    labels = []
    near = []
    for share in table[CRITERION]:
        if pd.isna(share):
            labels.append(NO_TCP)
            near.append(False)
        else:
            labels.append(COMPLETE if share >= THRESHOLD else INCOMPLETE)
            near.append(abs(share - THRESHOLD) < NEAR_MARGIN)
    table["capture_complete"] = labels
    table["near_threshold"] = near
    columns = ["class", "file", "linktype", "tcp_connections", "syn_ack_share", "responder_any_share",
               "responder_rst_only_share", "capture_complete", "near_threshold"]
    return table[columns]


def load_flows():
    """File, class, tool and minute information of the flows in the new data."""
    parts = []
    for flow_dir in FLOW_DIRS:
        for path in sorted(glob.glob(os.path.join(flow_dir, "**", "*.csv"), recursive=True)):
            part = pd.read_csv(path, usecols=["Timestamp", "source_file"])
            folders = os.path.relpath(path, flow_dir).split(os.sep)
            part["Label"] = FOLDER_TO_LABEL[folders[0]]
            part["tool"] = TOOL_NAMES.get(folders[1], "") if len(folders) == 3 else ""
            parts.append(part)
    flows = pd.concat(parts, ignore_index=True)
    flows["minute"] = pd.to_datetime(flows["Timestamp"], format=TIMESTAMP_FORMAT).dt.floor("min")
    return flows


def count_table(flows, by):
    """Flow count and row percentage for the `by` columns x capture_complete."""
    counts = pd.crosstab([flows[column] for column in by], flows["capture_complete"])
    shares = (100 * counts.div(counts.sum(axis=1), axis=0)).round(1)
    shares.columns = [name + " %" for name in shares.columns]
    return pd.concat([counts, shares], axis=1)


def session_table(flows):
    """For each original session, the new flows: total and only those from complete ("tam") files."""
    sessions = pd.read_csv(SESSIONS_CSV, parse_dates=["first_minute", "last_minute"])
    rows = []
    for index, session in sessions.iterrows():
        inside = (flows["Label"] == session["class"]) & (flows["minute"] >= session["first_minute"]) & \
                 (flows["minute"] <= session["last_minute"])
        part = flows[inside]
        complete = part[part["capture_complete"] == COMPLETE]
        rows.append({"class": session["class"], "session": session["session"], "orig_rows": session["rows"],
                     "orig_broken_rows": session["broken_rows"], "new_flows": len(part),
                     "new_flows_complete": len(complete),
                     "complete_files": "; ".join(sorted(complete["source_file"].unique())),
                     "incomplete_files": "; ".join(sorted(part.loc[part["capture_complete"] != COMPLETE,
                                                                   "source_file"].unique()))})
    return pd.DataFrame(rows)


def main():
    """Writes the labels and prints the three tables."""
    labels = label_files()
    labels.to_csv(OUTPUT_CSV, index=False)
    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 90)
    print("## 1. Label per file (", OUTPUT_CSV, ")")
    print(labels.sort_values(["class", "capture_complete", "file"]).to_string(index=False))
    print("\nNear the threshold (0.7 - 0.9):", list(labels.loc[labels["near_threshold"], "file"]))

    flows = load_flows().merge(labels[["file", "capture_complete"]], left_on="source_file", right_on="file")
    print("\n## 2. Class x completeness (flows)")
    print(count_table(flows, ["Label"]).to_string())
    print("\nDos by tool:")
    print(count_table(flows[flows["Label"] == "Dos"], ["tool"]).to_string())

    sessions = session_table(flows)
    sessions.to_csv(SESSION_OUTPUT_CSV, index=False)
    print("\n## 3. If incomplete + no-TCP files are removed")
    for class_name in ["Benign", "Dos", "DDoS", "Prob", "Bot"]:
        part = sessions[sessions["class"] == class_name]
        print(f"{class_name:7} flows {int(part['new_flows'].sum()):>8} -> {int(part['new_flows_complete'].sum()):>8}"
              f" | sessions (in new data) {int((part['new_flows'] > 0).sum()):>2} -> "
              f"{int((part['new_flows_complete'] > 0).sum()):>2} / original {len(part)}")
    for class_name in ["Benign", "Dos"]:
        print(f"\n{class_name} per session:")
        columns = ["session", "orig_rows", "orig_broken_rows", "new_flows", "new_flows_complete",
                   "complete_files", "incomplete_files"]
        print(sessions.loc[sessions["class"] == class_name, columns].to_string(index=False))


if __name__ == "__main__":
    main()
