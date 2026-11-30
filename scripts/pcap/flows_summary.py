"""Summary and cross-checks of the regenerated flows (read-only).

  1. File x flow table (with counts for Protocol 6 / 17 / 0).
  2. Class x source_linktype table. source_linktype is NOT a model feature; this table shows
     how strongly the capture format overlaps with the class (shortcut risk).
  3. Does the same key (Src IP, Src Port, Dst IP, Dst Port, Protocol, Timestamp) appear in more than
     one file? (i.e. does the same traffic come from more than one capture point)
  4. Coverage of the original sessions: how many flows of the same class the new data contains within
     the time range of each original session; how many flows fall into no original session.

Usage (from the project root; the outputs of convert_attack.py and csv_sessions.py must exist first):
    .venv/bin/python scripts/pcap/flows_summary.py        # attacks only
    .venv/bin/python scripts/pcap/flows_summary.py all    # attacks + Benign
In "all" mode the Benign flows are read from the D: disk, the Benign sessions are included in the
coverage and the results are written to *_all.csv files (the attack-only tables are not changed).
"""
import sys
import glob
import os

import pandas as pd

FLOWS_DIR = os.path.join("data", "pcap", "flows")
SESSIONS_CSV = os.path.join("data", "pcap", "csv_sessions.csv")
BENIGN_FLOWS_DIR = "/mnt/D-Disc/iotshield_pcap/benign/flows"   # design decision: stored on the D: disk
FILE_TABLE_CSV = os.path.join("data", "pcap", "flows_by_file.csv")
COVERAGE_CSV = os.path.join("data", "pcap", "session_coverage.csv")
FILE_TABLE_ALL_CSV = os.path.join("data", "pcap", "flows_by_file_all.csv")
COVERAGE_ALL_CSV = os.path.join("data", "pcap", "session_coverage_all.csv")

KEY_COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]
READ_COLS = KEY_COLS + ["source_file", "source_linktype"]
TIMESTAMP_FORMAT = "%d/%m/%Y %I:%M:%S %p"   # same format as src/preprocessing.py
FOLDER_TO_LABEL = {"bot": "Bot", "ddos": "DDoS", "dos": "Dos", "prob": "Prob", "benign": "Benign"}
ONE_MINUTE = pd.Timedelta(minutes=1)
LLDP_ONLY_FILE = "h1-dos-hulk.pcap"   # measured earlier: the file contains no IP, only LLDP


def load_flows(flow_dirs):
    """Reads all flow CSVs in the given folders with the required columns; adds class and minute."""
    parts = []
    for flow_dir in flow_dirs:
        parts = parts + read_flow_dir(flow_dir)
    flows = pd.concat(parts, ignore_index=True)
    flows["time"] = pd.to_datetime(flows["Timestamp"], format=TIMESTAMP_FORMAT)
    flows["minute"] = flows["time"].dt.floor("min")
    print("Files read:", len(parts), " flows:", len(flows))
    return flows


def read_flow_dir(flow_dir):
    """Reads the CSVs in a flows/ folder; assigns the class from the first subfolder name."""
    parts = []
    for path in sorted(glob.glob(os.path.join(flow_dir, "**", "*.csv"), recursive=True)):
        part = pd.read_csv(path, usecols=READ_COLS, dtype=str)
        folder = os.path.relpath(path, flow_dir).split(os.sep)[0]
        part["Label"] = FOLDER_TO_LABEL[folder]
        parts.append(part)
    return parts


def file_table(flows, output_csv):
    """Flow count and Protocol 6 / 17 / 0 distribution per file."""
    rows = []
    for file_name in flows["source_file"].unique():
        part = flows[flows["source_file"] == file_name]
        note = ""
        if file_name == LLDP_ONLY_FILE:
            note = "LLDP only: flows are junk (not IP)"
        rows.append({"class": part["Label"].iloc[0], "file": file_name,
                     "source_linktype": part["source_linktype"].iloc[0], "flows": len(part),
                     "tcp_6": int((part["Protocol"] == "6").sum()),
                     "udp_17": int((part["Protocol"] == "17").sum()),
                     "protocol_0": int((part["Protocol"] == "0").sum()), "note": note})
    table = pd.DataFrame(rows).sort_values(["class", "file"]).reset_index(drop=True)
    print(table.to_string(index=False))
    table.to_csv(output_csv, index=False)
    return table


def cross_file_keys(flows):
    """Counts the rows whose key appears in more than one file and shows the file pairs."""
    flows["key"] = flows[KEY_COLS[0]]
    for column in KEY_COLS[1:]:
        flows["key"] = flows["key"] + "|" + flows[column]
    files_per_key = flows.groupby("key")["source_file"].nunique()
    shared_keys = files_per_key[files_per_key > 1].index
    shared = flows[flows["key"].isin(shared_keys)]
    print("Keys appearing in more than one file:", len(shared_keys), " rows with these keys:", len(shared))
    if len(shared) > 0:
        pairs = shared.groupby("key")["source_file"].apply(lambda names: " + ".join(sorted(set(names))))
        print(pairs.value_counts().head(10).to_string())


def session_coverage(flows, include_benign, output_csv):
    """For each original session, the number of new flows of the same class that fall into the session's minute range.
    Also counts, per class, the flows that fall into no original session."""
    sessions = pd.read_csv(SESSIONS_CSV, parse_dates=["first_minute", "last_minute"])
    if not include_benign:
        sessions = sessions[sessions["class"] != "Benign"].reset_index(drop=True)
    flows["in_session"] = False
    new_counts = []
    for index, session in sessions.iterrows():
        inside = (flows["Label"] == session["class"]) & \
                 (flows["minute"] >= session["first_minute"]) & \
                 (flows["minute"] <= session["last_minute"])
        flows.loc[inside, "in_session"] = True
        files = sorted(flows.loc[inside, "source_file"].unique())
        new_counts.append({"new_flows": int(inside.sum()), "new_files": "; ".join(files)})
    coverage = pd.concat([sessions[["class", "session", "rows", "broken_rows",
                                    "first_minute", "last_minute"]], pd.DataFrame(new_counts)], axis=1)
    coverage = coverage.rename(columns={"rows": "orig_rows", "broken_rows": "orig_broken_rows"})
    print(coverage.drop(columns=["first_minute", "last_minute"]).to_string(index=False))
    print()
    print("Sessions absent from the new data (new_flows = 0):",
          list(coverage.loc[coverage["new_flows"] == 0, "session"]))
    print("New flows that fall into no original session (per class):")
    print(flows[~flows["in_session"]].groupby("Label").size().to_string())
    coverage.to_csv(output_csv, index=False)


def main():
    """Prints the four summaries in order and saves the tables."""
    include_benign = len(sys.argv) == 2 and sys.argv[1] == "all"
    flow_dirs = [FLOWS_DIR]
    file_table_csv = FILE_TABLE_CSV
    coverage_csv = COVERAGE_CSV
    if include_benign:
        flow_dirs = [FLOWS_DIR, BENIGN_FLOWS_DIR]
        file_table_csv = FILE_TABLE_ALL_CSV
        coverage_csv = COVERAGE_ALL_CSV
    flows = load_flows(flow_dirs)
    print("\n## 1. File x flows")
    file_table(flows, file_table_csv)
    print("\n## 2. Class x source_linktype (flow count)")
    print(pd.crosstab(flows["Label"], flows["source_linktype"], margins=True).to_string())
    print("\n## 3. Key repetition across files")
    cross_file_keys(flows)
    print("\n## 4. Coverage of the original sessions")
    session_coverage(flows, include_benign, coverage_csv)


if __name__ == "__main__":
    main()
