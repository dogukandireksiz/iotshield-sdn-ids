"""Builds data/ASEADOS_SDN_IoT_v2.csv from the regenerated flows.

Design decisions:
  1. The label is assigned per file, from the folder name: benign -> Benign, dos -> Dos, ddos -> DDoS,
     prob -> Prob. Table 5 is not used; there is no Bot class.
  2. Non-IP junk flows (ARP/LLDP): the Src IP or Dst IP never appears as a real IPv4 address in the
     source PCAP (the non_ip_junk detection in check_attack_pairs.py; NOT based on Protocol 0).
     They are not deleted: excluded/v2/non_ip_junk.csv
  3. Flows that fall into no original session (class + minute range): excluded/v2/out_of_session.csv
  3b. Files without attack traffic (hulk captures: only background UDP / LLDP / loopback, as measured
     earlier): NONE of the file's flows receive the Dos label -> excluded/v2/no_attack_traffic.csv
  4. Meta columns (NOT model features): source_file, source_linktype, capture_complete, session.
  5. Column order = original CSV header (84) + meta columns. The original CSV is not modified.
Files are processed one at a time (memory); values are read and written as text (the cfm output format is preserved).

Usage (from the project root):
    .venv/bin/python scripts/build_v2.py
"""
import glob
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_attack_pairs import real_ipv4_addresses   # noqa: E402

DATA_CSV = os.path.join("data", "ASEADOS_SDN_IoT.csv")
OUTPUT_CSV = os.path.join("data", "ASEADOS_SDN_IoT_v2.csv")
EXCLUDED_DIR = os.path.join("data", "pcap", "excluded", "v2")
FLOW_DIRS = [os.path.join("data", "pcap", "flows"), "/mnt/D-Disc/iotshield_pcap/benign/flows"]
INVENTORIES = [os.path.join("data", "pcap", "inventory.csv"),
               "/mnt/D-Disc/iotshield_pcap/benign/benign_inventory.csv"]
COMPLETENESS_CSV = os.path.join("data", "pcap", "capture_completeness.csv")
SESSIONS_CSV = os.path.join("data", "pcap", "csv_sessions.csv")
COUNTS_CSV = os.path.join("data", "pcap", "v2_counts.csv")
FOLDER_TO_LABEL = {"benign": "Benign", "dos": "Dos", "ddos": "DDoS", "prob": "Prob"}
META_COLS = ["source_file", "source_linktype", "capture_complete", "session"]
# Design decision: the hulk files contain no attack traffic (0 TCP connections).
NO_ATTACK_FILES = {"dos-rbp1-hulk.pcap", "h1-dos-hulk.pcap", "viot1-dos-hulk.pcap", "meta-dos-hulk.pcap"}
TIMESTAMP_FORMAT = "%d/%m/%Y %I:%M:%S %p"


def pcap_paths():
    """File name -> original PCAP path (from the two inventories)."""
    paths = {}
    for inventory_csv in INVENTORIES:
        inventory = pd.read_csv(inventory_csv)
        for file_name, path in zip(inventory["file"], inventory["path"]):
            paths[file_name] = path
    return paths


def assign_sessions(flows, label, sessions):
    """Assigns each flow the session of its own class whose [first, last] minute range contains it; otherwise ''."""
    minutes = pd.to_datetime(flows["Timestamp"], format=TIMESTAMP_FORMAT).dt.floor("min")
    session_of_row = pd.Series("", index=flows.index)
    for index, session in sessions[sessions["class"] == label].iterrows():
        inside = (minutes >= session["first_minute"]) & (minutes <= session["last_minute"])
        session_of_row[inside] = session["session"]
    return session_of_row


def append_csv(df, path, columns):
    """Appends df to path; creates the file with a header if it does not exist."""
    df[columns].to_csv(path, mode="a", header=not os.path.exists(path), index=False)


def process_file(path, flow_dir, header, sessions, completeness, paths, outputs):
    """Labels one flow file, adds the meta columns and distributes the rows to the outputs; returns the counts."""
    flows = pd.read_csv(path, dtype=str)
    label = FOLDER_TO_LABEL[os.path.relpath(path, flow_dir).split(os.sep)[0]]
    file_name = os.path.basename(path).replace(".csv", ".pcap")
    counts = {"label": label, "file": file_name, "before": len(flows)}
    if len(flows) == 0:
        counts.update({"no_attack": 0, "non_ip_junk": 0, "out_of_session": 0, "kept": 0})
        return counts
    flows["Label"] = label
    flows["capture_complete"] = completeness[file_name]
    real_ips = real_ipv4_addresses(paths[file_name])
    junk = ~flows["Src IP"].isin(real_ips) | ~flows["Dst IP"].isin(real_ips)
    flows["session"] = assign_sessions(flows, label, sessions)
    no_attack = pd.Series(file_name in NO_ATTACK_FILES, index=flows.index)
    junk = junk & ~no_attack
    out_of_session = ~no_attack & ~junk & (flows["session"] == "")
    kept = ~no_attack & ~junk & ~out_of_session
    columns = header + META_COLS
    append_csv(flows[no_attack], outputs["no_attack"], columns)
    append_csv(flows[junk], outputs["junk"], columns)
    append_csv(flows[out_of_session], outputs["out_of_session"], columns)
    append_csv(flows[kept], outputs["v2"], columns)
    counts.update({"no_attack": int(no_attack.sum()), "non_ip_junk": int(junk.sum()),
                   "out_of_session": int(out_of_session.sum()), "kept": int(kept.sum())})
    assert counts["before"] == counts["no_attack"] + counts["non_ip_junk"] + \
        counts["out_of_session"] + counts["kept"], path
    return counts


def main():
    """Processes all flow files, writes the v2 and excluded files and prints the counts."""
    outputs = {"v2": OUTPUT_CSV, "junk": os.path.join(EXCLUDED_DIR, "non_ip_junk.csv"),
               "out_of_session": os.path.join(EXCLUDED_DIR, "out_of_session.csv"),
               "no_attack": os.path.join(EXCLUDED_DIR, "no_attack_traffic.csv")}
    for path in outputs.values():
        if os.path.exists(path):
            sys.exit("Already exists; refusing to overwrite: " + path)
    os.makedirs(EXCLUDED_DIR, exist_ok=True)
    header = list(pd.read_csv(DATA_CSV, nrows=0).columns)
    sessions = pd.read_csv(SESSIONS_CSV, parse_dates=["first_minute", "last_minute"])
    # keep_default_na=False: pandas read the "n/a" label as NaN by default (in the first run
    # 18 rows of dos-rbp1-hulk were written with an empty capture_complete).
    completeness_table = pd.read_csv(COMPLETENESS_CSV, keep_default_na=False)
    completeness = dict(zip(completeness_table["file"], completeness_table["capture_complete"]))
    paths = pcap_paths()
    rows = []
    for flow_dir in FLOW_DIRS:
        for path in sorted(glob.glob(os.path.join(flow_dir, "**", "*.csv"), recursive=True)):
            counts = process_file(path, flow_dir, header, sessions, completeness, paths, outputs)
            print(counts, flush=True)
            rows.append(counts)
    table = pd.DataFrame(rows)
    table.to_csv(COUNTS_CSV, index=False)
    print("\nTotal:", table[["before", "no_attack", "non_ip_junk", "out_of_session", "kept"]].sum().to_dict())
    print("Written:", OUTPUT_CSV, "and", EXCLUDED_DIR)


if __name__ == "__main__":
    main()
