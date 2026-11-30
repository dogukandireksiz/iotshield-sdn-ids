"""Moves the flows that will not enter the new data into separate files (DOES NOT DELETE them).

Design decisions:
  2. Loopback flows (Src IP or Dst IP in 127.0.0.0/8) do not enter the new data: this traffic never
     reaches the network and a real IDS cannot observe it. They are kept separately: <excluded>/loopback/<same subpath>.csv
  3. For flows recorded twice from two capture points, the Ethernet side is kept: the rows in
     h2-norml.pcap (SLL) whose key also appears in rbp2-normal.pcap (Ethernet) are moved to
     <excluded>/duplicates/<same subpath>.csv.
For each file: rows before = kept + loopback + duplicates (assert). The separated rows are written first,
then the flow file is rewritten with the remaining rows. If an excluded file already exists, the script stops.

Usage (from the project root):
    .venv/bin/python scripts/split_excluded_flows.py
"""
import glob
import ipaddress
import os
import sys

import pandas as pd

# (flow folder, excluded folder)
FLOW_SETS = [(os.path.join("data", "pcap", "flows"), os.path.join("data", "pcap", "excluded")),
             ("/mnt/D-Disc/iotshield_pcap/benign/flows", "/mnt/D-Disc/iotshield_pcap/benign/excluded")]
LOOPBACK_NET = ipaddress.ip_network("127.0.0.0/8")
KEY_COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]
DUPLICATE_SLL_FILE = "h2-norml.csv"      # SLL side of the duplicate flows
DUPLICATE_ETHER_FILE = "rbp2-normal.csv"  # Ethernet side of the duplicate flows (kept)
SUMMARY_CSV = os.path.join("data", "pcap", "excluded", "excluded_summary.csv")


def is_loopback(ip_column):
    """For each IP, whether it is inside 127.0.0.0/8 (True/False)."""
    flags = []
    for ip in ip_column:
        flags.append(ipaddress.ip_address(ip) in LOOPBACK_NET)
    return pd.Series(flags, index=ip_column.index)


def make_key(df):
    """Concatenates KEY_COLS into a single text key."""
    key = df[KEY_COLS[0]]
    for column in KEY_COLS[1:]:
        key = key + "|" + df[column]
    return key


def duplicate_mask(path, flows):
    """Only for h2-norml: True for rows whose key also appears in rbp2-normal."""
    if os.path.basename(path) != DUPLICATE_SLL_FILE:
        return pd.Series(False, index=flows.index)
    ether_path = os.path.join(os.path.dirname(path), DUPLICATE_ETHER_FILE)
    ether_keys = set(make_key(pd.read_csv(ether_path, dtype=str)))
    return make_key(flows).isin(ether_keys)


def write_part(part, excluded_root, kind, relative_path):
    """Writes the separated rows under excluded/<kind>/<subpath>; stops if the file exists."""
    target = os.path.join(excluded_root, kind, relative_path)
    if os.path.exists(target):
        sys.exit("Already exists, not overwritten: " + target)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    part.to_csv(target, index=False)


def split_file(path, flow_root, excluded_root):
    """Splits one flow file; returns a table row."""
    flows = pd.read_csv(path, dtype=str)
    loopback = is_loopback(flows["Src IP"]) | is_loopback(flows["Dst IP"])
    duplicate = duplicate_mask(path, flows) & ~loopback
    kept = flows[~loopback & ~duplicate]
    assert len(flows) == len(kept) + int(loopback.sum()) + int(duplicate.sum()), path
    relative_path = os.path.relpath(path, flow_root)
    if loopback.any():
        write_part(flows[loopback], excluded_root, "loopback", relative_path)
    if duplicate.any():
        write_part(flows[duplicate], excluded_root, "duplicates", relative_path)
    if loopback.any() or duplicate.any():
        kept.to_csv(path, index=False)
    loopback_ips = pd.concat([flows.loc[loopback, "Src IP"], flows.loc[loopback, "Dst IP"]])
    return {"file": relative_path, "before": len(flows), "loopback": int(loopback.sum()),
            "duplicates": int(duplicate.sum()), "after": len(kept),
            "loopback_ips": ", ".join(sorted(set(loopback_ips)))}


def main():
    """Splits all flow files and writes the summary table."""
    rows = []
    for flow_root, excluded_root in FLOW_SETS:
        for path in sorted(glob.glob(os.path.join(flow_root, "**", "*.csv"), recursive=True)):
            rows.append(split_file(path, flow_root, excluded_root))
    table = pd.DataFrame(rows)
    pd.set_option("display.width", 200)
    changed = table[(table["loopback"] > 0) | (table["duplicates"] > 0)]
    print(changed.to_string(index=False))
    print("\nTotal: before", int(table["before"].sum()), " loopback", int(table["loopback"].sum()),
          " duplicates", int(table["duplicates"].sum()), " after", int(table["after"].sum()))
    table.to_csv(SUMMARY_CSV, index=False)
    print("Written:", SUMMARY_CSV)


if __name__ == "__main__":
    main()
