"""Preliminary check 1: breakdown of the growth in the number of DDoS flows (read-only).

Starts from flows_by_file.csv and session_coverage.csv; missing information is completed from
the flows in data/pcap/flows/ddos/*.csv:
  - per file: capture format, total flows, flows inside / outside an original session,
    unique source IPs, unique source ports, unique (source IP, source port) pairs,
    median packets per flow (Tot Fwd Pkts + Tot Bwd Pkts), share of single-packet flows
  - per session: original rows (raw and after clean()) side by side with the new flows
Purpose: does the growth come from hping3 sending every packet from a different source port?

Usage (from the project root):
    .venv/bin/python scripts/pcap/check_ddos_growth.py
"""
import glob
import os

import pandas as pd

FLOWS_BY_FILE_CSV = os.path.join("data", "pcap", "flows_by_file.csv")
SESSION_COVERAGE_CSV = os.path.join("data", "pcap", "session_coverage.csv")
SESSION_MATCHES_CSV = os.path.join("data", "pcap", "session_matches.csv")
DDOS_FLOW_FILES = sorted(glob.glob(os.path.join("data", "pcap", "flows", "ddos", "*.csv")))
TIMESTAMP_FORMAT = "%d/%m/%Y %I:%M:%S %p"   # same as src/preprocessing.py
READ_COLS = ["Src IP", "Src Port", "Timestamp", "Tot Fwd Pkts", "Tot Bwd Pkts", "source_file"]


def load_ddos_flows():
    """Reads all DDoS flows of the new data with the required columns and adds a minute column."""
    parts = []
    for path in DDOS_FLOW_FILES:
        parts.append(pd.read_csv(path, usecols=READ_COLS))
    flows = pd.concat(parts, ignore_index=True)
    flows["minute"] = pd.to_datetime(flows["Timestamp"], format=TIMESTAMP_FORMAT).dt.floor("min")
    flows["packets"] = flows["Tot Fwd Pkts"] + flows["Tot Bwd Pkts"]
    print("DDoS flows:", len(flows), " files:", len(parts))
    return flows


def mark_in_session(flows, coverage):
    """Whether each flow falls into the [first, last] minute range of any original DDoS session."""
    sessions = coverage[coverage["class"] == "DDoS"]
    inside = pd.Series(False, index=flows.index)
    for index, session in sessions.iterrows():
        inside = inside | ((flows["minute"] >= session["first_minute"]) &
                           (flows["minute"] <= session["last_minute"]))
    flows["in_session"] = inside
    return flows


def per_file_table(flows, by_file):
    """Per-file breakdown; capture format and total flows are taken from flows_by_file.csv."""
    ddos_files = by_file[by_file["class"] == "DDoS"]
    rows = []
    for index, file_row in ddos_files.iterrows():
        part = flows[flows["source_file"] == file_row["file"]]
        rows.append({"file": file_row["file"], "source_linktype": file_row["source_linktype"],
                     "flows": file_row["flows"], "in_session": int(part["in_session"].sum()),
                     "out_of_session": int((~part["in_session"]).sum()),
                     "unique_src_ip": part["Src IP"].nunique(),
                     "unique_src_port": part["Src Port"].nunique(),
                     "unique_src_ip_port": len(part[["Src IP", "Src Port"]].drop_duplicates()),
                     "median_packets_per_flow": float(part["packets"].median()),
                     "single_packet_share": round(float((part["packets"] == 1).mean()), 4)})
        # Consistency: the flow count re-read here must match flows_by_file.
        assert len(part) == file_row["flows"], file_row["file"]
    return pd.DataFrame(rows)


def per_session_table(coverage):
    """Original rows per session (after clean() and raw) and the number of new flows."""
    matches = pd.read_csv(SESSION_MATCHES_CSV)[["session", "raw_rows"]]
    table = coverage[coverage["class"] == "DDoS"].merge(matches, on="session")
    table = table[["session", "raw_rows", "orig_rows", "new_flows", "new_files"]]
    table = table.rename(columns={"raw_rows": "orig_raw_rows", "orig_rows": "orig_clean_rows"})
    table["growth_vs_raw"] = (table["new_flows"] / table["orig_raw_rows"]).round(1)
    return table


def packets_per_flow_counts(flows):
    """The 4 most frequent values of packets per flow, per file (to show the distribution)."""
    for file_name in flows["source_file"].unique():
        counts = flows.loc[flows["source_file"] == file_name, "packets"].value_counts().head(4)
        print(" ", file_name, counts.to_dict())


def main():
    """Prints the breakdowns."""
    by_file = pd.read_csv(FLOWS_BY_FILE_CSV)
    coverage = pd.read_csv(SESSION_COVERAGE_CSV, parse_dates=["first_minute", "last_minute"])
    flows = mark_in_session(load_ddos_flows(), coverage)
    pd.set_option("display.width", 250)
    print("\n## Per file")
    print(per_file_table(flows, by_file).to_string(index=False))
    print("\n## Packets per flow, most frequent values {packets: flows}")
    packets_per_flow_counts(flows)
    print("\n## Per session")
    print(per_session_table(coverage).to_string(index=False))
    print("\nNote: by design decision, meta-ddos.pcap is not part of the new data (contribution 0).")


if __name__ == "__main__":
    main()
