"""Preliminary check 4: DESCRIPTIVE comparison of Ethernet and SLL captures within Dos.

Two groups: source_linktype == 'ether' and 'linux-sll' (there is no SLL2 in Dos). For each column,
the median and quartiles (Q1, Q3) of both groups and the two-sample Kolmogorov-Smirnov D statistic
are reported (computed with numpy; NO p-value: at these sample sizes every difference is "significant").
The comparison is made both for all Dos flows and within each tool (hulk / slow / torsh).

WARNING: The two groups come from different environments (SLL = Metasploitable 'meta' captures,
Ethernet = rbp1 / h1 / viot1 captures; different target, capture point and date). An observed
difference may belong to the environment rather than to the capture format; it is not interpreted
as a "format effect".

Usage (from the project root):
    .venv/bin/python scripts/check_dos_linktype.py
"""
import glob
import os

import numpy as np
import pandas as pd

DOS_FLOW_FILES = sorted(glob.glob(os.path.join("data", "pcap", "flows", "dos", "*", "*.csv")))
COLUMNS = ["Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "Flow IAT Mean", "Flow IAT Min",
           "Fwd Pkt Len Mean", "Bwd Pkt Len Mean", "Fwd Header Len"]
READ_COLS = COLUMNS + ["Src IP", "Dst IP", "Timestamp", "source_file", "source_linktype"]
GROUPS = ["ether", "linux-sll"]
ATTACKER_IP = "200.175.2.130"   # paper Figure 6: Kali
TOP_IPS = 3


def load_dos_flows():
    """Reads the Dos flows; adds the tool (hulk/slow/torsh) from the folder name."""
    parts = []
    for path in DOS_FLOW_FILES:
        part = pd.read_csv(path, usecols=READ_COLS)
        part["tool"] = os.path.basename(os.path.dirname(path))
        parts.append(part)
    flows = pd.concat(parts, ignore_index=True)
    print("Dos flows:", len(flows), flows["source_linktype"].value_counts().to_dict())
    return flows


def ks_statistic(sample_a, sample_b):
    """Two-sample KS D = the largest difference between the two empirical distribution functions."""
    sorted_a = np.sort(sample_a)
    sorted_b = np.sort(sample_b)
    all_values = np.concatenate([sorted_a, sorted_b])
    cdf_a = np.searchsorted(sorted_a, all_values, side="right") / len(sorted_a)
    cdf_b = np.searchsorted(sorted_b, all_values, side="right") / len(sorted_b)
    return float(np.max(np.abs(cdf_a - cdf_b)))


def source_table(flows):
    """For each file: group, tool, flow count, most frequent source/destination IPs and attacker share."""
    rows = []
    for file_name in flows["source_file"].unique():
        part = flows[flows["source_file"] == file_name]
        involves_attacker = (part["Src IP"] == ATTACKER_IP) | (part["Dst IP"] == ATTACKER_IP)
        rows.append({"group": part["source_linktype"].iloc[0], "tool": part["tool"].iloc[0],
                     "file": file_name, "flows": len(part),
                     "date": part["Timestamp"].iloc[0][:10],
                     "attacker_share": round(float(involves_attacker.mean()), 3),
                     "top_src_ip": ", ".join(part["Src IP"].value_counts().index[:TOP_IPS]),
                     "top_dst_ip": ", ".join(part["Dst IP"].value_counts().index[:TOP_IPS])})
    return pd.DataFrame(rows).sort_values(["group", "tool", "file"])


def compare_groups(flows, title):
    """Tabulates the median/quartile values and the KS D of the two groups for the given flows."""
    ether = flows[flows["source_linktype"] == GROUPS[0]]
    sll = flows[flows["source_linktype"] == GROUPS[1]]
    print(f"\n## {title}: ether n={len(ether)}, sll n={len(sll)}")
    if len(ether) == 0 or len(sll) == 0:
        print("  one group is empty, no comparison")
        return
    rows = []
    for column in COLUMNS:
        row = {"column": column}
        for name, part in (("ether", ether), ("sll", sll)):
            quartiles = part[column].quantile([0.25, 0.5, 0.75]).values
            row[name + "_q1"] = round(float(quartiles[0]), 1)
            row[name + "_median"] = round(float(quartiles[1]), 1)
            row[name + "_q3"] = round(float(quartiles[2]), 1)
        row["ks_D"] = round(ks_statistic(ether[column].values, sll[column].values), 3)
        rows.append(row)
    print(pd.DataFrame(rows).to_string(index=False))


def main():
    """Prints the source table and the group comparisons."""
    flows = load_dos_flows()
    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 60)
    print("\n## Sources of the groups")
    print(source_table(flows).to_string(index=False))
    compare_groups(flows, "All Dos")
    for tool in ["slow", "torsh", "hulk"]:
        compare_groups(flows[flows["tool"] == tool], "Tool: " + tool)
    attacker_flows = flows[(flows["Src IP"] == ATTACKER_IP) | (flows["Dst IP"] == ATTACKER_IP)]
    for tool in ["slow", "torsh"]:
        compare_groups(attacker_flows[attacker_flows["tool"] == tool],
                       "Tool: " + tool + ", attacker (" + ATTACKER_IP + ") flows only")


if __name__ == "__main__":
    main()
