"""Preliminary measurement 1: distribution of the Dos, DDoS and Prob flows over the attacker-target
pairs of Table 5 (read-only).

Each flow is assigned to one of four groups (tested in order):
  1. non_ip_junk: the Src IP or Dst IP NEVER appears as a real IPv4 address in the source PCAP
     (tshark, outer IP header) -> junk produced by CICFlowMeter from non-IP frames such as ARP/LLDP.
  2. table5_pair: (Src ∈ Table 5 attackers and Dst ∈ Table 5 targets) or the reverse direction.
  3. controller: ONOS/OVS address (192.168.8.128/129) or OpenFlow port (6653/6633).
  4. other: the remainder; reported with its subtype (loopback, multicast/broadcast, external address,
     internal address) and protocol.
In addition, the most frequent source/destination IPs of each file are printed with an "in Table 5"
flag, in order to show the differences between the measured traffic and the table (labelling relies on
the measured IPs).

Attacker/target list: Table 5 of the paper (p. 14), as transcribed in the TABLE5 constant.
For Probe, the Nmap and Metasploit targets are merged into one set (the Metasploit target MetaS2 is
already among the Nmap targets). By design decision, meta-prob.pcap is not part of the new data and is
not measured.

Usage (from the project root):
    .venv/bin/python scripts/check_attack_pairs.py
"""
import glob
import ipaddress
import os
import subprocess

import pandas as pd

FLOW_FILES = sorted(glob.glob(os.path.join("data", "pcap", "flows", "ddos", "*.csv")) +
                    glob.glob(os.path.join("data", "pcap", "flows", "prob", "*.csv")) +
                    glob.glob(os.path.join("data", "pcap", "flows", "dos", "*", "*.csv")))
INVENTORY_CSV = os.path.join("data", "pcap", "inventory.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "attack_pairs_table5.csv")
EXCLUDED_FILES = {"meta-prob.pcap"}   # design decision (as for meta-ddos)
READ_COLS = ["Src IP", "Dst IP", "Src Port", "Dst Port", "Protocol", "source_file"]

ONOS_IPS = {"192.168.8.128", "192.168.8.129"}             # Figure 6
OPENFLOW_PORTS = {6653, 6633}
# Table 5 (paper p. 14), as transcribed.
KALI = "200.175.2.130"
H1, H2, H3, H4 = "192.168.20.131", "192.168.20.132", "192.168.20.133", "192.168.20.134"
RB1, RB2, RB3 = "192.168.4.19", "192.168.4.9", "192.168.4.17"
ECHO_SHOW, ECHO_DOT = "192.168.4.4", "192.168.4.8"
VIOT1, VIOT2, VIOT3, VIOT4, VIOT5 = ("192.168.40.150", "192.168.40.151", "192.168.40.152",
                                     "192.168.40.153", "192.168.40.154")
METAS2 = "192.168.3.130"
TABLE5 = {
    "dos": {"attackers": {KALI}, "targets": {H4, RB2, VIOT5, METAS2}},
    "ddos": {"attackers": {H1, H2, RB1, RB3, VIOT1, VIOT2}, "targets": {H4, METAS2, RB2, VIOT5}},
    "prob": {"attackers": {KALI},
             "targets": {H1, H2, H3, H4, RB1, RB2, RB3, ECHO_SHOW, ECHO_DOT,
                         VIOT1, VIOT2, VIOT3, VIOT4, VIOT5, METAS2}},
}
TOP_N = 6


def real_ipv4_addresses(pcap_path):
    """All addresses that appear in the outer IPv4 header of the PCAP (tshark, first ip.src / ip.dst)."""
    command = ["tshark", "-r", pcap_path, "-n", "--disable-protocol", "openflow", "-T", "fields",
               "-E", "occurrence=f", "-e", "ip.src", "-e", "ip.dst"]
    result = subprocess.run(command, capture_output=True, text=True)
    addresses = set()
    for line in result.stdout.splitlines():
        for address in line.split("\t"):
            if address != "":
                addresses.add(address)
    return addresses


def is_attacker(ip, class_name):
    """Whether the IP is an attacker of this class according to Table 5."""
    return ip in TABLE5[class_name]["attackers"]


def is_target(ip, class_name):
    """Whether the IP is a target of this class according to Table 5."""
    return ip in TABLE5[class_name]["targets"]


def other_kind(src_ip, dst_ip):
    """Subtype of an 'other' flow: loopback, multicast/broadcast, external address or internal address."""
    addresses = [ipaddress.ip_address(src_ip), ipaddress.ip_address(dst_ip)]
    if any(address.is_loopback for address in addresses):
        return "loopback"
    if any(address.is_multicast for address in addresses) or dst_ip.endswith(".255"):
        return "multicast/broadcast"
    if any(not address.is_private for address in addresses):
        return "external address"
    return "internal address"


def classify(row, real_ips, class_name):
    """Returns the group of a single flow (order: junk, Table 5 pair, controller, other)."""
    src_ip, dst_ip = row["Src IP"], row["Dst IP"]
    if src_ip not in real_ips or dst_ip not in real_ips:
        return "non_ip_junk"
    forward = is_attacker(src_ip, class_name) and is_target(dst_ip, class_name)
    backward = is_attacker(dst_ip, class_name) and is_target(src_ip, class_name)
    if forward or backward:
        return "table5_pair"
    if src_ip in ONOS_IPS or dst_ip in ONOS_IPS or row["Src Port"] in OPENFLOW_PORTS \
            or row["Dst Port"] in OPENFLOW_PORTS:
        return "controller"
    return "other: " + other_kind(src_ip, dst_ip)


def summarize_file(flows, real_ips, file_name, class_name):
    """Prints the group shares of a file, the most frequent pairs outside Table 5 and the
    source IPs that are not in Table 5."""
    pairs = flows[["Src IP", "Dst IP"]].drop_duplicates()
    group_of_pair = {}
    for index, pair in pairs.iterrows():
        sample = {"Src IP": pair["Src IP"], "Dst IP": pair["Dst IP"], "Src Port": -1, "Dst Port": -1}
        group_of_pair[(pair["Src IP"], pair["Dst IP"])] = classify(sample, real_ips, class_name)
    groups = []
    for src_ip, dst_ip, src_port, dst_port in zip(flows["Src IP"], flows["Dst IP"],
                                                  flows["Src Port"], flows["Dst Port"]):
        group = group_of_pair[(src_ip, dst_ip)]
        if group.startswith("other") and (src_port in OPENFLOW_PORTS or dst_port in OPENFLOW_PORTS):
            group = "controller"
        groups.append(group)
    flows = flows.assign(group=groups)
    shares = flows["group"].value_counts()
    print(f"\n### {file_name}: {len(flows)} flows")
    for group, count in shares.items():
        print(f"  {group:28} {count:8}  {100 * count / len(flows):6.2f}%")
    outside = flows[flows["group"] != "table5_pair"]
    if len(outside) > 0:
        top = outside.groupby(["group", "Src IP", "Dst IP", "Protocol"]).size().sort_values(ascending=False)
        print("  most frequent pairs outside Table 5 (group, Src, Dst, Protocol: flows):")
        print("   ", top.head(TOP_N).to_dict())
    # Measured traffic: are the source and destination IPs carrying the most flows of the file in Table 5?
    known = TABLE5[class_name]["attackers"] | TABLE5[class_name]["targets"]
    for column in ["Src IP", "Dst IP"]:
        top = flows[column].value_counts().head(TOP_N)
        marked = {ip: (count, "Table5" if ip in known else "NOT_IN_TABLE5") for ip, count in top.items()}
        print("  most frequent", column, "(flows, in Table 5):", marked)
    return flows["group"].value_counts().rename(file_name)


def main():
    """Measures the DDoS and Prob files one by one and writes the summary table."""
    inventory = pd.read_csv(INVENTORY_CSV).set_index("file")
    columns = []
    for path in FLOW_FILES:
        file_name = os.path.basename(path).replace(".csv", ".pcap")
        if file_name in EXCLUDED_FILES:
            continue
        flows = pd.read_csv(path, usecols=READ_COLS)
        class_name = os.path.relpath(path, os.path.join("data", "pcap", "flows")).split(os.sep)[0]
        real_ips = real_ipv4_addresses(inventory.loc[file_name, "path"])
        columns.append(summarize_file(flows, real_ips, file_name, class_name))
    table = pd.concat(columns, axis=1).fillna(0).astype(int).T
    table["total"] = table.sum(axis=1)
    table["table5_pair_share"] = (table["table5_pair"] / table["total"]).round(4)
    pd.set_option("display.width", 250)
    print("\n## Summary (flow count)")
    print(table.to_string())
    table.to_csv(OUTPUT_CSV)
    print("Written:", OUTPUT_CSV)


if __name__ == "__main__":
    main()
