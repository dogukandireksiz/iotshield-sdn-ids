"""IP content of each PCAP (read-only).

Each file is read twice:
  1. Outer headers, all packets: outer IP addresses and TCP ports. The OpenFlow dissector
     is disabled (with it enabled, a single Bot file took longer than 2 minutes).
  2. Embedded (inner) IPs, first INNER_SAMPLE packets: IP addresses of the packets embedded in
     OpenFlow PACKET_IN/OUT. This part is a SAMPLE, not the whole file.
From this it follows whether the file is a data-plane or a controller (ONOS, port 6653) capture.

Usage (from the project root; inventory.csv from pcap_inventory.py must exist first):
    .venv/bin/python scripts/pcap_ip_summary.py                              # Attack (default)
    .venv/bin/python scripts/pcap_ip_summary.py <inventory.csv> <output.csv>    # e.g. Benign
"""
import os
import subprocess
import sys
from collections import Counter

import pandas as pd

INVENTORY_CSV = os.path.join("data", "pcap", "inventory.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "inventory_ips.csv")

OPENFLOW_PORTS = {"6653", "6633"}   # 6653 is the official port, 6633 the legacy port
ONOS_IPS = {"192.168.8.128", "192.168.8.129"}   # paper Figure 6: ONOS and OVS side
TOP_N = 5
INNER_SAMPLE = 50_000   # number of packets read for the embedded IPs (from the start of each file)

# Label thresholds: if at least half of the IP packets are OpenFlow -> controller,
# if fewer than 5% -> data plane, otherwise mixed (stored labels: see label_capture()).
CONTROLLER_SHARE = 0.5
DATA_PLANE_SHARE = 0.05


def tshark_lines(command):
    """Runs the given tshark command and yields its output line by line (generator).
    stderr is discarded: the truncated-file warning (seen in pcap_inventory.py) also appears here."""
    process = subprocess.Popen(command, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True)
    for line in process.stdout:
        yield line.rstrip("\n")
    process.wait()


def count_outer(pcap_path):
    """Pass 1: counts the outer IPs and TCP ports over all packets.
    Returns a dictionary containing the counters."""
    command = ["tshark", "-r", pcap_path, "-n", "--disable-protocol", "openflow",
               "-T", "fields", "-E", "separator=\t",
               "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.srcport", "-e", "tcp.dstport"]
    counts = {"packets": 0, "ip_packets": 0, "openflow_packets": 0, "onos_packets": 0,
              "outer_src": Counter(), "outer_dst": Counter()}
    for line in tshark_lines(command):
        counts["packets"] += 1
        src_ip, dst_ip, src_port, dst_port = line.split("\t")
        if src_ip == "":
            continue   # non-IP packet (e.g. LLDP, ARP)
        counts["ip_packets"] += 1
        counts["outer_src"][src_ip] += 1
        counts["outer_dst"][dst_ip] += 1
        if src_port in OPENFLOW_PORTS or dst_port in OPENFLOW_PORTS:
            counts["openflow_packets"] += 1
        if src_ip in ONOS_IPS or dst_ip in ONOS_IPS:
            counts["onos_packets"] += 1
    return counts


def count_inner(pcap_path):
    """Pass 2 (sample): counts the IPs embedded in OpenFlow in the first INNER_SAMPLE packets.
    ip.src appears several times in a packet; the 1st is the outer header, the following ones are embedded packets."""
    command = ["tshark", "-r", pcap_path, "-n", "-c", str(INNER_SAMPLE),
               "-T", "fields", "-E", "separator=\t",
               "-E", "occurrence=a", "-E", "aggregator=,", "-e", "ip.src", "-e", "ip.dst"]
    inner_src = Counter()
    inner_dst = Counter()
    for line in tshark_lines(command):
        src_list, dst_list = line.split("\t")
        for inner_ip in src_list.split(",")[1:]:
            inner_src[inner_ip] += 1
        for inner_ip in dst_list.split(",")[1:]:
            inner_dst[inner_ip] += 1
    return inner_src, inner_dst


def format_top(counter):
    """Formats the TOP_N most frequent addresses of the counter as a single text 'ip (percent%)'."""
    total = sum(counter.values())
    parts = []
    for ip, count in counter.most_common(TOP_N):
        parts.append(ip + " (" + str(round(100 * count / total)) + "%)")
    return "; ".join(parts)


def label_capture(ip_packets, openflow_packets):
    """Determines the capture type from the OpenFlow share: controller / data plane / mixed.
    The returned labels are stored data values (capture_type) compared by other scripts; they are kept as is."""
    if ip_packets == 0:
        return "IP yok"   # "no IP"
    share = openflow_packets / ip_packets
    if share >= CONTROLLER_SHARE:
        return "kontrolcü"   # "controller"
    if share < DATA_PLANE_SHARE:
        return "veri düzlemi"   # "data plane"
    return "karışık"   # "mixed"


def summarize_file(inventory_row):
    """Runs both passes for a single file and converts the result into a table row."""
    outer = count_outer(inventory_row["path"])
    inner_src, inner_dst = count_inner(inventory_row["path"])
    ip_packets = outer["ip_packets"]
    openflow_share = 0.0
    onos_share = 0.0
    non_openflow_share = 0.0
    if ip_packets > 0:
        openflow_share = round(outer["openflow_packets"] / ip_packets, 3)
        onos_share = round(outer["onos_packets"] / ip_packets, 3)
        # Share of direct IP traffic that is NOT embedded in OpenFlow.
        non_openflow_share = round((ip_packets - outer["openflow_packets"]) / ip_packets, 3)
    row = {
        "class": inventory_row["class"], "tool": inventory_row["tool"],
        "file": inventory_row["file"], "linktype": inventory_row["linktype"],
        "packets": outer["packets"], "ip_packets": ip_packets,
        "openflow_share": openflow_share, "onos_share": onos_share,
        "non_openflow_ip_share": non_openflow_share,
        "capture_type": label_capture(ip_packets, outer["openflow_packets"]),
        "top_outer_src": format_top(outer["outer_src"]),
        "top_outer_dst": format_top(outer["outer_dst"]),
        "inner_headers_in_sample": sum(inner_src.values()),
        "top_inner_src_sample": format_top(inner_src),
        "top_inner_dst_sample": format_top(inner_dst),
    }
    return row


def main():
    """Summarises each file in the inventory, prints it and writes it to CSV.
    Without arguments, the default Attack paths are used."""
    inventory_csv = INVENTORY_CSV
    output_csv = OUTPUT_CSV
    if len(sys.argv) == 3:
        inventory_csv = sys.argv[1]
        output_csv = sys.argv[2]
    inventory = pd.read_csv(inventory_csv)
    print("Number of files:", len(inventory))
    rows = []
    for index, inventory_row in inventory.iterrows():
        row = summarize_file(inventory_row)
        print(row["class"], row["file"], row["packets"], row["capture_type"],
              "openflow_share=" + str(row["openflow_share"]), flush=True)
        rows.append(row)
    summary = pd.DataFrame(rows)

    # Comparison with the packet count from the inventory: did tshark read every packet?
    mismatch = summary["packets"].values != inventory["packets"].values
    print("Files whose packet count does not match capinfos:", int(mismatch.sum()))
    print()
    print(pd.crosstab(summary["class"], summary["capture_type"]))

    summary.to_csv(output_csv, index=False)
    print("Written:", output_csv, summary.shape)


if __name__ == "__main__":
    main()
