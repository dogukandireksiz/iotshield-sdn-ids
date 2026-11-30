"""Preliminary check 2: packet duplication within a PCAP (read-only; files are not modified).

In a "tcpdump -i any" capture, the same packet may have been recorded on more than one virtual interface.
Definition of a duplicate: a packet whose BYTES FROM THE IP HEADER TO THE END ARE IDENTICAL to a previous
packet and which arrives less than DUPLICATE_WINDOW (1 ms) after that previous identical packet. Packets
chained in this way form a "group"; the first packet is the original, the following ones are "extra copies".
  - SLL2: the interface index (ifindex) pairs of the duplicates are shown (original -> copy).
  - SLL (v1): there is no ifindex field; packet type pairs (0 = incoming, 4 = outgoing) are shown.
  - The Ethernet Dos files are scanned for comparison.
ESTIMATED effect on cfm: extra copies enter cfm as separate packets; they inflate the packet counts
by a factor of (1 / (1 - copy share)) and produce inter-arrival times (IAT) below 1 ms.
Standard library + pandas only.

Usage (from the project root):
    .venv/bin/python scripts/check_duplicate_packets.py
"""
import hashlib
import os
import sys
from collections import Counter

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_sll_conversion import read_packets, HEADER_LEN, L3_TYPE_OFFSET   # noqa: E402

INVENTORY_CSV = os.path.join("data", "pcap", "inventory.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "duplicate_packets.csv")
DUPLICATE_WINDOW = 0.001          # seconds (1 ms), definition chosen for this check
ETHERTYPE_IPV4 = b"\x08\x00"
MICROSECONDS = 1e6                # measured earlier: all files are microsecond-resolution 'pcap'
TOP_PAIRS = 4


def interface_of(data, linktype):
    """SLL2: interface index (bytes 4-7); SLL: packet type (bytes 0-1); Ethernet: '-'."""
    if linktype == 276:
        return "if" + str(int.from_bytes(data[4:8], "big"))
    if linktype == 113:
        return "type" + str(int.from_bytes(data[0:2], "big"))
    return "-"


def scan_file(pcap_path):
    """Counts the byte-identical IPv4 packets (within 1 ms) in a file.
    Returns the counter dictionary and the interface pair counter."""
    packets = read_packets(pcap_path)
    linktype = next(packets)
    l3_start = HEADER_LEN[linktype]
    type_offset = L3_TYPE_OFFSET[linktype]
    last_seen = {}   # byte digest -> (time, interface, whether this packet was a copy)
    counts = {"packets": 0, "ipv4": 0, "groups": 0, "extra_copies": 0}
    pairs = Counter()
    for seconds, fraction, caplen, length, data in packets:
        counts["packets"] += 1
        if data[type_offset:type_offset + 2] != ETHERTYPE_IPV4:
            continue
        counts["ipv4"] += 1
        timestamp = seconds + fraction / MICROSECONDS
        interface = interface_of(data, linktype)
        digest = hashlib.blake2b(data[l3_start:], digest_size=16).digest()
        previous = last_seen.get(digest)
        is_copy = previous is not None and timestamp - previous[0] < DUPLICATE_WINDOW
        if is_copy:
            counts["extra_copies"] += 1
            if not previous[2]:
                counts["groups"] += 1      # first copy of the group: new group
            pairs[previous[1] + "->" + interface] += 1
        last_seen[digest] = (timestamp, interface, is_copy)
    return counts, pairs


def file_row(inventory_row):
    """Table row of a file: duplicate counts, shares and the estimated cfm packet inflation."""
    counts, pairs = scan_file(inventory_row["path"])
    copy_share = 0.0
    if counts["packets"] > 0:
        copy_share = counts["extra_copies"] / counts["packets"]
    inflation = 1 / (1 - copy_share)
    return {"class": inventory_row["class"], "file": inventory_row["file"],
            "linktype": inventory_row["linktype"], **counts,
            "copy_share_of_packets": round(copy_share, 4),
            "est_packet_inflation": round(inflation, 3),
            "top_interface_pairs": "; ".join(f"{p} {n}" for p, n in pairs.most_common(TOP_PAIRS))}


def main():
    """Scans the SLL/SLL2 files included in the new data and the Ethernet Dos files."""
    inventory = pd.read_csv(INVENTORY_CSV)
    # Same selection as in the flow summary: *onos* and meta-ddos.pcap are excluded.
    keep = ~inventory["file"].str.lower().str.contains("onos") & (inventory["file"] != "meta-ddos.pcap")
    rows = []
    for index, inventory_row in inventory[keep].iterrows():
        rows.append(file_row(inventory_row))
        print(inventory_row["file"], "done", flush=True)
    table = pd.DataFrame(rows).sort_values(["linktype", "class", "file"])
    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 70)
    print()
    print(table.to_string(index=False))
    totals = table.groupby("linktype")[["packets", "groups", "extra_copies"]].sum()
    totals["copy_share"] = (totals["extra_copies"] / totals["packets"]).round(4)
    print("\nTotal per linktype:")
    print(totals.to_string())
    table.to_csv(OUTPUT_CSV, index=False)
    print("Written:", OUTPUT_CSV, table.shape)


if __name__ == "__main__":
    main()
