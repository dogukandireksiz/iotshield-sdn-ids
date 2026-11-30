"""Preliminary check 3: effect of the MAC addresses on the cfm output.

The source and destination MAC addresses of dos-rbp1-slow.pcap (Ethernet) are replaced with random
values using tcprewrite --enet-mac-seed and written under data/pcap/mac_test/ with a separate name. The
original and the modified file are converted with ~/tools/cfm (844e3fa) and the outputs are compared:
  - whether the MACs actually changed (packet by packet) and whether any other byte changed
  - the number of flows and whether the rows are identical as text
  - the 77 value columns (excluding the key columns and Label) one by one
The original PCAP is not modified.

Usage (from the project root):
    .venv/bin/python scripts/pcap/check_fake_mac.py
"""
import os
import subprocess
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_sll_conversion import read_packets   # noqa: E402

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ORIGINAL_PCAP = os.path.join(PROJECT_ROOT, "data", "pcap", "attack", "Attack Group", "dos", "slow",
                             "dos-rbp1-slow.pcap")
TEST_DIR = os.path.join(PROJECT_ROOT, "data", "pcap", "mac_test")
RANDOM_MAC_PCAP = os.path.join(TEST_DIR, "dos-rbp1-slow_randmac.pcap")
CFM = os.path.expanduser("~/tools/cfm")
MAC_SEED = 42                       # tcprewrite random MAC seed (for reproducibility)
ETHERNET_MAC_BYTES = 12             # first 12 bytes of the Ethernet header: destination MAC + source MAC
# Same key as in the pilot comparison; Flow ID is compared as a value column -> 77 columns.
KEY_COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]


def make_random_mac_copy():
    """Writes a copy with randomly modified MACs using tcprewrite."""
    os.makedirs(TEST_DIR, exist_ok=True)
    subprocess.run(["tcprewrite", "--enet-mac-seed=" + str(MAC_SEED),
                    "-i", ORIGINAL_PCAP, "-o", RANDOM_MAC_PCAP], check=True, capture_output=True)


def compare_bytes():
    """Packet by packet: number of packets whose MAC bytes changed and whose non-MAC bytes changed."""
    original = read_packets(ORIGINAL_PCAP)
    changed = read_packets(RANDOM_MAC_PCAP)
    next(original)
    next(changed)
    counts = {"packets": 0, "mac_changed": 0, "other_bytes_changed": 0}
    example_macs = set()
    for before, after in zip(original, changed):
        counts["packets"] += 1
        data_before = before[4]
        data_after = after[4]
        if data_before[:ETHERNET_MAC_BYTES] != data_after[:ETHERNET_MAC_BYTES]:
            counts["mac_changed"] += 1
            if len(example_macs) < 3:
                example_macs.add(data_before[6:12].hex(":") + " -> " + data_after[6:12].hex(":"))
        if data_before[ETHERNET_MAC_BYTES:] != data_after[ETHERNET_MAC_BYTES:] or before[:4] != after[:4]:
            counts["other_bytes_changed"] += 1
    print("Byte comparison:", counts)
    print("Example source MAC change:", sorted(example_macs))


def run_cfm(pcap_path, name):
    """Converts with cfm and reads the output CSV as text."""
    out_dir = os.path.join(TEST_DIR, "cfm_" + name)
    os.makedirs(out_dir, exist_ok=True)
    subprocess.run([CFM, pcap_path, out_dir], check=True, capture_output=True)
    return pd.read_csv(os.path.join(out_dir, os.path.basename(pcap_path) + "_Flow.csv"), dtype=str)


def add_key(df):
    """Concatenates KEY_COLS into a single text key."""
    df["key"] = df[KEY_COLS[0]]
    for column in KEY_COLS[1:]:
        df["key"] = df["key"] + "|" + df[column]
    return df


def compare_outputs(original, changed):
    """Flow count, keys present on only one side and the 77 value columns on the common (unique) keys.
    Because the flow counts differed in the first attempt, rows are compared by key rather than by order."""
    print("Flow count: original", len(original), " random MAC", len(changed))
    original = add_key(original)
    changed = add_key(changed)
    only_original = original[~original["key"].isin(changed["key"])]
    only_changed = changed[~changed["key"].isin(original["key"])]
    print("Only in original:", len(only_original), " only in random MAC:", len(only_changed))
    print(pd.concat([only_original, only_changed])[KEY_COLS + ["Tot Fwd Pkts", "Tot Bwd Pkts"]].to_string(index=False))

    single_original = original[~original["key"].duplicated(keep=False)].set_index("key")
    single_changed = changed[~changed["key"].duplicated(keep=False)].set_index("key")
    common = single_original.index.intersection(single_changed.index)
    left = single_original.loc[common]
    right = single_changed.loc[common]
    value_cols = [column for column in original.columns if column not in KEY_COLS + ["Label", "key"]]
    differing = []
    for column in value_cols:
        if not (left[column].values == right[column].values).all():
            differing.append(column)
    identical_rows = (left[value_cols].values == right[value_cols].values).all(axis=1)
    print("Common unique keys:", len(common), " identical as text:", int(identical_rows.sum()))
    print("Compared value columns:", len(value_cols), " differing:", len(differing), differing)


def main():
    """Runs the test."""
    make_random_mac_copy()
    compare_bytes()
    original = run_cfm(ORIGINAL_PCAP, "original")
    changed = run_cfm(RANDOM_MAC_PCAP, "randmac")
    compare_outputs(original, changed)


if __name__ == "__main__":
    main()
