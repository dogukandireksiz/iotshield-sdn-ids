"""ASEADOS PCAP inventory (read-only; nothing is converted).

For each PCAP, reads the capture format (linktype), the packet count and the first/last packet
time with capinfos; writes the result to a CSV table.

Usage (from the project root):
    .venv/bin/python scripts/pcap_inventory.py                      # Attack (default)
    .venv/bin/python scripts/pcap_inventory.py <root folder> <output.csv>   # e.g. Benign
"""
import os
import struct
import subprocess
import sys

import pandas as pd

PCAP_ROOT = os.path.join("data", "pcap", "attack", "Attack Group")
OUTPUT_CSV = os.path.join("data", "pcap", "inventory.csv")

# capinfos flags: -T table (tab-separated), -M write numbers without abbreviation,
# -S write times as epoch seconds (to avoid local time/locale effects),
# -t file type, -E linktype, -c packet count, -s size, -a first packet, -e last packet.
CAPINFOS_FLAGS = ["-T", "-M", "-S", "-t", "-E", "-c", "-s", "-a", "-e"]

BYTES_PER_MB = 1024 * 1024
# For a damaged file the linktype is read from the pcap global header (bytes 20-23); names match those of capinfos.
LINKTYPE_NAMES = {1: "ether", 113: "linux-sll", 276: "linux-sll2"}


def find_pcaps(root):
    """Finds all .pcap files under root.
    Returns a sorted list of paths."""
    pcap_paths = []
    for folder, _subfolders, file_names in os.walk(root):
        for file_name in file_names:
            if file_name.lower().endswith(".pcap"):
                pcap_paths.append(os.path.join(folder, file_name))
    pcap_paths.sort()
    return pcap_paths


def read_capinfos(pcap_path):
    """Runs capinfos for a single PCAP.
    Returns (header -> value dictionary, whether the end is truncated, whether the file is damaged)."""
    command = ["capinfos"] + CAPINFOS_FLAGS + [pcap_path]
    # No check=True: for a file truncated at the end, capinfos still writes the information but
    # exits with 1. This case is not treated as an error; it is recorded in the "truncated" column.
    result = subprocess.run(command, capture_output=True, text=True)
    truncated = "cut short" in result.stderr
    # For a "damaged or corrupt" file capinfos produces no output at all (exit 2).
    # Design decision: the readable part is read with tshark and the row is flagged as partial.
    damaged = "damaged or corrupt" in result.stderr
    if damaged:
        return partial_info(pcap_path), truncated, damaged
    if result.returncode != 0 and not truncated:
        raise RuntimeError("capinfos error: " + pcap_path + "\n" + result.stderr)
    lines = result.stdout.strip().split("\n")
    # The -T output has two lines: line 1 holds the headers, line 2 the values.
    headers = lines[0].split("\t")
    values = lines[1].split("\t")
    return dict(zip(headers, values)), truncated, damaged


def partial_info(pcap_path):
    """Produces fields with the same names as capinfos from the readable part of a damaged file:
    tshark reads up to the damaged point; the linktype is taken from the file's global header."""
    with open(pcap_path, "rb") as pcap_file:
        header = pcap_file.read(24)
    byte_order = "<" if header[:4].hex() in ("d4c3b2a1", "4d3cb2a1") else ">"
    linktype = struct.unpack(byte_order + "I", header[20:24])[0]
    command = ["tshark", "-r", pcap_path, "-n", "-T", "fields", "-e", "frame.time_epoch"]
    result = subprocess.run(command, capture_output=True, text=True)
    times = result.stdout.split()
    return {"File size (bytes)": str(os.path.getsize(pcap_path)),
            "File encapsulation": LINKTYPE_NAMES.get(linktype, str(linktype)),
            "Number of packets": str(len(times)),
            "Start time": times[0], "End time": times[-1]}


def class_from_path(pcap_path, root):
    """Derives the class and the tool subfolder of the file from the folder names.
    E.g. .../dos/hulk/x.pcap -> ("dos", "hulk"), .../bot/x.pcap -> ("bot", "")."""
    relative = os.path.relpath(pcap_path, root)
    parts = relative.split(os.sep)
    class_name = parts[0]
    tool_name = ""
    if len(parts) == 3:
        tool_name = parts[1]
    return class_name, tool_name


def build_row(pcap_path, root):
    """Prepares one row of the inventory table for a PCAP.
    Times are written in UTC; the clock offset relative to the CSV is measured in match_sessions.py."""
    info, truncated, damaged = read_capinfos(pcap_path)
    class_name, tool_name = class_from_path(pcap_path, root)
    start_epoch = float(info["Start time"])
    end_epoch = float(info["End time"])
    row = {
        "class": class_name,
        "tool": tool_name,
        "file": os.path.basename(pcap_path),
        "size_mb": round(int(info["File size (bytes)"]) / BYTES_PER_MB, 1),
        "linktype": info["File encapsulation"],
        "packets": int(info["Number of packets"]),
        "start_utc": pd.to_datetime(start_epoch, unit="s"),
        "end_utc": pd.to_datetime(end_epoch, unit="s"),
        "duration_s": round(end_epoch - start_epoch, 1),
        "truncated": truncated,
        "damaged": damaged,   # True: counts and times reflect only the readable PART
        "path": pcap_path,
    }
    return row


def main():
    """Builds the inventory, prints a summary and writes it to CSV.
    Without arguments, the Attack folder and data/pcap/inventory.csv are used."""
    root = PCAP_ROOT
    output_csv = OUTPUT_CSV
    if len(sys.argv) == 3:
        root = sys.argv[1]
        output_csv = sys.argv[2]
    pcap_paths = find_pcaps(root)
    print("Number of PCAPs found:", len(pcap_paths))

    rows = []
    for pcap_path in pcap_paths:
        rows.append(build_row(pcap_path, root))
    inventory = pd.DataFrame(rows)

    print(inventory.drop(columns=["path"]).to_string(index=False))
    print()
    print("Linktype distribution:")
    print(inventory["linktype"].value_counts())
    print()
    print("Class x linktype:")
    print(pd.crosstab(inventory["class"], inventory["linktype"]))

    inventory.to_csv(output_csv, index=False)
    print()
    print("Written:", output_csv, inventory.shape)


if __name__ == "__main__":
    main()
