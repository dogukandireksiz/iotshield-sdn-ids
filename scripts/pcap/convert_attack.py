"""Runs the Attack PCAPs through CICFlowMeter in batch.

For each file:
  1. If it is not Ethernet, it is converted with tcprewrite --dlt=enet into data/pcap/ether/ and
     verified packet by packet with scripts/pcap/check_sll_conversion.py; if the check fails, the file is skipped.
  2. It is converted with ~/tools/cfm (CICFlowMeter-4.0, commit 844e3fa).
  3. The source_file and source_linktype columns are added to the resulting CSV, which is written as
     data/pcap/flows/<class>/<file>.csv (header only if there are no flows).
Design decision: the *onos* files (controller captures) and meta-ddos.pcap (no session) are not included.
source_file and source_linktype are NOT model features (the capture format overlaps with the class).

Usage (from the project root; inventory.csv must exist first):
    .venv/bin/python scripts/pcap/convert_attack.py           # Attack
    .venv/bin/python scripts/pcap/convert_attack.py benign    # Benign, outputs on the D: disk
In Benign mode, files are selected BY CONTENT, NOT BY NAME (design decision): those with
capture_type == DATA_PLANE (data plane) in the IP summary; controller captures are not included.
If the output folder is not empty, the script stops; it does not delete old outputs (they are removed only after confirmation).
"""
import os
import re
import subprocess
import sys

import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
INVENTORY_CSV = os.path.join(PROJECT_ROOT, "data", "pcap", "inventory.csv")
DATA_CSV = os.path.join(PROJECT_ROOT, "data", "ASEADOS_SDN_IoT.csv")
ETHER_DIR = os.path.join(PROJECT_ROOT, "data", "pcap", "ether")
CFM_OUT_DIR = os.path.join(PROJECT_ROOT, "data", "pcap", "cfm_out", "attack")
FLOWS_DIR = os.path.join(PROJECT_ROOT, "data", "pcap", "flows")
SUMMARY_CSV = os.path.join(PROJECT_ROOT, "data", "pcap", "convert_summary.csv")
CHECK_SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "check_sll_conversion.py")
# Benign paths (all on the D: disk, by design decision)
BENIGN_DIR = "/mnt/D-Disc/iotshield_pcap/benign"
BENIGN_PATHS = {"inventory": os.path.join(BENIGN_DIR, "benign_inventory.csv"),
                "ip_summary": os.path.join(BENIGN_DIR, "benign_inventory_ips.csv"),
                "ether": os.path.join(BENIGN_DIR, "ether"),
                "cfm_out": os.path.join(BENIGN_DIR, "cfm_out"),
                "flows": os.path.join(BENIGN_DIR, "flows"),
                "summary": os.path.join(BENIGN_DIR, "convert_summary.csv")}
ATTACK_PATHS = {"inventory": INVENTORY_CSV, "ip_summary": None, "ether": ETHER_DIR,
                "cfm_out": CFM_OUT_DIR, "flows": FLOWS_DIR, "summary": SUMMARY_CSV}
DATA_PLANE = "veri düzlemi"   # "data plane": capture_type value in the IP summary CSV (data key, kept as is)
CFM = os.path.expanduser("~/tools/cfm")

EXCLUDED_FILES = {"meta-ddos.pcap"}   # design decision: does not match any session
EXCLUDED_NAME_PART = "onos"            # design decision: controller captures are not included
# tcprewrite does not know the destination MAC in SLL; fixed fake MACs are written (their effect is tested in check_fake_mac.py).
FAKE_SRC_MAC = "00:00:00:00:00:01"
FAKE_DST_MAC = "00:00:00:00:00:02"


def selected_files(paths):
    """Selects the files to be converted from the inventory.
    Attack: by name (excluding onos and meta-ddos). Benign: by content (data plane only);
    for Benign rows the class is set to 'benign' and the tool to empty, so that they are written to one folder."""
    inventory = pd.read_csv(paths["inventory"])
    if paths["ip_summary"] is not None:
        ip_summary = pd.read_csv(paths["ip_summary"])[["file", "capture_type"]]
        inventory = inventory.merge(ip_summary, on="file")
        chosen = inventory[inventory["capture_type"] == DATA_PLANE].reset_index(drop=True)
        chosen["class"] = "benign"
        chosen["tool"] = ""
    else:
        keep = []
        for index, row in inventory.iterrows():
            name = row["file"].lower()
            keep.append(EXCLUDED_NAME_PART not in name and row["file"] not in EXCLUDED_FILES)
        chosen = inventory[keep].reset_index(drop=True)
    print("Inventory:", len(inventory), "files; selected:", len(chosen))
    return chosen


def sub_folder(row):
    """Class/tool subfolder of the file, e.g. 'dos/hulk' or 'prob'."""
    if isinstance(row["tool"], str) and row["tool"] != "":
        return os.path.join(row["class"], row["tool"])
    return row["class"]


def to_ethernet(row, ether_dir):
    """Converts a non-Ethernet file with tcprewrite and verifies it packet by packet.
    Returns (Ethernet pcap path, check result text)."""
    source_path = os.path.join(PROJECT_ROOT, row["path"])
    if row["linktype"] == "ether":
        return source_path, "gerekmedi"   # status value "not needed" (kept as stored in convert_summary.csv)
    target_dir = os.path.join(ether_dir, sub_folder(row))
    os.makedirs(target_dir, exist_ok=True)
    target_path = os.path.join(target_dir, row["file"])
    subprocess.run(["tcprewrite", "--dlt=enet", "--enet-smac=" + FAKE_SRC_MAC,
                    "--enet-dmac=" + FAKE_DST_MAC, "-i", source_path, "-o", target_path],
                   check=True, capture_output=True)
    check = subprocess.run([sys.executable, CHECK_SCRIPT, source_path, target_path],
                           capture_output=True, text=True)
    if check.returncode != 0:
        print(check.stdout)
        return target_path, "FARK VAR"   # status value "differences found" (compared below; kept as is)
    return target_path, "kayıpsız"   # status value "lossless" (kept as stored in convert_summary.csv)


def run_cfm(pcap_path, row, cfm_out_dir):
    """Converts a single file with cfm; returns (output CSV path or None, flow count reported by cfm)."""
    out_dir = os.path.join(cfm_out_dir, sub_folder(row))
    os.makedirs(out_dir, exist_ok=True)
    result = subprocess.run([CFM, pcap_path, out_dir], capture_output=True, text=True)
    totals = re.findall(r"is done\. total (\d+) flows", result.stdout)
    reported = -1
    if len(totals) > 0:
        reported = int(totals[-1])
    csv_path = os.path.join(out_dir, row["file"] + "_Flow.csv")
    if not os.path.exists(csv_path):
        csv_path = None
    return csv_path, reported


def write_flows(csv_path, row, header, flows_dir):
    """Adds the source columns to the cfm output and writes it under flows/; returns the row count.
    Values are read as text so that the cfm output format is unchanged."""
    if csv_path is None:
        flows = pd.DataFrame(columns=header)   # no flows: header only (e.g. h1-dos-hulk, LLDP)
    else:
        flows = pd.read_csv(csv_path, dtype=str)
    flows["source_file"] = row["file"]
    flows["source_linktype"] = row["linktype"]
    target_dir = os.path.join(flows_dir, sub_folder(row))
    os.makedirs(target_dir, exist_ok=True)
    flows.to_csv(os.path.join(target_dir, row["file"].replace(".pcap", ".csv")), index=False)
    return len(flows)


def main():
    """Converts all selected files and writes the summary table."""
    paths = ATTACK_PATHS
    if len(sys.argv) == 2 and sys.argv[1] == "benign":
        paths = BENIGN_PATHS
    header = list(pd.read_csv(DATA_CSV, nrows=0).columns)
    # Files left over from an earlier run must not be mixed in; instead of deleting them, stop (deletion requires confirmation).
    if os.path.exists(paths["flows"]) and len(os.listdir(paths["flows"])) > 0:
        sys.exit("Output folder is not empty; refusing to overwrite: " + paths["flows"])
    summary = []
    for index, row in selected_files(paths).iterrows():
        pcap_path, check_result = to_ethernet(row, paths["ether"])
        rows_written = 0
        reported = -1
        if check_result != "FARK VAR":
            csv_path, reported = run_cfm(pcap_path, row, paths["cfm_out"])
            rows_written = write_flows(csv_path, row, header, paths["flows"])
        print(f"{row['class']:5} {row['file']:24} {row['linktype']:10} conversion={check_result:9} "
              f"cfm={reported} written={rows_written}", flush=True)
        summary.append({"class": row["class"], "tool": row["tool"], "file": row["file"],
                        "source_linktype": row["linktype"], "packets": row["packets"],
                        "conversion_check": check_result, "cfm_reported_flows": reported,
                        "flows_written": rows_written})
    summary = pd.DataFrame(summary)
    summary.to_csv(paths["summary"], index=False)
    print("Total flows written:", int(summary["flows_written"].sum()))
    print("Written:", paths["summary"], summary.shape)


if __name__ == "__main__":
    main()
