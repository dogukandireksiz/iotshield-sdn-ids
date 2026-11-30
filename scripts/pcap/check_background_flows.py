"""Flows in the attack files that do not involve the measured attacker IPs (read-only).

For every Dos / DDoS / Prob flow in v2: is the Src IP or Dst IP one of the measured attackers?
If not, the flow is a "background" candidate (it may be normal traffic recorded in an attack file).
At this stage there is NO SEPARATION, only a report (the decision is taken in a later step).
Measured attackers (not Table 5; output of check_attack_pairs.py):
  Dos, Prob: Kali 200.175.2.130 (the most frequent source in all Dos slow/torsh and Prob files)
  DDoS: 192.168.20.131, 192.168.20.133, 192.168.40.150, 192.168.40.152, 192.168.4.17, 192.168.4.19
        (the same six sources in all three DDoS files)

Usage (from the project root):
    .venv/bin/python scripts/pcap/check_background_flows.py
"""
import os

import pandas as pd

V2_CSV = os.path.join("data", "ASEADOS_SDN_IoT_v2.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "v2_background_flows.csv")
KALI = "200.175.2.130"
MEASURED_ATTACKERS = {
    "Dos": {KALI},
    "Prob": {KALI},
    "DDoS": {"192.168.20.131", "192.168.20.133", "192.168.40.150", "192.168.40.152",
             "192.168.4.17", "192.168.4.19"},
}
TOP_N = 4


def main():
    """Prints and saves the number of background-candidate flows per file and per class."""
    columns = ["Label", "Src IP", "Dst IP", "Protocol", "source_file", "session", "capture_complete"]
    v2 = pd.read_csv(V2_CSV, usecols=columns, dtype=str, keep_default_na=False)
    attacks = v2[v2["Label"].isin(MEASURED_ATTACKERS.keys())].copy()
    has_attacker = []
    for label, src_ip, dst_ip in zip(attacks["Label"], attacks["Src IP"], attacks["Dst IP"]):
        attackers = MEASURED_ATTACKERS[label]
        has_attacker.append(src_ip in attackers or dst_ip in attackers)
    attacks["has_attacker"] = has_attacker

    rows = []
    for (label, file_name), part in attacks.groupby(["Label", "source_file"]):
        background = part[~part["has_attacker"]]
        top = background.groupby(["Src IP", "Dst IP", "Protocol"]).size().sort_values(ascending=False)
        rows.append({"class": label, "file": file_name, "capture_complete": part["capture_complete"].iloc[0],
                     "flows": len(part), "without_attacker": len(background),
                     "share": round(len(background) / len(part), 4),
                     "top_pairs (src, dst, proto: flows)": "; ".join(
                         f"{s}->{d} p{p}: {n}" for (s, d, p), n in top.head(TOP_N).items())})
    table = pd.DataFrame(rows).sort_values(["class", "file"])
    pd.set_option("display.width", 260)
    pd.set_option("display.max_colwidth", 140)
    print(table.to_string(index=False))
    summary = attacks.groupby("Label")["has_attacker"].agg(flows="size", with_attacker="sum")
    summary["without_attacker"] = summary["flows"] - summary["with_attacker"]
    summary["share"] = (summary["without_attacker"] / summary["flows"]).round(4)
    print("\nPer class:")
    print(summary.to_string())
    table.to_csv(OUTPUT_CSV, index=False)
    print("Written:", OUTPUT_CSV)


if __name__ == "__main__":
    main()
