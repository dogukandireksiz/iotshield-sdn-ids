"""Separates the background flows in the attack files from v2 (DOES NOT DELETE them).

Design decision: Dos / DDoS / Prob flows that contain the measured attacker IP (check_background_flows.py,
MEASURED_ATTACKERS) neither as source nor as destination (162 flows in the measurement) are removed from v2
and moved to data/pcap/excluded/v2/background.csv. background.csv is written first; v2 is then written to a
temporary file that replaces the old one (os.replace). The identity before = kept + background is asserted.

Usage (from the project root):
    .venv/bin/python scripts/split_background.py
"""
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_background_flows import MEASURED_ATTACKERS   # noqa: E402

V2_CSV = os.path.join("data", "ASEADOS_SDN_IoT_v2.csv")
TEMP_CSV = V2_CSV + ".tmp"
BACKGROUND_CSV = os.path.join("data", "pcap", "excluded", "v2", "background.csv")
EXPECTED_BACKGROUND = 162   # measured count (check_background_flows.py)


def background_mask(v2):
    """True for rows of an attack class that do not contain a measured attacker IP."""
    flags = []
    for label, src_ip, dst_ip in zip(v2["Label"], v2["Src IP"], v2["Dst IP"]):
        attackers = MEASURED_ATTACKERS.get(label)
        flags.append(attackers is not None and src_ip not in attackers and dst_ip not in attackers)
    return pd.Series(flags, index=v2.index)


def main():
    """Separates the background flows and rewrites v2 with the remaining rows."""
    if os.path.exists(BACKGROUND_CSV) or os.path.exists(TEMP_CSV):
        sys.exit("Already exists, not overwritten: " + BACKGROUND_CSV + " / " + TEMP_CSV)
    v2 = pd.read_csv(V2_CSV, dtype=str, keep_default_na=False)
    background = background_mask(v2)
    kept = v2[~background]
    print("v2:", len(v2), " background:", int(background.sum()), " kept:", len(kept))
    print(v2.loc[background, "Label"].value_counts().to_dict())
    assert len(v2) == len(kept) + int(background.sum())
    assert int(background.sum()) == EXPECTED_BACKGROUND, "Expected 162; stop and investigate"
    v2[background].to_csv(BACKGROUND_CSV, index=False)
    kept.to_csv(TEMP_CSV, index=False)
    os.replace(TEMP_CSV, V2_CSV)
    print("Written:", BACKGROUND_CSV, "and", V2_CSV)


if __name__ == "__main__":
    main()
