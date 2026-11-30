"""Bot feasibility (option a), step 2: how similar are the flows of the packets extracted from the controller to the data-plane flows?

1. Comparison on DDoS: h2-onos-ddos flows extracted from the controller vs. data-plane h2-ddos flows (v2 flow CSV),
   restricted to the sources seen by the controller (192.168.4.17, 192.168.4.19 -> 192.168.20.132). Key: 5-tuple + Timestamp (seconds).
   Flow count, key matches, packet counts, duration and column-by-column agreement on the matched flows.
2. Bot: summary of the bot-onos-h2 flows extracted from the controller and comparison of counts with the Bot_1 session of the old CSV (bot-onos-h2 + bot-onos-rbp2).
3. Shift: what does a default LGBM (F_FULL) trained on all of v2 predict for these flows?

Usage (from the project root):
    .venv/bin/python scripts/pcap/check_openflow_flows.py
"""
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from lightgbm import LGBMClassifier   # noqa: E402
from src.config import F_FULL          # noqa: E402
from src.cv import RANDOM_STATE        # noqa: E402
from src.preprocessing import clean    # noqa: E402

EXTRACT_DIR = os.path.join("data", "pcap", "openflow_extract", "cfm")
CONTROLLER_DDOS = os.path.join(EXTRACT_DIR, "h2-onos-ddos.pcap_Flow.csv")
CONTROLLER_BOT = os.path.join(EXTRACT_DIR, "bot-onos-h2.pcap_Flow.csv")
DATA_PLANE_DDOS = os.path.join("data", "pcap", "flows", "ddos", "h2-ddos.csv")
V2_CSV = os.path.join("data", "ASEADOS_SDN_IoT_v2.csv")
SEEN_SOURCES = {"192.168.4.17", "192.168.4.19"}   # DDoS sources seen by the controller (feasibility step 1)
VICTIM = "192.168.20.132"
KEY_COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]
SHOW_COLS = ["Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts", "TotLen Bwd Pkts", "Flow IAT Mean"]


def seen_ddos_flows(path):
    """Takes from a flow CSV only the flows from the controller-visible sources to the victim and adds a key."""
    flows = pd.read_csv(path, dtype={"Src IP": str, "Dst IP": str})
    flows = flows[flows["Src IP"].isin(SEEN_SOURCES) & (flows["Dst IP"] == VICTIM)].copy()
    flows["key"] = flows[KEY_COLS].astype(str).agg("|".join, axis=1)
    return flows


def describe(name, flows):
    """Prints the flow count and the SHOW_COLS medians on one line."""
    medians = {column: float(flows[column].median()) for column in SHOW_COLS}
    print(f"  {name:28} flows {len(flows):>7}", {k: round(v, 1) for k, v in medians.items()})


def compare_ddos():
    """Compares the controller and data-plane DDoS flows."""
    controller = seen_ddos_flows(CONTROLLER_DDOS)
    plane = seen_ddos_flows(DATA_PLANE_DDOS)
    print("1. DDoS, source 192.168.4.17/19 -> 192.168.20.132")
    describe("data plane (h2-ddos)", plane)
    describe("from controller (h2-onos-ddos)", controller)
    common = set(controller["key"]) & set(plane["key"])
    print(f"  key matches: {len(common) / len(controller):.1%} of the controller flows, "
          f"{len(common) / len(plane):.1%} of the data-plane flows")
    one_c = controller[~controller["key"].duplicated(keep=False)].set_index("key")
    one_p = plane[~plane["key"].duplicated(keep=False)].set_index("key")
    shared = one_c.index.intersection(one_p.index)
    same = {column: float(np.isclose(one_c.loc[shared, column], one_p.loc[shared, column]).mean()) for column in F_FULL}
    same = pd.Series(same).sort_values()
    print(f"  agreement of the F_FULL columns on the {len(shared)} matched unique flows: identical {int((same == 1).sum())}/33")
    print("  8 most differing columns:", same.head(8).round(3).to_dict())


def predict_with_v2_model(frames):
    """Trains a default LGBM on all of v2 (clean) and prints the prediction distribution of the given flows."""
    v2 = clean(pd.read_csv(V2_CSV, low_memory=False))
    model = LGBMClassifier(random_state=RANDOM_STATE, verbose=-1).fit(v2[F_FULL], v2["Label"])
    print("3. Predictions of a default LGBM (F_FULL) trained on all of v2:")
    for name, flows in frames.items():
        values = flows[F_FULL].replace([np.inf, -np.inf], np.nan).dropna()
        prediction = pd.Series(model.predict(values)).value_counts(normalize=True).round(3).to_dict()
        print(f"  {name:32} {len(values):>7} flows -> {prediction}")


def main():
    """Prints the three comparisons in order."""
    compare_ddos()
    bot = pd.read_csv(CONTROLLER_BOT, dtype={"Src IP": str, "Dst IP": str})
    print("2. Bot, from controller (bot-onos-h2)")
    describe("all flows", bot)
    to_victim = bot[bot["Dst IP"] == VICTIM]
    describe("to the victim", to_victim)
    print("  protocol:", bot["Protocol"].value_counts().head(3).to_dict(),
          "| unique source IPs (to the victim):", to_victim["Src IP"].nunique(),
          "| share with Tot Bwd Pkts <= 1 (to the victim):", round(float((to_victim["Tot Bwd Pkts"] <= 1).mean()), 3))
    predict_with_v2_model({"DDoS from controller (4.17/19)": seen_ddos_flows(CONTROLLER_DDOS),
                           "data-plane DDoS (4.17/19)": seen_ddos_flows(DATA_PLANE_DDOS),
                           "Bot from controller (to victim)": to_victim})


if __name__ == "__main__":
    main()
