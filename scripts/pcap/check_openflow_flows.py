"""WP-R1 Bot (a) fizibilitesi, adım 2: kontrolcüden çıkarılan paketlerin akışları veri düzlemi akışlarına ne kadar benziyor?

1. DDoS'ta karşılaştırma: kontrolcüden çıkarılan h2-onos-ddos akışları ile veri düzlemi h2-ddos akışları (v2 akış CSV'si),
   sadece kontrolcünün gördüğü kaynaklar (192.168.4.17, 192.168.4.19 -> 192.168.20.132). Anahtar: 5'li + Timestamp (saniye).
   Akış sayısı, anahtar eşleşmesi, paket sayıları, süre ve eşleşen akışlarda sütun sütun aynılık.
2. Bot: kontrolcüden çıkarılan bot-onos-h2 akışlarının özeti ve eski CSV'deki Bot_1 oturumu (bot-onos-h2 + bot-onos-rbp2) ile sayı.
3. Kayma: bütün v2 ile eğitilmiş varsayılan LGBM (F_FULL) bu akışları ne diye tahmin ediyor?

Çalıştırma (proje kökünden):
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
SEEN_SOURCES = {"192.168.4.17", "192.168.4.19"}   # kontrolcünün gördüğü DDoS kaynakları (fizibilite adım 1)
VICTIM = "192.168.20.132"
KEY_COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]
SHOW_COLS = ["Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts", "TotLen Bwd Pkts", "Flow IAT Mean"]


def seen_ddos_flows(path):
    """Akış CSV'sinden sadece kontrolcünün gördüğü kaynaklardan kurbana giden akışları alır, anahtar ekler."""
    flows = pd.read_csv(path, dtype={"Src IP": str, "Dst IP": str})
    flows = flows[flows["Src IP"].isin(SEEN_SOURCES) & (flows["Dst IP"] == VICTIM)].copy()
    flows["key"] = flows[KEY_COLS].astype(str).agg("|".join, axis=1)
    return flows


def describe(name, flows):
    """Akış sayısı ve SHOW_COLS medyanlarını tek satırda basar."""
    medians = {column: float(flows[column].median()) for column in SHOW_COLS}
    print(f"  {name:28} akış {len(flows):>7}", {k: round(v, 1) for k, v in medians.items()})


def compare_ddos():
    """Kontrolcü ve veri düzlemi DDoS akışlarını karşılaştırır."""
    controller = seen_ddos_flows(CONTROLLER_DDOS)
    plane = seen_ddos_flows(DATA_PLANE_DDOS)
    print("1. DDoS, kaynak 192.168.4.17/19 -> 192.168.20.132")
    describe("veri düzlemi (h2-ddos)", plane)
    describe("kontrolcüden (h2-onos-ddos)", controller)
    common = set(controller["key"]) & set(plane["key"])
    print(f"  anahtar eşleşmesi: kontrolcü akışlarının {len(common) / len(controller):.1%}'i, "
          f"veri düzlemi akışlarının {len(common) / len(plane):.1%}'i")
    one_c = controller[~controller["key"].duplicated(keep=False)].set_index("key")
    one_p = plane[~plane["key"].duplicated(keep=False)].set_index("key")
    shared = one_c.index.intersection(one_p.index)
    same = {column: float(np.isclose(one_c.loc[shared, column], one_p.loc[shared, column]).mean()) for column in F_FULL}
    same = pd.Series(same).sort_values()
    print(f"  eşleşen tekil {len(shared)} akışta F_FULL sütunlarının aynılık oranı: tam aynı {int((same == 1).sum())}/33")
    print("  en farklı 8 sütun:", same.head(8).round(3).to_dict())


def predict_with_v2_model(frames):
    """Bütün v2 (clean) ile varsayılan LGBM eğitir; verilen akışların tahmin dağılımını basar."""
    v2 = clean(pd.read_csv(V2_CSV, low_memory=False))
    model = LGBMClassifier(random_state=RANDOM_STATE, verbose=-1).fit(v2[F_FULL], v2["Label"])
    print("3. Bütün v2 ile eğitilmiş varsayılan LGBM (F_FULL) tahminleri:")
    for name, flows in frames.items():
        values = flows[F_FULL].replace([np.inf, -np.inf], np.nan).dropna()
        prediction = pd.Series(model.predict(values)).value_counts(normalize=True).round(3).to_dict()
        print(f"  {name:32} {len(values):>7} akış -> {prediction}")


def main():
    """Üç karşılaştırmayı sırayla basar."""
    compare_ddos()
    bot = pd.read_csv(CONTROLLER_BOT, dtype={"Src IP": str, "Dst IP": str})
    print("2. Bot, kontrolcüden (bot-onos-h2)")
    describe("bütün akışlar", bot)
    to_victim = bot[bot["Dst IP"] == VICTIM]
    describe("kurbana giden", to_victim)
    print("  protokol:", bot["Protocol"].value_counts().head(3).to_dict(),
          "| benzersiz kaynak IP (kurbana):", to_victim["Src IP"].nunique(),
          "| Tot Bwd Pkts <= 1 payı (kurbana):", round(float((to_victim["Tot Bwd Pkts"] <= 1).mean()), 3))
    predict_with_v2_model({"kontrolcüden DDoS (4.17/19)": seen_ddos_flows(CONTROLLER_DDOS),
                           "veri düzlemi DDoS (4.17/19)": seen_ddos_flows(DATA_PLANE_DDOS),
                           "kontrolcüden Bot (kurbana)": to_victim})


if __name__ == "__main__":
    main()
