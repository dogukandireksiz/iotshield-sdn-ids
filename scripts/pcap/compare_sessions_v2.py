"""WP-R1 Faz 4 / kontrol: 3b.6'dan v2'ye her orijinal oturumun akış sayısı nasıl değişti, neden? (sadece okuma)

3b.6 sayısı: data/pcap/session_coverage_all.csv (new_flows). Aradaki her ayırma oturum bazında sayılır:
  loopback (E1), çift akış (E1), IP olmayan çöp (F4), saldırı trafiği yok (F4, hulk).
Oturum dışı akışlar (F4) tanım gereği hiçbir oturuma düşmez. Her oturum için
3b.6 = loopback + çift + çöp + saldırısız + v2 kontrol edilir. Oturum, build_v2.py'deki
assign_sessions ile verilir (sınıf + dakika aralığı).

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/compare_sessions_v2.py
"""
import glob
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_v2 import assign_sessions   # noqa: E402

COVERAGE_ALL_CSV = os.path.join("data", "pcap", "session_coverage_all.csv")
SESSIONS_CSV = os.path.join("data", "pcap", "csv_sessions.csv")
V2_CSV = os.path.join("data", "ASEADOS_SDN_IoT_v2.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "v2_session_changes.csv")
FOLDER_TO_LABEL = {"benign": "Benign", "dos": "Dos", "ddos": "DDoS", "prob": "Prob"}
# E1 ayırmaları (sınıf klasörü yolun içinde)
E1_ROOTS = {"loopback": [os.path.join("data", "pcap", "excluded", "loopback"),
                         "/mnt/D-Disc/iotshield_pcap/benign/excluded/loopback"],
            "duplicates": [os.path.join("data", "pcap", "excluded", "duplicates"),
                           "/mnt/D-Disc/iotshield_pcap/benign/excluded/duplicates"]}
# F4 ayırmaları (session sütunu dosyanın içinde)
F4_FILES = {"non_ip_junk": os.path.join("data", "pcap", "excluded", "v2", "non_ip_junk.csv"),
            "no_attack": os.path.join("data", "pcap", "excluded", "v2", "no_attack_traffic.csv")}


def e1_counts(roots, sessions):
    """E1 klasörlerindeki satırları oturumlara dağıtır; {(sınıf, oturum): sayı} döndürür."""
    counts = {}
    for root in roots:
        for path in glob.glob(os.path.join(root, "**", "*.csv"), recursive=True):
            label = FOLDER_TO_LABEL[os.path.relpath(path, root).split(os.sep)[0]]
            flows = pd.read_csv(path, usecols=["Timestamp"], dtype=str)
            for session_name, count in assign_sessions(flows, label, sessions).value_counts().items():
                key = (label, session_name)
                counts[key] = counts.get(key, 0) + int(count)
    return counts


def file_counts(path):
    """Label ve session sütunu olan dosyada {(sınıf, oturum): sayı}."""
    flows = pd.read_csv(path, usecols=["Label", "session"], dtype=str, keep_default_na=False)
    return flows.groupby(["Label", "session"]).size().to_dict()


def reason(row):
    """v2'de akışı kalmayan oturum için en büyük sebep; 3b.6'da da yoksa kayıt sebebi."""
    if row["v2"] > 0:
        return ""
    if row["flows_3b6"] == 0:
        return "3b.6'da da yok (kayıt yok / sadece kontrolcü)"
    parts = {"loopback": row["loopback"], "çift": row["duplicates"], "IP olmayan çöp": row["non_ip_junk"],
             "saldırı trafiği yok (hulk)": row["no_attack"]}
    return max(parts, key=parts.get)


def main():
    """Oturum tablosunu kurar, kontrol eder ve basar."""
    sessions = pd.read_csv(SESSIONS_CSV, parse_dates=["first_minute", "last_minute"])
    table = pd.read_csv(COVERAGE_ALL_CSV)[["class", "session", "orig_rows", "new_flows"]]
    table = table.rename(columns={"new_flows": "flows_3b6"})
    sources = {name: e1_counts(roots, sessions) for name, roots in E1_ROOTS.items()}
    for name, path in F4_FILES.items():
        sources[name] = file_counts(path)
    sources["v2"] = file_counts(V2_CSV)
    for name, counts in sources.items():
        table[name] = [counts.get((c, s), 0) for c, s in zip(table["class"], table["session"])]
    parts = ["loopback", "duplicates", "non_ip_junk", "no_attack", "v2"]
    table["check"] = table["flows_3b6"] == table[parts].sum(axis=1)
    table["dropped_because"] = table.apply(reason, axis=1)
    pd.set_option("display.width", 220)
    pd.set_option("display.max_rows", 100)
    print(table.to_string(index=False))
    print("\nOturum başına 3b.6 = ayrılanlar + v2 tutuyor:", bool(table["check"].all()))
    summary = table.groupby("class").agg(sessions=("session", "size"),
                                         in_3b6=("flows_3b6", lambda c: int((c > 0).sum())),
                                         in_v2=("v2", lambda c: int((c > 0).sum())))
    print(summary.to_string())
    table.to_csv(OUTPUT_CSV, index=False)
    print("Yazıldı:", OUTPUT_CSV)


if __name__ == "__main__":
    main()
