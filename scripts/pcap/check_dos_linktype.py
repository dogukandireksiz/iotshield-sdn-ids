"""WP-R1 Faz 4 öncesi kontrol 4: Dos içinde Ethernet ve SLL kayıtlarının BETİMSEL karşılaştırması.

İki grup: source_linktype == 'ether' ve 'linux-sll' (Dos'ta SLL2 yok). Her sütun için iki
grubun medyanı ve çeyrekleri (Q1, Q3) ile iki örneklemli Kolmogorov-Smirnov D istatistiği
(numpy ile, p-değeri YOK: bu örnek boyutlarında her fark "anlamlı" çıkar).
Karşılaştırma hem bütün Dos için hem de araç (hulk / slow / torsh) içinde yapılır.

UYARI: İki grup farklı ortamlardan gelir (SLL = Metasploitable 'meta' kayıtları, Ethernet =
rbp1 / h1 / viot1 kayıtları; farklı hedef, kayıt noktası ve tarih). Bulunan fark kayıt
biçimine değil ortama ait olabilir; "format etkisi" olarak yorumlanmaz.

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/check_dos_linktype.py
"""
import glob
import os

import numpy as np
import pandas as pd

DOS_FLOW_FILES = sorted(glob.glob(os.path.join("data", "pcap", "flows", "dos", "*", "*.csv")))
COLUMNS = ["Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "Flow IAT Mean", "Flow IAT Min",
           "Fwd Pkt Len Mean", "Bwd Pkt Len Mean", "Fwd Header Len"]
READ_COLS = COLUMNS + ["Src IP", "Dst IP", "Timestamp", "source_file", "source_linktype"]
GROUPS = ["ether", "linux-sll"]
ATTACKER_IP = "200.175.2.130"   # makale Şekil 6: Kali
TOP_IPS = 3


def load_dos_flows():
    """Dos akışlarını okur; aracı (hulk/slow/torsh) klasör adından ekler."""
    parts = []
    for path in DOS_FLOW_FILES:
        part = pd.read_csv(path, usecols=READ_COLS)
        part["tool"] = os.path.basename(os.path.dirname(path))
        parts.append(part)
    flows = pd.concat(parts, ignore_index=True)
    print("Dos akışı:", len(flows), flows["source_linktype"].value_counts().to_dict())
    return flows


def ks_statistic(sample_a, sample_b):
    """İki örneklemli KS D = iki deneysel dağılım fonksiyonu arasındaki en büyük fark."""
    sorted_a = np.sort(sample_a)
    sorted_b = np.sort(sample_b)
    all_values = np.concatenate([sorted_a, sorted_b])
    cdf_a = np.searchsorted(sorted_a, all_values, side="right") / len(sorted_a)
    cdf_b = np.searchsorted(sorted_b, all_values, side="right") / len(sorted_b)
    return float(np.max(np.abs(cdf_a - cdf_b)))


def source_table(flows):
    """Her dosya için grup, araç, akış sayısı, en sık kaynak/hedef IP'ler ve saldırgan payı."""
    rows = []
    for file_name in flows["source_file"].unique():
        part = flows[flows["source_file"] == file_name]
        involves_attacker = (part["Src IP"] == ATTACKER_IP) | (part["Dst IP"] == ATTACKER_IP)
        rows.append({"group": part["source_linktype"].iloc[0], "tool": part["tool"].iloc[0],
                     "file": file_name, "flows": len(part),
                     "date": part["Timestamp"].iloc[0][:10],
                     "attacker_share": round(float(involves_attacker.mean()), 3),
                     "top_src_ip": ", ".join(part["Src IP"].value_counts().index[:TOP_IPS]),
                     "top_dst_ip": ", ".join(part["Dst IP"].value_counts().index[:TOP_IPS])})
    return pd.DataFrame(rows).sort_values(["group", "tool", "file"])


def compare_groups(flows, title):
    """Verilen akışlarda iki grubun medyan/çeyrek değerlerini ve KS D'yi tablo yapar."""
    ether = flows[flows["source_linktype"] == GROUPS[0]]
    sll = flows[flows["source_linktype"] == GROUPS[1]]
    print(f"\n## {title}: ether n={len(ether)}, sll n={len(sll)}")
    if len(ether) == 0 or len(sll) == 0:
        print("  bir grup boş, karşılaştırma yok")
        return
    rows = []
    for column in COLUMNS:
        row = {"column": column}
        for name, part in (("ether", ether), ("sll", sll)):
            quartiles = part[column].quantile([0.25, 0.5, 0.75]).values
            row[name + "_q1"] = round(float(quartiles[0]), 1)
            row[name + "_median"] = round(float(quartiles[1]), 1)
            row[name + "_q3"] = round(float(quartiles[2]), 1)
        row["ks_D"] = round(ks_statistic(ether[column].values, sll[column].values), 3)
        rows.append(row)
    print(pd.DataFrame(rows).to_string(index=False))


def main():
    """Kaynak tablosunu ve grup karşılaştırmalarını basar."""
    flows = load_dos_flows()
    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 60)
    print("\n## Grupların kaynakları")
    print(source_table(flows).to_string(index=False))
    compare_groups(flows, "Bütün Dos")
    for tool in ["slow", "torsh", "hulk"]:
        compare_groups(flows[flows["tool"] == tool], "Araç: " + tool)
    attacker_flows = flows[(flows["Src IP"] == ATTACKER_IP) | (flows["Dst IP"] == ATTACKER_IP)]
    for tool in ["slow", "torsh"]:
        compare_groups(attacker_flows[attacker_flows["tool"] == tool],
                       "Araç: " + tool + ", sadece saldırgan (" + ATTACKER_IP + ") akışları")


if __name__ == "__main__":
    main()
