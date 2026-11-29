"""WP-R1 Faz 4 öncesi kontrol 3: MAC adreslerinin cfm çıktısına etkisi.

dos-rbp1-slow.pcap'in (Ethernet) kaynak ve hedef MAC adresleri tcprewrite --enet-mac-seed ile
rastgele değerlere çevrilir ve data/pcap/mac_test/ altına ayrı adla yazılır. Orijinal ve
değiştirilmiş dosya ~/tools/cfm (844e3fa) ile çevrilir; çıktılar karşılaştırılır:
  - MAC'ler gerçekten değişti mi (paket paket), başka bayt değişti mi
  - akış sayısı, satırların metin olarak birebir aynılığı
  - 77 değer sütunu (anahtar sütunları ve Label hariç) tek tek
Orijinal PCAP değiştirilmez.

Çalıştırma (proje kökünden):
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
MAC_SEED = 42                       # tcprewrite rastgele MAC tohumu (tekrarlanabilir olsun)
ETHERNET_MAC_BYTES = 12             # Ethernet başlığının ilk 12 baytı: hedef MAC + kaynak MAC
# Pilotla aynı anahtar (Faz 2.3); Flow ID değer sütunu olarak karşılaştırılır -> 77 sütun.
KEY_COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]


def make_random_mac_copy():
    """tcprewrite ile MAC'leri rastgele değiştirilmiş kopyayı yazar."""
    os.makedirs(TEST_DIR, exist_ok=True)
    subprocess.run(["tcprewrite", "--enet-mac-seed=" + str(MAC_SEED),
                    "-i", ORIGINAL_PCAP, "-o", RANDOM_MAC_PCAP], check=True, capture_output=True)


def compare_bytes():
    """Paket paket: MAC baytları değişen paket ve MAC dışında bayt değişen paket sayısı."""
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
    print("Bayt karşılaştırması:", counts)
    print("Örnek kaynak MAC değişimi:", sorted(example_macs))


def run_cfm(pcap_path, name):
    """cfm ile çevirir, çıktı CSV'sini metin olarak okur."""
    out_dir = os.path.join(TEST_DIR, "cfm_" + name)
    os.makedirs(out_dir, exist_ok=True)
    subprocess.run([CFM, pcap_path, out_dir], check=True, capture_output=True)
    return pd.read_csv(os.path.join(out_dir, os.path.basename(pcap_path) + "_Flow.csv"), dtype=str)


def add_key(df):
    """KEY_COLS'u tek metin anahtarında birleştirir."""
    df["key"] = df[KEY_COLS[0]]
    for column in KEY_COLS[1:]:
        df["key"] = df["key"] + "|" + df[column]
    return df


def compare_outputs(original, changed):
    """Akış sayısı, tek tarafta kalan anahtarlar ve ortak (tekil) anahtarlarda 77 değer sütunu.
    İlk denemede akış sayısı farklı çıktığı için sıraya göre değil anahtara göre karşılaştırılır."""
    print("Akış sayısı: orijinal", len(original), " rastgele MAC", len(changed))
    original = add_key(original)
    changed = add_key(changed)
    only_original = original[~original["key"].isin(changed["key"])]
    only_changed = changed[~changed["key"].isin(original["key"])]
    print("Sadece orijinalde:", len(only_original), " sadece rastgele MAC'te:", len(only_changed))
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
    print("Ortak tekil anahtar:", len(common), " metin olarak birebir aynı:", int(identical_rows.sum()))
    print("Karşılaştırılan değer sütunu:", len(value_cols), " farklı olan:", len(differing), differing)


def main():
    """Testi çalıştırır."""
    make_random_mac_copy()
    compare_bytes()
    original = run_cfm(ORIGINAL_PCAP, "original")
    changed = run_cfm(RANDOM_MAC_PCAP, "randmac")
    compare_outputs(original, changed)


if __name__ == "__main__":
    main()
