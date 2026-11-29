"""WP-R1 Faz 3b sonrası: yeni veriye girmeyecek akışları ayrı dosyalara taşır (SİLMEZ).

Kullanıcı kararları:
  2. Loopback akışları (Src IP ya da Dst IP 127.0.0.0/8) yeni veriye girmez: ağa çıkmayan trafik,
     gerçek bir IDS göremez. Ayrı tutulur: <excluded>/loopback/<aynı alt yol>.csv
  3. İki kayıt noktasından çift kaydedilen akışlarda Ethernet tarafı tutulur: h2-norml.pcap (SLL)
     içindeki, anahtarı rbp2-normal.pcap (Ethernet) içinde de geçen satırlar
     <excluded>/duplicates/<aynı alt yol>.csv dosyasına taşınır.
Her dosya için: önceki satır = kalan + loopback + çift (assert). Ayrılan satırlar önce yazılır,
sonra akış dosyası kalan satırlarla yeniden yazılır. Excluded dosyası zaten varsa script durur.

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/split_excluded_flows.py
"""
import glob
import ipaddress
import os
import sys

import pandas as pd

# (akış klasörü, excluded klasörü)
FLOW_SETS = [(os.path.join("data", "pcap", "flows"), os.path.join("data", "pcap", "excluded")),
             ("/mnt/D-Disc/iotshield_pcap/benign/flows", "/mnt/D-Disc/iotshield_pcap/benign/excluded")]
LOOPBACK_NET = ipaddress.ip_network("127.0.0.0/8")
KEY_COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]
DUPLICATE_SLL_FILE = "h2-norml.csv"      # 3b.6: çift akışların SLL tarafı
DUPLICATE_ETHER_FILE = "rbp2-normal.csv"  # 3b.6: çift akışların Ethernet tarafı (tutulur)
SUMMARY_CSV = os.path.join("data", "pcap", "excluded", "excluded_summary.csv")


def is_loopback(ip_column):
    """Her IP için 127.0.0.0/8 içinde mi (True/False)."""
    flags = []
    for ip in ip_column:
        flags.append(ipaddress.ip_address(ip) in LOOPBACK_NET)
    return pd.Series(flags, index=ip_column.index)


def make_key(df):
    """KEY_COLS'u tek metin anahtarında birleştirir."""
    key = df[KEY_COLS[0]]
    for column in KEY_COLS[1:]:
        key = key + "|" + df[column]
    return key


def duplicate_mask(path, flows):
    """Sadece h2-norml için: anahtarı rbp2-normal'da da geçen satırlar True."""
    if os.path.basename(path) != DUPLICATE_SLL_FILE:
        return pd.Series(False, index=flows.index)
    ether_path = os.path.join(os.path.dirname(path), DUPLICATE_ETHER_FILE)
    ether_keys = set(make_key(pd.read_csv(ether_path, dtype=str)))
    return make_key(flows).isin(ether_keys)


def write_part(part, excluded_root, kind, relative_path):
    """Ayrılan satırları excluded/<tür>/<alt yol> altına yazar; dosya varsa durur."""
    target = os.path.join(excluded_root, kind, relative_path)
    if os.path.exists(target):
        sys.exit("Zaten var, üzerine yazılmadı: " + target)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    part.to_csv(target, index=False)


def split_file(path, flow_root, excluded_root):
    """Bir akış dosyasını böler; tablo satırı döndürür."""
    flows = pd.read_csv(path, dtype=str)
    loopback = is_loopback(flows["Src IP"]) | is_loopback(flows["Dst IP"])
    duplicate = duplicate_mask(path, flows) & ~loopback
    kept = flows[~loopback & ~duplicate]
    assert len(flows) == len(kept) + int(loopback.sum()) + int(duplicate.sum()), path
    relative_path = os.path.relpath(path, flow_root)
    if loopback.any():
        write_part(flows[loopback], excluded_root, "loopback", relative_path)
    if duplicate.any():
        write_part(flows[duplicate], excluded_root, "duplicates", relative_path)
    if loopback.any() or duplicate.any():
        kept.to_csv(path, index=False)
    loopback_ips = pd.concat([flows.loc[loopback, "Src IP"], flows.loc[loopback, "Dst IP"]])
    return {"file": relative_path, "before": len(flows), "loopback": int(loopback.sum()),
            "duplicates": int(duplicate.sum()), "after": len(kept),
            "loopback_ips": ", ".join(sorted(set(loopback_ips)))}


def main():
    """Bütün akış dosyalarını böler ve özet tabloyu yazar."""
    rows = []
    for flow_root, excluded_root in FLOW_SETS:
        for path in sorted(glob.glob(os.path.join(flow_root, "**", "*.csv"), recursive=True)):
            rows.append(split_file(path, flow_root, excluded_root))
    table = pd.DataFrame(rows)
    pd.set_option("display.width", 200)
    changed = table[(table["loopback"] > 0) | (table["duplicates"] > 0)]
    print(changed.to_string(index=False))
    print("\nToplam: önce", int(table["before"].sum()), " loopback", int(table["loopback"].sum()),
          " çift", int(table["duplicates"].sum()), " sonra", int(table["after"].sum()))
    table.to_csv(SUMMARY_CSV, index=False)
    print("Yazıldı:", SUMMARY_CSV)


if __name__ == "__main__":
    main()
