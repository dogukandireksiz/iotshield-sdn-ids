"""WP-R1 Faz 4 öncesi kontrol 2: PCAP içi paket tekrarı (sadece okuma, dosyalar değişmez).

"tcpdump -i any" kaydında aynı paket birden fazla sanal arayüzden kaydedilmiş olabilir.
Tekrar tanımı: IP başlığından paketin sonuna kadar BAYTLARI BİREBİR AYNI olan ve bir önceki
aynı baytlı paketten DUPLICATE_WINDOW'dan (1 ms) az sonra gelen paket. Böyle zincirlenen
paketler bir "grup" oluşturur; ilk paket asıl, sonrakiler "fazla kopya" sayılır.
  - SLL2: tekrarların arayüz indeksi (ifindex) çiftleri gösterilir (asıl -> kopya).
  - SLL (v1): ifindex alanı yok; paket türü (0 = gelen, 4 = giden) çiftleri gösterilir.
  - Ethernet Dos dosyaları karşılaştırma için taranır.
cfm etkisi TAHMİNİ: fazla kopyalar cfm'e ayrı paket olarak girer; paket sayılarını
(1 / (1 - kopya oranı)) kat şişirir ve 1 ms altı paketler arası süre (IAT) üretir.
Sadece standart kütüphane + pandas.

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/check_duplicate_packets.py
"""
import hashlib
import os
import sys
from collections import Counter

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_sll_conversion import read_packets, HEADER_LEN, L3_TYPE_OFFSET   # noqa: E402

INVENTORY_CSV = os.path.join("data", "pcap", "inventory.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "duplicate_packets.csv")
DUPLICATE_WINDOW = 0.001          # saniye (1 ms), kullanıcı tanımı
ETHERTYPE_IPV4 = b"\x08\x00"
MICROSECONDS = 1e6                # Adım 4: bütün dosyalar mikrosaniye çözünürlüklü 'pcap'
TOP_PAIRS = 4


def interface_of(data, linktype):
    """SLL2: arayüz indeksi (bayt 4-7); SLL: paket türü (bayt 0-1); Ethernet: '-'."""
    if linktype == 276:
        return "if" + str(int.from_bytes(data[4:8], "big"))
    if linktype == 113:
        return "type" + str(int.from_bytes(data[0:2], "big"))
    return "-"


def scan_file(pcap_path):
    """Bir dosyadaki birebir aynı (1 ms içinde) IPv4 paketlerini sayar.
    Sayaç sözlüğü ve arayüz çifti sayacını döndürür."""
    packets = read_packets(pcap_path)
    linktype = next(packets)
    l3_start = HEADER_LEN[linktype]
    type_offset = L3_TYPE_OFFSET[linktype]
    last_seen = {}   # bayt özeti -> (zaman, arayüz, bu paket kopya mıydı)
    counts = {"packets": 0, "ipv4": 0, "groups": 0, "extra_copies": 0}
    pairs = Counter()
    for seconds, fraction, caplen, length, data in packets:
        counts["packets"] += 1
        if data[type_offset:type_offset + 2] != ETHERTYPE_IPV4:
            continue
        counts["ipv4"] += 1
        timestamp = seconds + fraction / MICROSECONDS
        interface = interface_of(data, linktype)
        digest = hashlib.blake2b(data[l3_start:], digest_size=16).digest()
        previous = last_seen.get(digest)
        is_copy = previous is not None and timestamp - previous[0] < DUPLICATE_WINDOW
        if is_copy:
            counts["extra_copies"] += 1
            if not previous[2]:
                counts["groups"] += 1      # grubun ilk kopyası: yeni grup
            pairs[previous[1] + "->" + interface] += 1
        last_seen[digest] = (timestamp, interface, is_copy)
    return counts, pairs


def file_row(inventory_row):
    """Bir dosyanın tablo satırı: tekrar sayıları, oranlar ve cfm paket şişmesi tahmini."""
    counts, pairs = scan_file(inventory_row["path"])
    copy_share = 0.0
    if counts["packets"] > 0:
        copy_share = counts["extra_copies"] / counts["packets"]
    inflation = 1 / (1 - copy_share)
    return {"class": inventory_row["class"], "file": inventory_row["file"],
            "linktype": inventory_row["linktype"], **counts,
            "copy_share_of_packets": round(copy_share, 4),
            "est_packet_inflation": round(inflation, 3),
            "top_interface_pairs": "; ".join(f"{p} {n}" for p, n in pairs.most_common(TOP_PAIRS))}


def main():
    """Yeni veriye giren SLL/SLL2 dosyalarını ve Ethernet Dos dosyalarını tarar."""
    inventory = pd.read_csv(INVENTORY_CSV)
    # F3.2 ile aynı seçim: *onos* ve meta-ddos.pcap hariç.
    keep = ~inventory["file"].str.lower().str.contains("onos") & (inventory["file"] != "meta-ddos.pcap")
    rows = []
    for index, inventory_row in inventory[keep].iterrows():
        rows.append(file_row(inventory_row))
        print(inventory_row["file"], "tamam", flush=True)
    table = pd.DataFrame(rows).sort_values(["linktype", "class", "file"])
    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 70)
    print()
    print(table.to_string(index=False))
    totals = table.groupby("linktype")[["packets", "groups", "extra_copies"]].sum()
    totals["copy_share"] = (totals["extra_copies"] / totals["packets"]).round(4)
    print("\nlinktype başına toplam:")
    print(totals.to_string())
    table.to_csv(OUTPUT_CSV, index=False)
    print("Yazıldı:", OUTPUT_CSV, table.shape)


if __name__ == "__main__":
    main()
