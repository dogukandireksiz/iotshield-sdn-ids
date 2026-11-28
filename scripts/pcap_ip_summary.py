"""WP-R1 Faz 1 / Adım 5: her PCAP'in IP içeriği (sadece okuma).

Her dosya iki kez okunur:
  1. Dış başlıklar, bütün paketler: dış IP adresleri ve TCP portları. OpenFlow
     çözümleyicisi kapalıdır (açıkken tek bir Bot dosyası 2 dakikadan uzun sürdü).
  2. Gömülü (iç) IP'ler, ilk INNER_SAMPLE paket: OpenFlow PACKET_IN/OUT içine
     gömülü paketlerin IP adresleri. Bu kısım ÖRNEKTİR, bütün dosya değildir.
Buradan dosyanın veri düzlemi mi yoksa kontrolcü (ONOS, port 6653) kaydı mı olduğu çıkar.

Çalıştırma (proje kökünden, önce Adım 4'ün inventory.csv'si olmalı):
    .venv/bin/python scripts/pcap_ip_summary.py                              # Attack (varsayılan)
    .venv/bin/python scripts/pcap_ip_summary.py <inventory.csv> <çıktı.csv>    # ör. Benign (Faz 3b)
"""
import os
import subprocess
import sys
from collections import Counter

import pandas as pd

INVENTORY_CSV = os.path.join("data", "pcap", "inventory.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "inventory_ips.csv")

OPENFLOW_PORTS = {"6653", "6633"}   # 6653 resmi port, 6633 eski port
ONOS_IPS = {"192.168.8.128", "192.168.8.129"}   # makale Şekil 6: ONOS ve OVS tarafı
TOP_N = 5
INNER_SAMPLE = 50_000   # gömülü IP'ler için okunan paket sayısı (her dosyanın başından)

# Etiket eşikleri: IP paketlerinin en az yarısı OpenFlow ise "kontrolcü",
# %5'ten azı ise "veri düzlemi", arası "karışık".
CONTROLLER_SHARE = 0.5
DATA_PLANE_SHARE = 0.05


def tshark_lines(command):
    """Verilen tshark komutunu çalıştırır, çıktıyı satır satır döndürür (generator).
    stderr atılır: yarım kalmış dosya uyarısı (Adım 4) burada da çıkıyor."""
    process = subprocess.Popen(command, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True)
    for line in process.stdout:
        yield line.rstrip("\n")
    process.wait()


def count_outer(pcap_path):
    """1. geçiş: bütün paketlerde dış IP ve TCP portlarını sayar.
    Sayaçları içeren bir sözlük döndürür."""
    command = ["tshark", "-r", pcap_path, "-n", "--disable-protocol", "openflow",
               "-T", "fields", "-E", "separator=\t",
               "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.srcport", "-e", "tcp.dstport"]
    counts = {"packets": 0, "ip_packets": 0, "openflow_packets": 0, "onos_packets": 0,
              "outer_src": Counter(), "outer_dst": Counter()}
    for line in tshark_lines(command):
        counts["packets"] += 1
        src_ip, dst_ip, src_port, dst_port = line.split("\t")
        if src_ip == "":
            continue   # IP olmayan paket (ör. LLDP, ARP)
        counts["ip_packets"] += 1
        counts["outer_src"][src_ip] += 1
        counts["outer_dst"][dst_ip] += 1
        if src_port in OPENFLOW_PORTS or dst_port in OPENFLOW_PORTS:
            counts["openflow_packets"] += 1
        if src_ip in ONOS_IPS or dst_ip in ONOS_IPS:
            counts["onos_packets"] += 1
    return counts


def count_inner(pcap_path):
    """2. geçiş (örnek): ilk INNER_SAMPLE pakette OpenFlow içine gömülü IP'leri sayar.
    Bir pakette ip.src birden çok kez geçer; 1.'si dış başlık, sonrakiler gömülü paketler."""
    command = ["tshark", "-r", pcap_path, "-n", "-c", str(INNER_SAMPLE),
               "-T", "fields", "-E", "separator=\t",
               "-E", "occurrence=a", "-E", "aggregator=,", "-e", "ip.src", "-e", "ip.dst"]
    inner_src = Counter()
    inner_dst = Counter()
    for line in tshark_lines(command):
        src_list, dst_list = line.split("\t")
        for inner_ip in src_list.split(",")[1:]:
            inner_src[inner_ip] += 1
        for inner_ip in dst_list.split(",")[1:]:
            inner_dst[inner_ip] += 1
    return inner_src, inner_dst


def format_top(counter):
    """Sayaçtaki en sık TOP_N adresi 'ip (yüzde%)' biçiminde tek metin yapar."""
    total = sum(counter.values())
    parts = []
    for ip, count in counter.most_common(TOP_N):
        parts.append(ip + " (" + str(round(100 * count / total)) + "%)")
    return "; ".join(parts)


def label_capture(ip_packets, openflow_packets):
    """OpenFlow payına göre kayıt türünü belirler: kontrolcü / veri düzlemi / karışık."""
    if ip_packets == 0:
        return "IP yok"
    share = openflow_packets / ip_packets
    if share >= CONTROLLER_SHARE:
        return "kontrolcü"
    if share < DATA_PLANE_SHARE:
        return "veri düzlemi"
    return "karışık"


def summarize_file(inventory_row):
    """Tek dosyanın iki geçişini çalıştırır ve tablo satırına çevirir."""
    outer = count_outer(inventory_row["path"])
    inner_src, inner_dst = count_inner(inventory_row["path"])
    ip_packets = outer["ip_packets"]
    openflow_share = 0.0
    onos_share = 0.0
    non_openflow_share = 0.0
    if ip_packets > 0:
        openflow_share = round(outer["openflow_packets"] / ip_packets, 3)
        onos_share = round(outer["onos_packets"] / ip_packets, 3)
        # Faz 3b (kullanıcı isteği): OpenFlow içine gömülü OLMAYAN, doğrudan IP trafiğinin payı.
        non_openflow_share = round((ip_packets - outer["openflow_packets"]) / ip_packets, 3)
    row = {
        "class": inventory_row["class"], "tool": inventory_row["tool"],
        "file": inventory_row["file"], "linktype": inventory_row["linktype"],
        "packets": outer["packets"], "ip_packets": ip_packets,
        "openflow_share": openflow_share, "onos_share": onos_share,
        "non_openflow_ip_share": non_openflow_share,
        "capture_type": label_capture(ip_packets, outer["openflow_packets"]),
        "top_outer_src": format_top(outer["outer_src"]),
        "top_outer_dst": format_top(outer["outer_dst"]),
        "inner_headers_in_sample": sum(inner_src.values()),
        "top_inner_src_sample": format_top(inner_src),
        "top_inner_dst_sample": format_top(inner_dst),
    }
    return row


def main():
    """Envanterdeki her dosyayı özetler, ekrana basar ve CSV'ye yazar.
    Argüman verilmezse Faz 1'deki Attack yolları kullanılır."""
    inventory_csv = INVENTORY_CSV
    output_csv = OUTPUT_CSV
    if len(sys.argv) == 3:
        inventory_csv = sys.argv[1]
        output_csv = sys.argv[2]
    inventory = pd.read_csv(inventory_csv)
    print("Dosya sayısı:", len(inventory))
    rows = []
    for index, inventory_row in inventory.iterrows():
        row = summarize_file(inventory_row)
        print(row["class"], row["file"], row["packets"], row["capture_type"],
              "openflow_share=" + str(row["openflow_share"]), flush=True)
        rows.append(row)
    summary = pd.DataFrame(rows)

    # Adım 4'teki paket sayısıyla karşılaştırma: tshark her paketi okumuş mu?
    mismatch = summary["packets"].values != inventory["packets"].values
    print("capinfos ile paket sayısı tutmayan dosya:", int(mismatch.sum()))
    print()
    print(pd.crosstab(summary["class"], summary["capture_type"]))

    summary.to_csv(output_csv, index=False)
    print("Yazıldı:", output_csv, summary.shape)


if __name__ == "__main__":
    main()
