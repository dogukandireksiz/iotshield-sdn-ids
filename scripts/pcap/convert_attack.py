"""WP-R1 Faz 3 / F3.2: Attack PCAP'lerini toplu olarak CICFlowMeter'dan geçirir.

Her dosya için:
  1. Ethernet değilse tcprewrite --dlt=enet ile data/pcap/ether/ altına dönüştürülür ve
     scripts/pcap/check_sll_conversion.py ile paket paket kontrol edilir; kontrol geçmezse dosya atlanır.
  2. ~/tools/cfm (CICFlowMeter-4.0, commit 844e3fa) ile çevrilir.
  3. Çıkan CSV'ye source_file ve source_linktype sütunları eklenir ve
     data/pcap/flows/<sınıf>/<dosya>.csv olarak yazılır (akış yoksa sadece başlık).
Kullanıcı kararı: *onos* dosyaları (kontrolcü kaydı) ve meta-ddos.pcap (oturumu yok) dahil edilmez.
source_file ve source_linktype model özelliği DEĞİLDİR (kayıt biçimi sınıfla örtüşüyor).

Çalıştırma (proje kökünden, önce Adım 4'ün inventory.csv'si olmalı):
    .venv/bin/python scripts/pcap/convert_attack.py           # Attack (Faz 3)
    .venv/bin/python scripts/pcap/convert_attack.py benign    # Benign (Faz 3b), çıktılar D: diskinde
Benign modunda dosyalar ADA GÖRE DEĞİL İÇERİĞE GÖRE seçilir (kullanıcı kararı): 3b.2'deki
IP özetinde capture_type == "veri düzlemi" olanlar; kontrolcü kayıtları dahil edilmez.
Çıktı klasörü doluysa script durur; eski çıktıları silmez (kullanıcı: silmeden önce sor).
"""
import os
import re
import subprocess
import sys

import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
INVENTORY_CSV = os.path.join(PROJECT_ROOT, "data", "pcap", "inventory.csv")
DATA_CSV = os.path.join(PROJECT_ROOT, "data", "ASEADOS_SDN_IoT.csv")
ETHER_DIR = os.path.join(PROJECT_ROOT, "data", "pcap", "ether")
CFM_OUT_DIR = os.path.join(PROJECT_ROOT, "data", "pcap", "cfm_out", "attack")
FLOWS_DIR = os.path.join(PROJECT_ROOT, "data", "pcap", "flows")
SUMMARY_CSV = os.path.join(PROJECT_ROOT, "data", "pcap", "convert_summary.csv")
CHECK_SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "check_sll_conversion.py")
# Faz 3b: Benign yolları (hepsi D: diskinde, kullanıcı kararı)
BENIGN_DIR = "/mnt/D-Disc/iotshield_pcap/benign"
BENIGN_PATHS = {"inventory": os.path.join(BENIGN_DIR, "benign_inventory.csv"),
                "ip_summary": os.path.join(BENIGN_DIR, "benign_inventory_ips.csv"),
                "ether": os.path.join(BENIGN_DIR, "ether"),
                "cfm_out": os.path.join(BENIGN_DIR, "cfm_out"),
                "flows": os.path.join(BENIGN_DIR, "flows"),
                "summary": os.path.join(BENIGN_DIR, "convert_summary.csv")}
ATTACK_PATHS = {"inventory": INVENTORY_CSV, "ip_summary": None, "ether": ETHER_DIR,
                "cfm_out": CFM_OUT_DIR, "flows": FLOWS_DIR, "summary": SUMMARY_CSV}
DATA_PLANE = "veri düzlemi"
CFM = os.path.expanduser("~/tools/cfm")

EXCLUDED_FILES = {"meta-ddos.pcap"}   # kullanıcı kararı 3: hiçbir oturumla eşleşmiyor
EXCLUDED_NAME_PART = "onos"            # kullanıcı kararı: kontrolcü kayıtları dahil değil
# tcprewrite SLL'de hedef MAC'i bilmez; sabit sahte MAC'ler yazılır (etkisi doğrulanmadı, log'da).
FAKE_SRC_MAC = "00:00:00:00:00:01"
FAKE_DST_MAC = "00:00:00:00:00:02"


def selected_files(paths):
    """Envanterden çevrilecek dosyaları seçer.
    Attack: ada göre (onos ve meta-ddos hariç). Benign: içeriğe göre (sadece veri düzlemi);
    Benign satırları tek klasöre yazılsın diye sınıf 'benign', araç boş yapılır."""
    inventory = pd.read_csv(paths["inventory"])
    if paths["ip_summary"] is not None:
        ip_summary = pd.read_csv(paths["ip_summary"])[["file", "capture_type"]]
        inventory = inventory.merge(ip_summary, on="file")
        chosen = inventory[inventory["capture_type"] == DATA_PLANE].reset_index(drop=True)
        chosen["class"] = "benign"
        chosen["tool"] = ""
    else:
        keep = []
        for index, row in inventory.iterrows():
            name = row["file"].lower()
            keep.append(EXCLUDED_NAME_PART not in name and row["file"] not in EXCLUDED_FILES)
        chosen = inventory[keep].reset_index(drop=True)
    print("Envanter:", len(inventory), "dosya; seçilen:", len(chosen))
    return chosen


def sub_folder(row):
    """Dosyanın sınıf/araç alt klasörü, ör. 'dos/hulk' ya da 'prob'."""
    if isinstance(row["tool"], str) and row["tool"] != "":
        return os.path.join(row["class"], row["tool"])
    return row["class"]


def to_ethernet(row, ether_dir):
    """Ethernet olmayan dosyayı tcprewrite ile dönüştürür ve paket paket kontrol eder.
    (Ethernet pcap yolu, kontrol sonucu metni) döndürür."""
    source_path = os.path.join(PROJECT_ROOT, row["path"])
    if row["linktype"] == "ether":
        return source_path, "gerekmedi"
    target_dir = os.path.join(ether_dir, sub_folder(row))
    os.makedirs(target_dir, exist_ok=True)
    target_path = os.path.join(target_dir, row["file"])
    subprocess.run(["tcprewrite", "--dlt=enet", "--enet-smac=" + FAKE_SRC_MAC,
                    "--enet-dmac=" + FAKE_DST_MAC, "-i", source_path, "-o", target_path],
                   check=True, capture_output=True)
    check = subprocess.run([sys.executable, CHECK_SCRIPT, source_path, target_path],
                           capture_output=True, text=True)
    if check.returncode != 0:
        print(check.stdout)
        return target_path, "FARK VAR"
    return target_path, "kayıpsız"


def run_cfm(pcap_path, row, cfm_out_dir):
    """cfm ile tek dosyayı çevirir; (çıkan CSV yolu ya da None, cfm'in bildirdiği akış sayısı)."""
    out_dir = os.path.join(cfm_out_dir, sub_folder(row))
    os.makedirs(out_dir, exist_ok=True)
    result = subprocess.run([CFM, pcap_path, out_dir], capture_output=True, text=True)
    totals = re.findall(r"is done\. total (\d+) flows", result.stdout)
    reported = -1
    if len(totals) > 0:
        reported = int(totals[-1])
    csv_path = os.path.join(out_dir, row["file"] + "_Flow.csv")
    if not os.path.exists(csv_path):
        csv_path = None
    return csv_path, reported


def write_flows(csv_path, row, header, flows_dir):
    """cfm çıktısına kaynak sütunlarını ekleyip flows/ altına yazar; satır sayısını döndürür.
    Değerler metin olarak okunur, böylece cfm'in yazım biçimi değişmez."""
    if csv_path is None:
        flows = pd.DataFrame(columns=header)   # akış yok: sadece başlık (ör. h1-dos-hulk, LLDP)
    else:
        flows = pd.read_csv(csv_path, dtype=str)
    flows["source_file"] = row["file"]
    flows["source_linktype"] = row["linktype"]
    target_dir = os.path.join(flows_dir, sub_folder(row))
    os.makedirs(target_dir, exist_ok=True)
    flows.to_csv(os.path.join(target_dir, row["file"].replace(".pcap", ".csv")), index=False)
    return len(flows)


def main():
    """Seçilen bütün dosyaları çevirir ve özet tabloyu yazar."""
    paths = ATTACK_PATHS
    if len(sys.argv) == 2 and sys.argv[1] == "benign":
        paths = BENIGN_PATHS
    header = list(pd.read_csv(DATA_CSV, nrows=0).columns)
    # Eski koşudan kalan dosya karışmasın; ama silmek yerine dur (kullanıcı: silmeden önce sor).
    if os.path.exists(paths["flows"]) and len(os.listdir(paths["flows"])) > 0:
        sys.exit("Çıktı klasörü dolu, önce kullanıcıya sor: " + paths["flows"])
    summary = []
    for index, row in selected_files(paths).iterrows():
        pcap_path, check_result = to_ethernet(row, paths["ether"])
        rows_written = 0
        reported = -1
        if check_result != "FARK VAR":
            csv_path, reported = run_cfm(pcap_path, row, paths["cfm_out"])
            rows_written = write_flows(csv_path, row, header, paths["flows"])
        print(f"{row['class']:5} {row['file']:24} {row['linktype']:10} dönüşüm={check_result:9} "
              f"cfm={reported} yazılan={rows_written}", flush=True)
        summary.append({"class": row["class"], "tool": row["tool"], "file": row["file"],
                        "source_linktype": row["linktype"], "packets": row["packets"],
                        "conversion_check": check_result, "cfm_reported_flows": reported,
                        "flows_written": rows_written})
    summary = pd.DataFrame(summary)
    summary.to_csv(paths["summary"], index=False)
    print("Toplam yazılan akış:", int(summary["flows_written"].sum()))
    print("Yazıldı:", paths["summary"], summary.shape)


if __name__ == "__main__":
    main()
