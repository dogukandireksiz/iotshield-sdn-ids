"""WP-R1 Faz 4 / kontrol: data/ASEADOS_SDN_IoT_v2.csv doğrulaması (sadece okuma).

  1. Başlık: v2 = orijinal 84 sütun (aynı sıra) + META_COLS.
  2. Değer kontrolleri: Label yalnızca 4 sınıf; meta sütunlarında boş yok.
  3. Satır zinciri: v2 + excluded dosyaları = 3b.6'daki toplam (40 dosya, 1.658.938 akış).
  4. Sınıf x oturum x linktype x capture_complete akış sayıları (ve sınıf x capture_complete özeti).

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/check_v2.py
"""
import glob
import os

import pandas as pd

DATA_CSV = os.path.join("data", "ASEADOS_SDN_IoT.csv")
V2_CSV = os.path.join("data", "ASEADOS_SDN_IoT_v2.csv")
META_COLS = ["source_file", "source_linktype", "capture_complete", "session"]
CLASSES = {"Benign", "Dos", "DDoS", "Prob"}
TABLE_CSV = os.path.join("data", "pcap", "v2_class_session_counts.csv")
TOTAL_BEFORE_EXCLUSIONS = 1658938   # 3b.6: 40 dosya, meta-prob dahil
# Ayrılan akışların bulunduğu yerler (hepsi silinmeden taşındı).
EXCLUDED_GLOBS = {
    "meta-prob (karar)": [os.path.join("data", "pcap", "excluded", "prob", "*.csv")],
    "loopback (E1)": [os.path.join("data", "pcap", "excluded", "loopback", "**", "*.csv"),
                      "/mnt/D-Disc/iotshield_pcap/benign/excluded/loopback/**/*.csv"],
    "çift akış (E1)": [os.path.join("data", "pcap", "excluded", "duplicates", "**", "*.csv"),
                       "/mnt/D-Disc/iotshield_pcap/benign/excluded/duplicates/**/*.csv"],
    "IP olmayan çöp (Faz 4)": [os.path.join("data", "pcap", "excluded", "v2", "non_ip_junk.csv")],
    "oturum dışı (Faz 4)": [os.path.join("data", "pcap", "excluded", "v2", "out_of_session.csv")],
    "saldırı trafiği yok (Faz 4, hulk)": [os.path.join("data", "pcap", "excluded", "v2", "no_attack_traffic.csv")],
    "arka plan (Faz 4 sonrası)": [os.path.join("data", "pcap", "excluded", "v2", "background.csv")],
}


def count_rows(patterns):
    """Desenlere uyan CSV dosyalarının toplam satır sayısı (başlık hariç)."""
    total = 0
    for pattern in patterns:
        for path in glob.glob(pattern, recursive=True):
            total += len(pd.read_csv(path, usecols=[0]))
    return total


def main():
    """Kontrolleri sırayla çalıştırır."""
    original_header = list(pd.read_csv(DATA_CSV, nrows=0).columns)
    v2_header = list(pd.read_csv(V2_CSV, nrows=0).columns)
    print("1. Başlık: ilk 84 sütun orijinalle aynı (sıra dahil):", v2_header[:84] == original_header,
          "| meta sütunları sonda:", v2_header[84:] == META_COLS, "| toplam sütun:", len(v2_header))

    v2 = pd.read_csv(V2_CSV, usecols=["Label"] + META_COLS, dtype=str, keep_default_na=False)
    # keep_default_na=False: "n/a" boş sayılmasın; gerçekten boş hücre "" olarak kalır.
    print("2. Label değerleri:", v2["Label"].value_counts().to_dict(),
          "| sadece 4 sınıf:", set(v2["Label"]) <= CLASSES)
    for column in META_COLS:
        print("   boş", column, ":", int((v2[column] == "").sum()))

    print("3. Satır zinciri:")
    total = len(v2)
    print(f"   v2: {len(v2):>9}")
    for name, patterns in EXCLUDED_GLOBS.items():
        rows = count_rows(patterns)
        total += rows
        print(f"   {name}: {rows:>9}")
    print(f"   toplam: {total} | 3b.6 toplamı: {TOTAL_BEFORE_EXCLUSIONS} | tutuyor: {total == TOTAL_BEFORE_EXCLUSIONS}")

    print("4. Sınıf x capture_complete:")
    print(pd.crosstab(v2["Label"], v2["capture_complete"], margins=True).to_string())
    print("   Sınıf x source_linktype:")
    print(pd.crosstab(v2["Label"], v2["source_linktype"], margins=True).to_string())
    table = v2.groupby(["Label", "session", "source_linktype", "capture_complete"]).size().rename("flows")
    table.to_csv(TABLE_CSV)
    pd.set_option("display.max_rows", 200)
    print("   Sınıf x oturum x linktype x capture_complete:")
    print(table.to_string())
    print("   Oturum sayısı (sınıf başına):", v2.groupby("Label")["session"].nunique().to_dict())
    print("Yazıldı:", TABLE_CSV)


if __name__ == "__main__":
    main()
