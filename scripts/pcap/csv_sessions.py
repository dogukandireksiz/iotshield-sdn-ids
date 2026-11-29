"""WP-R1 Faz 1 / Adım 6: orijinal CSV'deki oturumlar (sadece okuma).

clean() çıktısında make_groups() ile oturumları üretir; her oturumun satır sayısını,
bozuk satır sayısını, ilk/son dakikasını ve aktif dakika sayısını bir tabloya yazar.
Sonra sınıf başına oturum ve aktif dakika sayısını devir dosyasındaki referansla karşılaştırır.

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/csv_sessions.py
"""
import os
import sys

import pandas as pd

# scripts/pcap/ klasöründen çalışınca src paketini bulabilmek için proje kökü eklenir.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from src.preprocessing import clean   # noqa: E402
from src.cv import make_groups        # noqa: E402

DATA_CSV = os.path.join("data", "ASEADOS_SDN_IoT.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "csv_sessions.csv")

# Devir dosyası Faz 1: sınıf -> (oturum sayısı, aktif dakika sayısı)
REFERENCE = {"Bot": (3, 6), "DDoS": (4, 11), "Prob": (6, 32),
             "Benign": (23, 653), "Dos": (23, 118)}


def minute_to_time(minute):
    """1970'ten beri geçen dakikayı okunur zamana çevirir.
    CSV'nin Timestamp'ı saat dilimsiz olduğu için sonuç da saat dilimsizdir."""
    return pd.to_datetime(minute * 60, unit="s")


def session_table(df):
    """Her (sınıf, oturum) için satır, bozuk satır, ilk/son dakika ve aktif dakika sayısını hesaplar.
    Oturum başına bir satırlık DataFrame döndürür."""
    rows = []
    for session_name in df["session"].unique():
        part = df[df["session"] == session_name]
        first_minute = part["minute"].min()
        last_minute = part["minute"].max()
        rows.append({
            "class": part["Label"].iloc[0],
            "session": session_name,
            "rows": len(part),
            "broken_rows": int(part["broken"].sum()),
            "active_minutes": part["minute"].nunique(),
            "first_minute": minute_to_time(first_minute),
            "last_minute": minute_to_time(last_minute),
        })
    table = pd.DataFrame(rows)
    table = table.sort_values(["class", "first_minute"]).reset_index(drop=True)
    return table


def compare_with_reference(table):
    """Sınıf başına oturum ve aktif dakika sayısını REFERENCE ile yan yana yazar."""
    print("sınıf   oturum (ref)   aktif dakika (ref)")
    for class_name in REFERENCE:
        part = table[table["class"] == class_name]
        ref_sessions, ref_minutes = REFERENCE[class_name]
        sessions = len(part)
        minutes = int(part["active_minutes"].sum())
        status = "OK"
        if sessions != ref_sessions or minutes != ref_minutes:
            status = "FARKLI"
        print(f"{class_name:7} {sessions:3} ({ref_sessions:3})     {minutes:4} ({ref_minutes:4})   {status}")


def main():
    """CSV'yi okur, temizler, oturumları üretir, tabloyu basar ve kaydeder."""
    raw = pd.read_csv(DATA_CSV, low_memory=False)
    print("Ham veri:", raw.shape)
    df = clean(raw)
    df["session"] = make_groups(df)

    table = session_table(df)
    print(table.to_string(index=False))
    print()
    compare_with_reference(table)

    table.to_csv(OUTPUT_CSV, index=False)
    print("Yazıldı:", OUTPUT_CSV, table.shape)


if __name__ == "__main__":
    main()
