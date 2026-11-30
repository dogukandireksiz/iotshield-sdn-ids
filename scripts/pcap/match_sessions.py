"""WP-R1 Faz 1 / Adım 7: PCAP zaman aralıklarını CSV oturumlarıyla eşleştirir (sadece okuma).

1. Saat farkı ölçülür: her tam saat kaydırması için, saldırı oturumlarının dakikalarının
   ne kadarı aynı sınıftan bir PCAP'in zaman aralığına düşüyor diye bakılır.
2. En iyi kaydırmayla her oturum, örtüştüğü PCAP dosyalarıyla ve kayıt türleriyle yazılır.
3. Satır düzeyi: her oturumda bozuk / sağlam satırların kaçında ONOS adresi geçiyor.

Önce Adım 4, 5, 6 çıktıları olmalı. Çalıştırma (proje kökünden):
    .venv/bin/python scripts/match_sessions.py
"""
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from src.preprocessing import add_eval_columns   # noqa: E402

DATA_CSV = os.path.join("data", "ASEADOS_SDN_IoT.csv")
INVENTORY_CSV = os.path.join("data", "pcap", "inventory.csv")
IP_SUMMARY_CSV = os.path.join("data", "pcap", "inventory_ips.csv")
SESSIONS_CSV = os.path.join("data", "pcap", "csv_sessions.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "session_matches.csv")

# PCAP klasör adı -> CSV Label. Benign PCAP'leri henüz indirilmedi.
FOLDER_TO_LABEL = {"bot": "Bot", "ddos": "DDoS", "dos": "Dos", "prob": "Prob"}
OFFSET_HOURS = range(-12, 13)   # denenecek saat farkları
ONE_MINUTE = pd.Timedelta(minutes=1)
# Devir dosyası Bölüm 4: ONOS adresleri düz ve 16-bit yarıları yer değiştirmiş hâliyle.
ONOS_IPS = {"192.168.8.128", "192.168.8.129", "8.128.192.168", "8.129.192.168"}


def load_files():
    """Adım 4 ve 5 tablolarını birleştirir; her PCAP için sınıf, zaman ve kayıt türü."""
    inventory = pd.read_csv(INVENTORY_CSV, parse_dates=["start_utc", "end_utc"])
    ip_summary = pd.read_csv(IP_SUMMARY_CSV)
    files = inventory.merge(ip_summary[["file", "capture_type"]], on="file")
    files["label"] = files["class"].map(FOLDER_TO_LABEL)
    return files


def overlap_minutes(session, files, offset):
    """Oturumun [ilk dakika, son dakika + 1) aralığının, aynı sınıftan PCAP'lerin
    (offset saat kaydırılmış) aralıklarıyla kesişen dakika sayısını döndürür.
    Dosyalar üst üste binebildiği için dakika dakika bakılır."""
    same_class = files[files["label"] == session["class"]]
    shift = pd.Timedelta(hours=offset)
    covered = 0
    minute = session["first_minute"]
    while minute <= session["last_minute"]:
        for index, file_row in same_class.iterrows():
            if file_row["start_utc"] + shift < minute + ONE_MINUTE and file_row["end_utc"] + shift >= minute:
                covered += 1
                break
        minute = minute + ONE_MINUTE
    return covered


def measure_offset(sessions, files):
    """Her saat farkı için saldırı oturumlarında kapsanan dakika oranını basar.
    En yüksek oranı veren saat farkını döndürür."""
    attack_sessions = sessions[sessions["class"].isin(FOLDER_TO_LABEL.values())]
    best_offset = 0
    best_share = -1.0
    for offset in OFFSET_HOURS:
        covered = 0
        total = 0
        for index, session in attack_sessions.iterrows():
            covered += overlap_minutes(session, files, offset)
            total += int((session["last_minute"] - session["first_minute"]) / ONE_MINUTE) + 1
        share = covered / total
        print(f"saat farkı {offset:+3d} h: kapsanan dakika {covered}/{total} = {share:.3f}")
        if share > best_share:
            best_share = share
            best_offset = offset
    return best_offset


def matching_files(session, files, offset):
    """Oturumla zaman olarak kesişen aynı sınıftan dosyaları 'ad [tür, linktype]' listesi yapar."""
    same_class = files[files["label"] == session["class"]]
    shift = pd.Timedelta(hours=offset)
    names = []
    types = set()
    for index, file_row in same_class.iterrows():
        starts_before_end = file_row["start_utc"] + shift < session["last_minute"] + ONE_MINUTE
        ends_after_start = file_row["end_utc"] + shift >= session["first_minute"]
        if starts_before_end and ends_after_start:
            names.append(file_row["file"] + " [" + file_row["capture_type"] + ", " + file_row["linktype"] + "]")
            types.add(file_row["capture_type"])
    return "; ".join(names), types


def swap_halves(ip):
    """IP'nin iki 16-bit yarısını yer değiştirir: 'a.b.c.d' -> 'c.d.a.b'."""
    parts = str(ip).split(".")
    if len(parts) != 4:
        return str(ip)
    return parts[2] + "." + parts[3] + "." + parts[0] + "." + parts[1]


def onos_rows_per_session(sessions):
    """Ham CSV'de her satıra oturumunu (sınıf + dakika ile) verir; her oturumda bozuk ve
    sağlam satırların kaçında Src/Dst IP (düz ya da yarıları değişik) ONOS adresi olduğunu sayar."""
    raw = add_eval_columns(pd.read_csv(DATA_CSV, low_memory=False))
    raw["minute_time"] = pd.to_datetime(raw["minute"] * 60, unit="s")
    is_onos = raw["Src IP"].isin(ONOS_IPS) | raw["Dst IP"].isin(ONOS_IPS)
    raw["onos"] = is_onos
    counts = []
    for index, session in sessions.iterrows():
        in_session = (raw["Label"] == session["class"]) & \
                     (raw["minute_time"] >= session["first_minute"]) & \
                     (raw["minute_time"] <= session["last_minute"])
        part = raw[in_session]
        broken = part[part["broken"]]
        intact = part[~part["broken"]]
        counts.append({"raw_rows": len(part),
                       "broken_onos": int(broken["onos"].sum()), "broken_total": len(broken),
                       "intact_onos": int(intact["onos"].sum()), "intact_total": len(intact)})
    return pd.DataFrame(counts)


def main():
    """Saat farkını ölçer, oturum-dosya eşleşmesini ve ONOS satır sayılarını yazar."""
    files = load_files()
    sessions = pd.read_csv(SESSIONS_CSV, parse_dates=["first_minute", "last_minute"])

    offset = measure_offset(sessions, files)
    print("Seçilen saat farkı (CSV = PCAP UTC + fark):", offset, "saat")
    print()

    names_column = []
    has_controller = []
    has_data_plane = []
    for index, session in sessions.iterrows():
        names, types = matching_files(session, files, offset)
        names_column.append(names)
        has_controller.append("kontrolcü" in types)
        has_data_plane.append("veri düzlemi" in types)
    sessions["files"] = names_column
    sessions["has_controller"] = has_controller
    sessions["has_data_plane"] = has_data_plane

    onos = onos_rows_per_session(sessions)
    sessions = pd.concat([sessions, onos], axis=1)

    attack = sessions[sessions["class"] != "Benign"]
    columns = ["session", "rows", "broken_rows", "broken_onos", "intact_onos",
               "has_controller", "has_data_plane", "files"]
    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 140)
    print(attack[columns].to_string(index=False))

    sessions.to_csv(OUTPUT_CSV, index=False)
    print("Yazıldı:", OUTPUT_CSV, sessions.shape)


if __name__ == "__main__":
    main()
