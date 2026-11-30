"""WP-R1 Faz 4 öncesi kontrol 1: DDoS akış sayısının büyümesinin dökümü (sadece okuma).

flows_by_file.csv ve session_coverage.csv'den (F3.3) başlar; eksik bilgiler
data/pcap/flows/ddos/*.csv akışlarından tamamlanır:
  - dosya başına: kayıt biçimi, toplam akış, orijinal oturuma düşen / düşmeyen akış,
    benzersiz kaynak IP, benzersiz kaynak port, benzersiz (kaynak IP, kaynak port) çifti,
    akış başına paket (Tot Fwd Pkts + Tot Bwd Pkts) medyanı, tek paketli akış oranı
  - oturum başına: orijinal satır (ham ve clean()) ile yeni akış yan yana
Amaç: büyüme hping3'ün her paketi ayrı kaynak porttan göndermesinden mi geliyor?

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/pcap/check_ddos_growth.py
"""
import glob
import os

import pandas as pd

FLOWS_BY_FILE_CSV = os.path.join("data", "pcap", "flows_by_file.csv")
SESSION_COVERAGE_CSV = os.path.join("data", "pcap", "session_coverage.csv")
SESSION_MATCHES_CSV = os.path.join("data", "pcap", "session_matches.csv")
DDOS_FLOW_FILES = sorted(glob.glob(os.path.join("data", "pcap", "flows", "ddos", "*.csv")))
TIMESTAMP_FORMAT = "%d/%m/%Y %I:%M:%S %p"   # src/preprocessing.py ile aynı
READ_COLS = ["Src IP", "Src Port", "Timestamp", "Tot Fwd Pkts", "Tot Bwd Pkts", "source_file"]


def load_ddos_flows():
    """Yeni verideki bütün DDoS akışlarını gerekli sütunlarla okur, dakika sütunu ekler."""
    parts = []
    for path in DDOS_FLOW_FILES:
        parts.append(pd.read_csv(path, usecols=READ_COLS))
    flows = pd.concat(parts, ignore_index=True)
    flows["minute"] = pd.to_datetime(flows["Timestamp"], format=TIMESTAMP_FORMAT).dt.floor("min")
    flows["packets"] = flows["Tot Fwd Pkts"] + flows["Tot Bwd Pkts"]
    print("DDoS akışı:", len(flows), " dosya:", len(parts))
    return flows


def mark_in_session(flows, coverage):
    """Her akış herhangi bir orijinal DDoS oturumunun [ilk, son] dakikasına düşüyor mu?"""
    sessions = coverage[coverage["class"] == "DDoS"]
    inside = pd.Series(False, index=flows.index)
    for index, session in sessions.iterrows():
        inside = inside | ((flows["minute"] >= session["first_minute"]) &
                           (flows["minute"] <= session["last_minute"]))
    flows["in_session"] = inside
    return flows


def per_file_table(flows, by_file):
    """Dosya başına döküm; kayıt biçimi ve toplam akış flows_by_file.csv'den alınır."""
    ddos_files = by_file[by_file["class"] == "DDoS"]
    rows = []
    for index, file_row in ddos_files.iterrows():
        part = flows[flows["source_file"] == file_row["file"]]
        rows.append({"file": file_row["file"], "source_linktype": file_row["source_linktype"],
                     "flows": file_row["flows"], "in_session": int(part["in_session"].sum()),
                     "out_of_session": int((~part["in_session"]).sum()),
                     "unique_src_ip": part["Src IP"].nunique(),
                     "unique_src_port": part["Src Port"].nunique(),
                     "unique_src_ip_port": len(part[["Src IP", "Src Port"]].drop_duplicates()),
                     "median_packets_per_flow": float(part["packets"].median()),
                     "single_packet_share": round(float((part["packets"] == 1).mean()), 4)})
        # Tutarlılık: flows_by_file ile yeniden okunan akış sayısı aynı olmalı.
        assert len(part) == file_row["flows"], file_row["file"]
    return pd.DataFrame(rows)


def per_session_table(coverage):
    """Oturum başına orijinal satır (clean() sonrası ve ham) ile yeni akış sayısı."""
    matches = pd.read_csv(SESSION_MATCHES_CSV)[["session", "raw_rows"]]
    table = coverage[coverage["class"] == "DDoS"].merge(matches, on="session")
    table = table[["session", "raw_rows", "orig_rows", "new_flows", "new_files"]]
    table = table.rename(columns={"raw_rows": "orig_raw_rows", "orig_rows": "orig_clean_rows"})
    table["growth_vs_raw"] = (table["new_flows"] / table["orig_raw_rows"]).round(1)
    return table


def packets_per_flow_counts(flows):
    """Dosya başına akış başına paket sayısının en sık 4 değeri (dağılımı görmek için)."""
    for file_name in flows["source_file"].unique():
        counts = flows.loc[flows["source_file"] == file_name, "packets"].value_counts().head(4)
        print(" ", file_name, counts.to_dict())


def main():
    """Dökümleri basar."""
    by_file = pd.read_csv(FLOWS_BY_FILE_CSV)
    coverage = pd.read_csv(SESSION_COVERAGE_CSV, parse_dates=["first_minute", "last_minute"])
    flows = mark_in_session(load_ddos_flows(), coverage)
    pd.set_option("display.width", 250)
    print("\n## Dosya başına")
    print(per_file_table(flows, by_file).to_string(index=False))
    print("\n## Akış başına paket sayısı, en sık değerler {paket: akış}")
    packets_per_flow_counts(flows)
    print("\n## Oturum başına")
    print(per_session_table(coverage).to_string(index=False))
    print("\nNot: meta-ddos.pcap kullanıcı kararıyla yeni veride yok (katkısı 0).")


if __name__ == "__main__":
    main()
