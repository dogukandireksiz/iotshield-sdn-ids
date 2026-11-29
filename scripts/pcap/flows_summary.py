"""WP-R1 Faz 3 / F3.3: yeniden üretilmiş akışların özeti ve çapraz kontrolleri (sadece okuma).

  1. Dosya x akış tablosu (Protocol 6 / 17 / 0 sayılarıyla).
  2. Sınıf x source_linktype tablosu. source_linktype model özelliği DEĞİLDİR; bu tablo
     kayıt biçiminin sınıfla ne kadar örtüştüğünü (kestirme riski) göstermek içindir.
  3. Aynı anahtar (Src IP, Src Port, Dst IP, Dst Port, Protocol, Timestamp) birden fazla
     dosyada geçiyor mu? (aynı trafik birden fazla kayıt noktasından mı gelmiş)
  4. Orijinal oturumların kapsaması: her orijinal oturumun zaman aralığında yeni veride
     aynı sınıftan kaç akış var; hiçbir orijinal oturuma düşmeyen akış kaç tane.

Çalıştırma (proje kökünden, önce F3.2 ve Adım 6 çıktıları olmalı):
    .venv/bin/python scripts/pcap/flows_summary.py        # sadece saldırılar (F3.3)
    .venv/bin/python scripts/pcap/flows_summary.py all    # saldırılar + Benign (Faz 3b, 3b.6)
"all" modunda Benign akışları D: diskinden okunur, Benign oturumları da kapsamaya girer ve
sonuçlar *_all.csv adlarına yazılır (F3.3 tabloları değişmez).
"""
import sys
import glob
import os

import pandas as pd

FLOWS_DIR = os.path.join("data", "pcap", "flows")
SESSIONS_CSV = os.path.join("data", "pcap", "csv_sessions.csv")
BENIGN_FLOWS_DIR = "/mnt/D-Disc/iotshield_pcap/benign/flows"   # Faz 3b, kullanıcı kararı: D:
FILE_TABLE_CSV = os.path.join("data", "pcap", "flows_by_file.csv")
COVERAGE_CSV = os.path.join("data", "pcap", "session_coverage.csv")
FILE_TABLE_ALL_CSV = os.path.join("data", "pcap", "flows_by_file_all.csv")
COVERAGE_ALL_CSV = os.path.join("data", "pcap", "session_coverage_all.csv")

KEY_COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]
READ_COLS = KEY_COLS + ["source_file", "source_linktype"]
TIMESTAMP_FORMAT = "%d/%m/%Y %I:%M:%S %p"   # src/preprocessing.py ile aynı biçim
FOLDER_TO_LABEL = {"bot": "Bot", "ddos": "DDoS", "dos": "Dos", "prob": "Prob", "benign": "Benign"}
ONE_MINUTE = pd.Timedelta(minutes=1)
LLDP_ONLY_FILE = "h1-dos-hulk.pcap"   # Adım 5: dosyada IP yok, sadece LLDP


def load_flows(flow_dirs):
    """Verilen klasörlerdeki bütün akış CSV'lerini gerekli sütunlarla okur; sınıf ve dakika ekler."""
    parts = []
    for flow_dir in flow_dirs:
        parts = parts + read_flow_dir(flow_dir)
    flows = pd.concat(parts, ignore_index=True)
    flows["time"] = pd.to_datetime(flows["Timestamp"], format=TIMESTAMP_FORMAT)
    flows["minute"] = flows["time"].dt.floor("min")
    print("Okunan dosya:", len(parts), " akış:", len(flows))
    return flows


def read_flow_dir(flow_dir):
    """Bir flows/ klasöründeki CSV'leri okur; sınıfı ilk alt klasör adından verir."""
    parts = []
    for path in sorted(glob.glob(os.path.join(flow_dir, "**", "*.csv"), recursive=True)):
        part = pd.read_csv(path, usecols=READ_COLS, dtype=str)
        folder = os.path.relpath(path, flow_dir).split(os.sep)[0]
        part["Label"] = FOLDER_TO_LABEL[folder]
        parts.append(part)
    return parts


def file_table(flows, output_csv):
    """Dosya başına akış sayısı ve Protocol 6 / 17 / 0 dağılımı."""
    rows = []
    for file_name in flows["source_file"].unique():
        part = flows[flows["source_file"] == file_name]
        note = ""
        if file_name == LLDP_ONLY_FILE:
            note = "sadece LLDP: akışlar çöp (IP değil)"
        rows.append({"class": part["Label"].iloc[0], "file": file_name,
                     "source_linktype": part["source_linktype"].iloc[0], "flows": len(part),
                     "tcp_6": int((part["Protocol"] == "6").sum()),
                     "udp_17": int((part["Protocol"] == "17").sum()),
                     "protocol_0": int((part["Protocol"] == "0").sum()), "note": note})
    table = pd.DataFrame(rows).sort_values(["class", "file"]).reset_index(drop=True)
    print(table.to_string(index=False))
    table.to_csv(output_csv, index=False)
    return table


def cross_file_keys(flows):
    """Aynı anahtarın birden fazla dosyada geçtiği satırları sayar ve dosya çiftlerini gösterir."""
    flows["key"] = flows[KEY_COLS[0]]
    for column in KEY_COLS[1:]:
        flows["key"] = flows["key"] + "|" + flows[column]
    files_per_key = flows.groupby("key")["source_file"].nunique()
    shared_keys = files_per_key[files_per_key > 1].index
    shared = flows[flows["key"].isin(shared_keys)]
    print("Birden fazla dosyada geçen anahtar:", len(shared_keys), " bu anahtarlı satır:", len(shared))
    if len(shared) > 0:
        pairs = shared.groupby("key")["source_file"].apply(lambda names: " + ".join(sorted(set(names))))
        print(pairs.value_counts().head(10).to_string())


def session_coverage(flows, include_benign, output_csv):
    """Her orijinal oturum için aynı sınıftan, oturumun dakika aralığına düşen yeni akış sayısı.
    Hiçbir orijinal oturuma düşmeyen akışları da sınıf başına sayar."""
    sessions = pd.read_csv(SESSIONS_CSV, parse_dates=["first_minute", "last_minute"])
    if not include_benign:
        sessions = sessions[sessions["class"] != "Benign"].reset_index(drop=True)
    flows["in_session"] = False
    new_counts = []
    for index, session in sessions.iterrows():
        inside = (flows["Label"] == session["class"]) & \
                 (flows["minute"] >= session["first_minute"]) & \
                 (flows["minute"] <= session["last_minute"])
        flows.loc[inside, "in_session"] = True
        files = sorted(flows.loc[inside, "source_file"].unique())
        new_counts.append({"new_flows": int(inside.sum()), "new_files": "; ".join(files)})
    coverage = pd.concat([sessions[["class", "session", "rows", "broken_rows",
                                    "first_minute", "last_minute"]], pd.DataFrame(new_counts)], axis=1)
    coverage = coverage.rename(columns={"rows": "orig_rows", "broken_rows": "orig_broken_rows"})
    print(coverage.drop(columns=["first_minute", "last_minute"]).to_string(index=False))
    print()
    print("Oturumu yeni veride olmayan (new_flows = 0):",
          list(coverage.loc[coverage["new_flows"] == 0, "session"]))
    print("Hiçbir orijinal oturuma düşmeyen yeni akış (sınıf başına):")
    print(flows[~flows["in_session"]].groupby("Label").size().to_string())
    coverage.to_csv(output_csv, index=False)


def main():
    """Dört özeti sırayla basar ve tabloları kaydeder."""
    include_benign = len(sys.argv) == 2 and sys.argv[1] == "all"
    flow_dirs = [FLOWS_DIR]
    file_table_csv = FILE_TABLE_CSV
    coverage_csv = COVERAGE_CSV
    if include_benign:
        flow_dirs = [FLOWS_DIR, BENIGN_FLOWS_DIR]
        file_table_csv = FILE_TABLE_ALL_CSV
        coverage_csv = COVERAGE_ALL_CSV
    flows = load_flows(flow_dirs)
    print("\n## 1. Dosya x akış")
    file_table(flows, file_table_csv)
    print("\n## 2. Sınıf x source_linktype (akış sayısı)")
    print(pd.crosstab(flows["Label"], flows["source_linktype"], margins=True).to_string())
    print("\n## 3. Dosyalar arası anahtar tekrarı")
    cross_file_keys(flows)
    print("\n## 4. Orijinal oturum kapsaması")
    session_coverage(flows, include_benign, coverage_csv)


if __name__ == "__main__":
    main()
