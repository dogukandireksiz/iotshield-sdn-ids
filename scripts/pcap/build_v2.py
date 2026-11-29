"""WP-R1 Faz 4: yeniden üretilmiş akışlardan data/ASEADOS_SDN_IoT_v2.csv dosyasını oluşturur.

Kullanıcı kararları (Faz 4):
  1. Etiket dosya bazında, klasör adından: benign -> Benign, dos -> Dos, ddos -> DDoS, prob -> Prob.
     Tablo 5 kullanılmaz; Bot yok.
  2. IP olmayan çöp akışlar (ARP/LLDP): Src IP ya da Dst IP kaynak PCAP'te gerçek bir IPv4 adresi
     olarak hiç geçmiyor (check_attack_pairs.py'deki non_ip_junk tespiti; Protocol 0'a göre DEĞİL).
     Silinmez: excluded/v2/non_ip_junk.csv
  3. Hiçbir orijinal oturuma (sınıf + dakika aralığı) düşmeyen akışlar: excluded/v2/out_of_session.csv
  3b. Saldırı trafiği olmayan dosyalar (hulk kayıtları: sadece arka plan UDP / LLDP / loopback,
     Adım 5 ve F4.3): dosyanın BÜTÜN akışları Dos etiketi almaz -> excluded/v2/no_attack_traffic.csv
  4. Meta sütunları (model özelliği DEĞİL): source_file, source_linktype, capture_complete, session.
  5. Sütun sırası = orijinal CSV başlığı (84) + meta sütunları. Orijinal CSV'ye dokunulmaz.
Dosya dosya işlenir (bellek); değerler metin olarak okunup yazılır (cfm yazım biçimi korunur).

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/build_v2.py
"""
import glob
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_attack_pairs import real_ipv4_addresses   # noqa: E402

DATA_CSV = os.path.join("data", "ASEADOS_SDN_IoT.csv")
OUTPUT_CSV = os.path.join("data", "ASEADOS_SDN_IoT_v2.csv")
EXCLUDED_DIR = os.path.join("data", "pcap", "excluded", "v2")
FLOW_DIRS = [os.path.join("data", "pcap", "flows"), "/mnt/D-Disc/iotshield_pcap/benign/flows"]
INVENTORIES = [os.path.join("data", "pcap", "inventory.csv"),
               "/mnt/D-Disc/iotshield_pcap/benign/benign_inventory.csv"]
COMPLETENESS_CSV = os.path.join("data", "pcap", "capture_completeness.csv")
SESSIONS_CSV = os.path.join("data", "pcap", "csv_sessions.csv")
COUNTS_CSV = os.path.join("data", "pcap", "v2_counts.csv")
FOLDER_TO_LABEL = {"benign": "Benign", "dos": "Dos", "ddos": "DDoS", "prob": "Prob"}
META_COLS = ["source_file", "source_linktype", "capture_complete", "session"]
# Kullanıcı kararı (Faz 4): hulk dosyalarında saldırı trafiği yok (TCP bağlantısı 0).
NO_ATTACK_FILES = {"dos-rbp1-hulk.pcap", "h1-dos-hulk.pcap", "viot1-dos-hulk.pcap", "meta-dos-hulk.pcap"}
TIMESTAMP_FORMAT = "%d/%m/%Y %I:%M:%S %p"


def pcap_paths():
    """Dosya adı -> orijinal PCAP yolu (iki envanterden)."""
    paths = {}
    for inventory_csv in INVENTORIES:
        inventory = pd.read_csv(inventory_csv)
        for file_name, path in zip(inventory["file"], inventory["path"]):
            paths[file_name] = path
    return paths


def assign_sessions(flows, label, sessions):
    """Her akışa, kendi sınıfının oturumlarından dakikası [ilk, son] aralığına düşeni verir; yoksa ''."""
    minutes = pd.to_datetime(flows["Timestamp"], format=TIMESTAMP_FORMAT).dt.floor("min")
    session_of_row = pd.Series("", index=flows.index)
    for index, session in sessions[sessions["class"] == label].iterrows():
        inside = (minutes >= session["first_minute"]) & (minutes <= session["last_minute"])
        session_of_row[inside] = session["session"]
    return session_of_row


def append_csv(df, path, columns):
    """df'yi path'e ekler; dosya yoksa başlıkla oluşturur."""
    df[columns].to_csv(path, mode="a", header=not os.path.exists(path), index=False)


def process_file(path, flow_dir, header, sessions, completeness, paths, outputs):
    """Bir akış dosyasını etiketler, meta sütunlarını ekler ve üç çıktıya dağıtır; sayıları döndürür."""
    flows = pd.read_csv(path, dtype=str)
    label = FOLDER_TO_LABEL[os.path.relpath(path, flow_dir).split(os.sep)[0]]
    file_name = os.path.basename(path).replace(".csv", ".pcap")
    counts = {"label": label, "file": file_name, "before": len(flows)}
    if len(flows) == 0:
        counts.update({"no_attack": 0, "non_ip_junk": 0, "out_of_session": 0, "kept": 0})
        return counts
    flows["Label"] = label
    flows["capture_complete"] = completeness[file_name]
    real_ips = real_ipv4_addresses(paths[file_name])
    junk = ~flows["Src IP"].isin(real_ips) | ~flows["Dst IP"].isin(real_ips)
    flows["session"] = assign_sessions(flows, label, sessions)
    no_attack = pd.Series(file_name in NO_ATTACK_FILES, index=flows.index)
    junk = junk & ~no_attack
    out_of_session = ~no_attack & ~junk & (flows["session"] == "")
    kept = ~no_attack & ~junk & ~out_of_session
    columns = header + META_COLS
    append_csv(flows[no_attack], outputs["no_attack"], columns)
    append_csv(flows[junk], outputs["junk"], columns)
    append_csv(flows[out_of_session], outputs["out_of_session"], columns)
    append_csv(flows[kept], outputs["v2"], columns)
    counts.update({"no_attack": int(no_attack.sum()), "non_ip_junk": int(junk.sum()),
                   "out_of_session": int(out_of_session.sum()), "kept": int(kept.sum())})
    assert counts["before"] == counts["no_attack"] + counts["non_ip_junk"] + \
        counts["out_of_session"] + counts["kept"], path
    return counts


def main():
    """Bütün akış dosyalarını işler, v2 ve excluded dosyalarını yazar, sayıları basar."""
    outputs = {"v2": OUTPUT_CSV, "junk": os.path.join(EXCLUDED_DIR, "non_ip_junk.csv"),
               "out_of_session": os.path.join(EXCLUDED_DIR, "out_of_session.csv"),
               "no_attack": os.path.join(EXCLUDED_DIR, "no_attack_traffic.csv")}
    for path in outputs.values():
        if os.path.exists(path):
            sys.exit("Zaten var, üzerine yazılmadı (önce kullanıcıya sor): " + path)
    os.makedirs(EXCLUDED_DIR, exist_ok=True)
    header = list(pd.read_csv(DATA_CSV, nrows=0).columns)
    sessions = pd.read_csv(SESSIONS_CSV, parse_dates=["first_minute", "last_minute"])
    # keep_default_na=False: "n/a" etiketi pandas'ta varsayılan olarak NaN okunuyordu (ilk koşuda
    # dos-rbp1-hulk'ın 18 satırı capture_complete boş yazıldı).
    completeness_table = pd.read_csv(COMPLETENESS_CSV, keep_default_na=False)
    completeness = dict(zip(completeness_table["file"], completeness_table["capture_complete"]))
    paths = pcap_paths()
    rows = []
    for flow_dir in FLOW_DIRS:
        for path in sorted(glob.glob(os.path.join(flow_dir, "**", "*.csv"), recursive=True)):
            counts = process_file(path, flow_dir, header, sessions, completeness, paths, outputs)
            print(counts, flush=True)
            rows.append(counts)
    table = pd.DataFrame(rows)
    table.to_csv(COUNTS_CSV, index=False)
    print("\nToplam:", table[["before", "no_attack", "non_ip_junk", "out_of_session", "kept"]].sum().to_dict())
    print("Yazıldı:", OUTPUT_CSV, "ve", EXCLUDED_DIR)


if __name__ == "__main__":
    main()
