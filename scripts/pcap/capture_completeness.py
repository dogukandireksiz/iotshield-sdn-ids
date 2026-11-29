"""WP-R1 Faz 4 öncesi: dosya bazında kayıt tamlığı ("tam" / "eksik") ve etkisi (sadece okuma).

Kural (kullanıcı, Faz 4 kararı): karşı tarafın HERHANGİ BİR paketi (RST dahil) görülen bağlantı oranı
(response_direction.csv, responder_any_share) >= 0,8 ise "tam", < 0,8 ise "eksik"; dosyada TCP
bağlantısı yoksa "n/a". (İlk sürüm SYN-ACK oranını kullanıyordu; nmap taramasında kapalı portlar RST
döndüğü için Prob'u hep "eksik" sayıyordu.) |oran - 0,8| < NEAR_MARGIN ise
eşiğe yakın işaretlenir. capture_complete, source_file gibi ASLA model özelliği olarak kullanılmaz;
akışlara dosya adıyla eklenebilsin diye dosya başına tabloya yazılır.

Çıktılar:
  1. data/pcap/capture_completeness.csv (dosya başına etiket)
  2. sınıf x (tam / eksik / TCP yok) akış sayısı ve yüzdesi; Dos araçlara göre ayrıca
  3. eksik (ve TCP yok) dosyalar çıkarılırsa sınıf başına kalan akış ve orijinal oturum;
     Benign ve Dos için oturum bazında

Çalıştırma (proje kökünden, önce check_response_direction.py çıktısı olmalı):
    .venv/bin/python scripts/pcap/capture_completeness.py
"""
import glob
import os

import pandas as pd

RESPONSE_CSV = os.path.join("data", "pcap", "response_direction.csv")
SESSIONS_CSV = os.path.join("data", "pcap", "csv_sessions.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "capture_completeness.csv")
SESSION_OUTPUT_CSV = os.path.join("data", "pcap", "capture_completeness_sessions.csv")
FLOW_DIRS = [os.path.join("data", "pcap", "flows"), "/mnt/D-Disc/iotshield_pcap/benign/flows"]
FOLDER_TO_LABEL = {"ddos": "DDoS", "dos": "Dos", "prob": "Prob", "benign": "Benign"}
TOOL_NAMES = {"hulk": "hulk", "slow": "slowhttptest", "torsh": "torshammer"}
TIMESTAMP_FORMAT = "%d/%m/%Y %I:%M:%S %p"
THRESHOLD = 0.8      # kullanıcı kuralı
NEAR_MARGIN = 0.1    # eşiğe yakın: 0,7 - 0,9 arası
COMPLETE, INCOMPLETE, NO_TCP = "tam", "eksik", "n/a"
CRITERION = "responder_any_share"   # kullanıcı kararı (Faz 4)


def label_files():
    """Dosya başına capture_complete etiketi ve eşiğe yakınlık işareti."""
    table = pd.read_csv(RESPONSE_CSV)
    labels = []
    near = []
    for share in table[CRITERION]:
        if pd.isna(share):
            labels.append(NO_TCP)
            near.append(False)
        else:
            labels.append(COMPLETE if share >= THRESHOLD else INCOMPLETE)
            near.append(abs(share - THRESHOLD) < NEAR_MARGIN)
    table["capture_complete"] = labels
    table["near_threshold"] = near
    columns = ["class", "file", "linktype", "tcp_connections", "syn_ack_share", "responder_any_share",
               "responder_rst_only_share", "capture_complete", "near_threshold"]
    return table[columns]


def load_flows():
    """Yeni verideki akışların dosya, sınıf, araç ve dakika bilgisi."""
    parts = []
    for flow_dir in FLOW_DIRS:
        for path in sorted(glob.glob(os.path.join(flow_dir, "**", "*.csv"), recursive=True)):
            part = pd.read_csv(path, usecols=["Timestamp", "source_file"])
            folders = os.path.relpath(path, flow_dir).split(os.sep)
            part["Label"] = FOLDER_TO_LABEL[folders[0]]
            part["tool"] = TOOL_NAMES.get(folders[1], "") if len(folders) == 3 else ""
            parts.append(part)
    flows = pd.concat(parts, ignore_index=True)
    flows["minute"] = pd.to_datetime(flows["Timestamp"], format=TIMESTAMP_FORMAT).dt.floor("min")
    return flows


def count_table(flows, by):
    """by sütunları x capture_complete akış sayısı ve satır yüzdesi."""
    counts = pd.crosstab([flows[column] for column in by], flows["capture_complete"])
    shares = (100 * counts.div(counts.sum(axis=1), axis=0)).round(1)
    shares.columns = [name + " %" for name in shares.columns]
    return pd.concat([counts, shares], axis=1)


def session_table(flows):
    """Her orijinal oturum için yeni akış: toplam ve sadece 'tam' dosyalardan gelenler."""
    sessions = pd.read_csv(SESSIONS_CSV, parse_dates=["first_minute", "last_minute"])
    rows = []
    for index, session in sessions.iterrows():
        inside = (flows["Label"] == session["class"]) & (flows["minute"] >= session["first_minute"]) & \
                 (flows["minute"] <= session["last_minute"])
        part = flows[inside]
        complete = part[part["capture_complete"] == COMPLETE]
        rows.append({"class": session["class"], "session": session["session"], "orig_rows": session["rows"],
                     "orig_broken_rows": session["broken_rows"], "new_flows": len(part),
                     "new_flows_complete": len(complete),
                     "complete_files": "; ".join(sorted(complete["source_file"].unique())),
                     "incomplete_files": "; ".join(sorted(part.loc[part["capture_complete"] != COMPLETE,
                                                                   "source_file"].unique()))})
    return pd.DataFrame(rows)


def main():
    """Etiketleri yazar ve üç tabloyu basar."""
    labels = label_files()
    labels.to_csv(OUTPUT_CSV, index=False)
    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 90)
    print("## 1. Dosya başına etiket (", OUTPUT_CSV, ")")
    print(labels.sort_values(["class", "capture_complete", "file"]).to_string(index=False))
    print("\nEşiğe yakın (0,7 - 0,9):", list(labels.loc[labels["near_threshold"], "file"]))

    flows = load_flows().merge(labels[["file", "capture_complete"]], left_on="source_file", right_on="file")
    print("\n## 2. Sınıf x tamlık (akış)")
    print(count_table(flows, ["Label"]).to_string())
    print("\nDos araçlara göre:")
    print(count_table(flows[flows["Label"] == "Dos"], ["tool"]).to_string())

    sessions = session_table(flows)
    sessions.to_csv(SESSION_OUTPUT_CSV, index=False)
    print("\n## 3. Eksik + TCP yok dosyalar çıkarılırsa")
    for class_name in ["Benign", "Dos", "DDoS", "Prob", "Bot"]:
        part = sessions[sessions["class"] == class_name]
        print(f"{class_name:7} akış {int(part['new_flows'].sum()):>8} -> {int(part['new_flows_complete'].sum()):>8}"
              f" | oturum (yeni veride) {int((part['new_flows'] > 0).sum()):>2} -> "
              f"{int((part['new_flows_complete'] > 0).sum()):>2} / orijinal {len(part)}")
    for class_name in ["Benign", "Dos"]:
        print(f"\n{class_name} oturum bazında:")
        columns = ["session", "orig_rows", "orig_broken_rows", "new_flows", "new_flows_complete",
                   "complete_files", "incomplete_files"]
        print(sessions.loc[sessions["class"] == class_name, columns].to_string(index=False))


if __name__ == "__main__":
    main()
