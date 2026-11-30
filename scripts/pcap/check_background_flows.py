"""WP-R1 Faz 4 / ölçüm: saldırı dosyalarında ölçülen saldırgan IP'lerini içermeyen akışlar (sadece okuma).

v2'deki her Dos / DDoS / Prob akışı için: Src IP ya da Dst IP ölçülen saldırganlardan biri mi?
Değilse "arka plan" adayıdır (saldırı dosyasında kaydedilmiş normal trafik olabilir). Şimdilik
AYIRMA YOK, sadece rapor (kullanıcı kararı Faz 5'te).
Ölçülen saldırganlar (Tablo 5 değil; M1b, check_attack_pairs.py çıktısı):
  Dos, Prob: Kali 200.175.2.130 (bütün Dos slow/torsh ve Prob dosyalarında en sık kaynak)
  DDoS: 192.168.20.131, 192.168.20.133, 192.168.40.150, 192.168.40.152, 192.168.4.17, 192.168.4.19
        (üç DDoS dosyasında da aynı altı kaynak)

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/pcap/check_background_flows.py
"""
import os

import pandas as pd

V2_CSV = os.path.join("data", "ASEADOS_SDN_IoT_v2.csv")
OUTPUT_CSV = os.path.join("data", "pcap", "v2_background_flows.csv")
KALI = "200.175.2.130"
MEASURED_ATTACKERS = {
    "Dos": {KALI},
    "Prob": {KALI},
    "DDoS": {"192.168.20.131", "192.168.20.133", "192.168.40.150", "192.168.40.152",
             "192.168.4.17", "192.168.4.19"},
}
TOP_N = 4


def main():
    """Dosya ve sınıf başına arka plan adayı akış sayılarını basar ve kaydeder."""
    columns = ["Label", "Src IP", "Dst IP", "Protocol", "source_file", "session", "capture_complete"]
    v2 = pd.read_csv(V2_CSV, usecols=columns, dtype=str, keep_default_na=False)
    attacks = v2[v2["Label"].isin(MEASURED_ATTACKERS.keys())].copy()
    has_attacker = []
    for label, src_ip, dst_ip in zip(attacks["Label"], attacks["Src IP"], attacks["Dst IP"]):
        attackers = MEASURED_ATTACKERS[label]
        has_attacker.append(src_ip in attackers or dst_ip in attackers)
    attacks["has_attacker"] = has_attacker

    rows = []
    for (label, file_name), part in attacks.groupby(["Label", "source_file"]):
        background = part[~part["has_attacker"]]
        top = background.groupby(["Src IP", "Dst IP", "Protocol"]).size().sort_values(ascending=False)
        rows.append({"class": label, "file": file_name, "capture_complete": part["capture_complete"].iloc[0],
                     "flows": len(part), "without_attacker": len(background),
                     "share": round(len(background) / len(part), 4),
                     "top_pairs (src, dst, proto: akış)": "; ".join(
                         f"{s}->{d} p{p}: {n}" for (s, d, p), n in top.head(TOP_N).items())})
    table = pd.DataFrame(rows).sort_values(["class", "file"])
    pd.set_option("display.width", 260)
    pd.set_option("display.max_colwidth", 140)
    print(table.to_string(index=False))
    summary = attacks.groupby("Label")["has_attacker"].agg(flows="size", with_attacker="sum")
    summary["without_attacker"] = summary["flows"] - summary["with_attacker"]
    summary["share"] = (summary["without_attacker"] / summary["flows"]).round(4)
    print("\nSınıf başına:")
    print(summary.to_string())
    table.to_csv(OUTPUT_CSV, index=False)
    print("Yazıldı:", OUTPUT_CSV)


if __name__ == "__main__":
    main()
