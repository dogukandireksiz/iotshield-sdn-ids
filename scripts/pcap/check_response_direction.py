"""WP-R1 Faz 4 öncesi: SLL kayıtlarında cevap (dönüş) yönü eksik mi? (sadece okuma)

Yeni veriye giren her dosya için (saldırılar 22 + Benign 17; onos/kontrolcü, meta-ddos, meta-prob hariç):
PCAP düzeyi (orijinal PCAP, tshark; loopback 127.0.0.0/8 ve ICMP içindeki TCP başlıkları hariç):
  - TCP bağlantısı = iki uç (IP, port) çifti. Başlatan = bağlantıda ilk SYN (ACK'siz) gönderen;
    SYN görülmediyse ilk paketi gönderen. Cevap veren = karşı taraf.
  - response_packet_share: cevap verenin paketleri / bütün TCP paketleri
  - syn_ack_share: SYN görülen bağlantılardan cevap verenden SYN+ACK görülenlerin oranı
  - responder_any_share: bütün bağlantılardan cevap verenin EN AZ BİR paketi (RST dahil) görülenlerin
    oranı -> "karşı tarafın paketi PCAP'te hiç var mı" (DDoS'ta cevap azlığı saldırının doğası mı?)
  - responder_rst_only_share: cevap verenin sadece RST gönderdiği bağlantıların oranı
Akış düzeyi (yeni veri, loopback/çift ayrıldıktan sonra): Tot Bwd Pkts = 0 oranı, <= 1 oranı ve
medyanı (bütün akışlar ve sadece TCP). ÖLÇÜLDÜ: CICFlowMeter 844e3fa hiçbir akışta Tot Bwd Pkts = 0
yazmıyor (yeni 1.385.883 akışın ve orijinal 329.754 sağlam satırın en küçük değeri 1); dönüş paketi
olmayan h3-normal.pcap'in akışlarında da değer 1. Bu yüzden "<= 1" oranı "muhtemelen cevapsız"
göstergesi olarak raporlanır (doğrulanmadı: 1 gerçek tek dönüş paketi de olabilir).

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/check_response_direction.py
"""
import os
import subprocess

import pandas as pd

ATTACK_INVENTORY = os.path.join("data", "pcap", "inventory.csv")
BENIGN_INVENTORY = "/mnt/D-Disc/iotshield_pcap/benign/benign_inventory.csv"
BENIGN_IPS = "/mnt/D-Disc/iotshield_pcap/benign/benign_inventory_ips.csv"
ATTACK_FLOWS_DIR = os.path.join("data", "pcap", "flows")
BENIGN_FLOWS_DIR = "/mnt/D-Disc/iotshield_pcap/benign/flows/benign"
OUTPUT_CSV = os.path.join("data", "pcap", "response_direction.csv")
EXCLUDED_ATTACK_FILES = {"meta-ddos.pcap", "meta-prob.pcap"}   # kullanıcı kararları
DATA_PLANE = "veri düzlemi"
# ICMP hata mesajının içindeki TCP başlığı ve loopback trafiği sayılmaz.
TSHARK_FILTER = "tcp && !icmp && !(ip.addr == 127.0.0.0/8)"
TSHARK_FIELDS = ["ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.flags.syn",
                 "tcp.flags.ack", "tcp.flags.reset"]
FOLDER_TO_LABEL = {"ddos": "DDoS", "dos": "Dos", "prob": "Prob"}
TRUE_VALUES = {"True", "1"}


def selected_files():
    """Ölçülecek dosyalar: sınıf, dosya, linktype, PCAP yolu ve akış CSV yolu."""
    rows = []
    attack = pd.read_csv(ATTACK_INVENTORY)
    for index, row in attack.iterrows():
        if "onos" in row["file"].lower() or row["file"] in EXCLUDED_ATTACK_FILES:
            continue
        sub = row["class"] if not isinstance(row["tool"], str) else os.path.join(row["class"], row["tool"])
        rows.append({"class": FOLDER_TO_LABEL[row["class"]], "file": row["file"], "linktype": row["linktype"],
                     "pcap": row["path"],
                     "flows_csv": os.path.join(ATTACK_FLOWS_DIR, sub, row["file"].replace(".pcap", ".csv"))})
    benign = pd.read_csv(BENIGN_INVENTORY).merge(pd.read_csv(BENIGN_IPS)[["file", "capture_type"]], on="file")
    for index, row in benign[benign["capture_type"] == DATA_PLANE].iterrows():
        rows.append({"class": "Benign", "file": row["file"], "linktype": row["linktype"], "pcap": row["path"],
                     "flows_csv": os.path.join(BENIGN_FLOWS_DIR, row["file"].replace(".pcap", ".csv"))})
    return pd.DataFrame(rows)


def tcp_packets(pcap_path):
    """tshark ile TCP paketlerini (src, dst, sport, dport, syn, ack, rst) olarak döndürür (generator)."""
    command = ["tshark", "-r", pcap_path, "-n", "--disable-protocol", "openflow", "-Y", TSHARK_FILTER,
               "-T", "fields", "-E", "occurrence=f", "-E", "separator=\t"]
    for field in TSHARK_FIELDS:
        command = command + ["-e", field]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    for line in process.stdout:
        src, dst, sport, dport, syn, ack, rst = line.rstrip("\n").split("\t")
        # tshark 4.7 bayrakları "True"/"False" yazıyor (eski sürümler "1"/"0").
        yield (src, sport), (dst, dport), syn in TRUE_VALUES, ack in TRUE_VALUES, rst in TRUE_VALUES
    process.wait()


def new_connection(sender):
    """Yeni bağlantı kaydı: başlatan (geçici olarak ilk paketi gönderen) ve sayaçlar."""
    return {"initiator": sender, "syn_seen": False, "syn_ack_seen": False,
            "initiator_packets": 0, "responder_packets": 0, "responder_non_rst": 0}


def scan_pcap(pcap_path):
    """Bir PCAP'teki TCP bağlantılarını çıkarır; bağlantı sözlüğü döndürür."""
    connections = {}
    for sender, receiver, syn, ack, rst in tcp_packets(pcap_path):
        key = (min(sender, receiver), max(sender, receiver))
        if key not in connections:
            connections[key] = new_connection(sender)
        connection = connections[key]
        if syn and not ack and not connection["syn_seen"]:
            # İlk ACK'siz SYN'i gönderen başlatandır (ilk paket başka yönden gelmiş olabilir).
            connection["syn_seen"] = True
            if connection["initiator"] != sender:
                connection["initiator"] = sender
                connection["initiator_packets"], connection["responder_packets"] = \
                    connection["responder_packets"], connection["initiator_packets"]
        if sender == connection["initiator"]:
            connection["initiator_packets"] += 1
        else:
            connection["responder_packets"] += 1
            if not rst:
                connection["responder_non_rst"] += 1
            if syn and ack:
                connection["syn_ack_seen"] = True
    return connections


def pcap_metrics(connections):
    """Bağlantı sözlüğünden PCAP düzeyi oranları hesaplar."""
    total_connections = len(connections)
    initiator = sum(c["initiator_packets"] for c in connections.values())
    responder = sum(c["responder_packets"] for c in connections.values())
    with_syn = [c for c in connections.values() if c["syn_seen"]]
    any_response = sum(1 for c in connections.values() if c["responder_packets"] > 0)
    rst_only = sum(1 for c in connections.values()
                   if c["responder_packets"] > 0 and c["responder_non_rst"] == 0)
    packets = initiator + responder
    return {"tcp_packets": packets, "tcp_connections": total_connections,
            "response_packet_share": round(responder / packets, 4) if packets else None,
            "syn_connections": len(with_syn),
            "syn_ack_share": round(sum(1 for c in with_syn if c["syn_ack_seen"]) / len(with_syn), 4)
            if with_syn else None,
            "responder_any_share": round(any_response / total_connections, 4) if total_connections else None,
            "responder_rst_only_share": round(rst_only / total_connections, 4) if total_connections else None}


def flow_metrics(flows_csv):
    """Akış düzeyi: Tot Bwd Pkts = 0 oranı ve medyanı (bütün akışlar ve TCP)."""
    flows = pd.read_csv(flows_csv, usecols=["Protocol", "Tot Bwd Pkts"])
    tcp = flows[flows["Protocol"] == 6]
    result = {"flows": len(flows), "tcp_flows": len(tcp)}
    for name, part in (("all", flows), ("tcp", tcp)):
        result[name + "_bwd0_share"] = round(float((part["Tot Bwd Pkts"] == 0).mean()), 4) if len(part) else None
        result[name + "_bwd_le1_share"] = round(float((part["Tot Bwd Pkts"] <= 1).mean()), 4) if len(part) else None
        result[name + "_bwd_median"] = float(part["Tot Bwd Pkts"].median()) if len(part) else None
    return result


def group_table(table, by):
    """Gruplar için oranları toplam sayılardan (dosya ortalaması değil) yeniden hesaplar."""
    rows = []
    for keys, part in table.groupby(by):
        responder = (part["response_packet_share"].fillna(0) * part["tcp_packets"]).sum()
        rows.append({**dict(zip(by, keys if isinstance(keys, tuple) else (keys,))),
                     "files": len(part), "tcp_packets": int(part["tcp_packets"].sum()),
                     "response_packet_share": round(responder / part["tcp_packets"].sum(), 4),
                     "syn_ack_share": round((part["syn_ack_share"].fillna(0) * part["syn_connections"]).sum()
                                            / max(part["syn_connections"].sum(), 1), 4),
                     "responder_any_share": round((part["responder_any_share"].fillna(0) * part["tcp_connections"]).sum()
                                                  / max(part["tcp_connections"].sum(), 1), 4),
                     "tcp_flows": int(part["tcp_flows"].sum()),
                     "tcp_bwd_le1_share": round((part["tcp_bwd_le1_share"].fillna(0) * part["tcp_flows"]).sum()
                                                / max(part["tcp_flows"].sum(), 1), 4)})
    return pd.DataFrame(rows)


def main():
    """Her dosyayı ölçer; dosya, sınıf × linktype ve Benign/Dos yan yana tablolarını basar."""
    files = selected_files()
    print("Ölçülecek dosya:", len(files), files["class"].value_counts().to_dict())
    rows = []
    for index, row in files.iterrows():
        metrics = {"class": row["class"], "file": row["file"], "linktype": row["linktype"]}
        metrics.update(pcap_metrics(scan_pcap(row["pcap"])))
        metrics.update(flow_metrics(row["flows_csv"]))
        print(row["class"], row["file"], row["linktype"], metrics["response_packet_share"],
              metrics["responder_any_share"], metrics["tcp_bwd_le1_share"], flush=True)
        rows.append(metrics)
    table = pd.DataFrame(rows).sort_values(["class", "linktype", "file"])
    pd.set_option("display.width", 260)
    print("\n## Dosya başına")
    print(table.to_string(index=False))
    print("\n## Sınıf x linktype (oranlar toplam sayılardan)")
    print(group_table(table, ["class", "linktype"]).to_string(index=False))
    print("\n## Benign ve Dos: Ethernet ve SLL yan yana")
    both = table[table["class"].isin(["Benign", "Dos"])]
    print(group_table(both, ["class", "linktype"]).to_string(index=False))
    table.to_csv(OUTPUT_CSV, index=False)
    print("Yazıldı:", OUTPUT_CSV, table.shape)


if __name__ == "__main__":
    main()
