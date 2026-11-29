"""WP-R1 Faz 1: ASEADOS PCAP envanteri (sadece okuma, hiçbir şey çevrilmez).

Her PCAP için capinfos ile kayıt biçimini (linktype), paket sayısını ve ilk/son paket
zamanını okur; sonucu bir CSV tabloya yazar.

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/pcap_inventory.py                      # Attack (varsayılan)
    .venv/bin/python scripts/pcap_inventory.py <kök klasör> <çıktı.csv>   # ör. Benign (Faz 3b)
"""
import os
import struct
import subprocess
import sys

import pandas as pd

PCAP_ROOT = os.path.join("data", "pcap", "attack", "Attack Group")
OUTPUT_CSV = os.path.join("data", "pcap", "inventory.csv")

# capinfos bayrakları: -T tablo (sekmeyle ayrılmış), -M sayıları kısaltmadan yaz,
# -S zamanları epoch saniye olarak yaz (yerel saat/locale karışmasın diye),
# -t dosya tipi, -E linktype, -c paket sayısı, -s boyut, -a ilk paket, -e son paket.
CAPINFOS_FLAGS = ["-T", "-M", "-S", "-t", "-E", "-c", "-s", "-a", "-e"]

BYTES_PER_MB = 1024 * 1024
# Bozuk dosyada linktype pcap global başlığından okunur (bayt 20-23); capinfos adlarıyla aynı.
LINKTYPE_NAMES = {1: "ether", 113: "linux-sll", 276: "linux-sll2"}


def find_pcaps(root):
    """root altındaki bütün .pcap dosyalarını bulur.
    Sıralı bir yol listesi döndürür."""
    pcap_paths = []
    for folder, _subfolders, file_names in os.walk(root):
        for file_name in file_names:
            if file_name.lower().endswith(".pcap"):
                pcap_paths.append(os.path.join(folder, file_name))
    pcap_paths.sort()
    return pcap_paths


def read_capinfos(pcap_path):
    """Tek bir PCAP için capinfos'u çalıştırır.
    (başlık -> değer sözlüğü, sonu yarım mı, bozuk mu) döndürür."""
    command = ["capinfos"] + CAPINFOS_FLAGS + [pcap_path]
    # check=True yok: sonu yarım kalmış dosyada capinfos bilgiyi yine yazar ama
    # 1 ile çıkar. Bu durumu hata saymıyoruz, "truncated" sütununa kaydediyoruz.
    result = subprocess.run(command, capture_output=True, text=True)
    truncated = "cut short" in result.stderr
    # Faz 3b: "damaged or corrupt" dosyada capinfos hiç çıktı vermez (exit 2).
    # Kullanıcı kararı (a): okunabilen kısım tshark ile okunur, satır "kısmi" işaretlenir.
    damaged = "damaged or corrupt" in result.stderr
    if damaged:
        return partial_info(pcap_path), truncated, damaged
    if result.returncode != 0 and not truncated:
        raise RuntimeError("capinfos hatası: " + pcap_path + "\n" + result.stderr)
    lines = result.stdout.strip().split("\n")
    # -T çıktısı iki satırdır: 1. satır başlıklar, 2. satır değerler.
    headers = lines[0].split("\t")
    values = lines[1].split("\t")
    return dict(zip(headers, values)), truncated, damaged


def partial_info(pcap_path):
    """Bozuk dosyanın okunabilen kısmından capinfos ile aynı adlı alanları üretir:
    tshark bozuk noktaya kadar okur; linktype dosyanın global başlığından alınır."""
    with open(pcap_path, "rb") as pcap_file:
        header = pcap_file.read(24)
    byte_order = "<" if header[:4].hex() in ("d4c3b2a1", "4d3cb2a1") else ">"
    linktype = struct.unpack(byte_order + "I", header[20:24])[0]
    command = ["tshark", "-r", pcap_path, "-n", "-T", "fields", "-e", "frame.time_epoch"]
    result = subprocess.run(command, capture_output=True, text=True)
    times = result.stdout.split()
    return {"File size (bytes)": str(os.path.getsize(pcap_path)),
            "File encapsulation": LINKTYPE_NAMES.get(linktype, str(linktype)),
            "Number of packets": str(len(times)),
            "Start time": times[0], "End time": times[-1]}


def class_from_path(pcap_path, root):
    """Dosyanın sınıfını ve araç alt klasörünü klasör adından çıkarır.
    Örn. .../dos/hulk/x.pcap -> ("dos", "hulk"), .../bot/x.pcap -> ("bot", "")."""
    relative = os.path.relpath(pcap_path, root)
    parts = relative.split(os.sep)
    class_name = parts[0]
    tool_name = ""
    if len(parts) == 3:
        tool_name = parts[1]
    return class_name, tool_name


def build_row(pcap_path, root):
    """Bir PCAP için envanter tablosunun bir satırını hazırlar.
    Zamanlar UTC olarak yazılır; CSV ile saat farkı Adım 7'de ölçülecek."""
    info, truncated, damaged = read_capinfos(pcap_path)
    class_name, tool_name = class_from_path(pcap_path, root)
    start_epoch = float(info["Start time"])
    end_epoch = float(info["End time"])
    row = {
        "class": class_name,
        "tool": tool_name,
        "file": os.path.basename(pcap_path),
        "size_mb": round(int(info["File size (bytes)"]) / BYTES_PER_MB, 1),
        "linktype": info["File encapsulation"],
        "packets": int(info["Number of packets"]),
        "start_utc": pd.to_datetime(start_epoch, unit="s"),
        "end_utc": pd.to_datetime(end_epoch, unit="s"),
        "duration_s": round(end_epoch - start_epoch, 1),
        "truncated": truncated,
        "damaged": damaged,   # True: sayılar ve zamanlar sadece okunabilen KISMİ yansıtır
        "path": pcap_path,
    }
    return row


def main():
    """Envanteri üretir, ekrana özet basar ve CSV'ye yazar.
    Argüman verilmezse Attack klasörü ve data/pcap/inventory.csv kullanılır (Faz 1 ile aynı)."""
    root = PCAP_ROOT
    output_csv = OUTPUT_CSV
    if len(sys.argv) == 3:
        root = sys.argv[1]
        output_csv = sys.argv[2]
    pcap_paths = find_pcaps(root)
    print("Bulunan PCAP sayısı:", len(pcap_paths))

    rows = []
    for pcap_path in pcap_paths:
        rows.append(build_row(pcap_path, root))
    inventory = pd.DataFrame(rows)

    print(inventory.drop(columns=["path"]).to_string(index=False))
    print()
    print("Linktype dağılımı:")
    print(inventory["linktype"].value_counts())
    print()
    print("Sınıf x linktype:")
    print(pd.crosstab(inventory["class"], inventory["linktype"]))

    inventory.to_csv(output_csv, index=False)
    print()
    print("Yazıldı:", output_csv, inventory.shape)


if __name__ == "__main__":
    main()
