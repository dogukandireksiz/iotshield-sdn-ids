"""WP-R1 Faz 4 öncesi ölçüm 2: Benign Group.7z hakkında ön bilgi, ARŞİVİ İNDİRMEDEN ve AÇMADAN.

1. HTTP range ile arşivin ilk 32 baytı (7z başlangıç başlığı) ve son TAIL_BYTES baytı (sıkıştırılmış
   dosya listesi) indirilir; tam boyutta ama içi boş (seyrek) bir yerel dosyaya yazılır.
   `7z l -slt` bu seyrek dosyadan dosya listesini, boyutları ve blok bilgisini okur.
2. Linktype: arşiv solid (dosyalar bloklar hâlinde birlikte sıkıştırılmış). Bir bloğun İLK
   dosyasının başı, bloğun sıkıştırılmış verisinin ilk HEAD_BYTES baytından çözülebilir
   (LZMA2, Python lzma). Diğer dosyalar için bloğun büyük kısmını indirmek gerekir; yapılmaz.
Toplam indirilen: ~4 MB + blok başına 1 MB. Arşiv açılmaz, hiçbir PCAP diske yazılmaz.

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/benign_archive_probe.py
"""
import lzma
import os
import struct
import subprocess

import pandas as pd

URL = "https://aseados.ucd-cs.ie/datasets/SDN-IoT/PCAP%20Files/Benign%20Group/Benign%20Group.7z"
PROBE_DIR = os.path.join("data", "pcap", "benign_probe")
SPARSE_ARCHIVE = os.path.join(PROBE_DIR, "Benign Group.7z")
LISTING_CSV = os.path.join(PROBE_DIR, "benign_listing.csv")
START_HEADER_BYTES = 32
TAIL_BYTES = 4 * 1024 * 1024
HEAD_BYTES = 1024 * 1024
LZMA2_DICT_SIZE = 2 ** 25            # 7z l: Method = LZMA2:25
LINKTYPE_NAMES = {1: "ether", 113: "linux-sll", 276: "linux-sll2"}


def http_range(start, end):
    """URL'den [start, end] bayt aralığını indirir ve bayt olarak döndürür."""
    result = subprocess.run(["curl", "-sS", "-r", f"{start}-{end}", URL], capture_output=True, check=True)
    return result.stdout


def archive_size():
    """Sunucunun bildirdiği arşiv boyutu (Content-Length)."""
    result = subprocess.run(["curl", "-sSI", URL], capture_output=True, text=True, check=True)
    for line in result.stdout.splitlines():
        if line.lower().startswith("content-length:"):
            return int(line.split(":")[1])
    raise RuntimeError("Content-Length yok")


def build_sparse_archive(size):
    """Baş ve son baytları gerçek, arası boş olan seyrek arşiv kopyasını yazar."""
    os.makedirs(PROBE_DIR, exist_ok=True)
    with open(SPARSE_ARCHIVE, "wb") as archive:
        archive.truncate(size)
        archive.seek(0)
        archive.write(http_range(0, START_HEADER_BYTES - 1))
        archive.seek(size - TAIL_BYTES)
        archive.write(http_range(size - TAIL_BYTES, size - 1))


def read_listing():
    """`7z l -slt` çıktısından dosya kayıtlarını (yol, boyut, paketli boyut, blok) okur."""
    result = subprocess.run(["7z", "l", "-slt", SPARSE_ARCHIVE], capture_output=True, text=True, check=True)
    records = []
    current = {}
    for line in result.stdout.split("----------")[-1].splitlines():
        if line.strip() == "" and current:
            records.append(current)
            current = {}
        elif " = " in line:
            name, value = line.split(" = ", 1)
            current[name] = value
    if current:
        records.append(current)
    files = []
    for record in records:
        # Klasör kayıtlarında 'Block' alanı yoktur; sadece .pcap dosyaları alınır.
        if "Block" in record and record.get("Path", "").endswith(".pcap"):
            packed = record.get("Packed Size", "")
            files.append({"path": record["Path"], "size": int(record["Size"]),
                          "packed_size": int(packed) if packed else 0, "block": int(record["Block"])})
    return pd.DataFrame(files)


def first_file_linktype(packed_offset):
    """Bloğun ilk HEAD_BYTES baytını indirip LZMA2 ile çözer; pcap global başlığından linktype okur."""
    packed = http_range(packed_offset, packed_offset + HEAD_BYTES - 1)
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW,
                                    filters=[{"id": lzma.FILTER_LZMA2, "dict_size": LZMA2_DICT_SIZE}])
    data = decoder.decompress(packed, max_length=64)
    magic = data[:4].hex()
    byte_order = "<" if magic in ("d4c3b2a1", "4d3cb2a1") else ">"
    linktype = struct.unpack(byte_order + "I", data[20:24])[0]
    return magic, linktype


def main():
    """Listeyi ve blok başı linktype'larını çıkarır."""
    size = archive_size()
    print("Arşiv boyutu (bayt):", size)
    build_sparse_archive(size)
    files = read_listing()
    files["group"] = files["path"].str.split("/").str[1]
    print("PCAP sayısı:", len(files), " açılmış toplam:", int(files["size"].sum()))
    print(files.groupby("group")["size"].agg(["count", "sum"]).to_string())

    # Blokların sıkıştırılmış verisi başlangıç başlığından hemen sonra, blok sırasıyla gelir.
    files["linktype"] = "okunmadı (blok içinde ileride)"
    offset = START_HEADER_BYTES
    for block in sorted(files["block"].unique()):
        first_index = files[files["block"] == block].index[0]
        magic, linktype = first_file_linktype(offset)
        files.loc[first_index, "linktype"] = LINKTYPE_NAMES.get(linktype, str(linktype)) + " (magic " + magic + ")"
        offset += int(files.loc[first_index, "packed_size"])
    pd.set_option("display.width", 200)
    pd.set_option("display.max_colwidth", 60)
    print(files[["block", "group", "path", "size", "linktype"]].to_string(index=False))
    files.to_csv(LISTING_CSV, index=False)
    print("Yazıldı:", LISTING_CSV)


if __name__ == "__main__":
    main()
