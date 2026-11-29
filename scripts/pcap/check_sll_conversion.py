"""WP-R1 Faz 3 / F3.1: SLL/SLL2 -> Ethernet dönüşümünün doğruluğunu paket paket kontrol eder.

tcprewrite --dlt=enet sadece bağlantı katmanı başlığını değiştirmeli. Her paket için
kontrol edilenler:
  - paket sayısı ve sırası (i. paket i. paketle karşılaştırılır)
  - zaman damgası (saniye + kesir)
  - katman 3 türü (SLL protocol alanı = Ethernet ethertype)
  - katman 3'ten sonuna kadar bütün baytlar
  - saklanan uzunluk (caplen) ve gerçek uzunluk (len): sonra = önce - başlık farkı
Sadece standart kütüphane kullanılır (pcap biçimi elle okunur).

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/check_sll_conversion.py <orijinal.pcap> <dönüştürülmüş.pcap>
"""
import struct
import sys

# pcap global başlığı 24 bayt, her paketin başlığı 16 bayt.
GLOBAL_HEADER_LEN = 24
PACKET_HEADER_LEN = 16
LINKTYPE_ETHERNET = 1
LINKTYPE_SLL = 113
LINKTYPE_SLL2 = 276
# Bağlantı katmanı başlık uzunlukları ve katman 3 türünün (2 bayt) başlık içindeki yeri.
HEADER_LEN = {LINKTYPE_ETHERNET: 14, LINKTYPE_SLL: 16, LINKTYPE_SLL2: 20}
L3_TYPE_OFFSET = {LINKTYPE_ETHERNET: 12, LINKTYPE_SLL: 14, LINKTYPE_SLL2: 0}
N_EXAMPLES = 3


def read_global_header(pcap_file):
    """pcap global başlığını okur; bayt sırası ('<' / '>') ve linktype döndürür."""
    header = pcap_file.read(GLOBAL_HEADER_LEN)
    magic_little = struct.unpack("<I", header[:4])[0]
    # a1b2c3d4 = mikrosaniye, a1b23c4d = nanosaniye; ters okunursa bayt sırası büyük-sonludur.
    if magic_little in (0xA1B2C3D4, 0xA1B23C4D):
        byte_order = "<"
    else:
        byte_order = ">"
    linktype = struct.unpack(byte_order + "I", header[20:24])[0]
    return byte_order, linktype


def read_packets(pcap_path):
    """Bir pcap'teki paketleri sırayla döndürür (generator):
    (saniye, kesir, caplen, len, ham bayt). İlk değer olarak linktype verilir."""
    with open(pcap_path, "rb") as pcap_file:
        byte_order, linktype = read_global_header(pcap_file)
        yield linktype
        while True:
            packet_header = pcap_file.read(PACKET_HEADER_LEN)
            if len(packet_header) < PACKET_HEADER_LEN:
                return
            seconds, fraction, caplen, length = struct.unpack(byte_order + "IIII", packet_header)
            data = pcap_file.read(caplen)
            yield seconds, fraction, caplen, length, data


def l3_type_and_payload(data, linktype):
    """Ham paketten katman 3 türünü (2 bayt) ve katman 3'ten sonraki baytları ayırır."""
    type_offset = L3_TYPE_OFFSET[linktype]
    l3_type = data[type_offset:type_offset + 2]
    payload = data[HEADER_LEN[linktype]:]
    return l3_type, payload


def new_counts():
    """Kontrol sayaçlarını sıfırdan başlatır."""
    return {"packets": 0, "time_diff": 0, "l3_type_diff": 0, "payload_diff": 0,
            "caplen_diff": 0, "len_diff": 0, "truncated_before": 0, "truncated_after": 0}


def compare_files(original_path, converted_path):
    """İki dosyayı paket paket karşılaştırır, sayaçları ve örnek farkları döndürür."""
    original = read_packets(original_path)
    converted = read_packets(converted_path)
    original_linktype = next(original)
    converted_linktype = next(converted)
    print("linktype: önce", original_linktype, "sonra", converted_linktype)
    header_change = HEADER_LEN[original_linktype] - HEADER_LEN[converted_linktype]
    counts = new_counts()
    examples = []
    for before, after in zip(original, converted):
        counts["packets"] += 1
        sec_b, frac_b, caplen_b, len_b, data_b = before
        sec_a, frac_a, caplen_a, len_a, data_a = after
        type_b, payload_b = l3_type_and_payload(data_b, original_linktype)
        type_a, payload_a = l3_type_and_payload(data_a, converted_linktype)
        checks = {"time_diff": (sec_b, frac_b) != (sec_a, frac_a),
                  "l3_type_diff": type_b != type_a,
                  "payload_diff": payload_b != payload_a,
                  "caplen_diff": caplen_a != caplen_b - header_change,
                  "len_diff": len_a != len_b - header_change,
                  "truncated_before": caplen_b != len_b,
                  "truncated_after": caplen_a != len_a}
        for name in checks:
            if checks[name]:
                counts[name] += 1
                if name.endswith("_diff") and len(examples) < N_EXAMPLES:
                    examples.append((counts["packets"], name))
    # zip kısa dosyada durur: kalan paket var mı diye iki tarafa da bakılır.
    leftover_original = sum(1 for _ in original)
    leftover_converted = sum(1 for _ in converted)
    return counts, examples, leftover_original, leftover_converted


def main():
    """Karşılaştırmayı çalıştırır ve sonucu basar; sorun varsa çıkış kodu 1 olur."""
    original_path, converted_path = sys.argv[1], sys.argv[2]
    counts, examples, leftover_original, leftover_converted = compare_files(original_path, converted_path)
    print("karşılaştırılan paket:", counts["packets"],
          "| fazla paket: orijinalde", leftover_original, "dönüştürülmüşte", leftover_converted)
    for name in counts:
        if name != "packets":
            print(f"  {name}: {counts[name]}")
    print("  örnek farklar (paket no, tür):", examples)
    differences = sum(counts[name] for name in counts if name.endswith("_diff"))
    if differences == 0 and leftover_original == 0 and leftover_converted == 0:
        print("SONUÇ: DÖNÜŞÜM KAYIPSIZ")
    else:
        print("SONUÇ: FARK VAR")
        sys.exit(1)


if __name__ == "__main__":
    main()
