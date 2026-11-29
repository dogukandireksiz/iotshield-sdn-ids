"""WP-R1 Bot (a) fizibilitesi: kontrolcü kaydındaki OpenFlow PACKET_IN mesajlarından gömülü paketleri çıkarır.

Kontrolcü kaydı (SLL, ONOS <-> OVS, port 6653) veri düzlemi paketlerini OpenFlow mesajlarının içinde taşır
(Faz 1 Adım 5). Bu script:
  1. 6653 portlu TCP bağlantılarını yön başına sıra numarasıyla birleştirir (yeniden iletimler kırpılır,
     boşluk olursa o yönün tamponu sıfırlanır ve sayılır),
  2. OpenFlow 1.3 mesajlarını ayırır (başlık: sürüm, tür, uzunluk, xid),
  3. PACKET_IN (tür 10) mesajlarının veri kısmındaki Ethernet çerçevesini, mesajın son baytını taşıyan
     TCP segmentinin zaman damgasıyla Ethernet (linktype 1) bir PCAP'e yazar.
Zaman damgası kontrolcünün mesajı gördüğü andır (switch -> kontrolcü gecikmesi kadar geç). Sadece standart kütüphane.

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/pcap/extract_openflow_packets.py <kontrolcü.pcap> <çıktı.pcap>
"""
import struct
import sys
from collections import Counter

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from check_sll_conversion import read_packets, HEADER_LEN, L3_TYPE_OFFSET   # noqa: E402

OPENFLOW_PORTS = {6653, 6633}
OFP_VERSION_13 = 4
OFPT_PACKET_IN = 10
OFPT_PACKET_OUT = 13
OF_HEADER_LEN = 8
PACKET_IN_FIXED_LEN = 24        # başlık 8 + buffer_id 4 + total_len 2 + reason 1 + table_id 1 + cookie 8
ETHERTYPE_IPV4 = b"\x08\x00"
SEQ_MODULO = 2 ** 32


def tcp_segments(pcap_path):
    """Kontrolcü kaydındaki 6653/6633 portlu TCP segmentlerini (yön anahtarı, seq, zaman, yük) olarak döndürür."""
    packets = read_packets(pcap_path)
    linktype = next(packets)
    l3_start = HEADER_LEN[linktype]
    type_offset = L3_TYPE_OFFSET[linktype]
    for seconds, fraction, caplen, length, data in packets:
        if data[type_offset:type_offset + 2] != ETHERTYPE_IPV4 or data[l3_start + 9] != 6:
            continue
        ip = data[l3_start:]
        ip_header = (ip[0] & 0x0F) * 4
        total_length = struct.unpack("!H", ip[2:4])[0]
        tcp = ip[ip_header:total_length]
        src_port, dst_port, seq = struct.unpack("!HHI", tcp[:8])
        if src_port not in OPENFLOW_PORTS and dst_port not in OPENFLOW_PORTS:
            continue
        payload = tcp[(tcp[12] >> 4) * 4:]
        if len(payload) > 0:
            direction = (ip[12:16], src_port, ip[16:20], dst_port)
            yield direction, seq, seconds + fraction / 1e6, payload


def reassemble(segments_of_direction):
    """Bir yönün segmentlerini sıra numarasına göre birleştirir. Kayıp segment (boşluk) olunca yeni bir parça
    başlar, çünkü boşluktan sonra mesaj sınırı bilinmez. [(bayt dizisi, [(bayt sonu, zaman)])] listesi döndürür."""
    first_seq = segments_of_direction[0][0]
    keyed = [((seq - first_seq) % SEQ_MODULO, seq, timestamp, payload)
             for seq, timestamp, payload in segments_of_direction]
    keyed.sort()
    chunks = []
    stream, ends, expected = bytearray(), [], None
    for offset, seq, timestamp, payload in keyed:
        if expected is not None and offset < expected:
            payload = payload[expected - offset:]       # yeniden iletim / örtüşme: zaten alınan kısmı kırp
            offset = expected
        if expected is not None and offset > expected:
            chunks.append((bytes(stream), ends))         # kayıp segment: bu parçayı kapat
            stream, ends = bytearray(), []
        if len(payload) == 0:
            continue
        stream.extend(payload)
        expected = offset + len(payload)
        ends.append((len(stream), timestamp))
    chunks.append((bytes(stream), ends))
    return chunks


def openflow_messages(stream, ends):
    """Birleştirilmiş akıştan OpenFlow mesajlarını (zaman, tür, mesaj baytları) olarak çıkarır."""
    position, end_index = 0, 0
    while position + OF_HEADER_LEN <= len(stream):
        version, message_type, length = struct.unpack("!BBH", stream[position:position + 4])
        if version != OFP_VERSION_13 or length < OF_HEADER_LEN or position + length > len(stream):
            return
        while ends[end_index][0] < position + length:
            end_index += 1
        yield ends[end_index][1], message_type, stream[position:position + length]
        position += length


def packet_in_frame(message):
    """PACKET_IN mesajından (Ethernet çerçevesi, total_len) çıkarır; match alanı 8 bayta yuvarlanır + 2 bayt pad."""
    total_len = struct.unpack("!H", message[12:14])[0]
    match_length = struct.unpack("!H", message[PACKET_IN_FIXED_LEN + 2:PACKET_IN_FIXED_LEN + 4])[0]
    data_start = PACKET_IN_FIXED_LEN + (match_length + 7) // 8 * 8 + 2
    return message[data_start:], total_len


def write_pcap(path, frames):
    """(zaman, çerçeve, gerçek uzunluk) listesini Ethernet (linktype 1), mikrosaniye pcap olarak yazar."""
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for timestamp, frame, original_length in frames:
            seconds = int(timestamp)
            micros = int(round((timestamp - seconds) * 1e6))
            out.write(struct.pack("<IIII", seconds, micros, len(frame), max(original_length, len(frame))))
            out.write(frame)


def main():
    """Kontrolcü kaydını okur, PACKET_IN çerçevelerini zaman sırasıyla yazar, sayıları basar."""
    source, target = sys.argv[1], sys.argv[2]
    by_direction = {}
    for direction, seq, timestamp, payload in tcp_segments(source):
        by_direction.setdefault(direction, []).append((seq, timestamp, payload))
    frames, types, gaps, truncated = [], Counter(), 0, 0
    for direction, segments in by_direction.items():
        chunks = reassemble(segments)
        gaps += len(chunks) - 1
        for stream, ends in chunks:
            # Boşluktan sonra parça bir mesajın ortasından başlayabilir; openflow_messages ilk geçersiz
            # başlıkta durur, o parçanın kalanı kaybolur (sayısı 'boşluk' olarak raporlanır).
            for timestamp, message_type, message in openflow_messages(stream, ends):
                types[message_type] += 1
                if message_type == OFPT_PACKET_IN:
                    frame, total_len = packet_in_frame(message)
                    truncated += int(len(frame) < total_len)
                    frames.append((timestamp, frame, total_len))
    frames.sort(key=lambda item: item[0])
    write_pcap(target, frames)
    print("TCP yönü:", len(by_direction), "| boşluk:", gaps, "| OpenFlow mesaj türleri:", dict(types))
    print("PACKET_IN çerçevesi:", len(frames), "| kesik (data < total_len):", truncated, "| yazıldı:", target)


if __name__ == "__main__":
    main()
