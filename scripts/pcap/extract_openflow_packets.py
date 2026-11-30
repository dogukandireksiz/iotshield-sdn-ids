"""Bot feasibility (option a): extracts the embedded packets from the OpenFlow PACKET_IN messages in a controller capture.

The controller capture (SLL, ONOS <-> OVS, port 6653) carries data-plane packets inside OpenFlow messages
(as measured in the PCAP IP summary). This script:
  1. reassembles the TCP connections on port 6653 per direction using sequence numbers (retransmissions are
     trimmed; if a gap occurs, the buffer of that direction is reset and the gap is counted),
  2. splits the OpenFlow 1.3 messages (header: version, type, length, xid),
  3. writes the Ethernet frame in the data part of the PACKET_IN (type 10) messages to an Ethernet (linktype 1)
     PCAP, using the timestamp of the TCP segment that carries the last byte of the message.
The timestamp is the moment the controller sees the message (later by the switch -> controller delay). Standard library only.

Usage (from the project root):
    .venv/bin/python scripts/pcap/extract_openflow_packets.py <controller.pcap> <output.pcap>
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
PACKET_IN_FIXED_LEN = 24        # header 8 + buffer_id 4 + total_len 2 + reason 1 + table_id 1 + cookie 8
ETHERTYPE_IPV4 = b"\x08\x00"
SEQ_MODULO = 2 ** 32


def tcp_segments(pcap_path):
    """Yields the TCP segments on ports 6653/6633 of the controller capture as (direction key, seq, time, payload)."""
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
    """Reassembles the segments of one direction by sequence number. When a segment is lost (gap), a new chunk
    starts, because the message boundary is unknown after a gap. Returns a list [(byte string, [(byte end, time)])]."""
    first_seq = segments_of_direction[0][0]
    keyed = [((seq - first_seq) % SEQ_MODULO, seq, timestamp, payload)
             for seq, timestamp, payload in segments_of_direction]
    keyed.sort()
    chunks = []
    stream, ends, expected = bytearray(), [], None
    for offset, seq, timestamp, payload in keyed:
        if expected is not None and offset < expected:
            payload = payload[expected - offset:]       # retransmission / overlap: trim the part already received
            offset = expected
        if expected is not None and offset > expected:
            chunks.append((bytes(stream), ends))         # lost segment: close this chunk
            stream, ends = bytearray(), []
        if len(payload) == 0:
            continue
        stream.extend(payload)
        expected = offset + len(payload)
        ends.append((len(stream), timestamp))
    chunks.append((bytes(stream), ends))
    return chunks


def openflow_messages(stream, ends):
    """Extracts the OpenFlow messages from the reassembled stream as (time, type, message bytes)."""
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
    """Extracts (Ethernet frame, total_len) from a PACKET_IN message; the match field is rounded up to 8 bytes + 2 bytes of padding."""
    total_len = struct.unpack("!H", message[12:14])[0]
    match_length = struct.unpack("!H", message[PACKET_IN_FIXED_LEN + 2:PACKET_IN_FIXED_LEN + 4])[0]
    data_start = PACKET_IN_FIXED_LEN + (match_length + 7) // 8 * 8 + 2
    return message[data_start:], total_len


def write_pcap(path, frames):
    """Writes a list of (time, frame, original length) as an Ethernet (linktype 1), microsecond pcap."""
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for timestamp, frame, original_length in frames:
            seconds = int(timestamp)
            micros = int(round((timestamp - seconds) * 1e6))
            out.write(struct.pack("<IIII", seconds, micros, len(frame), max(original_length, len(frame))))
            out.write(frame)


def main():
    """Reads the controller capture, writes the PACKET_IN frames in time order and prints the counts."""
    source, target = sys.argv[1], sys.argv[2]
    by_direction = {}
    for direction, seq, timestamp, payload in tcp_segments(source):
        by_direction.setdefault(direction, []).append((seq, timestamp, payload))
    frames, types, gaps, truncated = [], Counter(), 0, 0
    for direction, segments in by_direction.items():
        chunks = reassemble(segments)
        gaps += len(chunks) - 1
        for stream, ends in chunks:
            # After a gap, a chunk may start in the middle of a message; openflow_messages stops at the first
            # invalid header and the rest of that chunk is lost (their number is reported as 'gaps').
            for timestamp, message_type, message in openflow_messages(stream, ends):
                types[message_type] += 1
                if message_type == OFPT_PACKET_IN:
                    frame, total_len = packet_in_frame(message)
                    truncated += int(len(frame) < total_len)
                    frames.append((timestamp, frame, total_len))
    frames.sort(key=lambda item: item[0])
    write_pcap(target, frames)
    print("TCP directions:", len(by_direction), "| gaps:", gaps, "| OpenFlow message types:", dict(types))
    print("PACKET_IN frames:", len(frames), "| truncated (data < total_len):", truncated, "| written:", target)


if __name__ == "__main__":
    main()
