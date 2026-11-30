"""Verifies the SLL/SLL2 -> Ethernet conversion packet by packet.

tcprewrite --dlt=enet should change only the link-layer header. For each packet the following
are checked:
  - packet count and order (packet i is compared with packet i)
  - timestamp (seconds + fraction)
  - layer-3 type (SLL protocol field = Ethernet ethertype)
  - all bytes from layer 3 to the end
  - captured length (caplen) and original length (len): after = before - header difference
Only the standard library is used (the pcap format is parsed manually).

Usage (from the project root):
    .venv/bin/python scripts/check_sll_conversion.py <original.pcap> <converted.pcap>
"""
import struct
import sys

# The pcap global header is 24 bytes; each packet header is 16 bytes.
GLOBAL_HEADER_LEN = 24
PACKET_HEADER_LEN = 16
LINKTYPE_ETHERNET = 1
LINKTYPE_SLL = 113
LINKTYPE_SLL2 = 276
# Link-layer header lengths and the position of the layer-3 type (2 bytes) within the header.
HEADER_LEN = {LINKTYPE_ETHERNET: 14, LINKTYPE_SLL: 16, LINKTYPE_SLL2: 20}
L3_TYPE_OFFSET = {LINKTYPE_ETHERNET: 12, LINKTYPE_SLL: 14, LINKTYPE_SLL2: 0}
N_EXAMPLES = 3


def read_global_header(pcap_file):
    """Reads the pcap global header; returns the byte order ('<' / '>') and the linktype."""
    header = pcap_file.read(GLOBAL_HEADER_LEN)
    magic_little = struct.unpack("<I", header[:4])[0]
    # a1b2c3d4 = microseconds, a1b23c4d = nanoseconds; if read reversed, the byte order is big-endian.
    if magic_little in (0xA1B2C3D4, 0xA1B23C4D):
        byte_order = "<"
    else:
        byte_order = ">"
    linktype = struct.unpack(byte_order + "I", header[20:24])[0]
    return byte_order, linktype


def read_packets(pcap_path):
    """Yields the packets of a pcap in order (generator):
    (seconds, fraction, caplen, len, raw bytes). The linktype is yielded as the first value."""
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
    """Splits a raw packet into the layer-3 type (2 bytes) and the bytes from layer 3 onwards."""
    type_offset = L3_TYPE_OFFSET[linktype]
    l3_type = data[type_offset:type_offset + 2]
    payload = data[HEADER_LEN[linktype]:]
    return l3_type, payload


def new_counts():
    """Initialises the check counters to zero."""
    return {"packets": 0, "time_diff": 0, "l3_type_diff": 0, "payload_diff": 0,
            "caplen_diff": 0, "len_diff": 0, "truncated_before": 0, "truncated_after": 0}


def compare_files(original_path, converted_path):
    """Compares two files packet by packet; returns the counters and example differences."""
    original = read_packets(original_path)
    converted = read_packets(converted_path)
    original_linktype = next(original)
    converted_linktype = next(converted)
    print("linktype: before", original_linktype, "after", converted_linktype)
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
    # zip stops at the shorter file: both sides are checked for remaining packets.
    leftover_original = sum(1 for _ in original)
    leftover_converted = sum(1 for _ in converted)
    return counts, examples, leftover_original, leftover_converted


def main():
    """Runs the comparison and prints the result; the exit code is 1 if a problem is found."""
    original_path, converted_path = sys.argv[1], sys.argv[2]
    counts, examples, leftover_original, leftover_converted = compare_files(original_path, converted_path)
    print("compared packets:", counts["packets"],
          "| extra packets: in original", leftover_original, "in converted", leftover_converted)
    for name in counts:
        if name != "packets":
            print(f"  {name}: {counts[name]}")
    print("  example differences (packet no, type):", examples)
    differences = sum(counts[name] for name in counts if name.endswith("_diff"))
    if differences == 0 and leftover_original == 0 and leftover_converted == 0:
        print("RESULT: CONVERSION IS LOSSLESS")
    else:
        print("RESULT: DIFFERENCES FOUND")
        sys.exit(1)


if __name__ == "__main__":
    main()
