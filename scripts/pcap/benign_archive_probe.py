"""Preliminary measurement 2: information on Benign Group.7z WITHOUT DOWNLOADING OR EXTRACTING THE ARCHIVE.

1. The first 32 bytes of the archive (7z start header) and its last TAIL_BYTES bytes (compressed
   file list) are downloaded via HTTP range requests and written into a full-size but otherwise empty
   (sparse) local file. `7z l -slt` reads the file list, sizes and block information from this sparse file.
2. Linktype: the archive is solid (files are compressed together in blocks). The beginning of the FIRST
   file of a block can be decoded from the first HEAD_BYTES bytes of the block's compressed data
   (LZMA2, Python lzma). The other files would require downloading most of the block; this is not done.
Total download: ~4 MB + 1 MB per block. The archive is not extracted and no PCAP is written to disk.

Usage (from the project root):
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
    """Downloads the byte range [start, end] from URL and returns it as bytes."""
    result = subprocess.run(["curl", "-sS", "-r", f"{start}-{end}", URL], capture_output=True, check=True)
    return result.stdout


def archive_size():
    """Archive size reported by the server (Content-Length)."""
    result = subprocess.run(["curl", "-sSI", URL], capture_output=True, text=True, check=True)
    for line in result.stdout.splitlines():
        if line.lower().startswith("content-length:"):
            return int(line.split(":")[1])
    raise RuntimeError("Content-Length missing")


def build_sparse_archive(size):
    """Writes a sparse copy of the archive whose head and tail bytes are real and whose middle is empty."""
    os.makedirs(PROBE_DIR, exist_ok=True)
    with open(SPARSE_ARCHIVE, "wb") as archive:
        archive.truncate(size)
        archive.seek(0)
        archive.write(http_range(0, START_HEADER_BYTES - 1))
        archive.seek(size - TAIL_BYTES)
        archive.write(http_range(size - TAIL_BYTES, size - 1))


def read_listing():
    """Reads the file records (path, size, packed size, block) from the output of `7z l -slt`."""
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
        # Folder records have no 'Block' field; only .pcap files are kept.
        if "Block" in record and record.get("Path", "").endswith(".pcap"):
            packed = record.get("Packed Size", "")
            files.append({"path": record["Path"], "size": int(record["Size"]),
                          "packed_size": int(packed) if packed else 0, "block": int(record["Block"])})
    return pd.DataFrame(files)


def first_file_linktype(packed_offset):
    """Downloads and LZMA2-decodes the first HEAD_BYTES bytes of a block; reads the linktype from the pcap global header."""
    packed = http_range(packed_offset, packed_offset + HEAD_BYTES - 1)
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW,
                                    filters=[{"id": lzma.FILTER_LZMA2, "dict_size": LZMA2_DICT_SIZE}])
    data = decoder.decompress(packed, max_length=64)
    magic = data[:4].hex()
    byte_order = "<" if magic in ("d4c3b2a1", "4d3cb2a1") else ">"
    linktype = struct.unpack(byte_order + "I", data[20:24])[0]
    return magic, linktype


def main():
    """Extracts the file list and the linktype at the start of each block."""
    size = archive_size()
    print("Archive size (bytes):", size)
    build_sparse_archive(size)
    files = read_listing()
    files["group"] = files["path"].str.split("/").str[1]
    print("PCAP count:", len(files), " total uncompressed:", int(files["size"].sum()))
    print(files.groupby("group")["size"].agg(["count", "sum"]).to_string())

    # The compressed data of the blocks follows directly after the start header, in block order.
    files["linktype"] = "not read (later in the block)"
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
    print("Written:", LISTING_CSV)


if __name__ == "__main__":
    main()
