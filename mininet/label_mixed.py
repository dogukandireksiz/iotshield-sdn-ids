"""Labels the flows of the mixed Mininet capture by IP and time and writes one labelled CSV.

Rules: mininet/README.md, "Mixed capture" (written before looking at model results).
Input:  mininet/captures/flows_java/mixed.pcap_Flow.csv (Java CICFlowMeter 844e3fa), mininet/captures/mixed_phases.csv
Output: mininet/captures/mixed_labeled.csv (+ .sha256 checksum file)
With --with-bot: the capture with Bot (mixed_bot.pcap_Flow.csv, mixed_bot_phases.csv -> mixed_bot_labeled.csv);
flows of h7 or of the spoofed Bot IPs (captures/bot_ips.txt, the list given to BoNeSi) are labelled Bot.
Run from the project root:
    .venv/bin/python mininet/label_mixed.py
    .venv/bin/python mininet/label_mixed.py --with-bot
"""
import argparse
import hashlib
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
CAPTURE_DIR = ROOT / "mininet" / "captures"
FLOWS_PATH = CAPTURE_DIR / "flows_java" / "mixed.pcap_Flow.csv"
PHASES_PATH = CAPTURE_DIR / "mixed_phases.csv"
OUTPUT_PATH = CAPTURE_DIR / "mixed_labeled.csv"
FLOWS_PATH_BOT = CAPTURE_DIR / "flows_java" / "mixed_bot.pcap_Flow.csv"
PHASES_PATH_BOT = CAPTURE_DIR / "mixed_bot_phases.csv"
OUTPUT_PATH_BOT = CAPTURE_DIR / "mixed_bot_labeled.csv"
BOT_IP_FILE = CAPTURE_DIR / "bot_ips.txt"     # written by run_mixed.py --with-bot (topology.BOT_SPOOF_IPS)

ATTACKER_IPS = ["10.0.0.4", "10.0.0.5", "10.0.0.6"]
BOT_HOST_IP = "10.0.0.7"                      # h7 (topology.BOT_HOST_IP)
BOT_LABEL = "Bot"
SUBNET_PREFIX = "10.0.0."
BENIGN_PHASES = ["warmup", "ending"]
# Rule 2: window = recorded start - 2 s ... recorded end + 5 s (Timestamp has 1 s resolution).
WINDOW_BEFORE = 2
WINDOW_AFTER = 5
TIMESTAMP_FORMAT = "%d/%m/%Y %I:%M:%S %p"   # 844e3fa, written in UTC (cfm sets TZ=UTC)
CLASS_NAMES = ["Benign", "Dos", "DDoS", "Bot", "Prob"]
PHASE_ORDER = ["warmup", "probe", "dos_slow", "dos_slowbody", "ddos_d32", "ddos_d0", "bot_udp", "bot_tcp", "ending"]
HASH_CHUNK_BYTES = 1024 * 1024


def load_attack_windows(phases_path):
    """Reads the phase file; returns the attack phases with window_start / window_end (UTC s)
    and all phases (for the Benign phase names)."""
    phases = pd.read_csv(phases_path)
    attacks = phases[~phases["phase"].isin(BENIGN_PHASES)].copy().reset_index(drop=True)
    attacks["window_start"] = attacks["start_utc"] - WINDOW_BEFORE
    attacks["window_end"] = attacks["end_utc"] + WINDOW_AFTER
    # Rule 2: windows must not overlap, so a timestamp falls into at most one window.
    for i in range(len(attacks) - 1):
        assert attacks.loc[i, "window_end"] < attacks.loc[i + 1, "window_start"], \
            f"windows overlap: {attacks.loc[i, 'phase']} / {attacks.loc[i + 1, 'phase']}"
    return attacks, phases


def flow_start_seconds(flows):
    """Timestamp column (UTC text) -> UTC epoch seconds (float)."""
    times = pd.to_datetime(flows["Timestamp"], format=TIMESTAMP_FORMAT, utc=True)
    return (times - pd.Timestamp("1970-01-01", tz="UTC")).dt.total_seconds()


def attack_phase_of(start, attacks):
    """Returns (phase, label) of the attack window that contains start, or (None, None)."""
    for row in attacks.itertuples():
        if row.window_start <= start <= row.window_end:
            return row.phase, row.label
    return None, None


def benign_phase_of(start, phases):
    """Phase name for a Benign flow by time (the phase whose recorded start..end contains start).
    Timestamps are cut to whole seconds, so a flow just before a phase start belongs to the previous phase."""
    name = phases["phase"].iloc[0]
    for row in phases.itertuples():
        if start >= int(row.start_utc):
            name = row.phase
    return name


def read_bot_ips():
    """Returns h7 and the spoofed source IPs that BoNeSi used (one per line in BOT_IP_FILE)."""
    spoofed = BOT_IP_FILE.read_text().split()
    assert len(spoofed) > 0, f"no IPs in {BOT_IP_FILE}"
    return [BOT_HOST_IP] + spoofed


def label_flows(flows, attacks, phases, bot_ips):
    """Applies rules 3-6 (and the Bot rule when bot_ips is not empty); returns (labelled flows, removed counts).
    Attacker IPs only match non-Bot windows and Bot IPs only match Bot windows."""
    is_ip_row = (flows["Protocol"] != 0) & flows["Src IP"].str.startswith(SUBNET_PREFIX) \
        & flows["Dst IP"].str.startswith(SUBNET_PREFIX)
    is_attacker = flows["Src IP"].isin(ATTACKER_IPS) | flows["Dst IP"].isin(ATTACKER_IPS)
    is_bot = flows["Src IP"].isin(bot_ips) | flows["Dst IP"].isin(bot_ips)
    attacker_windows = attacks[attacks["label"] != BOT_LABEL]
    bot_windows = attacks[attacks["label"] == BOT_LABEL]
    starts = flow_start_seconds(flows)

    labels = []
    phase_names = []
    for i in flows.index:
        if not is_ip_row[i]:
            labels.append("junk")                  # rule 6
            phase_names.append(None)
        elif is_attacker[i] or is_bot[i]:
            windows = bot_windows if is_bot[i] else attacker_windows
            phase, label = attack_phase_of(starts[i], windows)   # rule 3
            labels.append(label if label is not None else "outside")  # rule 4
            phase_names.append(phase)
        else:
            labels.append("Benign")                # rule 5
            phase_names.append(benign_phase_of(starts[i], phases))

    result = flows.copy()
    result["Label"] = labels
    result["phase"] = phase_names
    outside = result["Label"] == "outside"
    removed = {"junk (non-IP)": int((result["Label"] == "junk").sum()),
               "attacker outside windows": int((outside & ~is_bot).sum()),
               "Bot IP outside Bot windows": int((outside & is_bot).sum())}
    result = result[result["Label"].isin(CLASS_NAMES)].reset_index(drop=True)
    return result, removed


def write_sha256(path):
    """Writes the SHA-256 next to the file (`sha256sum -c` format); returns the digest."""
    digest = hashlib.sha256()
    with open(path, "rb") as data_file:
        chunk = data_file.read(HASH_CHUNK_BYTES)
        while chunk:
            digest.update(chunk)
            chunk = data_file.read(HASH_CHUNK_BYTES)
    hex_digest = digest.hexdigest()
    Path(str(path) + ".sha256").write_text(f"{hex_digest}  {path.name}\n")
    return hex_digest


def print_summary(labelled, removed, total):
    """Prints the phase x label table, the removed rows and the share of each label (including DDoS)."""
    print(f"flows in: {total}, removed: {removed}, flows out: {len(labelled)}")
    table = pd.crosstab(labelled["phase"], labelled["Label"], margins=True)
    present_phases = []
    for name in PHASE_ORDER:
        if name in table.index:
            present_phases.append(name)
    print(table.reindex(present_phases + ["All"]))
    counts = labelled["Label"].value_counts()
    print("label share:")
    for name in CLASS_NAMES:
        print(f"  {name}: {counts.get(name, 0)} ({counts.get(name, 0) / len(labelled):.1%})")


def main(with_bot):
    """Labels the mixed flows and writes the labelled CSV + .sha256 (mixed_bot_* files with --with-bot)."""
    if with_bot:
        flows_path, phases_path, output_path = FLOWS_PATH_BOT, PHASES_PATH_BOT, OUTPUT_PATH_BOT
        bot_ips = read_bot_ips()
        print(f"Bot IPs: {len(bot_ips)} ({bot_ips[0]}, {bot_ips[1]} ... {bot_ips[-1]})")
    else:
        flows_path, phases_path, output_path = FLOWS_PATH, PHASES_PATH, OUTPUT_PATH
        bot_ips = []
    flows = pd.read_csv(flows_path)
    print(f"{flows_path.name}: {flows.shape}")
    attacks, phases = load_attack_windows(phases_path)
    labelled, removed = label_flows(flows, attacks, phases, bot_ips)

    assert list(labelled.columns[:84]) == list(flows.columns), "the 84 columns of 844e3fa must stay the same"
    assert labelled["Label"].isin(CLASS_NAMES).all()
    print_summary(labelled, removed, len(flows))

    labelled.to_csv(output_path, index=False)
    print(f"saved: {output_path.relative_to(ROOT)}  sha256: {write_sha256(output_path)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--with-bot", action="store_true", help="label the capture with Bot (mixed_bot_* files)")
    args = parser.parse_args()
    main(args.with_bot)
