"""Faz 7b: one mixed capture. Normal traffic runs the whole time, attacks run one after another.

Writes mininet/captures/mixed.pcap (h1-eth0) and mininet/captures/mixed_phases.csv
(real UTC start / end of every phase; label_mixed.py uses these, not the planned times).
Run from mininet/ with Ryu running:
    sudo python3 run_mixed.py
"""
import csv
import os
import time

from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.link import TCLink
from mininet.log import setLogLevel, info

from topology import IDSTopo
from run_capture import (CAPTURE_DIR, VICTIM_IP, SYN_DATA_32, disable_offload, start_services,
                         start_capture, stop_capture, slow_http_traffic, probe_traffic)

PCAP_PATH = os.path.join(CAPTURE_DIR, "mixed.pcap")
PHASES_PATH = os.path.join(CAPTURE_DIR, "mixed_phases.csv")

# Faz 7b timeline (seconds from the start of normal traffic). 10 s gap between attacks,
# so every attacker flow falls into one attack phase.
TOTAL_SECONDS = 240
ATTACK_PHASES = [
    # (phase, start, end, label)
    ("probe", 30, 60, "Prob"),
    ("dos_slow", 70, 110, "Dos"),
    ("dos_slowbody", 120, 160, "Dos"),
    ("ddos_d32", 170, 185, "DDoS"),
    ("ddos_d0", 195, 210, "DDoS"),
]
# Label window in label_mixed.py: recorded start - 2 s ... recorded end + 5 s (CICFlowMeter timestamps have 1 s resolution).
WINDOW_BEFORE = 2
WINDOW_AFTER = 5

# Option A (user decision): keep the file < 20 MB and DDoS rows < half.
WGET_PAUSE = 0.5          # seconds between h2 wget requests (more Benign flows)
IPERF_SECONDS = 2
IPERF_RATE = "500K"       # iperf -b: unlimited iperf filled the 10 Mbit/s link (normal.pcap 112 MB / 120 s)
IPERF_BUFFER = "16K"      # iperf -l: -b needs a buffer <= 64 KB (iperf 2.2.1 refuses the default 128 KB)
IPERF_PAUSE = 1
DDOS_INTERVAL = "u60000"  # hping3 -i: one SYN every 60 ms = ~17 packets/s per host (not --flood)
DDOS_ATTACKERS = ["h4", "h5", "h6"]
# hping3 -s: fixed base source port per phase. Without it hping3 picked close low ports in both runs
# (h5: 1268-1517 and 1285-1534), and 844e3fa merged a ddos_d32 SYN and a ddos_d0 SYN with the same
# 5-tuple into one flow (first try: 698 merged flows). ~250 SYNs per host per phase -> ranges do not overlap,
# and both stay below the Linux ephemeral ports (32768+) used by wget, iperf and slowhttptest.
DDOS_D32_BASE_PORT = 10000
DDOS_D0_BASE_PORT = 20000
STOP_WAIT = 3             # seconds after normal traffic stops, so the last flows finish before tcpdump stops


def check_planned_windows():
    """Ek 3: the label windows of two attack phases must not overlap (end + 5 < next start - 2)."""
    for current, following in zip(ATTACK_PHASES, ATTACK_PHASES[1:]):
        window_end = current[2] + WINDOW_AFTER
        next_window_start = following[1] - WINDOW_BEFORE
        assert window_end < next_window_start, f"windows overlap: {current[0]} / {following[0]}"


def start_normal_traffic(net):
    """h2 wget and h3 iperf loops in the background; returns the shell PIDs (to stop them later)."""
    h2, h3 = net.get("h2", "h3")
    wget_loop = (f"while true; do wget -q -O /dev/null http://{VICTIM_IP}; sleep {WGET_PAUSE}; done "
                 f"> /dev/null 2>&1 & echo $!")
    iperf_loop = (f"while true; do iperf -c {VICTIM_IP} -t {IPERF_SECONDS} -b {IPERF_RATE} -l {IPERF_BUFFER}; sleep {IPERF_PAUSE}; done "
                  f"> /dev/null 2>&1 & echo $!")
    h2_pid = int(h2.cmd(wget_loop).strip().split()[-1])
    h3_pid = int(h3.cmd(iperf_loop).strip().split()[-1])
    return [(h2, h2_pid), (h3, h3_pid)]


def stop_normal_traffic(loops):
    """Stops the background loops (the running wget / iperf finishes by itself)."""
    for host, pid in loops:
        host.cmd(f"kill {pid}")


def ddos_rate_limited(net, duration, data_bytes, base_port):
    """h4, h5, h6 send SYNs to h1 at the same time, rate-limited (DDOS_INTERVAL); data_bytes > 0 adds -d.
    base_port: first source port (hping3 -s, +1 per packet)."""
    data_option = f" -d {data_bytes}" if data_bytes > 0 else ""
    command = (f"timeout {duration} hping3 -S -p 80 -s {base_port} -i {DDOS_INTERVAL}{data_option} {VICTIM_IP} "
               f"> /dev/null 2>&1")
    # h5 and h6 in the background, h4 in the foreground: when h4 stops (timeout), all three have stopped.
    for name in DDOS_ATTACKERS[1:]:
        net.get(name).cmd(command + " &")
    net.get(DDOS_ATTACKERS[0]).cmd(command)
    time.sleep(1)


def run_attack(net, phase, duration):
    """Runs one attack phase (blocking)."""
    if phase == "probe":
        probe_traffic(net, duration)
    elif phase == "dos_slow":
        slow_http_traffic(net, duration, "-H")
    elif phase == "dos_slowbody":
        slow_http_traffic(net, duration, "-B")
    elif phase == "ddos_d32":
        ddos_rate_limited(net, duration, SYN_DATA_32, DDOS_D32_BASE_PORT)
    elif phase == "ddos_d0":
        ddos_rate_limited(net, duration, 0, DDOS_D0_BASE_PORT)
    else:
        raise ValueError(f"unknown phase: {phase}")


def run_timeline(net, t0):
    """Waits for each planned start, runs the attack and records the real UTC times; returns the phase rows."""
    rows = []
    for phase, start, end, label in ATTACK_PHASES:
        wait = t0 + start - time.time()
        if wait > 0:
            time.sleep(wait)
        real_start = time.time()
        info(f"*** {phase} starts at +{real_start - t0:.1f} s\n")
        run_attack(net, phase, end - start)
        real_end = time.time()
        info(f"*** {phase} ends at +{real_end - t0:.1f} s\n")
        rows.append([phase, label, start, end, round(real_start, 3), round(real_end, 3)])
    return rows


def write_phases(rows):
    """Writes mixed_phases.csv (real start / end as UTC epoch seconds)."""
    with open(PHASES_PATH, "w", newline="") as phases_file:
        writer = csv.writer(phases_file)
        writer.writerow(["phase", "label", "planned_start_s", "planned_end_s", "start_utc", "end_utc"])
        writer.writerows(rows)
    info(f"*** Saved {PHASES_PATH}\n")


def main():
    """Starts the mixed topology, records mixed.pcap and writes the phase times."""
    check_planned_windows()
    os.makedirs(CAPTURE_DIR, exist_ok=True)

    net = Mininet(topo=IDSTopo(mixed=True), controller=None, switch=OVSSwitch, link=TCLink)
    net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
    net.start()
    try:
        disable_offload(net)
        net.pingAll()
        h1 = net.get("h1")
        start_services(h1)
        capture_pid = start_capture(h1, PCAP_PATH)
        time.sleep(1)

        t0 = time.time()
        loops = start_normal_traffic(net)
        attack_rows = run_timeline(net, t0)
        last_attack_end = attack_rows[-1][5]
        wait = t0 + TOTAL_SECONDS - time.time()
        if wait > 0:
            time.sleep(wait)
        stop_normal_traffic(loops)
        normal_end = time.time()
        time.sleep(STOP_WAIT)
        stop_capture(capture_pid)
        info(f"*** Saved {PCAP_PATH}\n")

        # Benign-only phases at the start and the end (for the per-phase tables).
        first_attack_start = attack_rows[0][4]
        warmup = ["warmup", "Benign", 0, ATTACK_PHASES[0][1], round(t0, 3), first_attack_start]
        ending = ["ending", "Benign", ATTACK_PHASES[-1][2], TOTAL_SECONDS, last_attack_end, round(normal_end, 3)]
        write_phases([warmup] + attack_rows + [ending])
    finally:
        net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    main()
