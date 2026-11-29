"""Run one traffic scenario in the IDS topology and save it as a PCAP"""
import argparse
import os 
import signal
import time

from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.link import TCLink
from mininet.log import setLogLevel, info

from topology import IDSTopo

CAPTURE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),"captures")
VICTIM_IP = "10.0.0.1"
SERVER_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "post_server.py")
# Faz 7: slowhttptest settings (connections, new connections per second, seconds between follow-up data).
SLOW_CONNECTIONS = 200
SLOW_RATE = 50
SLOW_INTERVAL = 10
# Faz 7 ek: v2'deki bütün DDoS SYN'leri 32 bayt yük taşıyor (Berat, h2-ddos.pcap); 64 = herhangi bir yük mü kontrolü.
SYN_DATA_32 = 32
SYN_DATA_64 = 64

def disable_offload(net):
    """Turn off TSO/GSO/GRO so tcpdump sees real MTU-sized packets, not merged segments."""
    for host in net.hosts:
        for intf in host.intfNames():
            if intf == "lo":
                continue
            host.cmd(f"ethtool -K {intf} tso off gso off gro off")
            state = host.cmd(f"ethtool -k {intf} | grep -E '^(tcp-segmentation|generic-segmentation|generic-receive)-offload'")
            info(f"*** {host.name} {intf}: {' | '.join(state.split(chr(10))).strip(' |')}\n")


def start_services(h1):
    # Faz 7: http.server yerine post_server.py (GET aynı, POST gövdeyi okur -> slowhttptest -B tutunur).
    h1.cmd(f"python3 {SERVER_SCRIPT} 80 > /dev/null 2>&1 &")
    h1.cmd("iperf -s > /dev/null 2>&1 &")

def start_capture(h1, pcap_path):
    out = h1.cmd(f"tcpdump -i h1-eth0 -Z root -w {pcap_path} ip > /dev/null 2>&1 & echo $!")
    return int(out.strip().split()[-1])  #PID of tcpdump


def stop_capture(pid):
    os.kill(pid, signal.SIGINT)
    time.sleep(1)


def normal_traffic(net, duration):
    h2, h3 = net.get("h2","h3")
    end = time.time() + duration
    while time.time() < end:
        h2.cmd(f"wget -q -O /dev/null http://{VICTIM_IP}")
        h3.cmd(f"iperf -c {VICTIM_IP} -t 2 > /dev/null")
        time.sleep(1)

def ddos_single_traffic(net, duration):
    """Tek kaynaklı hping3 SYN flood (h4). Veri setinde hping3 DDoS etiketli -> beklenen DDoS."""
    h4 = net.get("h4")
    h4.cmd(f"timeout {duration} hping3 -S -p 80 --flood {VICTIM_IP} > /dev/null 2>&1")


def ddos_multi_flood(net, duration, data_bytes):
    """h2, h3, h4 aynı anda hping3 SYN flood; data_bytes > 0 ise her SYN o kadar bayt yük taşır (-d).
    h2/h3 bu senaryoda saldırgan, başka trafik yok."""
    h2, h3, h4 = net.get("h2", "h3", "h4")
    data_option = f" -d {data_bytes}" if data_bytes > 0 else ""
    flood = f"timeout {duration} hping3 -S -p 80 --flood{data_option} {VICTIM_IP} > /dev/null 2>&1"
    # h2 ve h3 arka planda, h4 önde: h4 bitince (timeout) üçü de bitmiş olur.
    h2.cmd(flood + " &")
    h3.cmd(flood + " &")
    h4.cmd(flood)
    time.sleep(1)


def ddos_multi_traffic(net, duration):
    """Çok kaynaklı SYN flood, yüksüz SYN (hping3 varsayılanı)."""
    ddos_multi_flood(net, duration, 0)


def ddos_multi_d32_traffic(net, duration):
    """ddos_multi ile aynı, her SYN 32 bayt yük taşır (veri setindeki DDoS gibi)."""
    ddos_multi_flood(net, duration, SYN_DATA_32)


def ddos_multi_d64_traffic(net, duration):
    """ddos_multi ile aynı, her SYN 64 bayt yük taşır (kontrol: tam 32 mı, herhangi bir yük mü)."""
    ddos_multi_flood(net, duration, SYN_DATA_64)


def slow_http_traffic(net, duration, mode_flag):
    """h4'ten slowhttptest; mode_flag -H (slowloris) ya da -B (yavaş gövde, POST)."""
    h4 = net.get("h4")
    verb = "POST" if mode_flag == "-B" else "GET"
    h4.cmd(f"slowhttptest {mode_flag} -t {verb} -c {SLOW_CONNECTIONS} -r {SLOW_RATE} "
           f"-i {SLOW_INTERVAL} -l {duration} -u http://{VICTIM_IP}/ > /dev/null 2>&1")


def dos_slow_traffic(net, duration):
    """Slowloris: başlıklar yavaş gönderilir. Beklenen Dos."""
    slow_http_traffic(net, duration, "-H")


def dos_slowbody_traffic(net, duration):
    """Yavaş gövde (R-U-Dead-Yet, torshammer benzeri). Beklenen Dos."""
    slow_http_traffic(net, duration, "-B")

def probe_traffic(net, duration):
    h4 = net.get("h4")
    h4.cmd(f"timeout {duration} nmap -e h4-eth0 -Pn -n -sS -T4 -p 1-1000 {VICTIM_IP} < /dev/null 2>&1")
    



# Faz 7: senaryo adları notebooks/13_mininet_test.ipynb'deki etiket tablosuyla aynı (PCAP adı = senaryo adı).
SCENARIOS = {
    "normal": normal_traffic,
    "ddos_single": ddos_single_traffic,
    "ddos_multi": ddos_multi_traffic,
    "ddos_multi_d32": ddos_multi_d32_traffic,
    "ddos_multi_d64": ddos_multi_d64_traffic,
    "dos_slow": dos_slow_traffic,
    "dos_slowbody": dos_slowbody_traffic,
    "probe": probe_traffic,
}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", choices=SCENARIOS.keys(), required=True)
    parser.add_argument("--duration", type=int, default=30)
    args = parser.parse_args()

    os.makedirs(CAPTURE_DIR,exist_ok=True)
    pcap_path = os.path.join(CAPTURE_DIR, f"{args.scenario}.pcap")

    net = Mininet(topo=IDSTopo(), controller=None, switch=OVSSwitch, link=TCLink)
    net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
    net.start()

    try:
        disable_offload(net)
        net.pingAll()
        h1 = net.get("h1")
        start_services(h1)
        pid = start_capture(h1,pcap_path)
        time.sleep(1)
        SCENARIOS[args.scenario](net,args.duration)
        stop_capture(pid)
        info(f"*** Saved {pcap_path}\n")
    finally:
        net.stop()

if __name__ == "__main__":
    setLogLevel("info")
    main()