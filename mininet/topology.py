import argparse

from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.topo import Topo
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.link import TCLink

LINK_BW = 10   # Mbit/s

# Bot attacker (BoNeSi) for the mixed capture with Bot. BoNeSi spoofs its source IPs; they come from a reserved
# range that no host uses, so flows can still be labelled by IP. 16 addresses (the dataset's Bot traffic came
# from about 8-15 source IPs).
BOT_HOST_IP = "10.0.0.7"
BOT_SPOOF_PREFIX = "10.0.0."
BOT_SPOOF_FIRST = 100
BOT_SPOOF_COUNT = 16
BOT_SPOOF_IPS = [f"{BOT_SPOOF_PREFIX}{BOT_SPOOF_FIRST + i}" for i in range(BOT_SPOOF_COUNT)]


class IDSTopo(Topo):
    def build(self, mixed=False, mixed_bot=False):
        """mixed=False: single-scenario topology (h1-h4). mixed=True: also h5, h6 (extra DDoS attackers),
        so in the mixed capture h2/h3 only send normal traffic and flows can be labelled by IP.
        mixed_bot=True: the mixed topology plus h7 (Bot attacker, BoNeSi)."""
        s1= self.addSwitch("s1",protocols="OpenFlow13")

        h1= self.addHost("h1", ip = "10.0.0.1/24") # server / victim
        h2= self.addHost("h2", ip = "10.0.0.2/24") # normal client
        h3= self.addHost("h3", ip = "10.0.0.3/24") # normal client
        h4= self.addHost("h4", ip = "10.0.0.4/24") # attacker
        hosts = [h1, h2, h3, h4]

        if mixed or mixed_bot:
            hosts.append(self.addHost("h5", ip="10.0.0.5/24"))   # attacker (DDoS only)
            hosts.append(self.addHost("h6", ip="10.0.0.6/24"))   # attacker (DDoS only)

        if mixed_bot:
            hosts.append(self.addHost("h7", ip=f"{BOT_HOST_IP}/24"))   # attacker (Bot only)

        for h in hosts:
            self.addLink(h, s1, bw=LINK_BW)


def write_bot_ip_file(path):
    """Writes BOT_SPOOF_IPS to a text file for BoNeSi (-i), one IP per line; returns the number of IPs.
    The file ends with a newline: BoNeSi's reader skips the last address if it does not."""
    with open(path, "w") as ip_file:
        for ip in BOT_SPOOF_IPS:
            ip_file.write(ip + "\n")
    return len(BOT_SPOOF_IPS)


def run(mixed, mixed_bot):
    net = Mininet(topo=IDSTopo(mixed=mixed, mixed_bot=mixed_bot), controller=None, switch=OVSSwitch, link=TCLink)
    net.addController("c0",controller=RemoteController,ip="127.0.0.1",port=6653)
    net.start()
    # The spoofed Bot sources must not belong to a real host (otherwise labelling by IP breaks).
    host_ips = [host.IP() for host in net.hosts]
    for ip in BOT_SPOOF_IPS:
        assert ip not in host_ips, f"spoofed Bot IP {ip} belongs to a host"
    CLI(net)
    net.stop()

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mixed", action="store_true", help="add h5 and h6 (mixed capture)")
    parser.add_argument("--mixed-bot", action="store_true", help="add h5, h6 and h7 (mixed capture with Bot)")
    args = parser.parse_args()
    setLogLevel("info")
    run(args.mixed, args.mixed_bot)
