import argparse

from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.topo import Topo
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.link import TCLink

LINK_BW = 10   # Mbit/s


class IDSTopo(Topo):
    def build(self, mixed=False):
        """mixed=False: Faz 7 topology (h1-h4). mixed=True: also h5, h6 (extra DDoS attackers, Faz 7b),
        so in the mixed capture h2/h3 only send normal traffic and flows can be labelled by IP."""
        s1= self.addSwitch("s1",protocols="OpenFlow13")

        h1= self.addHost("h1", ip = "10.0.0.1/24") # server / victim
        h2= self.addHost("h2", ip = "10.0.0.2/24") # normal client
        h3= self.addHost("h3", ip = "10.0.0.3/24") # normal client
        h4= self.addHost("h4", ip = "10.0.0.4/24") # attacker
        hosts = [h1, h2, h3, h4]

        if mixed:
            hosts.append(self.addHost("h5", ip="10.0.0.5/24"))   # attacker (DDoS only)
            hosts.append(self.addHost("h6", ip="10.0.0.6/24"))   # attacker (DDoS only)

        for h in hosts:
            self.addLink(h, s1, bw=LINK_BW)

def run(mixed):
    net = Mininet(topo=IDSTopo(mixed=mixed), controller=None, switch=OVSSwitch, link=TCLink)
    net.addController("c0",controller=RemoteController,ip="127.0.0.1",port=6653)
    net.start()
    CLI(net)
    net.stop()

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mixed", action="store_true", help="add h5 and h6 (Faz 7b mixed capture)")
    args = parser.parse_args()
    setLogLevel("info")
    run(args.mixed)
