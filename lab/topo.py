#!/usr/bin/env python3
"""NetMind AI - topologie d'entreprise emulee : 3 VLAN relies par un routeur Linux.

VLAN 10 (utilisateurs) 10.0.10.0/24 : h10a, h10b
VLAN 20 (serveurs)     10.0.20.0/24 : srv20
VLAN 30 (gestion)      10.0.30.0/24 : adm30
Chaque VLAN = un segment L2 (switch OVS en mode utilisateur, sans controleur).
"""
import sys
from functools import partial

from mininet.cli import CLI
from offload import disable_offload
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import Node, OVSBridge


class LinuxRouter(Node):
    def config(self, **params):
        super().config(**params)
        self.cmd("sysctl net.ipv4.ip_forward=1")

    def terminate(self):
        self.cmd("sysctl net.ipv4.ip_forward=0")
        super().terminate()


def build():
    net = Mininet(controller=None, switch=partial(OVSBridge, datapath="user"))

    r1 = net.addHost("r1", cls=LinuxRouter, ip=None)
    s10, s20, s30 = (net.addSwitch(n) for n in ("s10", "s20", "s30"))

    net.addLink(s10, r1, intfName2="r1-eth10", params2={"ip": "10.0.10.1/24"})
    net.addLink(s20, r1, intfName2="r1-eth20", params2={"ip": "10.0.20.1/24"})
    net.addLink(s30, r1, intfName2="r1-eth30", params2={"ip": "10.0.30.1/24"})

    hosts = {
        "h10a": ("10.0.10.11/24", "10.0.10.1", s10),
        "h10b": ("10.0.10.12/24", "10.0.10.1", s10),
        "srv20": ("10.0.20.10/24", "10.0.20.1", s20),
        "adm30": ("10.0.30.10/24", "10.0.30.1", s30),
    }
    for name, (ip, gw, sw) in hosts.items():
        h = net.addHost(name, ip=ip, defaultRoute=f"via {gw}")
        net.addLink(h, sw)
    return net


if __name__ == "__main__":
    setLogLevel("info")
    net = build()
    net.start()
    disable_offload(net)
    print("\n=== Test de connectivite (pingall) ===")
    net.pingAll()
    if len(sys.argv) > 1 and sys.argv[1] == "cli":
        CLI(net)
    net.stop()
