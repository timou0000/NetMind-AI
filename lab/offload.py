def disable_offload(net):
    """Desactive l'offload des sommes de controle (necessaire avec le switch OVS en mode utilisateur)."""
    for node in net.hosts + net.switches:
        for intf in node.intfList():
            if intf.name != "lo":
                node.cmd(f"ethtool -K {intf.name} tx off rx off tso off gso off gro off")
