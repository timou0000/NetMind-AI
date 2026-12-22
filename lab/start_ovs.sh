#!/bin/bash
# Demarre ovs-vswitchd (mode utilisateur) s'il ne tourne pas deja
if ! pgrep -x ovs-vswitchd > /dev/null; then
    sudo ovs-vswitchd --pidfile --detach --log-file
fi
sudo ovs-vsctl show | head -n 3
