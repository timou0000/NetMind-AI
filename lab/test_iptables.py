import sys, time
sys.path.insert(0, "lab")
from topo import build
from offload import disable_offload

net = build()
net.start()
disable_offload(net)
r1, srv, h10a, h10b = net.get("r1"), net.get("srv20"), net.get("h10a"), net.get("h10b")

print("--- regles iptables sur r1 ---")
print(r1.cmd("iptables -A FORWARD -d 10.0.20.0/24 -m limit --limit 3000/s --limit-burst 200 -j ACCEPT"))
print(r1.cmd("iptables -A FORWARD -d 10.0.20.0/24 -j DROP"))
print(r1.cmd("iptables -S FORWARD"))

srv.cmd("iperf3 -s -D")
time.sleep(1)
print("--- ping sans charge ---")
print(h10a.cmd("ping -c 20 -i 0.2 -W 1 10.0.20.10 | tail -n 2"))
h10b.cmd("iperf3 -c 10.0.20.10 -u -b 50M -t 12 > /tmp/iperf_out.txt 2>&1 &")
time.sleep(3)
print("--- ping sous charge ---")
print(h10a.cmd("ping -c 30 -i 0.2 -W 1 10.0.20.10 | tail -n 2"))
time.sleep(8)
print("--- sortie iperf3 ---")
print(h10b.cmd("tail -n 5 /tmp/iperf_out.txt"))
r1.cmd("iptables -F FORWARD")
srv.cmd("pkill iperf3")
net.stop()
