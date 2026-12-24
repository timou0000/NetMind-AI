#!/usr/bin/env python3
"""NetMind AI - scenario S5 avec trafic normal variable (laboratoire isole uniquement).

Usage : sudo python3 lab/s5v_collect.py calib 0 RUN      (4 min de trafic normal, calibration)
        sudo python3 lab/s5v_collect.py attack DEBIT RUN (20 s normal / 20 s rafale / 20 s retour)
"""
import csv
import re
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from mininet.log import setLogLevel

from offload import disable_offload
from topo import build

SRV_IP, PORT = "10.0.20.10", 8000
CLIENTS = ["h10a", "h10b", "adm30"]
ATTACKER = "h10b"
PHASE_S, CALIB_S, BG_RATE = 20, 240, 3
HERE = Path(__file__).resolve().parent
LOG = Path("/tmp/www_access.log")
LINE = re.compile(r"^(\d+\.\d+\.\d+\.\d+) .*\[(\d+/\w+/\d+ \d+:\d+:\d+)\]")

mode, rate, run = sys.argv[1], int(sys.argv[2]), sys.argv[3]
total = CALIB_S if mode == "calib" else 3 * PHASE_S
tag = f"S5V_{mode}_rate{rate}_run{run}"
setLogLevel("warning")
Path("data/lab").mkdir(parents=True, exist_ok=True)

net = build()
net.start()
disable_offload(net)
srv = net.get("srv20")
srv.cmd("mkdir -p /tmp/www && echo netmind > /tmp/www/index.html")
LOG.write_text("")
srv.cmd(f"cd /tmp/www && python3 -m http.server {PORT} >/dev/null 2>{LOG} &")
time.sleep(1)

ips = {}
start = time.time()
t0 = int(start)
print(f"{tag} : {total} s")
try:
    for i, name in enumerate(CLIENTS):
        h = net.get(name)
        ips[name] = h.IP()
        h.cmd(f"python3 {HERE}/background.py {SRV_IP} {PORT} {total + 2} {BG_RATE} "
              f"{(1000 if mode == 'calib' else 0) + int(run) * 10 + i} >/dev/null 2>&1 &")
    if mode == "attack":
        time.sleep(PHASE_S)
        net.get(ATTACKER).cmd(
            f"timeout {PHASE_S + 3} python3 {HERE}/burst.py {SRV_IP} {PORT} {PHASE_S} {rate} >/dev/null 2>&1 &")
        time.sleep(max(0.0, total - (time.time() - start)))
    else:
        time.sleep(total)
    time.sleep(1)
finally:
    srv.cmd("pkill -f 'http.server 8000'")
    net.stop()

ip_to_host = {ip: name for name, ip in ips.items()}
counts = Counter()
for line in LOG.read_text().splitlines():
    m = LINE.match(line)
    if m:
        t = int(datetime.strptime(m.group(2), "%d/%b/%Y %H:%M:%S").timestamp()) - t0
        counts[(ip_to_host.get(m.group(1), m.group(1)), t)] += 1

rows = []
for host in CLIENTS:
    for t in range(total):
        phase = "normal" if (mode == "calib" or t < PHASE_S) else "fault" if t < 2 * PHASE_S else "recovery"
        rows.append({"t": t, "source": host, "requests": counts.get((host, t), 0), "phase": phase,
                     "attack": mode == "attack" and host == ATTACKER and phase == "fault",
                     "mode": mode, "rate": rate, "run": run})
with open(f"data/lab/{tag}_flows.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)

print("Requetes par seconde (moyenne, maximum) :")
for phase in ("normal", "fault", "recovery"):
    for host in CLIENTS:
        v = [r["requests"] for r in rows if r["phase"] == phase and r["source"] == host]
        if v:
            print(f"  {phase:9s} {host:6s}: {sum(v) / len(v):6.1f} | max {max(v)}")
