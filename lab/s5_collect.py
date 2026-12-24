#!/usr/bin/env python3
"""NetMind AI - scenario S5 : pic anormal de connexions (laboratoire isole uniquement).

Usage : sudo python3 lab/s5_collect.py DEBIT RUN   (DEBIT = requetes/s ajoutees par h10b)
Phases : 20 s normales / 20 s de rafale / 20 s de retour.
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
from scenarios import http_once, ping_once
from topo import build

SRV_IP, PORT = "10.0.20.10", 8000
CLIENTS = {"h10a": "10.0.10.11", "h10b": "10.0.10.12", "adm30": "10.0.30.10"}
ATTACKER = "h10b"
PHASE_S = 20
BURST = Path(__file__).resolve().parent / "burst.py"
LOG = Path("/tmp/www_access.log")
LINE = re.compile(r"^(\d+\.\d+\.\d+\.\d+) .*\[(\d+/\w+/\d+ \d+:\d+:\d+)\]")

rate, run = int(sys.argv[1]), sys.argv[2]
tag = f"S5_rate{rate}_run{run}"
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

telemetry, burst_on = [], False
start = time.time()
t0 = int(start)
print(f"{tag} : 3 x {PHASE_S} s")
try:
    while time.time() - start < 3 * PHASE_S:
        if not burst_on and time.time() - start >= PHASE_S:
            net.get(ATTACKER).cmd(
                f"timeout {PHASE_S + 3} python3 {BURST} {SRV_IP} {PORT} {PHASE_S} {rate} >/dev/null 2>&1 &")
            burst_on = True
        loop_start = time.time()
        for name in CLIENTS:
            h = net.get(name)
            ok, ms = http_once(h)
            rtt = ping_once(h) if name == "h10a" else None
            telemetry.append({"elapsed_s": round(time.time() - start, 2), "host": name,
                              "rtt_ms": rtt, "http_ok": ok, "http_ms": ms})
        time.sleep(max(0.0, 1 - (time.time() - loop_start)))
finally:
    srv.cmd("pkill -f 'http.server 8000'")
    net.stop()

ip_to_host = {ip: host for host, ip in CLIENTS.items()}
counts = Counter()
for line in LOG.read_text().splitlines():
    m = LINE.match(line)
    if m:
        t = int(datetime.strptime(m.group(2), "%d/%b/%Y %H:%M:%S").timestamp()) - t0
        counts[(ip_to_host.get(m.group(1), m.group(1)), t)] += 1

flows = []
for host in CLIENTS:
    for t in range(3 * PHASE_S + 1):
        phase = "normal" if t < PHASE_S else "fault" if t < 2 * PHASE_S else "recovery"
        flows.append({"t": t, "source": host, "requests": counts.get((host, t), 0), "phase": phase,
                      "attack": host == ATTACKER and phase == "fault", "rate": rate, "run": run})


def write(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


write(f"data/lab/{tag}_flows.csv", flows)
write(f"data/lab/{tag}_telemetry.csv", telemetry)

print("\nRequetes par seconde (moyenne, maximum) :")
for phase in ("normal", "fault", "recovery"):
    for host in CLIENTS:
        v = [r["requests"] for r in flows if r["phase"] == phase and r["source"] == host]
        print(f"  {phase:9s} {host:6s}: {sum(v) / len(v):6.1f} | max {max(v)}")
ok = [r["http_ok"] for r in telemetry if r["host"] == "h10a" and 20 <= r["elapsed_s"] < 40]
print(f"\nh10a pendant la rafale : HTTP ok {100 * sum(ok) / max(len(ok), 1):.0f} %")
