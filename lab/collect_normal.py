#!/usr/bin/env python3
"""NetMind AI - collecte de telemetrie en fonctionnement normal (scenario S1)."""
import csv
import re
import sys
import time
from pathlib import Path

from mininet.log import setLogLevel

from topo import build
from offload import disable_offload

DURATION = int(sys.argv[1]) if len(sys.argv) > 1 else 60
OUT = Path("data/lab/normal_telemetry.csv")
SRV_IP = "10.0.20.10"
CLIENTS = ["h10a", "h10b", "adm30"]
RTT = re.compile(r"time=([\d.]+) ms")


def ping_once(host):
    m = RTT.search(host.cmd(f"ping -c 1 -W 1 {SRV_IP}"))
    return float(m.group(1)) if m else None


def http_once(host):
    out = host.cmd(
        f"curl -s -o /dev/null -m 3 -w '%{{http_code}} %{{time_total}}' http://{SRV_IP}:8000/"
    ).strip().splitlines()
    try:
        code, total = out[-1].split()
        return code == "200", float(total) * 1000
    except (ValueError, IndexError):
        return False, None


if __name__ == "__main__":
    setLogLevel("warning")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    net = build()
    net.start()
    disable_offload(net)
    srv = net.get("srv20")
    srv.cmd("mkdir -p /tmp/www && echo netmind > /tmp/www/index.html")
    srv.cmd("cd /tmp/www && python3 -m http.server 8000 >/dev/null 2>&1 &")
    time.sleep(1)

    rows = []
    start = time.time()
    print(f"Collecte pendant {DURATION} s...")
    try:
        while time.time() - start < DURATION:
            round_start = time.time()
            for name in CLIENTS:
                h = net.get(name)
                rtt = ping_once(h)
                ok, http_ms = http_once(h)
                rows.append({"timestamp": round(time.time(), 3), "host": name,
                             "rtt_ms": rtt, "ping_ok": rtt is not None,
                             "http_ok": ok, "http_ms": http_ms,
                             "scenario": "S1_normal"})
            time.sleep(max(0, 1 - (time.time() - round_start)))
    finally:
        srv.cmd("pkill -f 'http.server 8000'")
        net.stop()

    with open(OUT, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    print(f"\n{len(rows)} mesures ecrites dans {OUT}")
    for name in CLIENTS:
        r = [x for x in rows if x["host"] == name]
        rtts = [x["rtt_ms"] for x in r if x["rtt_ms"] is not None]
        loss = 100 * (1 - len(rtts) / len(r))
        mean = sum(rtts) / len(rtts) if rtts else float("nan")
        http_ok = 100 * sum(x["http_ok"] for x in r) / len(r)
        print(f"{name}: {len(r)} mesures, RTT moyen {mean:.2f} ms, pertes {loss:.1f} %, HTTP ok {http_ok:.0f} %")
