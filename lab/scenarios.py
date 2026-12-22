#!/usr/bin/env python3
"""NetMind AI - scenarios de panne : normal 20 s / panne 20 s / retour 20 s.

Usage : sudo python3 lab/scenarios.py S2|S3|S4
Sortie : data/lab/<scenario>_telemetry.csv (ignore par Git)
"""
import csv
import re
import sys
import time
from pathlib import Path

from mininet.log import setLogLevel

from offload import disable_offload
from topo import build

SRV_IP = "10.0.20.10"
CLIENTS = ["h10a", "adm30"]
PHASE_S = 20
RTT = re.compile(r"time=([\d.]+) ms")
HTTP_START = "cd /tmp/www && python3 -m http.server 8000 >/dev/null 2>&1 &"


def ping_once(h):
    m = RTT.search(h.cmd(f"ping -c 1 -W 1 {SRV_IP}"))
    return float(m.group(1)) if m else None


def http_once(h):
    out = h.cmd(f"curl -s -o /dev/null -m 1 -w '%{{http_code}} %{{time_total}}' http://{SRV_IP}:8000/").strip().splitlines()
    try:
        code, total = out[-1].split()
        return code == "200", float(total) * 1000
    except (ValueError, IndexError):
        return False, None


def make_faults(net):
    r1, srv, h10b = net.get("r1"), net.get("srv20"), net.get("h10b")
    return {
        "S2": (lambda: (r1.cmd("iptables -A FORWARD -d 10.0.20.0/24 -m limit --limit 3333/s --limit-burst 200 -j ACCEPT"),
                        r1.cmd("iptables -A FORWARD -d 10.0.20.0/24 -j DROP"),
                        h10b.cmd(f"timeout 22 iperf3 -c {SRV_IP} -u -b 60M -t 20 >/dev/null 2>&1 &")),
               lambda: (r1.cmd("iptables -F FORWARD"), h10b.cmd("pkill -f 'iperf3 -c'"))),
        "S3": (lambda: r1.cmd("ip link set r1-eth20 down"),
               lambda: r1.cmd("ip link set r1-eth20 up")),
        "S4": (lambda: srv.cmd("pkill -f 'http.server 8000'"),
               lambda: srv.cmd(HTTP_START)),
    }


if __name__ == "__main__":
    scenario = sys.argv[1] if len(sys.argv) > 1 else "S3"
    setLogLevel("warning")
    run = sys.argv[2] if len(sys.argv) > 2 else "r1"
    out_path = Path(f"data/lab/{scenario}_{run}_telemetry.csv")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    net = build()
    net.start()
    disable_offload(net)
    srv = net.get("srv20")
    srv.cmd("mkdir -p /tmp/www && echo netmind > /tmp/www/index.html")
    srv.cmd(HTTP_START)
    srv.cmd("iperf3 -s -D")
    time.sleep(1)

    inject, clear = make_faults(net)[scenario]
    rows, start = [], time.time()
    state = "normal"
    print(f"Scenario {scenario} : 3 x {PHASE_S} s")
    try:
        while time.time() - start < 3 * PHASE_S:
            elapsed = time.time() - start
            if state == "normal" and elapsed >= PHASE_S:
                inject()
                state = "fault"
            elif state == "fault" and elapsed >= 2 * PHASE_S:
                clear()
                state = "recovery"
            for name in CLIENTS:
                h = net.get(name)
                rtt = ping_once(h)
                ok, ms = http_once(h)
                rows.append({"timestamp": round(time.time(), 3), "elapsed_s": round(time.time() - start, 2),
                             "host": name, "rtt_ms": rtt, "ping_ok": rtt is not None,
                             "http_ok": ok, "http_ms": ms, "scenario": scenario,
                             "phase": state, "fault": state == "fault"})
            time.sleep(0.2)
    finally:
        srv.cmd("pkill -f 'iperf3'")
        srv.cmd("pkill -f 'http.server 8000'")
        net.stop()

    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    print(f"\n{len(rows)} mesures ecrites dans {out_path}")
    for phase in ("normal", "fault", "recovery"):
        r = [x for x in rows if x["phase"] == phase]
        if not r:
            continue
        rtts = [x["rtt_ms"] for x in r if x["rtt_ms"] is not None]
        mean = sum(rtts) / len(rtts) if rtts else float("nan")
        print(f"{phase:9s}: {len(r):3d} mesures, RTT moyen {mean:7.2f} ms, "
              f"pertes ping {100 * (1 - len(rtts) / len(r)):5.1f} %, "
              f"HTTP ok {100 * sum(x['http_ok'] for x in r) / len(r):5.1f} %")
