#!/usr/bin/env python3
"""NetMind AI - trafic normal variable : arrivees de Poisson + rafales legitimes.
Adresses du laboratoire uniquement.

Usage : python3 lab/background.py IP PORT DUREE_S DEBIT_MOYEN GRAINE
"""
import random
import socket
import sys
import time

ip, port, duration = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
mean_rate, seed = float(sys.argv[4]), int(sys.argv[5])
if not ip.startswith("10.0."):
    raise SystemExit("Refuse : adresses du laboratoire (10.0.x.x) uniquement")
rng = random.Random(seed)
end = time.time() + duration
next_burst = time.time() + rng.expovariate(1 / 20)


def request():
    try:
        with socket.create_connection((ip, port), timeout=1) as s:
            s.sendall(b"GET / HTTP/1.0\r\nHost: lab\r\n\r\n")
            s.recv(256)
    except OSError:
        pass


while time.time() < end:
    time.sleep(rng.expovariate(mean_rate))
    now = time.time()
    if now >= end:
        break
    if now >= next_burst:
        for _ in range(rng.randint(6, 12)):
            request()
            time.sleep(rng.uniform(0.01, 0.05))
        next_burst = now + rng.expovariate(1 / 20)
    else:
        request()
