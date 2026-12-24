#!/usr/bin/env python3
"""NetMind AI - rafale de requetes HTTP (scenario S5). Adresses du laboratoire uniquement.

Usage : python3 lab/burst.py IP PORT DUREE_S DEBIT_PAR_S
"""
import socket
import sys
import threading
import time

ip, port, duration, rate = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4])
if not ip.startswith("10.0."):
    raise SystemExit("Refuse : adresses du laboratoire (10.0.x.x) uniquement")
THREADS = 8
interval = THREADS / rate
end = time.time() + duration


def worker(i):
    time.sleep(i * interval / THREADS)
    while time.time() < end:
        t0 = time.time()
        try:
            with socket.create_connection((ip, port), timeout=1) as s:
                s.sendall(b"GET / HTTP/1.0\r\nHost: lab\r\n\r\n")
                s.recv(256)
        except OSError:
            pass
        time.sleep(max(0.0, interval - (time.time() - t0)))


threads = [threading.Thread(target=worker, args=(i,)) for i in range(THREADS)]
for t in threads:
    t.start()
for t in threads:
    t.join()
