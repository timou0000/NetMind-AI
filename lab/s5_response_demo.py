#!/usr/bin/env python3
"""NetMind AI - scenario S5 de bout en bout (laboratoire isole uniquement).

Pic de connexions -> detection (moyenne 5 s) -> proposition -> politique -> RBAC ->
approbation -> simulation -> blocage de la source -> verification -> rollback si echec.

Usage : sudo python3 lab/s5_response_demo.py [DEBIT] [--auto]
"""
import getpass
import re
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from mininet.log import setLogLevel

import remediation_demo as rd
from auth import Auth, totp
from offload import disable_offload
from scenarios import http_once
from security import AuditLog
from topo import build

HERE = Path(__file__).resolve().parent
AUDIT = Path("data/lab/s5_response_audit.log")
USERS = Path("data/lab/users_s5_test.json")
LOG = Path("/tmp/www_access.log")
LINE = re.compile(r"^(\d+\.\d+\.\d+\.\d+) .*\[(\d+/\w+/\d+ \d+:\d+:\d+)\]")
SRV_IP, PORT = "10.0.20.10", 8000
WINDOW, THRESH_5S = 5, 7.35  # seuil issu de la calibration hors ligne (src/s5v_detect.py)
rd.ALLOW["block_source"] = "connection_burst"


def window_rates(ips):
    now = int(time.time())
    counts = Counter()
    for line in LOG.read_text().splitlines():
        m = LINE.match(line)
        if m:
            t = int(datetime.strptime(m.group(2), "%d/%b/%Y %H:%M:%S").timestamp())
            if now - WINDOW <= t < now:
                counts[m.group(1)] += 1
    return {ip: counts[ip] / WINDOW for ip in ips}


def param_ok(ip):
    return ip.startswith("10.0.10.") and ip != "10.0.10.1"


def policy_decision(policy, audit, source):
    ok, why = policy.check("block_source")
    if ok and not param_ok(source):
        ok, why = False, "source outside the blockable range"
    audit.log("policy-engine", "policy_ok" if ok else "policy_refused",
              {"action": "block_source", "source": source, "reason": why})
    return ok, why


if __name__ == "__main__":
    setLogLevel("warning")
    rate = int(next((a for a in sys.argv[1:] if a.isdigit()), 30))
    for f in (AUDIT, AUDIT.with_suffix(".anchor"), USERS):
        if f.exists():
            f.unlink()
    audit = AuditLog(AUDIT)
    auth = Auth(USERS, audit)
    if rd.AUTO:
        secret = auth.create("test-admin", "admin", "Ad!test-2026")
        admin = auth.login("test-admin", "Ad!test-2026", totp(secret))
    else:
        if not Path("data/lab/users.json").exists():
            raise SystemExit("No admin account. Run: sudo python3 lab/enroll.py <name> admin")
        real, admin = Auth("data/lab/users.json", audit), None
        for _ in range(3):
            name = input("User: ").strip()
            admin = real.login(name, getpass.getpass("Password: "), input("MFA code: ").strip())
            if admin:
                break
            print("Login failed")
        if admin is None:
            raise SystemExit("Authentication failed")

    net = build()
    net.start()
    disable_offload(net)
    r1, srv = net.get("r1"), net.get("srv20")
    ips = {n: net.get(n).IP() for n in ("h10a", "h10b", "adm30")}
    srv.cmd("mkdir -p /tmp/www && echo netmind > /tmp/www/index.html")
    LOG.write_text("")
    srv.cmd(f"cd /tmp/www && python3 -m http.server {PORT} >/dev/null 2>{LOG} &")
    time.sleep(1)
    policy = rd.Policy()
    result = {}
    try:
        for i, name in enumerate(ips):
            net.get(name).cmd(f"python3 {HERE}/background.py {SRV_IP} {PORT} 150 3 {7000 + i} >/dev/null 2>&1 &")
        print(f"Trafic normal pendant 30 s, puis rafale de {rate} req/s depuis h10b")
        false_alerts = 0
        for sec in range(30):
            time.sleep(1)
            if sec >= WINDOW + 1 and any(v > THRESH_5S for v in window_rates(ips.values()).values()):
                false_alerts += 1
        result["Fausses alertes en trafic normal (secondes)"] = false_alerts

        t_burst = time.time()
        net.get("h10b").cmd(f"timeout 63 python3 {HERE}/burst.py {SRV_IP} {PORT} 60 {rate} >/dev/null 2>&1 &")
        hot = {}
        while time.time() - t_burst < 25 and not hot:
            time.sleep(1)
            hot = {ip: r for ip, r in window_rates(ips.values()).items() if r > THRESH_5S}
        if not hot:
            result["Detection"] = "aucune dans les 25 s"
        else:
            source = max(hot, key=hot.get)
            delay = time.time() - t_burst
            result["Detection"] = f"{source} a {hot[source]:.1f} req/s (moyenne 5 s), {delay:.0f} s apres le debut"
            audit.log("ai-engine", "detection", {"source": source, "rate_5s": hot[source], "threshold": THRESH_5S})
            proposal = {"cause": "connection_burst", "action": "block_source", "source": source}
            audit.log("ai-engine", "proposal", proposal)
            ok, why = policy_decision(policy, audit, source)
            if not ok:
                result["Remediation"] = "refused (" + why + ")"
            elif not auth.authorize(admin, "approve"):
                result["Remediation"] = "denied (role lacks approve permission)"
            else:
                approved = rd.AUTO or input(f"  Approve blocking {source}? [y/N] ").strip().lower() == "y"
                audit.log(admin["user"], "approval" if approved else "refusal", proposal)
                if not approved:
                    result["Remediation"] = "not_approved"
                else:
                    cmd = f"iptables -I FORWARD 1 -s {source} -d {SRV_IP} -p tcp --dport {PORT} -j DROP"
                    audit.log("executor", "dry_run", {"node": "r1", "command": cmd})
                    r1.cmd("iptables-save > /tmp/ipt_before_s5.rules")
                    policy.record()
                    t_apply = time.time()
                    r1.cmd(cmd)
                    time.sleep(7)
                    rates = window_rates(ips.values())
                    legit_ok = http_once(net.get("h10a"))[0] and http_once(net.get("adm30"))[0]
                    verified = rates[source] <= THRESH_5S and legit_ok
                    audit.log("executor", "applied", {"source": source, "rate_5s_after": rates[source],
                                                      "legit_hosts_ok": legit_ok, "verified": verified})
                    if verified:
                        result["Remediation"] = f"fixed (source a {rates[source]:.1f} req/s, hotes legitimes OK, " \
                                                f"{time.time() - t_apply:.0f} s apres l'application)"
                    else:
                        r1.cmd("iptables-restore < /tmp/ipt_before_s5.rules")
                        audit.log("executor", "rollback", {"source": source})
                        result["Remediation"] = "rolled_back"
        ok2, why2 = policy_decision(policy, audit, "10.0.30.10")
        result["Blocage de l'hote d'administration"] = "refused (" + why2 + ")" if not ok2 else "ACCEPTED (anomalie)"
    finally:
        net.get("h10b").cmd("pkill -f burst.py")
        for name in ips:
            net.get(name).cmd("pkill -f background.py")
        srv.cmd("pkill -f 'http.server 8000'")
        net.stop()

    print("\n=== Resultats ===")
    for k, v in result.items():
        print(f"{k:45s}: {v}")
    ok, why = AuditLog.verify(AUDIT)
    print(f"\nJournal d'audit : {len(AUDIT.read_text().splitlines())} entrees, chaine et signatures valides = {ok}")
