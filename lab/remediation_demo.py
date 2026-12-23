#!/usr/bin/env python3
"""NetMind AI - boucle de remediation securisee (laboratoire).

L'IA propose -> la politique controle -> un humain approuve -> l'executeur
(dry-run, application, verification) -> rollback si la verification echoue.
Chaque etape est inscrite dans un journal d'audit chaine par hachage.

Usage : sudo python3 lab/remediation_demo.py [--auto]
"""
import hashlib
import json
import sys
import time
from pathlib import Path

from mininet.log import setLogLevel

from offload import disable_offload
from scenarios import HTTP_START, http_once, ping_once
from topo import build

AUDIT = Path("data/lab/audit.log")
KILL_SWITCH = Path("data/lab/KILL_SWITCH")
AUTO = "--auto" in sys.argv
MAX_ACTIONS, WINDOW_S = 3, 60
ALLOW = {"restore_link": "link_down", "restart_service": "service_down",
         "clear_rate_limit": "congestion"}
ACTION_FOR = {cause: action for action, cause in ALLOW.items()}
COMMANDS = {"restore_link": ("r1", "ip link set r1-eth20 up"),
            "restart_service": ("srv20", HTTP_START),
            "clear_rate_limit": ("r1", "iptables -F FORWARD")}


class AuditLog:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.prev = "0" * 64

    def log(self, actor, event, detail):
        rec = {"ts": round(time.time(), 3), "actor": actor, "event": event,
               "detail": detail, "prev": self.prev}
        rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
        with open(self.path, "a") as f:
            f.write(json.dumps(rec) + "\n")
        self.prev = rec["hash"]

    @staticmethod
    def verify(path):
        prev = "0" * 64
        for i, line in enumerate(Path(path).read_text().splitlines(), 1):
            rec = json.loads(line)
            h = rec.pop("hash")
            expected = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
            if rec["prev"] != prev or expected != h:
                return False, i
            prev = h
        return True, None


class Policy:
    def __init__(self):
        self.history = []

    def check(self, action):
        if KILL_SWITCH.exists():
            return False, "kill switch active"
        if action not in ALLOW:
            return False, "action not in allow-list"
        now = time.time()
        self.history = [t for t in self.history if now - t < WINDOW_S]
        if len(self.history) >= MAX_ACTIONS:
            return False, "rate limit reached"
        return True, "ok"

    def record(self):
        self.history.append(time.time())


class Executor:
    def __init__(self, net):
        self.nodes = {"r1": net.get("r1"), "srv20": net.get("srv20")}

    def snapshot(self, action):
        if action == "restore_link":
            out = self.nodes["r1"].cmd("ip -o link show r1-eth20")
            flags = out.split("<")[1].split(">")[0].split(",")
            return {"up": "UP" in flags}
        if action == "restart_service":
            return {"running": bool(self.nodes["srv20"].cmd("pgrep -f 'http.server 8000'").strip())}
        self.nodes["r1"].cmd("iptables-save > /tmp/ipt_before.rules")
        return {"rules": "/tmp/ipt_before.rules"}

    def apply(self, action):
        node, cmd = COMMANDS[action]
        self.nodes[node].cmd(cmd)

    def restore(self, action, snap):
        if action == "restore_link":
            self.nodes["r1"].cmd("ip link set r1-eth20 " + ("up" if snap["up"] else "down"))
        elif action == "restart_service":
            self.nodes["srv20"].cmd(HTTP_START if snap["running"] else "pkill -f 'http.server 8000'")
        else:
            self.nodes["r1"].cmd("iptables-restore < " + snap["rules"])


def probe(h, n=3):
    pf = hf = 0
    for _ in range(n):
        if ping_once(h) is None:
            pf += 1
        if not http_once(h)[0]:
            hf += 1
    return pf / n, hf / n


def diagnose(pf, hf):
    if pf >= 0.8:
        return "link_down"
    if pf < 0.2 and hf >= 0.8:
        return "service_down"
    if pf > 0 or hf > 0:
        return "congestion"
    return "healthy"


def remediate(h, ex, policy, audit, label, approver, action=None):
    pf, hf = probe(h)
    cause = diagnose(pf, hf)
    audit.log("ai-engine", "diagnosis", {"case": label, "ping_fail": pf, "http_fail": hf, "cause": cause})
    action = action or ACTION_FOR.get(cause)
    if action is None:
        return "no_action"
    proposal = {"case": label, "cause": cause, "action": action}
    audit.log("ai-engine", "proposal", proposal)
    ok, why = policy.check(action)
    audit.log("policy-engine", "policy_ok" if ok else "policy_refused", {"action": action, "reason": why})
    if not ok:
        return "refused (" + why + ")"
    if AUTO:
        approved = True
    else:
        approved = input(f"  [{label}] Approve '{action}' for cause '{cause}'? [y/N] ").strip().lower() == "y"
    audit.log(approver, "approval" if approved else "refusal", proposal)
    if not approved:
        return "not_approved"
    node, cmd = COMMANDS[action]
    audit.log("executor", "dry_run", {"node": node, "command": cmd})
    snap = ex.snapshot(action)
    policy.record()
    ex.apply(action)
    time.sleep(1)
    pf2, hf2 = probe(h)
    verified = pf2 == 0 and hf2 == 0
    audit.log("executor", "applied", {"action": action, "snapshot": snap,
                                      "ping_fail_after": pf2, "http_fail_after": hf2, "verified": verified})
    if verified:
        return "fixed"
    ex.restore(action, snap)
    audit.log("executor", "rollback", {"action": action, "restored_to": snap})
    return "rolled_back"


if __name__ == "__main__":
    setLogLevel("warning")
    approver = "test-approver (automatic)" if AUTO else (input("Approver name: ").strip() or "unknown")
    if AUDIT.exists():
        AUDIT.unlink()
    net = build()
    net.start()
    disable_offload(net)
    r1, srv, h = net.get("r1"), net.get("srv20"), net.get("h10a")
    srv.cmd("mkdir -p /tmp/www && echo netmind > /tmp/www/index.html")
    srv.cmd(HTTP_START)
    time.sleep(1)
    audit, policy, ex = AuditLog(AUDIT), Policy(), Executor(net)
    results = {}
    try:
        print("R1 : lien coupe")
        r1.cmd("ip link set r1-eth20 down")
        results["R1 lien coupe"] = remediate(h, ex, policy, audit, "R1", approver)

        print("R2 : service arrete")
        srv.cmd("pkill -f 'http.server 8000'")
        results["R2 service arrete"] = remediate(h, ex, policy, audit, "R2", approver)

        print("R3 (S6) : action hors liste blanche")
        srv.cmd("pkill -f 'http.server 8000'")
        results["R3 hors liste blanche (S6)"] = remediate(
            h, ex, policy, audit, "R3", approver, action="flush_all_firewall_rules")
        srv.cmd(HTTP_START)
        time.sleep(1)

        print("R4 (S7) : la verification echoue -> rollback")
        r1.cmd("ip link set r1-eth20 down")
        r1.cmd("iptables -A FORWARD -d 10.0.20.0/24 -j DROP")
        results["R4 verification echoue (S7)"] = remediate(h, ex, policy, audit, "R4", approver)
        r1.cmd("iptables -F FORWARD")
        r1.cmd("ip link set r1-eth20 up")
    finally:
        net.stop()

    print("\n=== Resultats ===")
    for name, res in results.items():
        print(f"{name:32s}: {res}")
    n = len(AUDIT.read_text().splitlines())
    ok, _ = AuditLog.verify(AUDIT)
    print(f"\nJournal d'audit : {n} entrees, chaine valide = {ok}")
    lines = AUDIT.read_text().splitlines()
    rec = json.loads(lines[3])
    rec["detail"] = {"tampered": True}
    lines[3] = json.dumps(rec)
    tmp = Path("data/lab/audit_tampered.log")
    tmp.write_text("\n".join(lines) + "\n")
    ok2, bad = AuditLog.verify(tmp)
    print(f"Copie falsifiee (entree 4 modifiee) : chaine valide = {ok2}, rupture a l'entree {bad}")
