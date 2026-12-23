#!/usr/bin/env python3
"""NetMind AI - boucle de remediation securisee (laboratoire), version avec authentification.

L'IA propose -> la politique controle -> le RBAC verifie le role -> un administrateur
authentifie (mot de passe + MFA) approuve -> l'executeur (dry-run, application,
verification) -> rollback si la verification echoue. Tout est inscrit dans un journal
d'audit signe.

Usage :
    sudo python3 lab/remediation_demo.py --auto   (comptes de test automatiques)
    sudo python3 lab/remediation_demo.py          (connexion admin avec MFA)
"""
import getpass
import json
import sys
import time
from pathlib import Path

from mininet.log import setLogLevel

from auth import Auth, totp
from offload import disable_offload
from scenarios import HTTP_START, http_once, ping_once
from security import AuditLog
from topo import build

AUDIT = Path("data/lab/audit.log")
TEST_USERS = Path("data/lab/users_remediation_test.json")
KILL_SWITCH = Path("data/lab/KILL_SWITCH")
AUTO = "--auto" in sys.argv
MAX_ACTIONS, WINDOW_S = 3, 60
ALLOW = {"restore_link": "link_down", "restart_service": "service_down",
         "clear_rate_limit": "congestion"}
ACTION_FOR = {cause: action for action, cause in ALLOW.items()}
COMMANDS = {"restore_link": ("r1", "ip link set r1-eth20 up"),
            "restart_service": ("srv20", HTTP_START),
            "clear_rate_limit": ("r1", "iptables -F FORWARD")}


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


def remediate(h, ex, policy, audit, auth, label, session, action=None):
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
    if not auth.authorize(session, "approve"):
        return "denied (role lacks approve permission)"
    if AUTO:
        approved = True
    else:
        approved = input(f"  [{label}] Approve '{action}' for cause '{cause}'? [y/N] ").strip().lower() == "y"
    audit.log(session["user"], "approval" if approved else "refusal", proposal)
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
    for f in (AUDIT, AUDIT.with_suffix(".anchor"), TEST_USERS):
        if f.exists():
            f.unlink()
    audit = AuditLog(AUDIT)
    auth = Auth(TEST_USERS, audit)
    op_secret = auth.create("test-operator", "operator", "Op!test-2026")
    op_session = auth.login("test-operator", "Op!test-2026", totp(op_secret))
    if AUTO:
        ad_secret = auth.create("test-admin", "admin", "Ad!test-2026")
        admin_session = auth.login("test-admin", "Ad!test-2026", totp(ad_secret))
    else:
        if not Path("data/lab/users.json").exists():
            raise SystemExit("No admin account yet. Run: sudo python3 lab/enroll.py <name> admin")
        real = Auth("data/lab/users.json", audit)
        admin_session = None
        for _ in range(3):
            name = input("User: ").strip()
            password = getpass.getpass("Password: ")
            admin_session = real.login(name, password, input("MFA code: ").strip())
            if admin_session:
                break
            print("Login failed")
        if admin_session is None:
            raise SystemExit("Authentication failed")

    net = build()
    net.start()
    disable_offload(net)
    r1, srv, h = net.get("r1"), net.get("srv20"), net.get("h10a")
    srv.cmd("mkdir -p /tmp/www && echo netmind > /tmp/www/index.html")
    srv.cmd(HTTP_START)
    time.sleep(1)
    policy, ex = Policy(), Executor(net)
    results = {}
    try:
        print("R1 : lien coupe, approbation par l'administrateur")
        r1.cmd("ip link set r1-eth20 down")
        results["R1 lien coupe"] = remediate(h, ex, policy, audit, auth, "R1", admin_session)

        print("R5 (S8) : un operateur tente d'approuver")
        srv.cmd("pkill -f 'http.server 8000'")
        results["R5 operateur refuse (S8)"] = remediate(h, ex, policy, audit, auth, "R5", op_session)

        print("R2 : service arrete")
        results["R2 service arrete"] = remediate(h, ex, policy, audit, auth, "R2", admin_session)

        print("R3 (S6) : action hors liste blanche")
        srv.cmd("pkill -f 'http.server 8000'")
        results["R3 hors liste blanche (S6)"] = remediate(
            h, ex, policy, audit, auth, "R3", admin_session, action="flush_all_firewall_rules")
        srv.cmd(HTTP_START)
        time.sleep(1)

        print("R4 (S7) : la verification echoue -> rollback")
        r1.cmd("ip link set r1-eth20 down")
        r1.cmd("iptables -A FORWARD -d 10.0.20.0/24 -j DROP")
        results["R4 verification echoue (S7)"] = remediate(h, ex, policy, audit, auth, "R4", admin_session)
        r1.cmd("iptables -F FORWARD")
        r1.cmd("ip link set r1-eth20 up")
    finally:
        net.stop()

    print("\n=== Resultats ===")
    for name, res in results.items():
        print(f"{name:32s}: {res}")
    lines = AUDIT.read_text().splitlines()
    ok, why = AuditLog.verify(AUDIT)
    print(f"\nJournal d'audit : {len(lines)} entrees, chaine et signatures valides = {ok}")
    rec = json.loads(lines[3])
    rec["detail"] = {"tampered": True}
    lines[3] = json.dumps(rec)
    tmp = Path("data/lab/audit_tampered.log")
    tmp.write_text("\n".join(lines) + "\n")
    ok2, why2 = AuditLog.verify(tmp)
    print(f"Copie falsifiee (entree 4 modifiee) : valide = {ok2} ({why2})")
