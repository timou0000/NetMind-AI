#!/usr/bin/env python3
"""NetMind AI - journal d'audit signe (HMAC-SHA256) avec ancre.

La cle secrete (data/lab/audit.key ou variable NETMIND_AUDIT_KEY) n'est jamais dans le depot.
Verification : chaine, signatures et ancre (nombre d'entrees et dernier condensat).
Usage de controle : sudo python3 lab/security.py
"""
import hashlib
import hmac
import json
import os
import shutil
import time
from pathlib import Path

KEY_FILE = Path("data/lab/audit.key")


def _key():
    env = os.environ.get("NETMIND_AUDIT_KEY")
    if env:
        return env.encode()
    if not KEY_FILE.exists():
        KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
        KEY_FILE.write_text(os.urandom(32).hex())
        os.chmod(KEY_FILE, 0o600)
    return KEY_FILE.read_text().strip().encode()


def _mac(key, rec):
    return hmac.new(key, json.dumps(rec, sort_keys=True).encode(), hashlib.sha256).hexdigest()


class AuditLog:
    def __init__(self, path):
        self.path = Path(path)
        self.anchor = self.path.with_suffix(".anchor")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = _key()
        self.prev, self.count = "0" * 64, 0

    def log(self, actor, event, detail):
        rec = {"ts": round(time.time(), 3), "actor": actor, "event": event,
               "detail": detail, "prev": self.prev}
        rec["mac"] = _mac(self.key, rec)
        with open(self.path, "a") as f:
            f.write(json.dumps(rec) + "\n")
        self.prev, self.count = rec["mac"], self.count + 1
        self.anchor.write_text(json.dumps({"count": self.count, "head": self.prev}))

    @staticmethod
    def verify(path, anchor=None):
        path = Path(path)
        anchor = Path(anchor) if anchor else path.with_suffix(".anchor")
        key = _key()
        prev, n = "0" * 64, 0
        for i, line in enumerate(path.read_text().splitlines(), 1):
            rec = json.loads(line)
            mac = rec.pop("mac")
            if rec["prev"] != prev or not hmac.compare_digest(mac, _mac(key, rec)):
                return False, f"entry {i} altered or chain broken"
            prev, n = mac, i
        if anchor.exists():
            a = json.loads(anchor.read_text())
            if a["count"] != n or a["head"] != prev:
                return False, "anchor mismatch (entries removed or chain rewritten)"
        return True, None


if __name__ == "__main__":
    src = Path("data/lab/audit.log")
    lines = src.read_text().splitlines()
    print(f"Journal original ({len(lines)} entrees)        ->", AuditLog.verify(src))

    t = Path("data/lab/audit_truncated.log")
    t.write_text("\n".join(lines[:-2]) + "\n")
    shutil.copy(src.with_suffix(".anchor"), t.with_suffix(".anchor"))
    print("Fin tronquee (2 entrees retirees)         ->", AuditLog.verify(t))

    prev, out = "0" * 64, []
    for line in lines:
        rec = json.loads(line)
        rec.pop("mac")
        rec["prev"] = prev
        prev = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
        rec["mac"] = prev
        out.append(json.dumps(rec))
    w = Path("data/lab/audit_rewritten.log")
    w.write_text("\n".join(out) + "\n")
    print("Chaine reecrite par un attaquant sans cle ->", AuditLog.verify(w))
