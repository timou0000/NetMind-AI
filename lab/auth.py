#!/usr/bin/env python3
"""NetMind AI - authentification (mot de passe + TOTP) et controle d'acces par role (RBAC)."""
import base64
import hashlib
import hmac
import json
import os
import struct
import time
from pathlib import Path

PERMISSIONS = {
    "admin": {"read", "ack", "approve", "configure"},
    "operator": {"read", "ack"},
    "analyst": {"read", "annotate"},
    "auditor": {"read_audit"},
}
PBKDF2_ITER = 200_000
MAX_FAILURES, LOCK_S, SESSION_S = 3, 60, 900


def hotp(key, counter, digits=6):
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp(secret_b32, t=None, step=30, digits=6):
    key = base64.b32decode(secret_b32)
    return hotp(key, int((time.time() if t is None else t) // step), digits)


def _hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITER)


class Auth:
    def __init__(self, path, audit):
        self.path, self.audit = Path(path), audit
        self.users = json.loads(self.path.read_text()) if self.path.exists() else {}

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.users))
        os.chmod(self.path, 0o600)

    def create(self, name, role, password):
        salt = os.urandom(16)
        secret = base64.b32encode(os.urandom(20)).decode()
        self.users[name] = {"role": role, "salt": salt.hex(), "pw": _hash(password, salt).hex(),
                            "secret": secret, "last_counter": -1, "failures": 0, "locked_until": 0}
        self._save()
        return secret

    def _fail(self, name, u, reason):
        u["failures"] += 1
        if u["failures"] >= MAX_FAILURES:
            u["locked_until"] = time.time() + LOCK_S
            u["failures"] = 0
            reason += " (account locked)"
        self._save()
        self.audit.log(name, "login_failure", {"reason": reason})
        return None

    @staticmethod
    def _match_counter(u, code, now):
        c0 = int(now // 30)
        key = base64.b32decode(u["secret"])
        for c in (c0 - 1, c0, c0 + 1):
            if c > u["last_counter"] and hmac.compare_digest(hotp(key, c), str(code)):
                return c
        return None

    def login(self, name, password, code):
        now = time.time()
        u = self.users.get(name)
        if u is None:
            _hash(password, b"x" * 16)
            self.audit.log(name, "login_failure", {"reason": "unknown user"})
            return None
        if now < u["locked_until"]:
            self.audit.log(name, "login_failure", {"reason": "account locked"})
            return None
        if not code:
            return self._fail(name, u, "mfa code missing")
        pw_ok = hmac.compare_digest(_hash(password, bytes.fromhex(u["salt"])).hex(), u["pw"])
        counter = self._match_counter(u, code, now)
        if not pw_ok:
            return self._fail(name, u, "wrong password")
        if counter is None:
            return self._fail(name, u, "wrong or replayed mfa code")
        u["failures"], u["last_counter"] = 0, counter
        self._save()
        self.audit.log(name, "login_success", {"role": u["role"]})
        return {"user": name, "role": u["role"], "expires": now + SESSION_S}

    def authorize(self, session, permission):
        who = session["user"] if session else "anonymous"
        ok = (bool(session) and time.time() < session["expires"]
              and permission in PERMISSIONS.get(session["role"], set()))
        self.audit.log(who, "access_granted" if ok else "access_denied", {"permission": permission})
        return ok
