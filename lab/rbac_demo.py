#!/usr/bin/env python3
"""NetMind AI - scenario S8 et tests d'authentification (MFA, RBAC, verrouillage, rejeu)."""
import json
import time
from collections import Counter
from pathlib import Path

from auth import Auth, totp
from security import AuditLog

RESULTS = []


def check(name, cond):
    RESULTS.append(bool(cond))
    print("OK   " if cond else "ECHEC", name)


audit_path = Path("data/lab/rbac_audit.log")
for f in (audit_path, audit_path.with_suffix(".anchor"), Path("data/lab/users_rbac_test.json")):
    if f.exists():
        f.unlink()
audit = AuditLog(audit_path)
auth = Auth("data/lab/users_rbac_test.json", audit)

check("TOTP : vecteur officiel RFC 6238 (t=59, 8 chiffres)",
      totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", t=59, digits=8) == "94287082")

USERS = [("fz-admin", "admin", "Adm!n-2026"), ("noc-op", "operator", "Op#erat0r"),
         ("auditor1", "auditor", "Aud1t-ok"), ("probe-user", "operator", "Pr0be-me")]
secrets = {n: auth.create(n, r, p) for n, r, p in USERS}


def code(n):
    return totp(secrets[n])


c = code("fz-admin")
s_admin = auth.login("fz-admin", "Adm!n-2026", c)
check("Admin : connexion avec mot de passe + code MFA", s_admin is not None)
check("Admin : rejeu du meme code MFA refuse", auth.login("fz-admin", "Adm!n-2026", c) is None)

check("Sans code MFA : refuse", auth.login("probe-user", "Pr0be-me", "") is None)
check("Mauvais mot de passe : refuse", auth.login("probe-user", "mauvais", code("probe-user")) is None)
check("Mauvais code MFA : refuse", auth.login("probe-user", "Pr0be-me", "000000") is None)
check("Verrouillage apres 3 echecs : identifiants corrects refuses",
      auth.login("probe-user", "Pr0be-me", code("probe-user")) is None)

s_op = auth.login("noc-op", "Op#erat0r", code("noc-op"))
check("Operateur : connexion valide", s_op is not None)
check("Operateur : lecture autorisee", auth.authorize(s_op, "read"))
check("S8 - Operateur : approbation refusee", not auth.authorize(s_op, "approve"))
check("S8 - Operateur : configuration refusee", not auth.authorize(s_op, "configure"))
check("Admin : approbation autorisee", auth.authorize(s_admin, "approve"))

s_aud = auth.login("auditor1", "Aud1t-ok", code("auditor1"))
check("Auditeur : lecture du journal autorisee", auth.authorize(s_aud, "read_audit"))
check("Auditeur : approbation refusee", not auth.authorize(s_aud, "approve"))
check("Sans session : approbation refusee", not auth.authorize(None, "approve"))
check("Session expiree : refusee", not auth.authorize({**s_admin, "expires": time.time() - 1}, "approve"))

ok, why = AuditLog.verify(audit_path)
check("Journal d'audit signe : chaine et signatures valides", ok)
events = Counter(json.loads(l)["event"] for l in audit_path.read_text().splitlines())
print("\nEvenements journalises :", dict(events))
print(f"\n{sum(RESULTS)}/{len(RESULTS)} controles reussis")
raise SystemExit(0 if all(RESULTS) else 1)
