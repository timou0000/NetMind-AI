#!/usr/bin/env python3
"""Cree un compte (mot de passe + secret TOTP). Usage : sudo python3 lab/enroll.py NOM ROLE"""
import getpass
import sys

from auth import PERMISSIONS, Auth
from security import AuditLog

if len(sys.argv) != 3 or sys.argv[2] not in PERMISSIONS:
    raise SystemExit("Usage: enroll.py NAME ROLE   (roles: " + ", ".join(PERMISSIONS) + ")")
name, role = sys.argv[1], sys.argv[2]
pw, pw2 = getpass.getpass("Password (10+ characters): "), getpass.getpass("Confirm: ")
if pw != pw2 or len(pw) < 10:
    raise SystemExit("Passwords differ or are shorter than 10 characters")
audit = AuditLog("data/lab/enroll_audit.log")
secret = Auth("data/lab/users.json", audit).create(name, role, pw)
audit.log("enroll", "account_created", {"user": name, "role": role})
print(f"\nAccount '{name}' ({role}) created.")
print("Add this setup key to a TOTP app (time-based, 6 digits, 30 s):")
print(secret)
