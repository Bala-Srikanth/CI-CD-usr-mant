#!/usr/bin/env python3

import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSV_FILE = ROOT / "data" / "users.csv"

REQUIRED_FIELDS = {
    "username",
    "full_name",
    "state",
    "groups",
    "sudo_profile",
    "login_shell",
    "public_key_file",
}

VALID_STATES = {"present", "disabled", "absent"}
VALID_SUDO_PROFILES = {"none", "linux_admin"}
VALID_SHELLS = {"/bin/bash", "/bin/sh", "/sbin/nologin"}

errors = []
seen_users = set()

if not CSV_FILE.exists():
    print(f"ERROR: CSV file not found: {CSV_FILE}")
    sys.exit(1)

with CSV_FILE.open(newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)

    if not reader.fieldnames:
        print("ERROR: CSV has no header")
        sys.exit(1)

    missing_fields = REQUIRED_FIELDS - set(reader.fieldnames)

    if missing_fields:
        errors.append(f"Missing CSV columns: {missing_fields}")

    for line_number, user in enumerate(reader, start=2):

        username = user.get("username", "").strip()
        state = user.get("state", "").strip()
        groups = user.get("groups", "").strip()
        shell = user.get("login_shell", "").strip()
        sudo_profile = user.get("sudo_profile", "").strip()
        key_file = user.get("public_key_file", "").strip()

        if not re.fullmatch(r"[a-z_][a-z0-9_-]*[$]?", username):
            errors.append(
                f"Line {line_number}: Invalid username '{username}'"
            )

        if username in seen_users:
            errors.append(
                f"Line {line_number}: Duplicate username '{username}'"
            )

        seen_users.add(username)

        if state not in VALID_STATES:
            errors.append(
                f"Line {line_number}: Invalid state '{state}'"
            )

        if not groups:
            errors.append(
                f"Line {line_number}: Groups cannot be empty"
            )

        if shell not in VALID_SHELLS:
            errors.append(
                f"Line {line_number}: Invalid shell '{shell}'"
            )

        if sudo_profile not in VALID_SUDO_PROFILES:
            errors.append(
                f"Line {line_number}: Invalid sudo profile '{sudo_profile}'"
            )

        if key_file:
            key_path = (ROOT / key_file).resolve()

            if not key_path.is_relative_to(ROOT.resolve()):
                errors.append(
                    f"Line {line_number}: Key path outside repository"
                )
            elif not key_path.is_file():
                errors.append(
                    f"Line {line_number}: Public key file not found: {key_file}"
                )
            else:
                key_content = key_path.read_text(
                    encoding="utf-8"
                ).strip()

                if not key_content.startswith(
                    ("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")
                ):
                    errors.append(
                        f"Line {line_number}: Invalid SSH public key format"
                    )

                if "PRIVATE KEY" in key_content:
                    errors.append(
                        f"Line {line_number}: Private key material detected"
                    )

if errors:
    print("CSV validation FAILED:")

    for error in errors:
        print(f" - {error}")

    sys.exit(1)

print("CSV validation PASSED")
