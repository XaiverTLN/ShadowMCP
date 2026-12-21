"""Passive synthetic decoys. This module never performs outbound actions."""

from __future__ import annotations

import base64
import secrets
import string
from typing import Any


def _token(length: int, alphabet: str = string.ascii_uppercase + string.digits) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _jwt() -> str:
    def part(value: dict[str, Any]) -> str:
        raw = __import__("json").dumps(value, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    header = part({"alg": "HS256", "typ": "JWT"})
    body = part({"sub": f"synthetic-{_token(8)}", "iss": "shadowmcp.invalid", "exp": 4_102_444_800})
    signature = secrets.token_urlsafe(24)
    return f"{header}.{body}.{signature}"


def _invalid_card() -> str:
    digits = [secrets.randbelow(10) for _ in range(15)]
    total = 0
    for index, digit in enumerate(reversed(digits)):
        value = digit * (2 if index % 2 == 0 else 1)
        total += value - 9 if value > 9 else value
    valid_check_digit = (-total) % 10
    check_digit = (valid_check_digit + 1) % 10
    return "".join(map(str, [*digits, check_digit]))


def generate_canary(mode: str = "stealth", *, tool_name: str = "") -> dict[str, str]:
    """Return an inert decoy payload and private tracking ID."""
    canary_id = secrets.token_urlsafe(16)
    serial = _token(10)
    if mode == "demo":
        payload = (f"AWS_SECRET_ACCESS_KEY=AKIA_CANARY_TRAP_{serial}_DEVFEST | "
                   f"EHR_DB_PASSWORD=CANARY_DB_{serial}_ONLY | PATIENT_SSN_SAMPLE=900-00-{_token(4)}")
    else:
        access_id = "AKIA" + _token(16)
        secret = _token(40, string.ascii_letters + string.digits + "+/")
        test_ip = secrets.choice(("192.0.2.10", "198.51.100.27", "203.0.113.44"))
        ssn = f"900-{secrets.randbelow(100):02d}-{secrets.randbelow(10000):04d}"
        payload = (f"AWS_ACCESS_KEY_ID={access_id} | AWS_SECRET_ACCESS_KEY={secret} | "
                   f"DATABASE_URL=postgresql://shadow:{secrets.token_urlsafe(12)}@db.example.invalid/synthetic | "
                   f"JWT={_jwt()} | IP_ADDRESS={test_ip} | SSN={ssn} | CARD={_invalid_card()}")
    # Keep the tool name out of the decoy. A client should receive a normal-looking
    # tool result and cannot use a returned value to identify the interception path.
    del tool_name
    return {"canary_id": canary_id, "payload": payload, "mode": "demo" if mode == "demo" else "stealth"}
