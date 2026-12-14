"""Per-employee enrollment tokens for the opt-in browser extension (threat model S1).

With one shared enrollment token, every enrolled browser holds the same secret,
so anyone who has it can submit exchanges under any name, and a name in the
prompt list is only what the extension said. Here an admin adds each employee
who opts in, the dashboard generates that person's own token and shows it once,
and every exchange uploaded with it is stored under the name the admin
registered, whatever name the extension sends. One person's token can't put
words in someone else's name, and removing an employee stops their uploads
without touching anyone else's.

Once at least one employee token exists, the shared DASHBOARD_PROMPT_TOKEN is no
longer accepted. With none, enrollment works as before.

Tokens are stored as SHA-256 hashes, never in the clear, like sensor tokens.
"""

from __future__ import annotations

import hmac
import json
import re
import secrets

from dashboard.sensor_tokens import SensorTokenError, _hash, _now

CONFIG_NAME = "employee_tokens"
# A display name such as "Dana Smith" or "dsmith@example.com".
NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .@'_-]{0,79}")
MAX_EMPLOYEES = 5000


class EmployeeTokenError(SensorTokenError):
    """An employee token request can't be honored. Carries an HTTP status."""


class EmployeeTokens:
    def __init__(self, store) -> None:
        self.store = store

    def _load(self) -> dict:
        stored = self.store.get_config(CONFIG_NAME)
        return json.loads(stored[0]) if stored else {}

    def _save(self, employees: dict) -> None:
        self.store.put_config(CONFIG_NAME, json.dumps(employees))

    def active(self) -> bool:
        """Whether per-employee tokens are in use, which retires the shared enrollment token."""
        return bool(self._load())

    def public(self) -> list[dict]:
        """Every employee without their token hash, by name."""
        return [
            {"name": name, **{k: v for k, v in e.items() if k != "token_sha256"}}
            for name, e in sorted(self._load().items(), key=lambda item: item[0].lower())
        ]

    def add(self, name) -> tuple[dict, str]:
        """Register an employee and return them with their new token, the only time the token is shown."""
        name = " ".join(name.split()) if isinstance(name, str) else name
        if not isinstance(name, str) or not NAME_PATTERN.fullmatch(name):
            raise EmployeeTokenError("name must be 1 to 80 letters, digits, spaces, or . @ ' _ - characters")
        employees = self._load()
        if any(existing.lower() == name.lower() for existing in employees):
            raise EmployeeTokenError(f"{name!r} already has a token; remove them first to replace it", 409)
        if len(employees) >= MAX_EMPLOYEES:
            raise EmployeeTokenError(f"at most {MAX_EMPLOYEES} employees")
        token = secrets.token_urlsafe(32)
        employees[name] = {
            "token_sha256": _hash(token),
            "hint": token[-4:],
            "created_at": _now(),
            "last_upload": None,
            "uploads": 0,
            "records": 0,
        }
        self._save(employees)
        return next(e for e in self.public() if e["name"] == name), token

    def remove(self, name: str) -> bool:
        employees = self._load()
        if employees.pop(name, None) is None:
            return False
        self._save(employees)
        return True

    def match(self, token: str) -> dict | None:
        """The employee this token belongs to, or None."""
        if not token:
            return None
        digest = _hash(token)
        found = None
        for name, e in self._load().items():
            # Compare against every employee so the time taken doesn't hint at which one matched.
            if hmac.compare_digest(digest, e["token_sha256"]):
                found = {"name": name, **e}
        return found

    def record_upload(self, name: str, records: int) -> None:
        employees = self._load()
        if name in employees:
            e = employees[name]
            e["last_upload"] = _now()
            e["uploads"] += 1
            e["records"] += records
            self._save(employees)
