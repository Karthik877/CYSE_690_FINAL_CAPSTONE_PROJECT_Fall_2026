"""LLM triage profiles configured from the dashboard.

Admins (holding DASHBOARD_ADMIN_TOKEN) can save any number of profiles, each
a provider (Claude, Gemini, or OpenAI-compatible), model, optional endpoint,
and API key. They also choose which profile whole-range triage and alert
triage use by default, and whether viewers may pick another profile from a
dropdown for each run. A TRIAGE_* environment setup, if present, appears as a
read-only "Server default" profile.

Only admins can add or change profiles because the endpoint decides where
monitoring findings are sent: anyone who could set it could redirect them.

API keys are write-only. They are encrypted at rest with a key derived from
the admin token, so a copied database file or backup doesn't expose them, and
they are never sent back to the browser; the page shows only the last four
characters. Rotating the admin token makes saved keys unreadable, and the page
asks for them to be entered again.
"""

from __future__ import annotations

import base64
import json
import secrets

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from sensor.triage import FIELD_NAMES, PROVIDERS, TriageConfig, TriageError

CONFIG_NAME = "triage_settings"
ENV_PROFILE_ID = "env"
KINDS = ("range", "alert")
MAX_PROFILES = 20
MAX_NAME_LENGTH = 60
PROVIDER_LABELS = {"anthropic": "Claude (Anthropic)", "gemini": "Gemini (Google)", "openai-compatible": "OpenAI-compatible"}


class SettingsError(Exception):
    """A request about triage settings can't be honored. Carries an HTTP status."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def _cipher(admin_token: str) -> Fernet:
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"llm-usage-dashboard",
        info=b"triage-api-keys",
    ).derive(admin_token.encode())
    return Fernet(base64.urlsafe_b64encode(key))


class TriageSettings:
    """Reads and writes triage profiles in the dashboard's config store."""

    def __init__(self, store, admin_token: str, env_config: TriageConfig | None) -> None:
        self.store = store
        self.cipher = _cipher(admin_token)
        self.env_config = env_config

    # -----------------------------------------
    # Storage
    # -----------------------------------------

    def _load(self) -> dict:
        stored = self.store.get_config(CONFIG_NAME)
        data = json.loads(stored[0]) if stored else {}
        return {
            "profiles": data.get("profiles", {}),
            "order": data.get("order", list(data.get("profiles", {}))),
            "range_profile": data.get("range_profile"),
            "alert_profile": data.get("alert_profile"),
            "viewers_choose": bool(data.get("viewers_choose", False)),
        }

    def _save(self, data: dict) -> None:
        self.store.put_config(CONFIG_NAME, json.dumps(data))

    def _decrypt(self, profile: dict) -> str | None:
        if not profile.get("key"):
            return None
        try:
            return self.cipher.decrypt(profile["key"].encode()).decode()
        except InvalidToken:
            raise TriageError(
                f"The saved API key for {profile['name']!r} can't be read, probably because the admin token "
                "changed; an admin needs to enter it again"
            ) from None

    def _ids(self, data: dict) -> list[str]:
        return ([ENV_PROFILE_ID] if self.env_config else []) + [i for i in data["order"] if i in data["profiles"]]

    # -----------------------------------------
    # What the page sees
    # -----------------------------------------

    def _public_profile(self, profile_id: str, profile: dict) -> dict:
        try:
            self._decrypt(profile)
            key_status = "set" if profile.get("key") else "none"
        except TriageError:
            key_status = "unreadable"
        return {
            "id": profile_id,
            "name": profile["name"],
            "provider": profile["provider"],
            "provider_label": PROVIDER_LABELS[profile["provider"]],
            "model": profile["model"],
            "endpoint": profile.get("base_url") or "provider default",
            "key_status": key_status,
            "key_hint": profile.get("key_hint") if key_status == "set" else None,
            "read_only": False,
        }

    def public(self) -> dict:
        """Everything the page needs, never including a key."""
        data = self._load()
        profiles = []
        if self.env_config:
            profiles.append({
                "id": ENV_PROFILE_ID,
                "name": "Server default (environment)",
                "provider": self.env_config.provider,
                "provider_label": PROVIDER_LABELS[self.env_config.provider],
                "model": self.env_config.model,
                "endpoint": self.env_config.base_url or "provider default",
                "key_status": "set" if self.env_config.api_key else "none",
                "key_hint": None,
                "read_only": True,
            })
        profiles += [self._public_profile(i, data["profiles"][i]) for i in self._ids(data) if i != ENV_PROFILE_ID]
        return {
            "available": bool(profiles),
            "profiles": profiles,
            "range_profile": self._default(data, "range"),
            "alert_profile": self._default(data, "alert"),
            "viewers_choose": data["viewers_choose"],
            "providers": [{"id": p, "label": PROVIDER_LABELS[p]} for p in PROVIDERS],
        }

    # -----------------------------------------
    # Admin changes
    # -----------------------------------------

    def save_profile(self, profile_id: str | None, body: dict) -> dict:
        """Create (profile_id None) or update a profile. Returns its public form."""
        data = self._load()
        if profile_id == ENV_PROFILE_ID:
            raise SettingsError("The server default profile comes from environment variables and can't be edited here")
        existing = data["profiles"].get(profile_id) if profile_id else None
        if profile_id and existing is None:
            raise SettingsError("No such profile", 404)
        if existing is None and len(data["profiles"]) >= MAX_PROFILES:
            raise SettingsError(f"At most {MAX_PROFILES} profiles can be saved")

        name = str(body.get("name") or "").strip()
        if not name or len(name) > MAX_NAME_LENGTH:
            raise SettingsError(f"Name is required and must be at most {MAX_NAME_LENGTH} characters")
        new_key = body.get("api_key")
        if new_key is not None and not isinstance(new_key, str):
            raise SettingsError("api_key must be text")
        new_key = (new_key or "").strip() or None

        if new_key:
            key = new_key
        elif body.get("clear_key"):
            key = None
        else:
            try:
                key = self._decrypt(existing) if existing else None
            except TriageError as exc:
                raise SettingsError(str(exc)) from None

        try:
            config = TriageConfig.create(
                str(body.get("provider") or ""),
                model=body.get("model"),
                api_key=key,
                base_url=body.get("base_url"),
                timeout=body.get("timeout"),
                names=FIELD_NAMES,
            )
        except TriageError as exc:
            raise SettingsError(str(exc)) from None

        profile = {
            "name": name,
            "provider": config.provider,
            "model": config.model,
            # Gemini's default endpoint is filled in by TriageConfig; store only what the admin entered.
            "base_url": (str(body.get("base_url") or "").strip() or None),
            "timeout": config.timeout,
            "key": self.cipher.encrypt(key.encode()).decode() if key else None,
            "key_hint": key[-4:] if key and len(key) >= 8 else None,
        }
        if profile_id is None:
            profile_id = secrets.token_hex(4)
            data["order"].append(profile_id)
        data["profiles"][profile_id] = profile
        self._save(data)
        return self._public_profile(profile_id, profile)

    def delete_profile(self, profile_id: str) -> None:
        data = self._load()
        if profile_id == ENV_PROFILE_ID:
            raise SettingsError("The server default profile comes from environment variables; unset TRIAGE_PROVIDER to remove it")
        if profile_id not in data["profiles"]:
            raise SettingsError("No such profile", 404)
        del data["profiles"][profile_id]
        data["order"] = [i for i in data["order"] if i != profile_id]
        for kind in KINDS:
            if data[f"{kind}_profile"] == profile_id:
                data[f"{kind}_profile"] = None
        self._save(data)

    def update_choices(self, body: dict) -> None:
        """Set the default profile for each kind of triage, and whether viewers may pick."""
        data = self._load()
        valid = set(self._ids(data))
        for kind in KINDS:
            key = f"{kind}_profile"
            if key in body:
                value = body[key]
                if value is not None and value not in valid:
                    raise SettingsError(f"{key} must be one of the saved profiles")
                data[key] = value
        if "viewers_choose" in body:
            if not isinstance(body["viewers_choose"], bool):
                raise SettingsError("viewers_choose must be true or false")
            data["viewers_choose"] = body["viewers_choose"]
        self._save(data)

    # -----------------------------------------
    # Picking the LLM for one triage run
    # -----------------------------------------

    def _default(self, data: dict, kind: str) -> str | None:
        ids = self._ids(data)
        chosen = data.get(f"{kind}_profile")
        return chosen if chosen in ids else (ids[0] if ids else None)

    def resolve(self, kind: str, requested: str | None) -> tuple[str, TriageConfig]:
        """Which profile and settings this triage run uses.

        Viewers get the admin's default for this kind of triage. They may
        name another profile only when the admin allows viewers to choose.
        """
        data = self._load()
        default = self._default(data, kind)
        if default is None:
            raise SettingsError("LLM triage is not configured; an admin needs to add an LLM in the settings", 503)
        profile_id = requested or default
        if profile_id != default and not data["viewers_choose"]:
            raise SettingsError("An admin has set which LLM is used for triage", 403)
        if profile_id == ENV_PROFILE_ID and self.env_config:
            return profile_id, self.env_config
        profile = data["profiles"].get(profile_id)
        if profile is None:
            raise SettingsError("No such LLM profile", 404)
        config = TriageConfig(
            provider=profile["provider"],
            model=profile["model"],
            api_key=self._decrypt(profile),
            base_url=profile.get("base_url"),
            timeout=profile.get("timeout") or 90.0,
        )
        # Gemini's endpoint is implied by the provider.
        return profile_id, TriageConfig.create(
            config.provider, config.model, config.api_key, config.base_url, config.timeout
        )

    def name_of(self, profile_id: str) -> str:
        if profile_id == ENV_PROFILE_ID:
            return "Server default (environment)"
        return self._load()["profiles"].get(profile_id, {}).get("name", profile_id)
