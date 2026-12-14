"""Dashboard settings, changed by admins from the Settings panel.

Each setting is declared once in SETTINGS, with the Settings tab it appears on
(its category). The page builds each tab's form from that list, and saving
checks values against it. To add a setting, add an entry here and read it with
DashboardSettings.get() where it is used. A setting is either a whole number
in a range ("int") or one of a fixed list of values ("choice"), optionally with
display labels for the choices and a section heading within its tab.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from dashboard.prompt_analysis import CHECK_GROUPS, LARGE_PASTE_CHARS, OFF
from dashboard.storage import SQLiteStore

CONFIG_NAME = "settings"
SEVERITIES = ("LOW", "MEDIUM", "HIGH")

# Settings tabs that hold generic settings, in display order.
CATEGORIES = {
    "general": "General",
    "severity": "Severity",
    "uploads": "Upload limits",
    "prompts": "Prompt monitoring",
    "baselines": "Baselines",
}


@dataclass(frozen=True)
class Setting:
    key: str
    label: str
    help: str
    default: int | str
    category: str = "general"
    kind: str = "int"
    minimum: int = 0
    maximum: int = 0
    unit: str = ""
    choices: tuple[str, ...] = ()
    choice_labels: tuple[str, ...] = ()  # shown instead of the values, in the same order
    section: str = ""  # heading this setting appears under within its tab


def _severity(signal: str, label: str, help: str, default: str) -> Setting:
    return Setting(
        key=f"severity_{signal}", label=label, help=help, default=default,
        category="severity", kind="choice", choices=SEVERITIES,
    )


POINTS_SECTION = "Risk points"
POINTS_FROM_SEVERITY = "SEVERITY"
POINTS_CUSTOM = "CUSTOM"
# The signals of the behavior model, in display order, and the points each gets by default.
POINT_SIGNALS = {
    "blocked_provider": ("Blocked provider", 70),
    "unapproved_provider": ("Unapproved provider", 40),
    "upload_limit": ("Upload limit", 70),
    "usage_increase": ("Usage increase", 40),
    "off_hours": ("Off hours", 30),
    "provider_switching": ("Provider switching", 30),
}


def _points(signal: str) -> Setting:
    label, default = POINT_SIGNALS[signal]
    return Setting(
        key=f"points_{signal}", label=label, help="Used when Points from is Custom.",
        default=default, category="severity", minimum=0, maximum=100, unit="points", section=POINTS_SECTION,
    )


def _prompt_check(group: str, label: str, help: str, default: str) -> Setting:
    return Setting(
        key=f"prompt_check_{group}", label=label, help=help, default=default, category="prompts",
        kind="choice", choices=(OFF, *SEVERITIES), choice_labels=("Off", "Low", "Medium", "High"),
        section="Checks",
    )


def _prompt_site(site: str, label: str) -> Setting:
    return Setting(
        key=f"prompt_site_{site}", label=label, default="MONITOR", category="prompts", kind="choice",
        choices=("MONITOR", "IGNORE"), choice_labels=("Monitor", "Ignore"), section="Sites",
        help=f"Ignore discards exchanges from {label} as they arrive.",
    )


PROMPT_SETTINGS = (
    Setting(
        key="prompt_capture", label="Prompt capture",
        help="Paused discards exchanges from the extension as they arrive, so nothing is stored and nothing piles "
             "up in employees' browsers; the extension keeps running. Capture also needs DASHBOARD_PROMPT_TOKEN "
             "set on the server, or at least one employee token below.",
        default="ON", category="prompts", kind="choice", choices=("ON", "PAUSED"), choice_labels=("On", "Paused"),
        section="Capture",
    ),
    Setting(
        key="prompt_storage", label="What is stored",
        help="Findings only keeps each exchange's findings with masked samples and drops the prompt and reply "
             "text, so analysts can't read what was typed. Applies to exchanges received after saving.",
        default="FULL_TEXT", category="prompts", kind="choice", choices=("FULL_TEXT", "FINDINGS_ONLY"),
        choice_labels=("Full prompt and reply", "Findings only"), section="Capture",
    ),
    Setting(
        key="prompt_retention_days", label="Prompt retention",
        help="Captured exchanges older than this are deleted. Employees see this period in the extension's "
             "notice when they opt in.",
        default=30, category="prompts", minimum=1, maximum=3650, unit="days", section="Capture",
    ),
    _prompt_site("chatgpt", "ChatGPT"),
    _prompt_site("claude", "Claude"),
    _prompt_site("gemini", "Gemini"),
    _prompt_check("credentials", "Credentials and keys",
                  "API keys, tokens, private keys, connection strings, passwords, and .env files.", "HIGH"),
    _prompt_check("personal_data", "Sensitive personal data",
                  "US Social Security numbers and payment card numbers.", "HIGH"),
    _prompt_check("contact_details", "Contact details", "Email addresses and phone numbers.", "LOW"),
    _prompt_check("internal_addresses", "Internal addresses",
                  "Internal IP addresses and .internal, .corp, .intranet, and .lan hostnames.", "LOW"),
    _prompt_check("source_code", "Source code", "Code blocks or text that reads like code.", "MEDIUM"),
    _prompt_check("confidential", "Confidentiality markers",
                  'Words such as "confidential" or "internal use only".', "MEDIUM"),
    _prompt_check("large_paste", "Large pastes", "Prompts at or over the large paste size below.", "LOW"),
    _prompt_check("monitoring_evasion", "Requests to avoid monitoring",
                  "Prompts asking how to get around the proxy, VPN, monitoring, or this extension. Matches wording, "
                  "so ordinary support questions can be flagged.", "MEDIUM"),
    _prompt_check("jailbreak", "Jailbreak phrasing",
                  'Prompts such as "ignore all previous instructions".', "LOW"),
    Setting(
        key="prompt_large_paste_chars", label="Large paste size",
        help="Prompts at least this long count as a large paste.",
        default=LARGE_PASTE_CHARS, category="prompts", minimum=500, maximum=100000, unit="characters",
        section="Checks",
    ),
)

SETTINGS = (
    Setting(
        key="retention_days",
        label="Data retention",
        help="Events and flow records older than this are deleted, and older uploads are dropped on arrival. "
             "0 keeps everything.",
        default=90, minimum=0, maximum=3650, unit="days",
    ),
    Setting(
        key="alert_log_retention_days",
        label="Alert log retention",
        help="Alert log entries (alerts closed or reopened) older than this are deleted. Separate from data "
             "retention, so the log can outlast the events behind its alerts. 0 keeps every entry, a complete "
             "audit trail.",
        default=0, minimum=0, maximum=3650, unit="days",
    ),
    _severity("blocked_provider", "Blocked provider", "Use of a provider the policy blocks.", "HIGH"),
    _severity("unapproved_provider", "Unapproved provider",
              "Use of a provider the policy doesn't list, when unlisted providers are flagged.", "MEDIUM"),
    _severity("upload_limit", "Upload limit", "More uploaded in one day than an upload limit allows.", "HIGH"),
    _severity("usage_increase", "Usage increase",
              "Calls or bytes well above the source's normal, or above fixed thresholds without a baseline.",
              "MEDIUM"),
    _severity("off_hours", "Off hours", "Calls at hours the source isn't normally active.", "LOW"),
    _severity("provider_switching", "Provider switching",
              "A provider the source has never used, or unusually frequent switching.", "LOW"),
    Setting(
        key="points_from", label="Points from",
        help="Severity gives each signal the points of its severity above: High 70, Medium 40, Low 30. Custom uses "
             "the points below instead. Points only set each source's daily risk score in the source risk ranking, "
             "where 70 or more is High and 40 or more Medium; real-time alerts keep the severity above.",
        default=POINTS_FROM_SEVERITY, category="severity", kind="choice", choices=(POINTS_FROM_SEVERITY, POINTS_CUSTOM),
        choice_labels=("Severity", "Custom"), section=POINTS_SECTION,
    ),
    *(_points(signal) for signal in POINT_SIGNALS),
    Setting(
        key="upload_limit_web_mb",
        label="Browser chat sites",
        help="Most one source IP may upload to LLM chat sites (ChatGPT, Claude, Gemini, and others) in one day, "
             "all sites combined. Pasted documents and file attachments count. 0 means no limit.",
        default=0, category="uploads", minimum=0, maximum=100000, unit="MB per day",
    ),
    Setting(
        key="upload_limit_api_mb",
        label="LLM APIs",
        help="Most one source IP may upload to LLM APIs in one day, all providers combined. "
             "0 means no limit.",
        default=0, category="uploads", minimum=0, maximum=100000, unit="MB per day",
    ),
    *PROMPT_SETTINGS,
    Setting(
        key="baseline_schedule", label="Rebuild baselines",
        help="Rebuilds every source's baseline from stored data on this schedule, over the training window below "
             "ending yesterday, replacing the baseline in use, including an uploaded one. Each rebuild is judged "
             "against the baseline before it, so with anomalies left out, misuse doesn't become normal.",
        default="OFF", category="baselines", kind="choice", choices=("OFF", "DAILY", "WEEKLY"),
        choice_labels=("Off", "Daily", "Weekly"), section="Schedule",
    ),
    Setting(
        key="baseline_training_days", label="Training window",
        help="How many days of stored data a scheduled rebuild uses, and the default for Build now. A source needs "
             "5 active days in the window for a baseline. Keep it within the data retention period.",
        default=28, category="baselines", minimum=7, maximum=365, unit="days", section="Schedule",
    ),
    Setting(
        key="baseline_exclude_anomalies", label="Anomalies",
        help="Leave out the events and connections that raised or continued a real-time alert (policy violations, "
             "usage spikes, upload limits, switching spikes) and, for sources that already have a baseline, calls "
             "at hours it doesn't cover; not their whole day. A provider new to a source is kept, since the "
             "provider policy decides which providers are allowed. After a legitimate change in someone's hours, "
             "build once with every record.",
        default="EXCLUDE", category="baselines", kind="choice", choices=("EXCLUDE", "INCLUDE"),
        choice_labels=("Leave out anomalous records", "Use every record"), section="Schedule",
    ),
)
BY_KEY = {s.key: s for s in SETTINGS}


class SettingsError(ValueError):
    pass


class DashboardSettings:
    def __init__(self, store: SQLiteStore, defaults: dict[str, int | str] | None = None) -> None:
        """defaults overrides the built-in default of any setting an admin hasn't saved yet."""
        self.store = store
        self.defaults = {s.key: s.default for s in SETTINGS} | (defaults or {})

    def _stored(self) -> tuple[dict, str | None]:
        stored = self.store.get_config(CONFIG_NAME)
        if not stored:
            return {}, None
        return json.loads(stored[0]), stored[1]

    def get(self) -> dict[str, int | str]:
        """Every setting's current value, with defaults for any never saved."""
        values, _ = self._stored()
        return {s.key: values.get(s.key, self.defaults[s.key]) for s in SETTINGS}

    def public(self) -> dict:
        _, updated_at = self._stored()
        fields = [asdict(s) | {"default": self.defaults[s.key]} for s in SETTINGS]
        return {"values": self.get(), "fields": fields, "categories": CATEGORIES, "updated_at": updated_at}

    def update(self, body: dict) -> dict[str, int | str]:
        """Validate and save the settings in body; settings not mentioned keep their values."""
        unknown = sorted(set(body) - set(BY_KEY))
        if unknown:
            raise SettingsError(f"unknown setting: {', '.join(unknown)}")
        values = self.get()
        for key, value in body.items():
            setting = BY_KEY[key]
            if setting.kind == "choice":
                if value not in setting.choices:
                    raise SettingsError(f"{setting.label} must be one of {', '.join(setting.choices)}")
            else:
                if isinstance(value, bool) or not isinstance(value, int):
                    raise SettingsError(f"{setting.label} must be a whole number")
                if not setting.minimum <= value <= setting.maximum:
                    raise SettingsError(
                        f"{setting.label} must be between {setting.minimum} and {setting.maximum} {setting.unit}"
                    )
            values[key] = value
        self.store.put_config(CONFIG_NAME, json.dumps(values))
        return values


def signal_points(values: dict, severity_points: dict[str, int]) -> dict[str, int]:
    """Each behavior model signal's points for the daily risk score, from setting values."""
    if values["points_from"] == POINTS_CUSTOM:
        return {signal: values[f"points_{signal}"] for signal in POINT_SIGNALS}
    return {signal: severity_points[values[f"severity_{signal}"]] for signal in POINT_SIGNALS}


def prompt_check_severities(values: dict) -> dict[str, str]:
    """The severity, or OFF, for each prompt check group, from setting values."""
    return {group: values[f"prompt_check_{group}"] for group in CHECK_GROUPS}
