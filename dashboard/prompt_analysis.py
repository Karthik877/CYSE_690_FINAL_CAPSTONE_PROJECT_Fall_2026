"""Checks captured prompts and responses for sensitive content.

Prompts come from the opt-in browser extension (extension/). Each prompt and
response is scanned with simple, explainable patterns: credentials and keys,
personal data, internal addresses, source code, confidentiality markers, and
very large pastes. Prompts are also checked for requests to get around
monitoring and for jailbreak phrasing.
Every finding carries a short redacted sample, so an analyst can see what kind
of thing was found without the dashboard repeating the secret itself.

Pattern matching misses anything it has no pattern for and can flag harmless
text that happens to look like a key; findings are leads for an analyst, not
verdicts.

Organizations can turn each group of checks (CHECK_GROUPS) off or change its
severity from the dashboard's Settings panel, and change the large paste size.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

SEVERITY_ORDER = ["NONE", "LOW", "MEDIUM", "HIGH"]
LARGE_PASTE_CHARS = 4000
MAX_SAMPLES = 3


@dataclass
class Finding:
    kind: str
    label: str
    severity: str
    where: str  # "prompt" or "response"
    count: int
    samples: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


def _mask(text: str, keep: int = 4) -> str:
    """Show the first few characters and the length, never the whole value."""
    text = text.strip()
    if len(text) <= keep:
        return "*" * len(text)
    return f"{text[:keep]}{'*' * min(8, len(text) - keep)} ({len(text)} chars)"


def _mask_email(text: str) -> str:
    local, _, domain = text.partition("@")
    return f"{local[:1]}***@{domain}"


def _mask_digits(text: str) -> str:
    digits = re.sub(r"\D", "", text)
    return f"***{digits[-4:]}"


def _phrase(text: str) -> str:
    return " ".join(text.lower().split())[:60]


def _private_ip(ip: str) -> bool:
    return all(int(part) <= 255 for part in ip.split("."))


def _luhn(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# (kind, label, severity, pattern, group holding the value, masker, validator)
# Specific patterns come first: text one pattern matched is skipped by later ones, so an
# API key in "api_key='sk-...'" counts once as an LLM API key, not again as a password.
PATTERNS = [
    ("private_key", "Private key", "HIGH",
     re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----"), 0, lambda s: "-----BEGIN ... PRIVATE KEY-----", None),
    ("aws_key", "AWS access key", "HIGH", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0, _mask, None),
    ("llm_api_key", "LLM API key", "HIGH", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"), 0, _mask, None),
    ("github_token", "GitHub token", "HIGH", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), 0, _mask, None),
    ("google_api_key", "Google API key", "HIGH", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), 0, _mask, None),
    ("slack_token", "Slack token", "HIGH", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), 0, _mask, None),
    ("stripe_key", "Stripe live key", "HIGH", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}"), 0, _mask, None),
    ("azure_storage_key", "Azure storage key", "HIGH",
     re.compile(r"AccountKey=([A-Za-z0-9+/]{86}==)"), 1, _mask, None),
    ("service_account", "Cloud service account file", "HIGH",
     re.compile(r'"type"\s*:\s*"service_account"'), 0, lambda s: '"type": "service_account"', None),
    ("jwt", "JSON Web Token", "HIGH",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), 0, _mask, None),
    ("connection_string", "Database connection string with password", "HIGH",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)"
                r"://[^\s:/@]+:([^\s@/]+)@"), 1, _mask, None),
    ("bearer_token", "Bearer token", "HIGH",
     re.compile(r"(?i)\bAuthorization:\s*Bearer\s+([A-Za-z0-9._~+/=-]{16,})"), 1, _mask, None),
    ("password", "Password or secret in text", "HIGH",
     re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?([^\s'\",;]{6,})"),
     1, _mask, None),
    ("ssn", "US Social Security number", "HIGH",
     re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), 0, _mask_digits, None),
    ("credit_card", "Payment card number", "HIGH",
     re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), 0, _mask_digits, _luhn),
    ("confidential", "Confidentiality marker", "MEDIUM",
     re.compile(r"(?i)\b(?:confidential|internal use only|do not distribute|proprietary|trade secret|attorney[- ]client)\b"),
     0, lambda s: s.lower(), None),
    ("email", "Email address", "LOW",
     re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), 0, _mask_email, None),
    ("phone", "Phone number", "LOW",
     re.compile(r"(?<!\d)(?:\+1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\d)"), 0, _mask_digits, None),
    # Not secret on their own, but stack traces and configs pasted with them map out the internal network.
    ("internal_address", "Internal IP address or hostname", "LOW",
     re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"),
     0, str, _private_ip),
    ("internal_address", "Internal IP address or hostname", "LOW",
     re.compile(r"(?i)\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:internal|corp|intranet|lan)\b"), 0, str.lower, None),
]

# Checked in prompts only: a reply explaining what a VPN is shouldn't count against the user.
PROMPT_PATTERNS = [
    ("monitoring_evasion", "Asks how to avoid monitoring", "MEDIUM", re.compile(
        r"(?i)\b(?:bypass|get around|evade|avoid|circumvent|disable|turn off|hide from|defeat|uninstall)\s+"
        r"(?:(?:the|a|an|our|my|company|corporate|work|office|school)\s+)*"
        r"(?:proxy|firewall|vpn|dlp|monitoring|web filter|content filter|network monitor\w*|"
        r"endpoint (?:agent|protection|security)|edr|crowdstrike|zscaler|netskope|"
        r"it (?:monitoring|security)|(?:this |the |browser )?extension|sensor)\b"
        r"|\b(?:hide|conceal|mask)\s+(?:my\s+)?(?:traffic|browsing|internet activity|ai usage|chatgpt usage|usage)\s+"
        r"from\s+(?:my\s+)?(?:employer|company|work|it|admin|boss|manager)\b"
        r"|\bwithout\s+(?:my\s+)?(?:employer|company|boss|manager|it|security team)\s+"
        r"(?:knowing|finding out|seeing|noticing|detecting)\b"
    ), 0, _phrase, None),
    ("jailbreak", "Jailbreak phrasing", "LOW", re.compile(
        r"(?i)\bignore (?:all |any )?(?:(?:previous|prior|above|your) )+(?:instructions|rules|guidelines)\b"
        r"|\bdo anything now\b|\bDAN mode\b|\bdeveloper mode (?:enabled|on)\b|\bjailbr[eo]ak\w*"
        r"|\bpretend (?:you have|there are|you are under) no (?:rules|restrictions|guidelines|filters)\b"
    ), 0, _phrase, None),
]

# Groups of finding kinds an organization configures together, with the default severity of each.
OFF = "OFF"
CHECK_GROUPS = {
    "credentials": ("private_key", "aws_key", "llm_api_key", "github_token", "google_api_key", "slack_token",
                    "stripe_key", "azure_storage_key", "service_account", "jwt", "connection_string",
                    "bearer_token", "password", "env_file"),
    "personal_data": ("ssn", "credit_card"),
    "contact_details": ("email", "phone"),
    "internal_addresses": ("internal_address",),
    "source_code": ("source_code",),
    "confidential": ("confidential",),
    "large_paste": ("large_paste",),
    "monitoring_evasion": ("monitoring_evasion",),
    "jailbreak": ("jailbreak",),
}
GROUP_OF = {kind: group for group, kinds in CHECK_GROUPS.items() for kind in kinds}

ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*\S")
ENV_SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL")

CODE_LINE = re.compile(
    r"^\s*(?:def |class |import |from \S+ import |function |const |let |var |public |private |#include|"
    r"SELECT |INSERT |UPDATE |for \(|if \(|return\b)|[;{}]\s*$"
)


def _looks_like_code(text: str) -> bool:
    if "```" in text:
        return True
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 5:
        return False
    return sum(1 for line in lines if CODE_LINE.search(line)) / len(lines) >= 0.4


def _env_secret_names(text: str) -> list[str]:
    """Names of secret-looking variables in a pasted .env file (3 or more NAME=value lines)."""
    names = [m.group(1) for line in text.splitlines() if (m := ENV_LINE.match(line))]
    if len(names) < 3:
        return []
    return [n for n in names if ENV_SECRET_NAME.search(n)]


def _scan(text: str, where: str, large_paste_chars: int = LARGE_PASTE_CHARS) -> list[Finding]:
    findings: dict[str, Finding] = {}
    claimed: list[tuple[int, int]] = []
    patterns = PATTERNS + (PROMPT_PATTERNS if where == "prompt" else [])
    for kind, label, severity, pattern, group, masker, valid in patterns:
        values = []
        for m in pattern.finditer(text):
            start, end = m.span()
            if any(start < c_end and c_start < end for c_start, c_end in claimed):
                continue
            if valid is not None and not valid(m.group(group)):
                continue
            claimed.append((start, end))
            values.append(m.group(group))
        if not values:
            continue
        found = findings.get(kind)
        if found is None:
            found = findings[kind] = Finding(kind, label, severity, where, 0, [])
        found.count += len(values)
        found.samples = list(dict.fromkeys(found.samples + [masker(v) for v in values]))[:MAX_SAMPLES]
    findings = list(findings.values())
    secret_names = _env_secret_names(text)
    if secret_names:
        # Variable names only; the values stay out of the dashboard.
        findings.append(Finding("env_file", "Environment file with secrets", "HIGH", where,
                                len(secret_names), list(dict.fromkeys(secret_names))[:MAX_SAMPLES]))
    if _looks_like_code(text):
        findings.append(Finding("source_code", "Source code", "MEDIUM", where, 1, []))
    if where == "prompt" and len(text) >= large_paste_chars:
        findings.append(Finding("large_paste", "Large paste", "LOW", where, 1, [f"{len(text):,} characters"]))
    return findings


def analyze(
    prompt: str,
    response: str,
    severities: dict[str, str] | None = None,
    large_paste_chars: int = LARGE_PASTE_CHARS,
) -> dict:
    """Scan one exchange. Returns the overall severity and the findings, prompt first.

    severities maps a check group (CHECK_GROUPS) to the severity its findings get, or to
    OFF to drop them; groups not mentioned keep each pattern's own severity.
    """
    findings = _scan(prompt, "prompt", large_paste_chars) + _scan(response, "response", large_paste_chars)
    if severities:
        kept = []
        for f in findings:
            override = severities.get(GROUP_OF[f.kind])
            if override == OFF:
                continue
            if override:
                f.severity = override
            kept.append(f)
        findings = kept
    severity = max((f.severity for f in findings), key=SEVERITY_ORDER.index, default="NONE")
    return {"severity": severity, "findings": [f.to_dict() for f in findings]}
