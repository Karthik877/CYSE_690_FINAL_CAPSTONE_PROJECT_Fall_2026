"""Organization policy on which LLM providers are allowed.

The per-user baseline answers "is this normal for this user?" A user who has
used an unapproved provider since day one has it in their baseline, so the
baseline alone never flags it. The policy answers "is this allowed?" and is
checked on every day regardless of baseline status.

Policy file format (JSON):

    {
      "unlisted": "flag",
      "approved": ["openai:api", "anthropic"],
      "blocked": ["deepseek", "openai:web"],
      "groups": {
        "research": {
          "members": ["10.0.0.7", "10.0.0.8"],
          "approved": ["google"]
        }
      }
    }

An entry is a provider name from sensor/providers.py, optionally followed by
":api" or ":web" to cover only API or browser use. Within one scope, a
provider:usage entry beats a plain provider entry. A group's rules beat the
organization's. Group members are source IPs. "unlisted" says what happens to providers the policy
doesn't mention: "flag" (the default) or "allow".
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path

from sensor.providers import LLM_PROVIDERS, USAGE_TYPES

APPROVED = "approved"
BLOCKED = "blocked"
UNLISTED = "unlisted"

UNLISTED_ACTIONS = ("flag", "allow")


class PolicyError(ValueError):
    """The policy file is malformed or names an unknown provider."""


@dataclass
class _Rules:
    approved: set[str] = field(default_factory=set)
    blocked: set[str] = field(default_factory=set)

    def decide(self, provider: str, usage_type: str) -> str | None:
        for entry in (f"{provider}:{usage_type}", provider):
            if entry in self.blocked:
                return BLOCKED
            if entry in self.approved:
                return APPROVED
        return None


@dataclass
class ProviderPolicy:
    """Approved and blocked LLM providers, for the organization and optional groups."""

    org: _Rules = field(default_factory=_Rules)
    groups: dict[str, _Rules] = field(default_factory=dict)
    members: dict[str, str] = field(default_factory=dict)  # source IP -> group
    unlisted: str = "flag"

    def decide(self, src_ip: str, provider: str, usage_type: str) -> str:
        """Return approved, blocked, or unlisted for this source IP's use of a provider."""
        group = self.members.get(src_ip)
        scopes = [self.groups[group], self.org] if group else [self.org]
        for rules in scopes:
            decision = rules.decide(provider, usage_type)
            if decision:
                return decision
        return UNLISTED

    def group_of(self, src_ip: str) -> str | None:
        return self.members.get(src_ip)

    @classmethod
    def from_dict(cls, data: dict) -> ProviderPolicy:
        if not isinstance(data, dict):
            raise PolicyError("Policy must be a JSON object")
        unknown = set(data) - {"unlisted", "approved", "blocked", "groups"}
        if unknown:
            raise PolicyError(f"Unknown policy keys: {', '.join(sorted(unknown))}")

        unlisted = data.get("unlisted", "flag")
        if unlisted not in UNLISTED_ACTIONS:
            raise PolicyError(f'"unlisted" must be one of {", ".join(UNLISTED_ACTIONS)}, not {unlisted!r}')

        policy = cls(org=_parse_rules(data, "organization"), unlisted=unlisted)

        for name, group in data.get("groups", {}).items():
            if not isinstance(group, dict):
                raise PolicyError(f"Group {name!r} must be a JSON object")
            unknown = set(group) - {"members", "approved", "blocked"}
            if unknown:
                raise PolicyError(f"Unknown keys in group {name!r}: {', '.join(sorted(unknown))}")
            if not name.strip():
                raise PolicyError("Group names can't be empty")
            policy.groups[name] = _parse_rules(group, f"group {name!r}")
            for member in group.get("members", []):
                # Members are compared to source IPs exactly, so a typo would silently match nothing.
                try:
                    ipaddress.ip_address(member)
                except (ValueError, TypeError):
                    raise PolicyError(f"Group {name!r}: {member!r} is not an IP address") from None
                if member in policy.members:
                    raise PolicyError(
                        f"{member!r} is in both {policy.members[member]!r} and {name!r}; "
                        "a source IP can belong to one group"
                    )
                policy.members[member] = name

        return policy


def _parse_rules(data: dict, scope: str) -> _Rules:
    rules = _Rules(
        approved={_check_entry(e, scope) for e in data.get("approved", [])},
        blocked={_check_entry(e, scope) for e in data.get("blocked", [])},
    )
    both = rules.approved & rules.blocked
    if both:
        raise PolicyError(f"{scope} both approves and blocks: {', '.join(sorted(both))}")
    return rules


def _check_entry(entry: str, scope: str) -> str:
    if not isinstance(entry, str):
        raise PolicyError(f"{scope}: entries must be strings, got {entry!r}")
    provider, _, usage = entry.partition(":")
    if provider not in LLM_PROVIDERS:
        raise PolicyError(
            f"{scope}: unknown provider {provider!r}. Known providers: {', '.join(sorted(LLM_PROVIDERS))}"
        )
    if usage and usage not in USAGE_TYPES:
        raise PolicyError(f"{scope}: {entry!r} must end in :api or :web")
    return entry


def load_policy(path: str | Path) -> ProviderPolicy:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PolicyError(f"{path} is not valid JSON: {exc}") from exc
    return ProviderPolicy.from_dict(data)
