"""Behavior analytics for detected LLM API usage.

Each user (source IP) is scored once per local calendar day for the three anomaly signals
in the project plan:

- usage increase: more calls, burstier calls, or more bytes (the token usage
  proxy) than normal
- off-hours activity
- provider switching

When a provider policy is loaded (see sensor/policy.py), every day is also
checked against it, since a user who has always used an unapproved provider
looks normal to their own baseline. Daily upload limits, when set, are checked
the same way: a fixed cap on bytes uploaded to LLM APIs or browser chat sites,
regardless of what is normal for the user.

Each signal adds points to the day's risk score. By default the points come
from the severity an organization assigns to each signal (SEVERITY_POINTS), so
one signal of a given severity produces a result of that severity on its own.
An organization can instead set each signal's points directly; real-time alerts
then keep the assigned severity (signal_severities), and only the daily score
changes.

Users with enough history are compared against their own baseline (see
sensor/baseline.py). Users without one fall back to fixed organization-wide
thresholds, so new users are still covered while their baseline builds up.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import date, timedelta
from zoneinfo import ZoneInfo

from sensor.baseline import (
    BYTE_METRICS,
    WINDOW_BYTE_METRICS,
    DayFeatures,
    UserBaseline,
    compute_day_features,
    parse_timestamp,
)
from sensor.detector import ApiCallEvent
from sensor.flows import FlowRecord
from sensor.policy import BLOCKED, UNLISTED, ProviderPolicy

# Risk points for one signal of each severity. Two LOW signals add up to MEDIUM,
# and a LOW plus a MEDIUM to HIGH, matching severity_for's cutoffs.
SEVERITY_POINTS = {"LOW": 30, "MEDIUM": 40, "HIGH": 70}

SIGNAL_POINTS = {
    # A blocked provider is HIGH on its own; an unapproved one is MEDIUM.
    "blocked_provider": SEVERITY_POINTS["HIGH"],
    "unapproved_provider": SEVERITY_POINTS["MEDIUM"],
    "usage_increase": SEVERITY_POINTS["MEDIUM"],
    "off_hours": SEVERITY_POINTS["LOW"],
    "provider_switching": SEVERITY_POINTS["LOW"],
    # A fixed cap was crossed, which an organization sets for data it doesn't want leaving.
    "upload_limit": SEVERITY_POINTS["HIGH"],
}

USAGE_NAMES = {"api": "LLM APIs", "web": "browser chat sites"}

_MB = 1024 * 1024

# Fewest provider switches in a day that can count as unusual switching, so a
# user with three calls to two providers can't hit a 100% switch rate.
MIN_SWITCHES = 3

# Per-metric floors for baseline comparisons. min_scale keeps consistent users
# from producing huge z-scores on small changes; min_delta is the smallest
# absolute increase worth alerting on.
METRIC_LIMITS = {
    "calls": {"min_scale": 2, "min_delta": 5, "label": "LLM calls"},
    "peak_window_calls": {"min_scale": 2, "min_delta": 5, "label": "peak calls in one window"},
    "bytes_up": {"min_scale": 256 * 1024, "min_delta": _MB, "label": "bytes uploaded"},
    "bytes_down": {"min_scale": 256 * 1024, "min_delta": _MB, "label": "bytes downloaded"},
    "peak_window_bytes_up": {"min_scale": 256 * 1024, "min_delta": _MB, "label": "bytes uploaded in one window"},
    "peak_window_bytes_down": {"min_scale": 256 * 1024, "min_delta": _MB, "label": "bytes downloaded in one window"},
    "switch_rate": {"min_scale": 0.05, "min_delta": 0.2, "label": "provider switch rate"},
    # Used by agent detection (sensor/agent_detector.py), not daily scoring.
    "script_connections": {"min_scale": 2, "min_delta": 10, "label": "connections from script clients"},
}


@dataclass
class BehaviorResult:
    """Behavior analysis result for one source IP on one local day."""

    src_ip: str
    day: str
    total_calls: int
    max_calls_in_window: int
    providers: list[str]
    after_hours_calls: int
    unusual_hour_calls: int
    provider_switches: int
    policy_violations: list[str]
    bytes_up: int
    bytes_down: int
    baseline_status: str
    baseline_days: int
    signals: list[str]
    risk_score: int
    severity: str
    reasons: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


class BehaviorAnalyzer:
    """Analyze LLM API events for abnormal usage behavior."""

    def __init__(
        self,
        work_start_hour: int = 8,
        work_end_hour: int = 18,
        high_usage_threshold: int = 20,
        usage_window_minutes: int = 60,
        provider_threshold: int = 2,
        timezone: str = "America/New_York",
        baselines: dict[str, UserBaseline] | None = None,
        min_baseline_days: int = 5,
        z_threshold: float = 3.5,
        spike_ratio: float = 2.0,
        usual_hour_share: float = 0.01,
        min_off_hours_calls: int = 2,
        policy: ProviderPolicy | None = None,
        signal_points: dict[str, int] | None = None,
        upload_limits: dict[str, int] | None = None,
        signal_severities: dict[str, str] | None = None,
    ) -> None:
        """signal_points overrides SIGNAL_POINTS per signal. upload_limits caps the bytes one
        source may upload per local day, per usage type ("api" or "web"); 0 means no cap.
        signal_severities sets the severity of each signal's real-time alerts; a signal not
        listed gets the severity its points add up to."""
        self.work_start_hour = work_start_hour
        self.work_end_hour = work_end_hour
        self.high_usage_threshold = high_usage_threshold
        self.usage_window_minutes = usage_window_minutes
        self.provider_threshold = provider_threshold
        self.timezone = ZoneInfo(timezone)
        self.baselines = baselines or {}
        self.min_baseline_days = min_baseline_days
        self.z_threshold = z_threshold
        self.spike_ratio = spike_ratio
        self.usual_hour_share = usual_hour_share
        self.min_off_hours_calls = min_off_hours_calls
        self.policy = policy
        self.signal_points = SIGNAL_POINTS | (signal_points or {})
        self.signal_severities = dict(signal_severities or {})
        self.upload_limits = {usage: limit for usage, limit in (upload_limits or {}).items() if limit > 0}

    def analyze(
        self,
        events: list[ApiCallEvent],
        flows: list[FlowRecord] | None = None,
    ) -> list[BehaviorResult]:
        """Score each user's activity on each local day in the events."""
        days = compute_day_features(
            events,
            flows or [],
            tz=self.timezone,
            window=timedelta(minutes=self.usage_window_minutes),
        )

        uploads = self._uploads_by_day(flows or []) if self.upload_limits else {}

        results = []
        for key in sorted(days):
            feat = days[key]
            if not feat.calls:
                # Flows without any detected call can't be scored on their own.
                continue
            baseline = self.baselines.get(feat.src_ip)
            day_uploads = uploads.get(key, {})
            if baseline is not None and baseline.active_days >= self.min_baseline_days:
                results.append(self._score_against_baseline(feat, baseline, day_uploads))
            else:
                results.append(self._score_static(feat, baseline, day_uploads))
        return results

    def _uploads_by_day(self, flows: list[FlowRecord]) -> dict[tuple[str, date], dict[str, dict[str, int]]]:
        """Bytes uploaded per source, local day, usage type, and provider, with flows on their start day."""
        uploads: dict[tuple[str, date], dict[str, dict[str, int]]] = {}
        for flow in flows:
            start = parse_timestamp(flow.start)
            if start is None:
                continue
            key = (flow.src_ip, start.astimezone(self.timezone).date())
            by_provider = uploads.setdefault(key, {}).setdefault(flow.usage_type, {})
            by_provider[flow.provider] = by_provider.get(flow.provider, 0) + flow.bytes_up
        return uploads

    # -----------------------------------------
    # Fixed thresholds (no baseline yet)
    # -----------------------------------------

    def _score_static(self, feat: DayFeatures, baseline: UserBaseline | None, uploads: dict) -> BehaviorResult:
        signals, reasons, violations = self._check_policy(feat)
        self._check_upload_limits(uploads, signals, reasons)

        if feat.peak_window_calls > self.high_usage_threshold:
            signals.append("usage_increase")
            reasons.append(
                f"High LLM usage: {feat.peak_window_calls} calls "
                f"within {self.usage_window_minutes} minutes "
                f"(threshold: {self.high_usage_threshold})"
            )

        after_hours = self._after_hours_calls(feat)
        if after_hours > 0:
            signals.append("off_hours")
            reasons.append(
                f"{after_hours} call(s) occurred outside working hours "
                f"({self.work_start_hour}:00-{self.work_end_hour}:00 {self.timezone.key})"
            )

        if len(feat.providers) > self.provider_threshold and feat.provider_switches > self.provider_threshold:
            signals.append("provider_switching")
            reasons.append(f"Frequent provider switching: "
                f"{feat.provider_switches} switch(es) between "
                f"{len(feat.providers)} provider(s): " + ", ".join(feat.providers)
             )

        days = baseline.active_days if baseline else 0
        reasons.append(
            f"No baseline yet ({days} of {self.min_baseline_days} active days); "
            "scored against fixed organization thresholds"
        )
        return self._result(feat, signals, reasons, violations, "cold_start", days, after_hours, unusual=0)

    # -----------------------------------------
    # Per-user baseline
    # -----------------------------------------

    def _score_against_baseline(self, feat: DayFeatures, baseline: UserBaseline, uploads: dict) -> BehaviorResult:
        signals, reasons, violations = self._check_policy(feat)
        self._check_upload_limits(uploads, signals, reasons)

        # 1. Usage increase: calls, burstiness, and byte volume (token usage proxy).
        usage_reasons = []
        for metric in ("calls", "peak_window_calls", *BYTE_METRICS):
            if metric in BYTE_METRICS and not feat.flow_count:
                continue
            reason = self._spike_reason(feat, baseline, metric)
            if reason:
                usage_reasons.append(reason)
        if usage_reasons:
            signals.append("usage_increase")
            reasons.extend(usage_reasons)

        # 2. Off-hours: calls in hours this user isn't normally active.
        usual = baseline.usual_hours(self.usual_hour_share)
        unusual_calls = sum(n for hour, n in feat.hours.items() if hour not in usual)
        if unusual_calls >= self.min_off_hours_calls:
            unusual_hours = sorted(h for h in feat.hours if h not in usual)
            signals.append("off_hours")
            reasons.append(
                f"{unusual_calls} call(s) at hours this user is not normally active "
                f"({', '.join(f'{h:02d}:00' for h in unusual_hours)} {self.timezone.key})"
            )

        # 3. Provider switching: providers never seen before, or unusually frequent switching.
        switching_reasons = []
        new_providers = [p for p in feat.providers if p not in baseline.provider_counts]
        if new_providers:
            switching_reasons.append(
                "Provider(s) not in this user's baseline: " + ", ".join(new_providers)
            )
        reason = (
            self._spike_reason(feat, baseline, "switch_rate")
            if feat.provider_switches >= MIN_SWITCHES
            else None
        )
        if reason:
            switching_reasons.append(reason)
        if switching_reasons:
            signals.append("provider_switching")
            reasons.extend(switching_reasons)

        return self._result(
            feat,
            signals,
            reasons,
            violations,
            "baseline",
            baseline.active_days,
            self._after_hours_calls(feat),
            unusual_calls,
        )

    def _spike_reason(self, feat: DayFeatures, baseline: UserBaseline, metric: str) -> str | None:
        """Describe the spike if today's value is well above this user's normal, else None.

        A spike needs all three: a robust z-score over z_threshold, at least
        spike_ratio times the median, and an absolute increase of at least
        min_delta. Requiring all three keeps small, noisy users quiet.
        """
        return spike_reason(baseline, metric, feat.metric(metric), self.z_threshold, self.spike_ratio)

    # -----------------------------------------
    # Provider policy (both modes)
    # -----------------------------------------

    def _check_policy(self, feat: DayFeatures) -> tuple[list[str], list[str], list[str]]:
        """Return signals, reasons, and short violation labels for this day's providers."""
        signals: list[str] = []
        reasons: list[str] = []
        violations: list[str] = []
        if self.policy is None:
            return signals, reasons, violations

        found = {BLOCKED: [], UNLISTED: []}
        for (provider, usage_type), times in sorted(feat.services.items()):
            decision = self.policy.decide(feat.src_ip, provider, usage_type)
            if decision == UNLISTED and self.policy.unlisted == "allow":
                continue
            if decision in found:
                first = min(times).astimezone(self.timezone).strftime("%H:%M")
                found[decision].append(
                    f"{provider} ({usage_type}): {len(times)} call(s), first at {first}"
                )
                violations.append(f"{provider}:{usage_type} {decision}")

        group = self.policy.group_of(feat.src_ip)
        scope = f" for group {group}" if group else ""
        if found[BLOCKED]:
            signals.append("blocked_provider")
            reasons.append(f"Blocked provider(s){scope}: " + "; ".join(found[BLOCKED]))
        if found[UNLISTED]:
            signals.append("unapproved_provider")
            reasons.append(f"Provider(s) not on the approved list{scope}: " + "; ".join(found[UNLISTED]))
        return signals, reasons, violations

    def _check_upload_limits(self, uploads: dict[str, dict[str, int]], signals: list[str], reasons: list[str]) -> None:
        """Add the upload_limit signal if this day's uploads to APIs or chat sites passed their cap."""
        over = []
        for usage, limit in self.upload_limits.items():
            by_provider = uploads.get(usage, {})
            total = sum(by_provider.values())
            if total > limit:
                detail = ", ".join(f"{p} {_mb(b)}" for p, b in sorted(by_provider.items(), key=lambda i: -i[1]))
                over.append(f"{_mb(total)} uploaded to {USAGE_NAMES[usage]} (daily limit {_mb(limit)}): {detail}")
        if over:
            signals.append("upload_limit")
            reasons.extend(over)

    # -----------------------------------------
    # Shared helpers
    # -----------------------------------------

    def _after_hours_calls(self, feat: DayFeatures) -> int:
        return sum(
            n for hour, n in feat.hours.items()
            if hour < self.work_start_hour or hour >= self.work_end_hour
        )

    def _result(
        self,
        feat: DayFeatures,
        signals: list[str],
        reasons: list[str],
        violations: list[str],
        status: str,
        baseline_days: int,
        after_hours: int,
        unusual: int,
    ) -> BehaviorResult:
        risk_score = min(sum(self.signal_points[s] for s in signals), 100)
        if not signals:
            reasons.insert(0, "No abnormal behavior detected")
        return BehaviorResult(
            src_ip=feat.src_ip,
            day=feat.day.isoformat(),
            total_calls=feat.calls,
            max_calls_in_window=feat.peak_window_calls,
            providers=feat.providers,
            after_hours_calls=after_hours,
            unusual_hour_calls=unusual,
            provider_switches=feat.provider_switches,
            policy_violations=violations,
            bytes_up=feat.bytes_up,
            bytes_down=feat.bytes_down,
            baseline_status=status,
            baseline_days=baseline_days,
            signals=signals,
            risk_score=risk_score,
            severity=self._severity(risk_score),
            reasons=reasons,
        )

    @staticmethod
    def _severity(risk_score: int) -> str:
        """Convert risk score to severity."""
        return severity_for(risk_score)


def spike_reason(
    baseline: UserBaseline,
    metric: str,
    value: float,
    z_threshold: float,
    spike_ratio: float,
    label: str | None = None,
) -> str | None:
    """Describe the spike if value is well above this source's normal for metric, else None.

    A spike needs all three: a robust z-score over z_threshold, at least
    spike_ratio times the median, and an absolute increase of at least
    min_delta. Requiring all three keeps small, noisy users quiet. Shared by
    daily scoring and real-time scoring so both apply the same rule.
    """
    stats = baseline.metrics.get(metric)
    if stats is None:
        return None
    limits = METRIC_LIMITS[metric]
    min_scale = max(limits["min_scale"], 0.1 * stats.median)
    z = stats.robust_z(value, min_scale)

    if (
        z >= z_threshold
        and value >= spike_ratio * stats.median
        and value - stats.median >= limits["min_delta"]
    ):
        label = label or limits["label"]
        return (
            f"{label[0].upper()}{label[1:]}: {_fmt(metric, value)} vs. typical "
            f"{_fmt(metric, stats.median)} (z={z:.1f}, "
            f"baseline max {_fmt(metric, stats.maximum)})"
        )
    return None


def signal_severity(analyzer: "BehaviorAnalyzer", signal: str) -> str:
    """Severity of one signal's real-time alert: the organization's choice, or what its points add up to."""
    return analyzer.signal_severities.get(signal) or severity_for(analyzer.signal_points[signal])


def severity_for(points: int) -> str:
    """Convert risk points to severity."""
    if points >= 70:
        return "HIGH"
    if points >= 40:
        return "MEDIUM"
    return "LOW"


def _mb(value: float) -> str:
    return f"{value / _MB:.1f} MB"


def _fmt(metric: str, value: float) -> str:
    if metric in BYTE_METRICS or metric in WINDOW_BYTE_METRICS:
        return f"{value / _MB:.1f} MB"
    if metric == "switch_rate":
        return f"{value:.0%}"
    return f"{value:g}"
