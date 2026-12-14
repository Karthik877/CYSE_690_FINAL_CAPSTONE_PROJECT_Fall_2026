"""Per-user behavior baselines built from historical LLM usage.

Users are identified by source IP, since network traffic doesn't carry user
names. A baseline summarizes one user's normal day: how many calls they make, how
bursty they are, how many bytes they send and receive, which providers they
use, how often they switch between them, what hours they are active, and how
many of their connections come from scripts rather than browsers (from the
TLS fingerprint, see sensor/fingerprint.py).
New activity is scored against the user's own baseline instead of one
threshold for everyone, so a heavy but consistent user isn't flagged every
day and a light user's sudden spike still stands out.
"""

from __future__ import annotations

import json
import statistics
from collections import Counter
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from sensor.detector import ApiCallEvent
from sensor.fingerprint import SCRIPT
from sensor.flows import FlowRecord

BASELINE_FORMAT_VERSION = 1

# Daily metrics compared against the baseline. Byte metrics come from flows.
DAILY_METRICS = (
    "calls",
    "peak_window_calls",
    "bytes_up",
    "bytes_down",
    "switch_rate",
    "peak_window_bytes_up",
    "peak_window_bytes_down",
)
BYTE_METRICS = ("bytes_up", "bytes_down")
# Most bytes moved within any one window in a day, for real-time scoring.
WINDOW_BYTE_METRICS = ("peak_window_bytes_up", "peak_window_bytes_down")
FLOW_METRICS = BYTE_METRICS + WINDOW_BYTE_METRICS
# Connections from script-type clients, from days with fingerprinted handshakes,
# for agent detection. Kept out of DAILY_METRICS so daily scoring is unchanged.
SCRIPT_METRIC = "script_connections"


def parse_timestamp(timestamp: str) -> datetime | None:
    """Parse a sensor timestamp. Timestamps without a timezone are treated as UTC."""
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except (ValueError, TypeError, AttributeError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=ZoneInfo("UTC"))
    return parsed


def max_in_window(timestamps: list[datetime], window: timedelta) -> int:
    """Largest number of timestamps that fall within any one window."""
    timestamps = sorted(timestamps)
    best = 0
    left = 0
    for right in range(len(timestamps)):
        while timestamps[right] - timestamps[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def max_sum_in_window(points: list[tuple[datetime, int]], window: timedelta) -> int:
    """Largest total of values whose timestamps fall within any one window."""
    points = sorted(points)
    best = total = left = 0
    for right in range(len(points)):
        total += points[right][1]
        while points[right][0] - points[left][0] > window:
            total -= points[left][1]
            left += 1
        best = max(best, total)
    return best


@dataclass
class DayFeatures:
    """One user's LLM activity on one local calendar day."""

    src_ip: str
    day: date
    call_times: list[datetime] = field(default_factory=list)
    call_providers: list[tuple[datetime, str]] = field(default_factory=list)
    # (provider, usage_type) -> call times, for the provider policy check.
    services: dict[tuple[str, str], list[datetime]] = field(default_factory=dict)
    bytes_up: int = 0
    bytes_down: int = 0
    flow_count: int = 0
    peak_window_calls: int = 0
    flow_bytes: list[tuple[datetime, int, int]] = field(default_factory=list)  # (start, up, down)
    peak_window_bytes_up: int = 0
    peak_window_bytes_down: int = 0
    hours: Counter = field(default_factory=Counter)
    # TLS and QUIC handshakes whose client was fingerprinted, and how many were scripts.
    fingerprinted_connections: int = 0
    script_connections: int = 0

    @property
    def calls(self) -> int:
        return len(self.call_times)

    @property
    def providers(self) -> list[str]:
        return sorted({p for _, p in self.call_providers})

    @property
    def provider_switches(self) -> int:
        """Times consecutive calls went to a different provider than the call before."""
        ordered = [p for _, p in sorted(self.call_providers)]
        return sum(1 for a, b in zip(ordered, ordered[1:]) if a != b)

    @property
    def switch_rate(self) -> float:
        """Share of consecutive call pairs that changed provider, so it doesn't grow with call volume."""
        return self.provider_switches / (self.calls - 1) if self.calls > 1 else 0.0

    def metric(self, name: str) -> float:
        return getattr(self, name)


def compute_day_features(
    events: Iterable[ApiCallEvent],
    flows: Iterable[FlowRecord] = (),
    tz: ZoneInfo = ZoneInfo("UTC"),
    window: timedelta = timedelta(minutes=60),
) -> dict[tuple[str, date], DayFeatures]:
    """Group events and flows into per-source-IP, per-local-day features."""
    days: dict[tuple[str, date], DayFeatures] = {}

    def bucket(src_ip: str, ts: datetime) -> DayFeatures:
        local_day = ts.astimezone(tz).date()
        key = (src_ip, local_day)
        if key not in days:
            days[key] = DayFeatures(src_ip=src_ip, day=local_day)
        return days[key]

    for event in events:
        ts = parse_timestamp(event.timestamp)
        if ts is None:
            continue
        feat = bucket(event.src_ip, ts)
        feat.call_times.append(ts)
        feat.call_providers.append((ts, event.provider))
        feat.services.setdefault((event.provider, event.usage_type), []).append(ts)
        feat.hours[ts.astimezone(tz).hour] += 1
        if event.client_type:
            feat.fingerprinted_connections += 1
            feat.script_connections += event.client_type == SCRIPT

    for flow in flows:
        ts = parse_timestamp(flow.start)
        if ts is None:
            continue
        feat = bucket(flow.src_ip, ts)
        feat.bytes_up += flow.bytes_up
        feat.bytes_down += flow.bytes_down
        feat.flow_count += 1
        feat.flow_bytes.append((ts, flow.bytes_up, flow.bytes_down))

    for feat in days.values():
        feat.peak_window_calls = max_in_window(feat.call_times, window)
        feat.peak_window_bytes_up = max_sum_in_window([(t, u) for t, u, _ in feat.flow_bytes], window)
        feat.peak_window_bytes_down = max_sum_in_window([(t, d) for t, _, d in feat.flow_bytes], window)

    return days


@dataclass
class MetricStats:
    """Robust summary of one daily metric: median and median absolute deviation."""

    median: float
    mad: float
    maximum: float

    @classmethod
    def from_values(cls, values: list[float]) -> MetricStats:
        med = statistics.median(values)
        mad = statistics.median(abs(v - med) for v in values)
        return cls(median=med, mad=mad, maximum=max(values))

    def robust_z(self, value: float, min_scale: float) -> float:
        """How many robust standard deviations value sits above the median.

        1.4826 * MAD estimates the standard deviation for normal data without
        being dragged around by the outliers we're trying to find. min_scale
        stops a very consistent user (MAD near 0) from turning tiny changes
        into huge scores.
        """
        scale = max(1.4826 * self.mad, min_scale)
        return (value - self.median) / scale


@dataclass
class UserBaseline:
    """What a normal day looks like for one user (source IP)."""

    src_ip: str
    active_days: int
    first_day: str
    last_day: str
    metrics: dict[str, MetricStats]
    hour_profile: list[float]
    provider_counts: dict[str, int]
    flow_days: int
    # Days with fingerprinted handshakes, and how many of them had a script client.
    # Zero in baselines built before fingerprinting, which then say nothing about scripts.
    fingerprint_days: int = 0
    script_days: int = 0

    def usual_hours(self, min_share: float, tolerance: int = 1) -> set[int]:
        """Hours this user is normally active, widened by tolerance hours each side."""
        core = {h for h, share in enumerate(self.hour_profile) if share >= min_share}
        widened = set()
        for h in core:
            for offset in range(-tolerance, tolerance + 1):
                widened.add((h + offset) % 24)
        return widened

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> UserBaseline:
        data = dict(data)
        data["metrics"] = {k: MetricStats(**v) for k, v in data["metrics"].items()}
        return cls(**data)


def build_baselines(
    events: Iterable[ApiCallEvent],
    flows: Iterable[FlowRecord] = (),
    tz: ZoneInfo = ZoneInfo("UTC"),
    window: timedelta = timedelta(minutes=60),
) -> dict[str, UserBaseline]:
    """Build one baseline per source IP from historical events and flows.

    Only days the user was active count, so weekends and time off don't drag
    the typical day toward zero. Byte metrics use only days that had flow
    data, since DNS-only history has no byte counts, and script connections
    only days with fingerprinted handshakes.
    """
    days = compute_day_features(events, flows, tz, window)

    per_user: dict[str, list[DayFeatures]] = {}
    for feat in days.values():
        if feat.calls:
            per_user.setdefault(feat.src_ip, []).append(feat)

    baselines = {}
    for src_ip, user_days in per_user.items():
        user_days.sort(key=lambda d: d.day)
        flow_days = [d for d in user_days if d.flow_count]
        fingerprint_days = [d for d in user_days if d.fingerprinted_connections]

        metrics = {}
        for name in DAILY_METRICS:
            source = flow_days if name in FLOW_METRICS else user_days
            if source:
                metrics[name] = MetricStats.from_values([d.metric(name) for d in source])
        if fingerprint_days:
            metrics[SCRIPT_METRIC] = MetricStats.from_values([d.script_connections for d in fingerprint_days])

        hours: Counter = Counter()
        providers: Counter = Counter()
        for d in user_days:
            hours.update(d.hours)
            providers.update(p for _, p in d.call_providers)
        total = sum(hours.values())

        baselines[src_ip] = UserBaseline(
            src_ip=src_ip,
            active_days=len(user_days),
            first_day=user_days[0].day.isoformat(),
            last_day=user_days[-1].day.isoformat(),
            metrics=metrics,
            hour_profile=[hours[h] / total for h in range(24)],
            provider_counts=dict(providers),
            flow_days=len(flow_days),
            fingerprint_days=len(fingerprint_days),
            script_days=sum(1 for d in fingerprint_days if d.script_connections),
        )

    return baselines


def save_baselines(baselines: dict[str, UserBaseline], path: str | Path, timezone: str) -> None:
    payload = {
        "version": BASELINE_FORMAT_VERSION,
        "timezone": timezone,
        "sources": {ip: b.to_dict() for ip, b in sorted(baselines.items())},
    }
    Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def load_baselines(path: str | Path) -> tuple[dict[str, UserBaseline], str]:
    """Load baselines and the timezone they were built in."""
    return parse_baselines(json.loads(Path(path).read_text(encoding="utf-8")))


def parse_baselines(payload: dict) -> tuple[dict[str, UserBaseline], str]:
    """Read a decoded baseline file: the baselines and the timezone they were built in."""
    if payload.get("version") != BASELINE_FORMAT_VERSION:
        raise ValueError(f"Unsupported baseline file version: {payload.get('version')}")
    sources = {ip: UserBaseline.from_dict(data) for ip, data in payload["sources"].items()}
    return sources, payload["timezone"]
