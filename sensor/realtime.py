"""Real-time scoring: checks each event as it arrives instead of once per day.

Daily scoring (sensor/analytics.py) summarizes a finished day, so a blocked
provider used at 9am isn't reported until that night. This module keeps a
small amount of state per source IP and raises an alert the moment a signal
crosses its threshold:

- per event: blocked or unapproved provider, a provider this source has never
  used, and calls at hours this source isn't normally active
- rolling window (60 minutes by default): call volume, bytes uploaded and
  downloaded, and provider switch rate, against the source's busiest normal hour
- day so far: total calls and bytes, which fire as soon as today already
  exceeds a normal full day, and bytes uploaded to APIs or chat sites against
  the organization's daily upload limits, when set

It uses the same baselines, policy, thresholds, and spike rule as daily
scoring. Per-event and day-so-far alerts fire at most once per source,
signal, and day. Rolling-window alerts fire once per episode: when the window
first crosses the threshold, and not again until it drops back below, even
across midnight. Either way a long burst produces one alert rather than one
per event. Daily scoring stays as the end-of-day summary.
"""

from __future__ import annotations

import math
from collections import deque
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

from sensor.analytics import (
    MIN_SWITCHES,
    USAGE_NAMES,
    BehaviorAnalyzer,
    signal_severity,
    spike_reason,
)
from sensor.baseline import UserBaseline, parse_timestamp
from sensor.detector import ApiCallEvent
from sensor.flows import FlowRecord
from sensor.policy import BLOCKED, UNLISTED

# How unlikely a window's switch count must be, given the source's normal
# switch rate, before it alerts. Windows hold only a handful of calls, so their
# switch rate swings much more than a full day's; comparing it to the daily
# rate with the usual spike rule flagged ordinary two-provider users.
SWITCH_ALPHA = 1e-4
# Assumed switch rate for sources that never switch, so a single switch isn't
# treated as impossible. Never-used providers alert separately.
MIN_SWITCH_RATE = 0.02


def binomial_tail(trials: int, successes: int, p: float) -> float:
    """Probability of at least successes in trials, each with probability p."""
    return sum(math.comb(trials, k) * p ** k * (1 - p) ** (trials - k) for k in range(successes, trials + 1))


@dataclass
class Alert:
    """One signal crossing its threshold for one source IP."""

    timestamp: str
    src_ip: str
    signal: str
    severity: str
    baseline_status: str
    reason: str
    provider: str | None = None
    hostname: str | None = None

    def to_dict(self) -> dict:
        return {"record": "alert", **asdict(self)}


@dataclass
class _SourceState:
    day: date | None = None
    calls_today: int = 0
    bytes_up_today: int = 0
    bytes_down_today: int = 0
    unusual_today: int = 0
    unusual_hours: set[int] = field(default_factory=set)
    uploads_today: dict[str, int] = field(default_factory=dict)  # usage type -> bytes
    window_calls: deque = field(default_factory=deque)  # (time, provider)
    window_flows: deque = field(default_factory=deque)  # (start, up, down)
    fired: set[tuple] = field(default_factory=set)  # reset daily
    active_windows: set[tuple] = field(default_factory=set)  # not reset daily

    def roll_to(self, day: date) -> bool:
        """Move to day if it's newer. Returns False for a record from an earlier day.

        Flows are reported when a connection closes, which can be after the
        next day's events have started; those must not reset today's counters.
        """
        if self.day is None or day > self.day:
            self.day = day
            self.calls_today = self.bytes_up_today = self.bytes_down_today = 0
            self.unusual_today = 0
            self.unusual_hours = set()
            self.uploads_today = {}
            self.fired = set()
        return day == self.day


class RealtimeScorer:
    """Scores events and flows one at a time, keeping per-source state.

    Configuration (baselines, policy, timezone, thresholds) comes from a
    BehaviorAnalyzer, so real-time and daily scoring can't drift apart.
    """

    def __init__(self, analyzer: BehaviorAnalyzer | None = None) -> None:
        self.analyzer = analyzer or BehaviorAnalyzer()
        self.window = timedelta(minutes=self.analyzer.usage_window_minutes)
        self._state: dict[str, _SourceState] = {}
        self._usual_hours: dict[str, set[int]] = {}
        # Checks the last event or flow failed, by the first part of their alert key, whether or
        # not an alert fired: once-per-day and once-per-episode limits hide all but the first.
        self.last_flags: set[str] = set()

    @property
    def tz(self) -> ZoneInfo:
        return self.analyzer.timezone

    def _baseline(self, src_ip: str) -> UserBaseline | None:
        baseline = self.analyzer.baselines.get(src_ip)
        if baseline is not None and baseline.active_days >= self.analyzer.min_baseline_days:
            return baseline
        return None

    def _usual(self, src_ip: str, baseline: UserBaseline) -> set[int]:
        if src_ip not in self._usual_hours:
            self._usual_hours[src_ip] = baseline.usual_hours(self.analyzer.usual_hour_share)
        return self._usual_hours[src_ip]

    def _alert(
        self,
        state: _SourceState,
        key: tuple,
        when: datetime,
        src_ip: str,
        signal: str,
        reason: str,
        baseline: UserBaseline | None,
        event: ApiCallEvent | None = None,
    ) -> list[Alert]:
        self.last_flags.add(key[0])
        if key in state.fired:
            return []
        state.fired.add(key)
        return [Alert(
            timestamp=when.isoformat(),
            src_ip=src_ip,
            signal=signal,
            severity=signal_severity(self.analyzer, signal),
            baseline_status="baseline" if baseline else "cold_start",
            reason=reason,
            provider=event.provider if event else None,
            hostname=event.hostname if event else None,
        )]

    def _episode(self, state: _SourceState, key: tuple, reason: str | None, emit) -> None:
        """Alert when a rolling-window check starts failing; stay quiet until it recovers.

        Without this, a burst late in the evening alerts again just after
        midnight, when the once-per-day limit resets but the window still
        holds the same burst.
        """
        if reason is None:
            state.active_windows.discard(key)
            return
        self.last_flags.add(key[0])
        if key not in state.active_windows:
            state.active_windows.add(key)
            state.fired.discard(key)
            emit(key, reason)

    def _spike(self, baseline: UserBaseline, metric: str, value: float, label: str | None = None) -> str | None:
        a = self.analyzer
        return spike_reason(baseline, metric, value, a.z_threshold, a.spike_ratio, label)

    # -----------------------------------------
    # Events
    # -----------------------------------------

    def process_event(self, event: ApiCallEvent) -> list[Alert]:
        """Score one detected call; return any alerts it triggers."""
        self.last_flags = set()
        when = parse_timestamp(event.timestamp)
        if when is None:
            return []
        ip = event.src_ip
        state = self._state.setdefault(ip, _SourceState())
        state.roll_to(when.astimezone(self.tz).date())
        baseline = self._baseline(ip)
        local = when.astimezone(self.tz)
        a = self.analyzer
        alerts: list[Alert] = []

        state.calls_today += 1
        state.window_calls.append((when, event.provider))
        while when - state.window_calls[0][0] > self.window:
            state.window_calls.popleft()

        def fire(key, signal, reason):
            alerts.extend(self._alert(state, key, when, ip, signal, reason, baseline, event))

        # Policy: one event is enough.
        if a.policy is not None:
            decision = a.policy.decide(ip, event.provider, event.usage_type)
            if decision == BLOCKED:
                fire(("blocked", event.provider, event.usage_type), "blocked_provider",
                     f"Blocked provider: {event.provider} ({event.usage_type}) at {local:%H:%M}")
            elif decision == UNLISTED and a.policy.unlisted == "flag":
                fire(("unapproved", event.provider, event.usage_type), "unapproved_provider",
                     f"Provider not on the approved list: {event.provider} ({event.usage_type}) at {local:%H:%M}")

        if baseline is None:
            self._cold_start_event(state, event, local, fire)
            return alerts

        # Never-used provider.
        if event.provider not in baseline.provider_counts:
            fire(("new_provider", event.provider), "provider_switching",
                 f"Provider not in this source's baseline: {event.provider}")

        # Unusual hour for this source.
        if local.hour not in self._usual(ip, baseline):
            # Below the alert's count too, so a baseline built without anomalies can't
            # learn a new hour one call a day.
            self.last_flags.add("unusual_hour")
            state.unusual_today += 1
            state.unusual_hours.add(local.hour)
            if state.unusual_today >= a.min_off_hours_calls:
                hours = ", ".join(f"{h:02d}:00" for h in sorted(state.unusual_hours))
                fire(("off_hours",), "off_hours",
                     f"{state.unusual_today} call(s) today at hours this source is not normally active "
                     f"({hours} {self.tz.key})")

        # Rolling window and day-so-far volume.
        reason = self._spike(baseline, "peak_window_calls", len(state.window_calls),
                             f"calls in the last {a.usage_window_minutes} minutes")
        self._episode(state, ("usage", "window_calls"), reason,
                      lambda key, r: fire(key, "usage_increase", r))
        reason = self._spike(baseline, "calls", state.calls_today, "LLM calls so far today")
        if reason:
            fire(("usage", "calls_today"), "usage_increase", reason)

        # Switch rate over the window: alert when this many switches would be very
        # unlikely at the source's normal rate, given how few calls the window holds.
        providers = [p for _, p in state.window_calls]
        switches = sum(1 for x, y in zip(providers, providers[1:]) if x != y)
        stats = baseline.metrics.get("switch_rate")
        reason = None
        if switches >= MIN_SWITCHES and stats is not None:
            pairs = len(providers) - 1
            normal_rate = min(max(stats.median, MIN_SWITCH_RATE), 0.99)
            chance = binomial_tail(pairs, switches, normal_rate)
            if chance < SWITCH_ALPHA and switches / pairs >= a.spike_ratio * normal_rate:
                reason = (f"Provider switch rate in the last {a.usage_window_minutes} minutes: "
                          f"{switches} of {pairs} calls ({switches / pairs:.0%}) vs. typical {stats.median:.0%} "
                          f"(chance at the normal rate: {chance:.1e})")
        self._episode(state, ("switching", "window_rate"), reason,
                      lambda key, r: fire(key, "provider_switching", r))

        return alerts

    def _cold_start_event(self, state: _SourceState, event: ApiCallEvent, local: datetime, fire) -> None:
        """Fixed thresholds for sources without enough history, matching daily cold-start scoring."""
        a = self.analyzer
        if local.hour < a.work_start_hour or local.hour >= a.work_end_hour:
            fire(("off_hours",), "off_hours",
                 f"Call outside working hours ({a.work_start_hour}:00-{a.work_end_hour}:00 "
                 f"{self.tz.key}) at {local:%H:%M}")
        reason = None
        if len(state.window_calls) > a.high_usage_threshold:
            reason = (f"High LLM usage: {len(state.window_calls)} calls within {a.usage_window_minutes} "
                      f"minutes (threshold: {a.high_usage_threshold})")
        self._episode(state, ("usage", "window_calls"), reason,
                      lambda key, r: fire(key, "usage_increase", r))

    # -----------------------------------------
    # Flows
    # -----------------------------------------

    def process_flow(self, flow: FlowRecord) -> list[Alert]:
        """Score one finished connection's byte counts; return any alerts.

        Flows arrive when a connection closes, so they are attributed to the
        day and window of their start time, and alerts carry the end time.
        """
        self.last_flags = set()
        start = parse_timestamp(flow.start)
        end = parse_timestamp(flow.end) or start
        if start is None:
            return []
        ip = flow.src_ip
        baseline = self._baseline(ip)
        state = self._state.setdefault(ip, _SourceState())
        same_day = state.roll_to(start.astimezone(self.tz).date())
        if not same_day:
            # A connection from a day that's already over; daily scoring covers it.
            return []
        alerts: list[Alert] = []

        # Upload limits are fixed caps, so they apply with or without a baseline.
        limit = self.analyzer.upload_limits.get(flow.usage_type)
        if limit:
            uploaded = state.uploads_today.get(flow.usage_type, 0) + flow.bytes_up
            state.uploads_today[flow.usage_type] = uploaded
            if uploaded > limit:
                alerts.extend(self._alert(
                    state, ("upload_limit", flow.usage_type), end, ip, "upload_limit",
                    f"{uploaded / 1024 / 1024:.1f} MB uploaded to {USAGE_NAMES[flow.usage_type]} so far today "
                    f"(daily limit {limit / 1024 / 1024:.1f} MB); latest: {flow.provider}",
                    baseline,
                ))

        if baseline is None:
            # Daily cold-start scoring has no byte thresholds either.
            return alerts

        def fire(key, reason):
            alerts.extend(self._alert(state, key, end, ip, "usage_increase", reason, baseline))

        state.bytes_up_today += flow.bytes_up
        state.bytes_down_today += flow.bytes_down
        state.window_flows.append((start, flow.bytes_up, flow.bytes_down))
        newest = max(s for s, _, _ in state.window_flows)
        state.window_flows = deque(f for f in state.window_flows if newest - f[0] <= self.window)
        window_up = sum(u for _, u, _ in state.window_flows)
        window_down = sum(d for _, _, d in state.window_flows)

        minutes = self.analyzer.usage_window_minutes
        checks = (
            ("peak_window_bytes_up", window_up, f"bytes uploaded in the last {minutes} minutes"),
            ("peak_window_bytes_down", window_down, f"bytes downloaded in the last {minutes} minutes"),
            ("bytes_up", state.bytes_up_today, "bytes uploaded so far today"),
            ("bytes_down", state.bytes_down_today, "bytes downloaded so far today"),
        )
        for metric, value, label in checks:
            reason = self._spike(baseline, metric, value, label)
            if metric.startswith("peak_window"):
                self._episode(state, ("usage", metric), reason, fire)
            elif reason:
                fire(("usage", metric), reason)
        return alerts


def replay(
    events: Iterable[ApiCallEvent],
    flows: Iterable[FlowRecord] = (),
    scorer: RealtimeScorer | None = None,
) -> list[Alert]:
    """Score saved events and flows in the order a live sensor would have seen them.

    Events arrive at their timestamp; flows arrive when they end.
    """
    scorer = scorer or RealtimeScorer()
    alerts: list[Alert] = []
    for kind, _, record in _timeline(events, flows):
        if kind == 0:
            alerts.extend(scorer.process_event(record))
        else:
            alerts.extend(scorer.process_flow(record))
    return alerts


def _timeline(events: Iterable[ApiCallEvent], flows: Iterable[FlowRecord]) -> list[tuple[int, int, object]]:
    """(kind, index, record) in arrival order: events at their timestamp (kind 0), flows when they end (kind 1)."""
    timeline: list[tuple[datetime, int, int, object]] = []
    for i, e in enumerate(events):
        ts = parse_timestamp(e.timestamp)
        if ts is not None:
            timeline.append((ts, 0, i, e))
    for i, f in enumerate(flows):
        ts = parse_timestamp(f.end) or parse_timestamp(f.start)
        if ts is not None:
            timeline.append((ts, 1, i, f))
    timeline.sort(key=lambda item: (item[0], item[1]))
    return [(kind, i, record) for _, kind, i, record in timeline]


# Checks whose records are left out of a baseline built with anomalies excluded, by the first part
# of their alert key, plus "unusual_hour": any call at an hour the source's baseline doesn't cover,
# even below the off-hours alert's count. A provider new to a source ("new_provider") isn't one:
# leaving it out would keep flagging a provider the person has legitimately switched to, and the
# provider policy is what decides which providers are allowed.
ANOMALY_FLAGS = {"blocked", "unapproved", "off_hours", "unusual_hour", "usage", "switching", "upload_limit"}


def anomalous_records(
    events: list[ApiCallEvent],
    flows: list[FlowRecord],
    analyzer: BehaviorAnalyzer | None = None,
) -> tuple[set[int], set[int]]:
    """Indexes of the events and flows that failed a real-time check, for building baselines without them.

    Every record that raised an alert or kept one going counts, not only the first,
    so a spike or an off-hours spree is left out whole while the rest of that day stays.
    Calls at hours a source's baseline doesn't cover count even below the off-hours
    alert's threshold. Sources without a usable baseline are judged on fixed thresholds,
    except working hours: those would strip a night-shift worker's normal hours out of a
    first baseline.
    """
    scorer = RealtimeScorer(analyzer)
    flagged_events: set[int] = set()
    flagged_flows: set[int] = set()
    for kind, i, record in _timeline(events, flows):
        if kind == 0:
            scorer.process_event(record)
        else:
            scorer.process_flow(record)
        flags = scorer.last_flags & ANOMALY_FLAGS
        if "off_hours" in flags and scorer._baseline(record.src_ip) is None:
            flags.discard("off_hours")
        if flags:
            (flagged_events if kind == 0 else flagged_flows).add(i)
    return flagged_events, flagged_flows
