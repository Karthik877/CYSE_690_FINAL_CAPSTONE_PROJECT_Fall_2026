"""AI agent activity detection module.

Analyzes LLM-related network traffic for patterns associated with
automated activity, including regular request intervals,
high-frequency bursts, and sustained usage.

Uses DNS, TLS, and QUIC metadata to generate explainable
agent-likelihood scores.

Timing comes from flow start times when flows are available: each flow is
one real connection. Detection events are only a fallback, because the
sensor keeps at most one event per source and provider per dedup window
(5 seconds by default). Rapid traffic of any kind comes out of that as
evenly spaced events, which would look like regular, bursty automation.

Known limit: a client that reuses one connection for many requests, as most
API clients do, produces a single flow, so its request timing is not visible
here. Measuring requests inside a connection needs packet-level analysis.

The TLS fingerprint covers that gap: each handshake is tagged as a browser or
a script (sensor/fingerprint.py). Scripts alone can't mean "agent", since every
developer and API user runs them, so script use is judged against the source's
own baseline, one local day at a time:

    new_script_client   script connections from a source whose fingerprinted
                        history has none
    script_increase     well above the source's usual script connections, by
                        the same spike rule daily scoring uses
    script_client       script connections from a source with no fingerprinted
                        history to compare against; weaker, since a new
                        developer looks the same
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime
from statistics import mean, pstdev
from zoneinfo import ZoneInfo

from sensor.analytics import spike_reason
from sensor.baseline import SCRIPT_METRIC, UserBaseline, parse_timestamp
from sensor.detector import ApiCallEvent
from sensor.fingerprint import SCRIPT
from sensor.flows import FlowRecord

TIMING_FROM_FLOWS = "flows"
TIMING_FROM_EVENTS = "events"

SIGNAL_POINTS = {
    "regular_timing": 40,
    "high_frequency_burst": 35,
    "sustained_activity": 25,
    # Script use this source has never shown, or far more of it than usual,
    # is enough on its own.
    "new_script_client": 60,
    "script_increase": 60,
    # With nothing to compare against, a script needs a timing signal too.
    "script_client": 30,
}
TIMING_SIGNALS = ("regular_timing", "high_frequency_burst", "sustained_activity")


def _times(values: list[str]) -> list[datetime]:
    """Parse and sort timestamps, skipping unparseable ones like the rest of the sensor does."""
    return sorted(t for t in (parse_timestamp(v) for v in values) if t is not None)


@dataclass
class AgentDetectionResult:
    src_ip: str
    score: int
    agent_likely: bool
    signals: list[str]
    evidence: list[str]
    event_count: int
    flow_count: int
    # Which observations the timing signals used: "flows" (one per
    # connection) or "events" (deduplicated detections, less reliable).
    timing_source: str = TIMING_FROM_FLOWS


class AgentDetector:
    """Conservative, explainable automation-pattern heuristic.

    Scores are preliminary heuristics and require simulation calibration.
    Timing uses flow starts when the source has flows; otherwise it falls
    back to detection events, excluding DNS observations when connection-level
    observations exist for the same source.

    Script signals need fingerprinted handshakes and are judged against
    baselines when given (see sensor/baseline.py). A baseline counts only with
    at least min_fingerprint_days fingerprinted days, so one built before
    fingerprinting is treated as no history.
    """

    def __init__(
        self,
        min_events: int = 6,
        regularity_cv: float = 0.25,
        burst_count: int = 10,
        burst_seconds: int = 60,
        sustained_minutes: int = 30,
        likely_threshold: int = 60,
        baselines: dict[str, UserBaseline] | None = None,
        timezone: str = "America/New_York",
        min_script_connections: int = 5,
        min_fingerprint_days: int = 5,
        z_threshold: float = 3.5,
        spike_ratio: float = 2.0,
    ) -> None:
        if min_events < 3 or burst_count < 2 or burst_seconds <= 0:
            raise ValueError("Invalid agent detection thresholds")
        if not 0 < regularity_cv < 1 or sustained_minutes <= 0:
            raise ValueError("Invalid agent detection thresholds")
        if not 0 <= likely_threshold <= 100:
            raise ValueError("Invalid likelihood threshold")
        if min_script_connections < 1 or min_fingerprint_days < 1:
            raise ValueError("Invalid script signal thresholds")

        self.min_events = min_events
        self.regularity_cv = regularity_cv
        self.burst_count = burst_count
        self.burst_seconds = burst_seconds
        self.sustained_minutes = sustained_minutes
        self.likely_threshold = likely_threshold
        self.baselines = baselines or {}
        self.timezone = ZoneInfo(timezone)
        self.min_script_connections = min_script_connections
        self.min_fingerprint_days = min_fingerprint_days
        self.z_threshold = z_threshold
        self.spike_ratio = spike_ratio

    def _script_signal(self, src_ip: str, events: list[ApiCallEvent]) -> tuple[str, str] | None:
        """The strongest script signal on any local day for this source, with its evidence, or None."""
        per_day: dict[date, int] = defaultdict(int)
        for event in events:
            ts = parse_timestamp(event.timestamp)
            if ts is not None and event.client_type == SCRIPT:
                per_day[ts.astimezone(self.timezone).date()] += 1

        baseline = self.baselines.get(src_ip)
        if baseline is not None and baseline.fingerprint_days < self.min_fingerprint_days:
            baseline = None

        found: list[tuple[str, str]] = []
        for day, count in sorted(per_day.items()):
            if count < self.min_script_connections:
                continue
            if baseline is None:
                found.append(("script_client", (
                    f"{count} connections from script clients on {day}; "
                    "no fingerprinted baseline for this source to compare against"
                )))
            elif not baseline.script_days:
                found.append(("new_script_client", (
                    f"{count} connections from script clients on {day}; none in this source's "
                    f"{baseline.fingerprint_days} fingerprinted baseline days"
                )))
            else:
                reason = spike_reason(baseline, SCRIPT_METRIC, count, self.z_threshold, self.spike_ratio)
                if reason:
                    found.append(("script_increase", f"{reason} on {day}"))
        return max(found, key=lambda f: SIGNAL_POINTS[f[0]], default=None)

    def _has_sustained_activity(self, timestamps: list[datetime]) -> bool:
        """Require observations in consecutive five-minute windows.

        A long gap between occasional observations is not sustained activity.
        Windows are aligned to the first observation for this source.
        """
        if len(timestamps) < self.min_events:
            return False

        window_seconds = 300
        required_windows = max(
            1,
            -(-self.sustained_minutes * 60 // window_seconds),
        )

        first_time = min(timestamps)
        occupied_windows = {
            int((timestamp - first_time).total_seconds() // window_seconds)
            for timestamp in timestamps
        }

        return any(
            all(
                start + offset in occupied_windows
                for offset in range(required_windows)
            )
            for start in occupied_windows
        )

    def analyze(
        self,
        events: list[ApiCallEvent],
        flows: list[FlowRecord] | None = None,
    ) -> list[AgentDetectionResult]:
        by_ip: dict[str, list[ApiCallEvent]] = defaultdict(list)
        flows_by_ip: dict[str, list[FlowRecord]] = defaultdict(list)

        for event in events:
            by_ip[event.src_ip].append(event)

        for flow in flows or []:
            flows_by_ip[flow.src_ip].append(flow)

        results: list[AgentDetectionResult] = []

        for src_ip in sorted(set(by_ip) | set(flows_by_ip)):
            source_events = by_ip[src_ip]
            source_flows = flows_by_ip[src_ip]

            if source_flows:
                timing_source = TIMING_FROM_FLOWS
                times = _times([flow.start for flow in source_flows])
            else:
                timing_source = TIMING_FROM_EVENTS
                connection_events = [
                    event
                    for event in source_events
                    if event.detection_method in ("tls_sni", "quic_sni")
                ]
                observed = (
                    connection_events if connection_events else source_events
                )
                times = _times([event.timestamp for event in observed])

            signals: list[str] = []
            evidence: list[str] = []

            if len(times) >= self.min_events:
                intervals = [
                    (b - a).total_seconds()
                    for a, b in zip(times, times[1:])
                ]

                # Simultaneous detections should not manufacture regularity.
                if intervals and all(delta > 0 for delta in intervals):
                    avg = mean(intervals)
                    cv = pstdev(intervals) / avg

                    if cv <= self.regularity_cv:
                        signals.append("regular_timing")
                        evidence.append(
                            f"Inter-{_unit(timing_source)} timing CV={cv:.2f}"
                        )

                left = 0
                max_burst = 0

                for right, timestamp in enumerate(times):
                    while (
                        timestamp - times[left]
                    ).total_seconds() > self.burst_seconds:
                        left += 1

                    max_burst = max(
                        max_burst,
                        right - left + 1,
                    )

                if max_burst >= self.burst_count:
                    signals.append("high_frequency_burst")
                    evidence.append(
                        f"{max_burst} {_unit(timing_source)}s within "
                        f"{self.burst_seconds}s"
                    )

                # People often work with an LLM for 30+ minutes straight; what
                # looks automated is a regular rhythm that keeps going. On
                # simulated people, sustained activity alone fired for 32 of 50.
                if "regular_timing" in signals and self._has_sustained_activity(times):
                    signals.append("sustained_activity")
                    evidence.append(
                        "Regular activity in consecutive 5-minute windows "
                        f"for {self.sustained_minutes} minutes"
                    )

            script = self._script_signal(src_ip, source_events)
            if script:
                signals.append(script[0])
                evidence.append(script[1])

            score = sum(SIGNAL_POINTS[s] for s in signals)
            results.append(
                AgentDetectionResult(
                    src_ip=src_ip,
                    score=min(score, 100),
                    agent_likely=score >= self.likely_threshold,
                    signals=signals,
                    evidence=evidence,
                    event_count=len(source_events),
                    flow_count=len(source_flows),
                    timing_source=timing_source,
                )
            )

        return results


def _unit(timing_source: str) -> str:
    return "connection" if timing_source == TIMING_FROM_FLOWS else "event"
