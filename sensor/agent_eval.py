"""Measures AI agent detection on simulated people and agents with realistic handshakes.

People are the behavior simulator's employees (sensor/simulate.py) for one test
week. Agents are added, each one of four kinds:

    rotating        an SDK opening a new connection per request at a steady rhythm
    bursty          an SDK sending bursts of requests within a minute
    pooled          an SDK reusing connections, reconnecting only every few minutes
                    at irregular times, which is how most API clients behave, so
                    the request timing is hidden inside long connections
    browser_driven  an agent driving a real browser at a steady rhythm

Agents are placed two ways. "own_ip" gives each agent its own address, like a
server or a new machine, with no history. "hosted" runs each agent on a
different employee's machine, so it shares that person's address and baseline;
the employee's own traffic is still there.

Everything is rendered into packets with real ClientHellos (sensor/packet_sim.py)
and run through the real sensor, connection records included, so the agent
detector sees what it would see on a network. The people's 28 baseline days are
rendered and run through the sensor the same way, and per-user baselines are
built from them, script connections included. Each source is then scored three
ways, each run on each local day of the source's traffic and flagging the source
if any day is flagged (or on the whole period at once, with timing_window="all"):

    timing     the timing signals of sensor/agent_detector.py only
    script     any LLM connection from a script-type client, with no baseline,
               the raw TLS fingerprint signal (sensor/fingerprint.py)
    combined   the full detector: timing plus script use judged against the
               source's own baseline

The agents are designed, not observed, so the results show how each signal
behaves on each kind of traffic, not real-world rates.

Usage:
    python -m sensor.agent_eval
    python -m sensor.agent_eval --company medium --condition doh --csv agents.csv
"""

from __future__ import annotations

import argparse
import csv
import random
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from sensor.agent_detector import SIGNAL_POINTS, TIMING_SIGNALS, AgentDetector
from sensor.baseline import UserBaseline, build_baselines
from sensor.capture import events_from_pcap
from sensor.detector import ApiCallEvent
from sensor.fingerprint import BROWSER, SCRIPT
from sensor.flows import FlowRecord, FlowTracker
from sensor.packet_sim import CONDITIONS, render, write_pcap
from sensor.simulate import COMPANIES, simulate

AGENT_KINDS = ("rotating", "bursty", "pooled", "browser_driven")
PLACEMENTS = ("own_ip", "hosted")
HANDSHAKE_METHODS = {"tls_sni", "quic_sni"}

API_HOSTS = (("openai", "api.openai.com"), ("anthropic", "api.anthropic.com"))
WEB_HOSTS = (("openai", "chatgpt.com"), ("anthropic", "claude.ai"))


@dataclass
class Source:
    src_ip: str
    population: str
    is_agent: bool
    calls: list[ApiCallEvent] = field(default_factory=list)
    # For an agent on an employee's machine, that employee's profile.
    host: str = ""


@dataclass
class SourceScore:
    src_ip: str
    population: str
    is_agent: bool
    timing_flag: bool
    script_flag: bool
    combined_flag: bool
    connections: int
    script_connections: int
    browser_connections: int
    signals: list[str]
    host: str = ""


def _call(src: str, when: datetime, provider: str, hostname: str, usage_type: str) -> ApiCallEvent:
    return ApiCallEvent(
        timestamp=when.astimezone(timezone.utc).isoformat(),
        src_ip=src,
        dst_ip="203.0.113.10",
        dst_port=443,
        hostname=hostname,
        provider=provider,
        usage_type=usage_type,
        detection_method="tls_sni",
        packet_bytes=0,
    )


def _agent_calls(kind: str, src: str, days: list[date], tz: ZoneInfo, rng: random.Random) -> list[ApiCallEvent]:
    usage_type = "web" if kind == "browser_driven" else "api"
    provider, hostname = rng.choice(WEB_HOSTS if usage_type == "web" else API_HOSTS)
    calls = []
    for day in rng.sample(days, k=min(3, len(days))):
        start = datetime.combine(day, time(hour=rng.randint(9, 15), minute=rng.randint(0, 59)), tzinfo=tz)
        if kind in ("rotating", "browser_driven"):
            interval = rng.uniform(15, 90) if kind == "rotating" else rng.uniform(30, 60)
            end = start + timedelta(hours=rng.uniform(1, 2))
            t = start
            while t < end:
                calls.append(_call(src, t, provider, hostname, usage_type))
                t += timedelta(seconds=interval * rng.uniform(0.9, 1.1))
        elif kind == "bursty":
            t = start
            for _ in range(rng.randint(3, 5)):
                for _ in range(rng.randint(12, 20)):
                    calls.append(_call(src, t + timedelta(seconds=rng.uniform(0, 40)), provider, hostname, usage_type))
                t += timedelta(minutes=rng.uniform(30, 90))
        else:
            end = start + timedelta(hours=rng.uniform(2, 4))
            t = start
            while t < end:
                calls.append(_call(src, t, provider, hostname, usage_type))
                t += timedelta(minutes=rng.uniform(5, 20))
    return sorted(calls, key=lambda c: c.timestamp)


def build_population(company: str = "small", users: int | None = None, agents_per_kind: int = 10,
                     seed: int = 690, test_days: int = 7,
                     placement: str = "own_ip", start: date | None = None) -> tuple[list[Source], list[date], str]:
    """Simulated employees plus agents of each kind, as call lists per source.

    With placement="hosted", each agent runs on a different employee's machine: that
    employee's source becomes the agent's, carrying both the person's and the agent's calls.
    start moves the simulation's first baseline day (the simulator's default otherwise).
    """
    if placement not in PLACEMENTS:
        raise ValueError(f"Unknown placement: {placement}")
    data = simulate(users=users, test_days=test_days, seed=seed, company=company,
                    **({"start": start} if start else {}))
    tz = ZoneInfo(data.timezone)
    profiles = {u.src_ip: u.profile.name for u in data.users}
    people: dict[str, Source] = {}
    for call in data.test_events:
        source = people.setdefault(call.src_ip, Source(call.src_ip, f"person:{profiles[call.src_ip]}", False))
        source.calls.append(call)

    rng = random.Random(f"{seed}:agents")
    kinds = [kind for kind in AGENT_KINDS for _ in range(agents_per_kind)]
    if placement == "hosted":
        if len(kinds) > len(people):
            raise ValueError(f"{len(kinds)} hosted agents need at least that many people; got {len(people)}")
        hosts = random.Random(f"{seed}:hosts").sample(sorted(people), k=len(kinds))
    agents = []
    for n, kind in enumerate(kinds):
        k, i = divmod(n, agents_per_kind)
        if placement == "hosted":
            person = people.pop(hosts[n])
            calls = _agent_calls(kind, person.src_ip, data.test_days, tz, rng)
            agents.append(Source(person.src_ip, f"agent:{kind}", True,
                                 sorted(person.calls + calls, key=lambda c: c.timestamp),
                                 host=person.population.removeprefix("person:")))
        else:
            src = f"10.99.{k}.{i + 10}"
            agents.append(Source(src, f"agent:{kind}", True, _agent_calls(kind, src, data.test_days, tz, rng)))
    return [*people.values(), *agents], data.test_days, data.timezone


def run_sensor(sources: list[Source], condition: str = "plain", seed: int = 690,
               trap_rate: float = 0.25) -> tuple[list[ApiCallEvent], list[FlowRecord]]:
    """Render every source's calls with real ClientHellos and run the sensor, with flow tracking."""
    return _run_calls([c for s in sources for c in s.calls], condition, seed, trap_rate)


def _run_calls(calls: list[ApiCallEvent], condition: str, seed: int,
               trap_rate: float) -> tuple[list[ApiCallEvent], list[FlowRecord]]:
    traffic = render(calls, condition, seed=seed, trap_rate=trap_rate)
    flows: list[FlowRecord] = []
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"agents-{condition}.pcap"
        write_pcap(traffic, str(path))
        events = list(events_from_pcap(str(path), flows=FlowTracker(), on_flow=flows.append))
    return events, flows


def people_baselines(company: str = "small", users: int | None = None, seed: int = 690, test_days: int = 7,
                     condition: str = "plain", trap_rate: float = 0.25) -> dict[str, UserBaseline]:
    """Per-user baselines from the people's baseline days, run through the sensor so they hold script use.

    The same seed gives each person the same browser and script client as in the test days.
    """
    data = simulate(users=users, test_days=test_days, seed=seed, company=company)
    events, flows = _run_calls(data.baseline_events, condition, seed, trap_rate)
    return build_baselines(events, flows, tz=ZoneInfo(data.timezone))


def _local_day(timestamp: str, tz: ZoneInfo) -> date:
    return datetime.fromisoformat(timestamp).astimezone(tz).date()


def _timing_flag(signals: list[str], detector: AgentDetector) -> bool:
    return sum(SIGNAL_POINTS[s] for s in signals if s in TIMING_SIGNALS) >= detector.likely_threshold


def detector_results(events: list[ApiCallEvent], flows: list[FlowRecord], detector: AgentDetector,
                     tz: ZoneInfo, window: str = "day") -> dict[str, tuple[bool, bool, list[str]]]:
    """Per source: whether the timing signals alone flag it, whether the full detector does, and its signals.

    window="day" runs the detector on each local day separately and flags a source
    if any day is flagged; window="all" runs it once over the whole period.
    """
    if window == "all":
        return {r.src_ip: (_timing_flag(r.signals, detector), r.agent_likely, list(r.signals))
                for r in detector.analyze(events, flows)}
    days: dict[tuple[str, date], tuple[list[ApiCallEvent], list[FlowRecord]]] = defaultdict(lambda: ([], []))
    for event in events:
        days[(event.src_ip, _local_day(event.timestamp, tz))][0].append(event)
    for flow in flows:
        days[(flow.src_ip, _local_day(flow.start, tz))][1].append(flow)
    out: dict[str, tuple[bool, bool, list[str]]] = {}
    for (src, _), (day_events, day_flows) in days.items():
        for r in detector.analyze(day_events, day_flows):
            timing, combined, signals = out.get(src, (False, False, []))
            out[src] = (timing or _timing_flag(r.signals, detector), combined or r.agent_likely,
                        sorted(set(signals) | set(r.signals)))
    return out


def score_sources(sources: list[Source], events: list[ApiCallEvent], flows: list[FlowRecord],
                  detector: AgentDetector | None = None, tz: ZoneInfo = ZoneInfo("America/New_York"),
                  timing_window: str = "day") -> list[SourceScore]:
    """Score each source by timing alone, by the raw script fingerprint, and by the full detector."""
    detector = detector or AgentDetector(timezone=tz.key)
    results = detector_results(events, flows, detector, tz, timing_window)
    by_src: dict[str, list[ApiCallEvent]] = defaultdict(list)
    for event in events:
        if event.detection_method in HANDSHAKE_METHODS:
            by_src[event.src_ip].append(event)

    scores = []
    for source in sources:
        handshakes = by_src.get(source.src_ip, [])
        timing, combined, signals = results.get(source.src_ip, (False, False, []))
        scripts = sum(1 for e in handshakes if e.client_type == SCRIPT)
        scores.append(SourceScore(
            src_ip=source.src_ip,
            population=source.population,
            is_agent=source.is_agent,
            timing_flag=timing,
            script_flag=scripts > 0,
            combined_flag=combined,
            connections=len(handshakes),
            script_connections=scripts,
            browser_connections=sum(1 for e in handshakes if e.client_type == BROWSER),
            signals=signals,
            host=source.host,
        ))
    return scores


def summarize(scores: list[SourceScore]) -> list[dict]:
    """Per population: sources and how many each method flags."""
    groups: dict[str, list[SourceScore]] = defaultdict(list)
    for s in scores:
        groups[s.population].append(s)
    rows = []
    for population in sorted(groups, key=lambda p: (not p.startswith("agent"), p)):
        members = groups[population]
        rows.append({
            "population": population,
            "sources": len(members),
            "timing": sum(s.timing_flag for s in members),
            "script": sum(s.script_flag for s in members),
            "combined": sum(s.combined_flag for s in members),
            "script_share": (
                sum(s.script_connections for s in members) / max(1, sum(s.connections for s in members))
            ),
        })
    return rows


def _pct(n: int, total: int) -> str:
    return f"{n}/{total} ({n / total:.0%})" if total else "-"


COLUMNS = (("timing", "Timing only", 16), ("script", "Script fingerprint", 18), ("combined", "Combined", 14))


def print_summary(rows: list[dict], header: str) -> None:
    print(f"\n{header}\n")
    print(f"{'Population':<26} {'Sources':>7}  " + "  ".join(f"{name:>{w}}" for _, name, w in COLUMNS)
          + f"  {'Script share':>12}")
    for r in rows:
        n = r["sources"]
        print(f"{r['population']:<26} {n:>7}  " + "  ".join(f"{_pct(r[k], n):>{w}}" for k, _, w in COLUMNS)
              + f"  {r['script_share']:>12.0%}")
    agents = [r for r in rows if r["population"].startswith("agent")]
    people = [r for r in rows if r["population"].startswith("person")]
    print()
    for label, group in (("All agents (caught)", agents), ("All people (flagged)", people)):
        if not group:
            continue
        total = sum(r["sources"] for r in group)
        print(f"{label:<26} {total:>7}  " + "  ".join(
            f"{_pct(sum(r[k] for r in group), total):>{w}}" for k, _, w in COLUMNS
        ))


def print_by_host(scores: list[SourceScore]) -> None:
    """Hosted agents caught by the full detector, by the profile of the employee they ran on."""
    hosts: dict[str, list[SourceScore]] = defaultdict(list)
    for s in scores:
        if s.is_agent and s.host:
            hosts[s.host].append(s)
    if hosts:
        print("\nHosted agents caught by the combined detector, by host profile: " + ", ".join(
            f"{host} {_pct(sum(s.combined_flag for s in members), len(members))}"
            for host, members in sorted(hosts.items())
        ))


def write_csv(scores: list[tuple[str, SourceScore]], path: str | Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["placement", "src_ip", "population", "host", "is_agent", "timing_flag", "script_flag",
                         "combined_flag", "connections", "script_connections", "browser_connections", "signals"])
        for placement, s in scores:
            writer.writerow([placement, s.src_ip, s.population, s.host, s.is_agent, s.timing_flag, s.script_flag,
                             s.combined_flag, s.connections, s.script_connections, s.browser_connections,
                             ";".join(s.signals)])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure agent detection on simulated people and agents")
    parser.add_argument("--company", choices=sorted(COMPANIES), default="small")
    parser.add_argument("--users", type=int, help="Override the company's user count")
    parser.add_argument("--agents-per-kind", type=int, default=10)
    parser.add_argument("--condition", choices=CONDITIONS, default="plain")
    parser.add_argument("--seed", type=int, default=690)
    parser.add_argument("--test-days", type=int, default=7)
    parser.add_argument("--timing-window", choices=("day", "all"), default="day",
                        help="Run the detector per local day (default) or once over the whole period")
    parser.add_argument("--placement", choices=(*PLACEMENTS, "both"), default="both",
                        help="Agents on their own addresses, on employees' machines, or both (default)")
    parser.add_argument("--csv", help="Write per-source scores to this CSV file")
    args = parser.parse_args(argv)

    baselines = people_baselines(args.company, args.users, args.seed, args.test_days, args.condition)
    rows: list[tuple[str, SourceScore]] = []
    for placement in PLACEMENTS if args.placement == "both" else (args.placement,):
        sources, _, tz_name = build_population(args.company, args.users, args.agents_per_kind, args.seed,
                                               args.test_days, placement)
        events, flows = run_sensor(sources, args.condition, args.seed)
        detector = AgentDetector(baselines=baselines, timezone=tz_name)
        scores = score_sources(sources, events, flows, detector, ZoneInfo(tz_name), args.timing_window)
        people = sum(1 for s in sources if not s.is_agent)
        where = "on their own addresses" if placement == "own_ip" else "on employees' machines"
        print_summary(
            summarize(scores),
            f"Agent detection: {args.company} company ({people} people without an agent) plus "
            f"{args.agents_per_kind} agents of each kind {where}, condition {args.condition}, "
            f"per {args.timing_window if args.timing_window == 'day' else 'whole period'}, seed {args.seed}",
        )
        print_by_host(scores)
        rows.extend((placement, s) for s in scores)
    if args.csv:
        write_csv(rows, args.csv)
        print(f"\nWrote {args.csv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
