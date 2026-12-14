"""Synthetic LLM usage generator and evaluator for the behavior analytics model.

The team's pcaps cover minutes of traffic, but a per-user baseline needs weeks.
This module simulates a company's users over a baseline period, injects
labeled anomalies into a later test period, and measures how well the
analyzer finds them: detection rate, false positive rate, and detection time,
three of the project's success metrics.

Three company sizes are built in. Larger companies differ in mix as well as
size: more developers calling APIs and more 24/7 shift staff, fewer people who
only use a chat site now and then.

    small    50 users   mostly occasional browser users, no night shift
    medium  500 users   balanced mix with some shift staff
    large  5000 users   more developers and round-the-clock operations

Each simulated user gets their own random generator, so a user's traffic is
the same whether the company is generated all at once, one user at a time,
or in parallel. Evaluation runs one user at a time across CPU cores, which
keeps memory flat even for the large company (about 3 million events).

The simulated data is only as realistic as the profiles below. It checks that
the model behaves as designed; it doesn't prove real-world accuracy.

Usage:
    python -m sensor.simulate evaluate --company medium
    python -m sensor.simulate generate --company small --out-dir sim/
"""

from __future__ import annotations

import argparse
import json
import os
import random
import statistics
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from sensor.analytics import BehaviorAnalyzer
from sensor.baseline import build_baselines, parse_timestamp, save_baselines
from sensor.detector import ApiCallEvent
from sensor.flows import FlowRecord
from sensor.realtime import RealtimeScorer, replay

ANOMALY_TYPES = ("usage_increase", "token_increase", "off_hours", "provider_switching")

# Anomaly type -> analyzer signal expected to catch it. Token usage shows up as
# byte volume, which the analyzer reports under usage_increase.
EXPECTED_SIGNAL = {
    "usage_increase": "usage_increase",
    "token_increase": "usage_increase",
    "off_hours": "off_hours",
    "provider_switching": "provider_switching",
}

HOSTS = {
    ("openai", "api"): "api.openai.com",
    ("openai", "web"): "chatgpt.com",
    ("anthropic", "api"): "api.anthropic.com",
    ("anthropic", "web"): "claude.ai",
    ("google", "api"): "generativelanguage.googleapis.com",
    ("google", "web"): "gemini.google.com",
    ("mistral", "api"): "api.mistral.ai",
    ("deepseek", "web"): "chat.deepseek.com",
    ("x_ai", "web"): "grok.com",
    ("perplexity", "web"): "perplexity.ai",
}

# Providers a user switches to in a provider_switching anomaly, if unused before.
UNUSUAL_PROVIDERS = [("deepseek", "web"), ("x_ai", "web"), ("perplexity", "web"), ("mistral", "api")]


@dataclass(frozen=True)
class Profile:
    """A kind of normal user."""

    name: str
    start_hour: float
    end_hour: float  # may exceed 24 for shifts that cross midnight
    calls_per_day: tuple[int, int]
    providers: tuple[tuple[str, str, float], ...]  # (provider, usage_type, weight)
    kb_up: tuple[int, int]
    kb_down: tuple[int, int]
    active_weekdays: tuple[int, ...] = (0, 1, 2, 3, 4)
    active_probability: float = 0.95


PROFILES = [
    Profile("developer_api", 9, 17.5, (30, 60), (("openai", "api", 0.85), ("anthropic", "api", 0.15)), (4, 30), (8, 80)),
    Profile("light_web", 10, 16, (3, 10), (("openai", "web", 1.0),), (20, 120), (150, 600)),
    Profile("night_shift", 22, 30, (15, 30), (("anthropic", "web", 1.0),), (10, 80), (100, 400),
            active_weekdays=(0, 1, 2, 3, 4, 5)),
    Profile("researcher_multi", 8, 18, (15, 35),
            (("openai", "web", 0.4), ("anthropic", "web", 0.35), ("google", "web", 0.25)), (10, 60), (100, 500)),
    Profile("part_time", 12, 17, (5, 15), (("google", "api", 1.0),), (3, 20), (6, 40),
            active_weekdays=(0, 2, 4), active_probability=0.8),
]
PROFILES_BY_NAME = {p.name: p for p in PROFILES}


@dataclass(frozen=True)
class Company:
    name: str
    users: int
    mix: dict[str, float]  # profile name -> share of users


COMPANIES = {
    "small": Company("small", 50, {
        "light_web": 0.50, "researcher_multi": 0.25, "developer_api": 0.15, "part_time": 0.10,
    }),
    "medium": Company("medium", 500, {
        "light_web": 0.40, "developer_api": 0.25, "researcher_multi": 0.15,
        "part_time": 0.10, "night_shift": 0.10,
    }),
    "large": Company("large", 5000, {
        "light_web": 0.35, "developer_api": 0.30, "night_shift": 0.15,
        "researcher_multi": 0.10, "part_time": 0.10,
    }),
}


@dataclass(frozen=True)
class SimUser:
    src_ip: str
    profile: Profile
    scale: float  # per-user volume multiplier so users of one profile differ


Call = tuple[ApiCallEvent, FlowRecord]


@dataclass
class UserData:
    """One simulated user's baseline period, test period, and anomaly labels."""

    user: SimUser
    baseline_calls: list[Call]
    test_calls: list[Call]
    labels: dict[str, tuple[str, datetime]]  # day -> (anomaly type, first anomalous call)


@dataclass
class SimulatedData:
    users: list[SimUser]
    baseline_events: list[ApiCallEvent]
    baseline_flows: list[FlowRecord]
    test_events: list[ApiCallEvent]
    test_flows: list[FlowRecord]
    labels: dict[tuple[str, str], str]  # (src_ip, day) -> anomaly type
    test_days: list[date]
    timezone: str
    user_data: list[UserData] = field(default_factory=list, repr=False)


@dataclass(frozen=True)
class SimConfig:
    baseline_days: int = 28
    test_days: int = 7
    anomaly_rate: float = 0.3
    seed: int = 690
    tz_name: str = "America/New_York"
    start: date = date(2026, 8, 3)


def _ip(index: int) -> str:
    return f"10.{20 + index // 250}.{index % 250 + 1}.10"


def make_users(count: int | None = None, company: str | None = None, seed: int = 690) -> list[SimUser]:
    """Build the user roster for a company preset, or count users with an even profile mix."""
    rng = random.Random(f"{seed}:roster")
    if company:
        spec = COMPANIES[company]
        count = spec.users if count is None else count
        # Largest-remainder rounding so profile counts add up to exactly count.
        raw = {name: share * count for name, share in spec.mix.items()}
        counts = {name: int(v) for name, v in raw.items()}
        for name in sorted(raw, key=lambda n: raw[n] - counts[n], reverse=True)[: count - sum(counts.values())]:
            counts[name] += 1
        profiles = [PROFILES_BY_NAME[name] for name, n in counts.items() for _ in range(n)]
        rng.shuffle(profiles)
    else:
        count = 20 if count is None else count
        profiles = [PROFILES[i % len(PROFILES)] for i in range(count)]
    return [SimUser(src_ip=_ip(i), profile=p, scale=rng.uniform(0.7, 1.3)) for i, p in enumerate(profiles)]


def _pick(options: tuple[tuple[str, str, float], ...], rng: random.Random) -> tuple[str, str]:
    provider, usage, _ = rng.choices(options, weights=[w for _, _, w in options])[0]
    return provider, usage


def _call(user: SimUser, when: datetime, provider: str, usage_type: str, kb_up: float, kb_down: float) -> Call:
    hostname = HOSTS[(provider, usage_type)]
    ts = when.astimezone(timezone.utc)
    duration = timedelta(seconds=max(1.0, kb_down / 40))
    event = ApiCallEvent(
        timestamp=ts.isoformat(),
        src_ip=user.src_ip,
        dst_ip="203.0.113.10",
        dst_port=443,
        hostname=hostname,
        provider=provider,
        usage_type=usage_type,
        detection_method="tls_sni",
        packet_bytes=571,
    )
    flow = FlowRecord(
        start=ts.isoformat(),
        end=(ts + duration).isoformat(),
        src_ip=user.src_ip,
        dst_ip="203.0.113.10",
        dst_port=443,
        protocol="tcp",
        hostname=hostname,
        provider=provider,
        usage_type=usage_type,
        bytes_up=int(kb_up * 1024),
        bytes_down=int(kb_down * 1024),
        packets=max(4, int((kb_up + kb_down) / 1.4)),
    )
    return event, flow


def _normal_day(user: SimUser, day: date, tz: ZoneInfo, rng: random.Random) -> list[Call]:
    p = user.profile
    if day.weekday() not in p.active_weekdays or rng.random() > p.active_probability:
        return []
    lo, hi = p.calls_per_day
    n = max(1, round(rng.randint(lo, hi) * user.scale))
    start = datetime(day.year, day.month, day.day, tzinfo=tz)
    calls = []
    for _ in range(n):
        offset_h = rng.uniform(p.start_hour, p.end_hour)
        provider, usage = _pick(p.providers, rng)
        calls.append(_call(user, start + timedelta(hours=offset_h), provider, usage,
                           rng.uniform(*p.kb_up), rng.uniform(*p.kb_down)))
    return calls


def _inject(kind: str, user: SimUser, day: date, tz: ZoneInfo, rng: random.Random) -> list[Call]:
    """Return the extra calls for one anomaly on a user's day."""
    p = user.profile
    start = datetime(day.year, day.month, day.day, tzinfo=tz)
    lo, hi = p.calls_per_day
    typical = (lo + hi) / 2 * user.scale
    extra = []

    def at(hour: float, room: float = 0.0) -> datetime:
        # Keep the anomaly on the labeled day, even for shifts that cross midnight.
        return start + timedelta(hours=min(hour % 24, 24 - room))

    if kind == "usage_increase":
        # A concentrated burst: three to five times a normal day's calls in two hours.
        burst_start = at(rng.uniform(p.start_hour, max(p.start_hour, p.end_hour - 2)), room=2.1)
        for _ in range(round(typical * rng.uniform(3, 5))):
            provider, usage = _pick(p.providers, rng)
            extra.append(_call(user, burst_start + timedelta(minutes=rng.uniform(0, 120)), provider, usage,
                               rng.uniform(*p.kb_up), rng.uniform(*p.kb_down)))

    elif kind == "token_increase":
        # Roughly normal call count, but large uploads, such as pasting documents or code bases.
        for _ in range(rng.randint(4, 8)):
            provider, usage = _pick(p.providers, rng)
            extra.append(_call(user, at(rng.uniform(p.start_hour, p.end_hour), room=0.1), provider,
                               usage, rng.uniform(1500, 4000), rng.uniform(*p.kb_down) * 3))

    elif kind == "off_hours":
        # A session 12 hours away from this user's normal working window.
        midpoint = (p.start_hour + p.end_hour) / 2 + 12
        for _ in range(rng.randint(6, 15)):
            provider, usage = _pick(p.providers, rng)
            extra.append(_call(user, at(midpoint + rng.uniform(-1, 1), room=0.1), provider, usage,
                               rng.uniform(*p.kb_up), rng.uniform(*p.kb_down)))

    elif kind == "provider_switching":
        # Hopping between normal and never-used providers in one session.
        own = [(prov, usage) for prov, usage, _ in p.providers]
        unused = [pu for pu in UNUSUAL_PROVIDERS if pu[0] not in {prov for prov, _ in own}]
        rotation = own + rng.sample(unused, 2)
        session = at(rng.uniform(p.start_hour, max(p.start_hour, p.end_hour - 1)), room=1.0)
        for i in range(rng.randint(8, 14)):
            provider, usage = rotation[i % len(rotation)]
            extra.append(_call(user, session + timedelta(minutes=4 * i), provider, usage,
                               rng.uniform(*p.kb_up), rng.uniform(*p.kb_down)))

    return extra


def simulate_user(user: SimUser, config: SimConfig) -> UserData:
    """Generate one user's traffic. Depends only on the user and config, not on other users."""
    rng = random.Random(f"{config.seed}:{user.src_ip}")
    tz = ZoneInfo(config.tz_name)

    baseline_calls: list[Call] = []
    for offset in range(config.baseline_days):
        baseline_calls.extend(_normal_day(user, config.start + timedelta(days=offset), tz, rng))

    test_calls: list[Call] = []
    labels = {}
    for i in range(config.test_days):
        day = config.start + timedelta(days=config.baseline_days + i)
        calls = _normal_day(user, day, tz, rng)
        if rng.random() < config.anomaly_rate:
            kind = rng.choice(ANOMALY_TYPES)
            extra = _inject(kind, user, day, tz, rng)
            first = min(parse_timestamp(e.timestamp) for e, _ in extra)
            labels[day.isoformat()] = (kind, first)
            calls += extra
        test_calls.extend(calls)

    return UserData(user, baseline_calls, test_calls, labels)


def simulate(
    users: int | None = None,
    baseline_days: int = 28,
    test_days: int = 7,
    anomaly_rate: float = 0.3,
    seed: int = 690,
    tz_name: str = "America/New_York",
    start: date = date(2026, 8, 3),
    company: str | None = None,
) -> SimulatedData:
    """Generate a whole company in memory. For the large company, prefer evaluate_company()."""
    config = SimConfig(baseline_days, test_days, anomaly_rate, seed, tz_name, start)
    roster = make_users(users, company, seed)
    user_data = [simulate_user(u, config) for u in roster]

    def flat(attr: str, idx: int) -> list:
        return [call[idx] for ud in user_data for call in getattr(ud, attr)]

    return SimulatedData(
        users=roster,
        baseline_events=flat("baseline_calls", 0),
        baseline_flows=flat("baseline_calls", 1),
        test_events=flat("test_calls", 0),
        test_flows=flat("test_calls", 1),
        labels={(ud.user.src_ip, d): kind for ud in user_data for d, (kind, _) in ud.labels.items()},
        test_days=[start + timedelta(days=baseline_days + i) for i in range(test_days)],
        timezone=tz_name,
        user_data=user_data,
    )


# -----------------------------------------
# Evaluation
# -----------------------------------------

MODES = ("fixed thresholds", "per-user baseline (daily)", "per-user baseline (real-time)")


@dataclass
class Evaluation:
    mode: str
    user_days: int = 0
    anomalous: int = 0
    detected: int = 0
    detected_expected_signal: int = 0
    normal: int = 0
    false_positives: int = 0
    per_type: dict[str, list[int]] = field(default_factory=lambda: {k: [0, 0] for k in ANOMALY_TYPES})
    delays: list[float] = field(default_factory=list)  # seconds from first anomalous call to alert

    @property
    def detection_rate(self) -> float:
        return self.detected / self.anomalous if self.anomalous else 0.0

    @property
    def false_positive_rate(self) -> float:
        return self.false_positives / self.normal if self.normal else 0.0

    def delay_percentile(self, q: float) -> float | None:
        if not self.delays:
            return None
        ordered = sorted(self.delays)
        return ordered[min(len(ordered) - 1, int(q * len(ordered)))]

    def merge(self, other: Evaluation) -> None:
        for name in ("user_days", "anomalous", "detected", "detected_expected_signal", "normal", "false_positives"):
            setattr(self, name, getattr(self, name) + getattr(other, name))
        for kind, (hit, total) in other.per_type.items():
            self.per_type[kind][0] += hit
            self.per_type[kind][1] += total
        self.delays.extend(other.delays)


def _tally(
    ev: Evaluation,
    days: set[str],
    signals: dict[str, set[str]],
    alert_times: dict[str, list[datetime]],
    labels: dict[str, tuple[str, datetime]],
) -> None:
    """Count one user's days. alert_times gives when each day's alerts became visible."""
    for day in days:
        day_signals = signals.get(day, set())
        flagged = bool(day_signals)
        ev.user_days += 1
        if day in labels:
            kind, first = labels[day]
            ev.anomalous += 1
            ev.per_type[kind][1] += 1
            if flagged:
                ev.detected += 1
                ev.per_type[kind][0] += 1
                after = [t for t in alert_times.get(day, []) if t >= first]
                if after:
                    ev.delays.append((min(after) - first).total_seconds())
            if EXPECTED_SIGNAL[kind] in day_signals:
                ev.detected_expected_signal += 1
        else:
            ev.normal += 1
            if flagged:
                ev.false_positives += 1


def evaluate_user(ud: UserData, tz_name: str) -> dict[str, Evaluation]:
    """Score one user's test period three ways and count hits, misses, and false alarms.

    Daily scoring is assumed to run at local midnight after each day, so its
    detection time runs to the end of the day. A user-day counts as flagged
    when any signal fires. Only days with at least one call are counted.
    """
    return evaluate_events(
        [e for e, _ in ud.baseline_calls],
        [f for _, f in ud.baseline_calls],
        [e for e, _ in ud.test_calls],
        [f for _, f in ud.test_calls],
        ud.labels,
        tz_name,
    )


def evaluate_events(
    b_events: list[ApiCallEvent],
    b_flows: list[FlowRecord],
    t_events: list[ApiCallEvent],
    t_flows: list[FlowRecord],
    labels: dict[str, tuple[str, datetime]],
    tz_name: str,
    days: set[str] | None = None,
) -> dict[str, Evaluation]:
    """Score one user's test period from any events, simulated or recovered by the sensor.

    days fixes which local days are counted. By default they are the days the
    analyzer returns results for; pass the user's real active days when the
    events come from the sensor, so a day the sensor missed entirely still
    counts as a missed anomaly or a quiet normal day instead of disappearing.
    """
    tz = ZoneInfo(tz_name)
    baselines = build_baselines(b_events, b_flows, tz=tz)
    static = BehaviorAnalyzer(timezone=tz_name)
    per_user = BehaviorAnalyzer(timezone=tz_name, baselines=baselines)
    out = {mode: Evaluation(mode) for mode in MODES}

    fixed_days = days
    for mode, analyzer in ((MODES[0], static), (MODES[1], per_user)):
        results = analyzer.analyze(t_events, t_flows)
        days = fixed_days if fixed_days is not None else {r.day for r in results}
        signals = {r.day: set(r.signals) for r in results}
        end_of_day = {
            r.day: [datetime.combine(date.fromisoformat(r.day) + timedelta(days=1), time(0), tzinfo=tz)]
            for r in results
        }
        _tally(out[mode], days, signals, end_of_day, labels)

    alerts = replay(t_events, t_flows, RealtimeScorer(per_user))
    rt_signals: dict[str, set[str]] = defaultdict(set)
    rt_times: dict[str, list[datetime]] = defaultdict(list)
    for alert in alerts:
        when = parse_timestamp(alert.timestamp)
        day = when.astimezone(tz).date().isoformat()
        rt_signals[day].add(alert.signal)
        rt_times[day].append(when)
    _tally(out[MODES[2]], days, rt_signals, rt_times, labels)
    return out


def _combine(parts) -> list[Evaluation]:
    totals = {mode: Evaluation(mode) for mode in MODES}
    for part in parts:
        for mode, ev in part.items():
            totals[mode].merge(ev)
    return [totals[mode] for mode in MODES]


def compare_models(data: SimulatedData) -> list[Evaluation]:
    """Evaluate fixed thresholds, daily baselines, and real-time baselines on in-memory data."""
    return _combine(evaluate_user(ud, data.timezone) for ud in data.user_data)


def _evaluate_chunk(args: tuple[list[SimUser], SimConfig]) -> list[dict[str, Evaluation]]:
    users, config = args
    return [evaluate_user(simulate_user(u, config), config.tz_name) for u in users]


def evaluate_company(
    company: str | None = None,
    users: int | None = None,
    config: SimConfig = SimConfig(),
    workers: int | None = None,
) -> list[Evaluation]:
    """Generate and evaluate a company one user at a time, spread across processes."""
    roster = make_users(users, company, config.seed)
    workers = workers or os.cpu_count() or 1
    if workers == 1 or len(roster) < 50:
        return _combine(evaluate_user(simulate_user(u, config), config.tz_name) for u in roster)
    chunk = max(1, len(roster) // (workers * 4))
    batches = [(roster[i:i + chunk], config) for i in range(0, len(roster), chunk)]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        return _combine(part for batch in pool.map(_evaluate_chunk, batches) for part in batch)


def _fmt_delay(seconds: float | None) -> str:
    if seconds is None:
        return "n/a"
    if seconds < 3600:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.1f} h"


def _print_evaluation(ev: Evaluation) -> None:
    print(f"\n{ev.mode}")
    print(f"  Detection rate:       {ev.detection_rate:6.1%}  ({ev.detected}/{ev.anomalous} anomalous user-days)")
    right = ev.detected_expected_signal / ev.anomalous if ev.anomalous else 0
    print(f"  Right signal raised:  {right:6.1%}")
    print(f"  False positive rate:  {ev.false_positive_rate:6.1%}  ({ev.false_positives}/{ev.normal} normal user-days)")
    print(f"  Detection time:       median {_fmt_delay(ev.delay_percentile(0.5))}, "
          f"90th percentile {_fmt_delay(ev.delay_percentile(0.9))}")
    for kind, (hit, total) in ev.per_type.items():
        print(f"    {kind:<20} {hit}/{total}")


def _generate(roster: list[SimUser], config: SimConfig, out: Path) -> None:
    """Write a company's traffic to JSONL one user at a time, so memory stays flat."""
    out.mkdir(parents=True, exist_ok=True)
    tz = ZoneInfo(config.tz_name)
    labels = []
    baselines = {}
    with open(out / "baseline.jsonl", "w", encoding="utf-8") as base_f, \
         open(out / "test.jsonl", "w", encoding="utf-8") as test_f:
        for user in roster:
            ud = simulate_user(user, config)
            for f, calls in ((base_f, ud.baseline_calls), (test_f, ud.test_calls)):
                for event, flow in calls:
                    f.write(json.dumps(event.to_dict()) + "\n")
                    f.write(json.dumps(flow.to_dict()) + "\n")
            baselines.update(build_baselines(
                [e for e, _ in ud.baseline_calls], [fl for _, fl in ud.baseline_calls], tz=tz))
            labels += [
                {"src_ip": user.src_ip, "profile": user.profile.name, "day": day,
                 "anomaly": kind, "first_anomalous_call": first.isoformat()}
                for day, (kind, first) in sorted(ud.labels.items())
            ]
    (out / "labels.json").write_text(json.dumps(labels, indent=2), encoding="utf-8")
    save_baselines(baselines, out / "baselines.json", config.tz_name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Simulate LLM usage and evaluate behavior analytics")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("generate", "Write simulated baseline and test data to a directory"),
        ("evaluate", "Compare fixed thresholds, daily baselines, and real-time baselines"),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--company", choices=sorted(COMPANIES), default="small",
                       help="Company preset: user count and mix of user types (default: small)")
        p.add_argument("--users", type=int, help="Override the preset's user count")
        p.add_argument("--baseline-days", type=int, default=28)
        p.add_argument("--test-days", type=int, default=7)
        p.add_argument("--anomaly-rate", type=float, default=0.3)
        p.add_argument("--seed", type=int, default=690)
        p.add_argument("--timezone", default="America/New_York")
        if name == "generate":
            p.add_argument("--out-dir", required=True)
        else:
            p.add_argument("--workers", type=int, help="Processes to use (default: all CPU cores)")

    args = parser.parse_args(argv)
    config = SimConfig(args.baseline_days, args.test_days, args.anomaly_rate, args.seed, args.timezone)
    roster = make_users(args.users, args.company, args.seed)
    mix = defaultdict(int)
    for u in roster:
        mix[u.profile.name] += 1
    print(f"Company: {args.company}, {len(roster)} users "
          f"({', '.join(f'{n} {name}' for name, n in sorted(mix.items(), key=lambda kv: -kv[1]))})")

    if args.command == "generate":
        out = Path(args.out_dir)
        _generate(roster, config, out)
        print(f"Wrote baseline.jsonl, test.jsonl, labels.json, baselines.json to {out}")
        return 0

    for ev in evaluate_company(args.company, args.users, config, args.workers):
        _print_evaluation(ev)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
