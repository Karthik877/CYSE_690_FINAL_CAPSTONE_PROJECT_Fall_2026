#!/usr/bin/env python3
"""Generate simulated ApiCallEvent data for testing sensor/analytics.py.

Produces a JSONL file of events shaped exactly like ApiCallEvent.to_dict()
(see sensor/detector.py), spanning a "baseline" window of normal days plus
one "test" day where a subset of simulated users trigger each of the three
anomaly signals BehaviorAnalyzer checks, in isolation and combined. This lets
you test/tune the analyzer (or a future per-user baseline) without needing a
new pcap for every scenario.

Usage:
    python simulate_events.py --out simulated_events.jsonl --seed 42
    python simulate_events.py --baseline-days 13 --out events.jsonl

Output files:
    <out>                 JSONL, one ApiCallEvent dict per line, time-sorted
    <out>.ground_truth.csv  src_ip, persona, expected_signal, notes

Feeding it into the real analyzer (bypasses capture/detector entirely,
since these are already ApiCallEvent-shaped):

    import json
    from sensor.detector import ApiCallEvent
    from sensor.analytics import BehaviorAnalyzer

    events = [ApiCallEvent(**json.loads(l)) for l in open("simulated_events.jsonl")]
    for result in BehaviorAnalyzer().analyze(events):
        print(result.src_ip, result.severity, result.reasons)
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

# Hostnames taken from sensor/providers.py's LLM_PROVIDERS so these events
# match_provider() identically if run back through the real detector logic.
PROVIDER_HOSTS = {
    "openai": ["chatgpt.com", "api.openai.com"],
    "anthropic": ["api.anthropic.com"],
    "google": ["generativelanguage.googleapis.com", "aiplatform.googleapis.com"],
    "mistral": ["api.mistral.ai"],
    "perplexity": ["api.perplexity.ai"],
    "huggingface": ["api-inference.huggingface.co"],
    "groq": ["api.groq.com"],
    "cohere": ["api.cohere.com"],
}

# Hosts sensor/providers.py classifies as web chat sites; every other host is an API.
WEB_HOSTS = {"chatgpt.com"}

# Fake but stable dst_ip per provider, just for readability in output.
PROVIDER_IPS = {
    "openai": "104.18.32.47",
    "anthropic": "104.18.29.234",
    "google": "142.251.163.94",
    "mistral": "18.244.140.9",
    "perplexity": "104.18.12.85",
    "huggingface": "18.154.227.96",
    "groq": "104.26.1.37",
    "cohere": "18.164.32.11",
}


@dataclass
class SimEvent:
    timestamp: str
    src_ip: str
    dst_ip: str
    dst_port: int
    hostname: str
    provider: str
    usage_type: str
    detection_method: str
    packet_bytes: int

    def to_dict(self) -> dict:
        return asdict(self)


# One persona per simulated user. "signal" says which BehaviorAnalyzer
# check(s) their test-day activity is designed to trip; "baseline_provider"
# is the single provider they use normally (None = never uses one at all).
PERSONAS = [
    dict(src_ip="10.0.1.11", persona="normal_low_user", baseline_provider="openai",
         signal="none (control)", notes="Same light usage on test day as baseline. Should stay LOW."),
    dict(src_ip="10.0.1.12", persona="clean_user", baseline_provider=None,
         signal="none (control)", notes="Zero LLM calls, ever. Should stay LOW with total_calls=0."),
    dict(src_ip="10.0.1.13", persona="burst_violator", baseline_provider="openai",
         signal="frequency", notes="Baseline usage continues, plus a same-provider burst in one 60-min window on test day."),
    dict(src_ip="10.0.1.14", persona="afterhours_violator", baseline_provider="anthropic",
         signal="after_hours", notes="Baseline usage continues, plus several 1-4am calls on test day."),
    dict(src_ip="10.0.1.15", persona="provider_hopper", baseline_provider="google",
         signal="provider_switching", notes="Baseline usage continues, plus low-volume daytime calls to 3 new providers on test day."),
    dict(src_ip="10.0.1.16", persona="mixed_violator", baseline_provider="perplexity",
         signal="frequency+after_hours+provider_switching", notes="All three anomalies together on test day: worst case."),
]


def make_event(src_ip: str, when: datetime, provider: str, rng: random.Random) -> SimEvent:
    hostname = rng.choice(PROVIDER_HOSTS[provider])
    return SimEvent(
        timestamp=when.astimezone(timezone.utc).isoformat(),
        src_ip=src_ip,
        dst_ip=PROVIDER_IPS[provider],
        dst_port=443,
        hostname=hostname,
        provider=provider,
        usage_type="web" if hostname in WEB_HOSTS else "api",
        detection_method=rng.choice(["dns_query", "tls_sni"]),
        packet_bytes=rng.randint(200, 1500),
    )


def baseline_day_events(src_ip: str, day: datetime, provider: str | None,
                         rng: random.Random) -> list[SimEvent]:
    """A handful of calls during working hours, or none for the clean user."""
    if provider is None:
        return []
    n_calls = rng.randint(1, 4)
    events = []
    for _ in range(n_calls):
        hour = rng.randint(9, 16)
        minute = rng.randint(0, 59)
        when = day.replace(hour=hour, minute=minute, second=rng.randint(0, 59))
        events.append(make_event(src_ip, when, provider, rng))
    return events


def test_day_events(persona: dict, day: datetime, rng: random.Random) -> list[SimEvent]:
    src_ip = persona["src_ip"]
    provider = persona["baseline_provider"]
    signal = persona["signal"]
    events = list(baseline_day_events(src_ip, day, provider, rng))

    if provider is None:
        return events  # clean_user: still nothing on test day

    if "frequency" in signal:
        # Dense burst: ~30 calls inside one hour, same provider.
        window_start_hour = 11
        for _ in range(rng.randint(28, 35)):
            minute = rng.randint(0, 59)
            second = rng.randint(0, 59)
            when = day.replace(hour=window_start_hour, minute=minute, second=second)
            events.append(make_event(src_ip, when, provider, rng))

    if "after_hours" in signal:
        for _ in range(rng.randint(5, 9)):
            hour = rng.choice([0, 1, 2, 3, 4, 23])
            when = day.replace(hour=hour, minute=rng.randint(0, 59), second=rng.randint(0, 59))
            events.append(make_event(src_ip, when, provider, rng))

    if "provider_switching" in signal:
        others = [p for p in PROVIDER_HOSTS if p != provider]
        chosen = rng.sample(others, k=3)
        for p in chosen:
            for _ in range(rng.randint(1, 3)):
                hour = rng.randint(9, 16)
                when = day.replace(hour=hour, minute=rng.randint(0, 59), second=rng.randint(0, 59))
                events.append(make_event(src_ip, when, p, rng))

    return events


def generate(baseline_days: int, seed: int, tz_offset_hours: int) -> list[SimEvent]:
    rng = random.Random(seed)
    tz = timezone(timedelta(hours=tz_offset_hours))
    today = datetime.now(tz).replace(hour=0, minute=0, second=0, microsecond=0)

    all_events: list[SimEvent] = []

    # Baseline window: N normal days before today, same light pattern for
    # everyone except the clean user (who never calls anything).
    for d in range(baseline_days, 0, -1):
        day = today - timedelta(days=d)
        for persona in PERSONAS:
            all_events.extend(
                baseline_day_events(persona["src_ip"], day, persona["baseline_provider"], rng)
            )

    # Test day: today, where each persona's designed anomaly (if any) fires.
    for persona in PERSONAS:
        all_events.extend(test_day_events(persona, today, rng))

    all_events.sort(key=lambda e: e.timestamp)
    return all_events


def write_ground_truth(path: str) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["src_ip", "persona", "expected_signal", "notes"])
        for p in PERSONAS:
            w.writerow([p["src_ip"], p["persona"], p["signal"], p["notes"]])


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="simulated_events.jsonl")
    ap.add_argument("--baseline-days", type=int, default=13,
                     help="Normal days before the test day (default: 13, i.e. 2 weeks total).")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--tz-offset", type=int, default=-4,
                     help="UTC offset in hours for 'local' working hours (default: -4, US Eastern).")
    args = ap.parse_args()

    events = generate(args.baseline_days, args.seed, args.tz_offset)

    with open(args.out, "w") as f:
        for e in events:
            f.write(json.dumps(e.to_dict()) + "\n")

    gt_path = args.out + ".ground_truth.csv"
    write_ground_truth(gt_path)

    print(f"Wrote {len(events)} events to {args.out}")
    print(f"Wrote ground truth to {gt_path}")
    by_ip = {}
    for e in events:
        by_ip[e.src_ip] = by_ip.get(e.src_ip, 0) + 1
    for ip, n in sorted(by_ip.items()):
        print(f"  {ip}: {n} events")


if __name__ == "__main__":
    main()
