"""Writes demo data for the dashboard: weeks of normal history to build baselines from, then a test week with agents.

The simulated company's people (sensor/simulate.py) for their baseline days and
one test week, plus simulated AI agents during the test week (sensor/agent_eval.py),
all rendered as packets with real ClientHellos and run through the real sensor,
so events carry TLS fingerprints and connections carry byte counts. Dates are
moved so the test week ends yesterday: recent enough for the dashboard's default
retention period and its "last 7 days" view.

Upload the file to /api/events, then build baselines from the baseline days
under Settings, Baselines (the dates are printed), and look at the test week.

Usage:
    python -m sensor.demo_data --out demo.jsonl
    python -m sensor.demo_data --out demo.jsonl --company small --agents-per-kind 3 --seed 690
"""

from __future__ import annotations

import argparse
import json
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

from sensor.agent_eval import _run_calls, build_population
from sensor.simulate import COMPANIES, simulate

BASELINE_DAYS = 28


def demo_records(company: str = "small", agents_per_kind: int = 3, seed: int = 690, test_days: int = 7,
                 end: date | None = None, trap_rate: float = 0.25) -> tuple[list[dict], dict]:
    """Sensor records for the baseline days and test week, and the date ranges they cover."""
    tz_name = "America/New_York"
    end = end or datetime.now(ZoneInfo(tz_name)).date() - timedelta(days=1)
    start = end - timedelta(days=BASELINE_DAYS + test_days - 1)
    history = simulate(test_days=test_days, seed=seed, company=company, start=start).baseline_events
    sources, test_dates, tz_name = build_population(company, agents_per_kind=agents_per_kind, seed=seed,
                                                    test_days=test_days, start=start)
    calls = history + [c for s in sources for c in s.calls]
    events, flows = _run_calls(calls, "plain", seed, trap_rate)
    records = [e.to_dict() for e in events] + [{"record": "flow", **f.to_dict()} for f in flows]
    ranges = {
        "timezone": tz_name,
        "baseline_start": start.isoformat(),
        "baseline_end": (start + timedelta(days=BASELINE_DAYS - 1)).isoformat(),
        "test_start": test_dates[0].isoformat(),
        "test_end": test_dates[-1].isoformat(),
        "agents": {s.src_ip: s.population for s in sources if s.is_agent},
    }
    return records, ranges


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write dashboard demo data: baseline history plus a test week")
    parser.add_argument("--out", required=True, help="JSONL file to write")
    parser.add_argument("--company", choices=sorted(COMPANIES), default="small")
    parser.add_argument("--agents-per-kind", type=int, default=3)
    parser.add_argument("--seed", type=int, default=690)
    args = parser.parse_args(argv)

    records, ranges = demo_records(args.company, args.agents_per_kind, args.seed)
    with open(args.out, "w", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record) + "\n")
    print(f"Wrote {len(records):,} records to {args.out} ({ranges['timezone']})")
    print(f"Baseline days: {ranges['baseline_start']} to {ranges['baseline_end']}  "
          "(build baselines from these under Settings, Baselines)")
    print(f"Test week:     {ranges['test_start']} to {ranges['test_end']}")
    print(f"Agents:        {len(ranges['agents'])}, on 10.99.x.x")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
