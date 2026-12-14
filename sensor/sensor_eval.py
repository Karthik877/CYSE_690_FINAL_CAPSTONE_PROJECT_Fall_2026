"""Measures the sensor against simulated LLM traffic with known ground truth.

The behavior analytics simulator (sensor/simulate.py) generates who called
which LLM provider and when. sensor/packet_sim.py renders those calls into
packets under a chosen condition, the real sensor runs on the resulting pcap,
and this module compares what the sensor reported with the simulated calls.
That gives two of the project's success metrics:

    detection rate   share of simulated LLM calls the sensor reported
                     (the unauthorized LLM detection rate)
    precision        share of the sensor's reports that match a real call
                     (detection accuracy); the rest are false positives,
                     broken down by the trap that caused them

A call counts as detected when the sensor reports the same source IP and
provider within match_window seconds of it. Several calls inside one dedup
window share a report, so reports can be fewer than detected calls.

Usage:
    python -m sensor.sensor_eval
    python -m sensor.sensor_eval --company medium --conditions plain,doh_ech
    python -m sensor.sensor_eval --csv results.csv --pcap-dir sim-pcaps/
    python -m sensor.sensor_eval --cross-check
"""

from __future__ import annotations

import argparse
import bisect
import csv
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from sensor.capture import DEFAULT_DEDUP_WINDOW_SECONDS, events_from_pcap
from sensor.detector import ApiCallEvent
from sensor.packet_sim import CONDITIONS, DEFAULT_ECH_HOSTS, TRAP_KINDS, RenderedTraffic, Trap, render, write_pcap
from sensor.simulate import COMPANIES, MODES, Evaluation, SimulatedData, compare_models, evaluate_events, simulate
from sensor.tshark_check import CrossCheck, TsharkNotFound, cross_check, describe, find_tshark

METHODS = ("dns_query", "tls_sni", "quic_sni")


@dataclass
class ConditionResult:
    condition: str
    calls: int = 0
    detected: int = 0
    reports: int = 0
    matched_reports: int = 0
    packets: int = 0
    false_positives: Counter = field(default_factory=Counter)
    methods: Counter = field(default_factory=Counter)
    per_provider: dict[str, list[int]] = field(default_factory=lambda: defaultdict(lambda: [0, 0]))
    per_usage: dict[str, list[int]] = field(default_factory=lambda: defaultdict(lambda: [0, 0]))
    tshark: CrossCheck | None = None

    @property
    def detection_rate(self) -> float:
        return self.detected / self.calls if self.calls else 0.0

    @property
    def precision(self) -> float:
        return self.matched_reports / self.reports if self.reports else 0.0


def _ts(event: ApiCallEvent) -> float:
    return datetime.fromisoformat(event.timestamp).timestamp()


def _index(items: list[tuple[str, str, float]]) -> dict[tuple[str, str], list[float]]:
    index: dict[tuple[str, str], list[float]] = defaultdict(list)
    for src, key, ts in items:
        index[(src, key)].append(ts)
    for times in index.values():
        times.sort()
    return index


def _near(times: list[float], ts: float, window: float) -> bool:
    i = bisect.bisect_left(times, ts - window)
    return i < len(times) and times[i] <= ts + window


def _trap_kind(event: ApiCallEvent, traps: dict[tuple[str, str], list[Trap]], window: float) -> str:
    for trap in traps.get((event.src_ip, event.hostname), []):
        if abs(trap.timestamp - _ts(event)) <= window:
            return trap.kind
    return "other"


def score(
    traffic: RenderedTraffic,
    reports: list[ApiCallEvent],
    match_window: float = DEFAULT_DEDUP_WINDOW_SECONDS,
) -> ConditionResult:
    """Compare the sensor's reports with the simulated calls behind the traffic."""
    result = ConditionResult(condition=traffic.condition, packets=len(traffic.packets))
    report_index = _index([(r.src_ip, r.provider, _ts(r)) for r in reports])
    call_index = _index([(c.src_ip, c.provider, _ts(c)) for c in traffic.calls])

    for call in traffic.calls:
        hit = _near(report_index.get((call.src_ip, call.provider), []), _ts(call), match_window)
        result.calls += 1
        result.detected += hit
        result.per_provider[call.provider][0] += hit
        result.per_provider[call.provider][1] += 1
        result.per_usage[call.usage_type][0] += hit
        result.per_usage[call.usage_type][1] += 1

    traps_by_host: dict[tuple[str, str], list[Trap]] = defaultdict(list)
    for trap in traffic.traps:
        traps_by_host[(trap.src_ip, trap.hostname)].append(trap)

    for report in reports:
        result.reports += 1
        if _near(call_index.get((report.src_ip, report.provider), []), _ts(report), match_window):
            result.matched_reports += 1
            result.methods[report.detection_method] += 1
        else:
            result.false_positives[_trap_kind(report, traps_by_host, match_window)] += 1

    return result


def evaluate_condition(
    calls: list[ApiCallEvent],
    condition: str,
    seed: int = 690,
    http3_share: float = 0.5,
    ech_hosts: tuple[str, ...] = DEFAULT_ECH_HOSTS,
    trap_rate: float = 0.25,
    dedup_window: float = DEFAULT_DEDUP_WINDOW_SECONDS,
    pcap_path: str | Path | None = None,
    tshark: str | None = None,
) -> ConditionResult:
    """Render calls under one condition, run the sensor on the pcap, and score it.

    With tshark set to tshark's path, also cross-check the sensor's parsing against it.
    """
    traffic = render(calls, condition, seed, http3_share, ech_hosts, trap_rate)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(pcap_path) if pcap_path else Path(tmp) / f"{condition}.pcap"
        write_pcap(traffic, str(path))
        reports = list(events_from_pcap(str(path), dedup_window=dedup_window))
        result = score(traffic, reports, match_window=max(dedup_window, 1.0))
        if tshark:
            result.tshark = cross_check(path, tshark)
    return result


def _pct(value: float) -> str:
    return f"{value:6.1%}"


def print_results(results: list[ConditionResult], header: str) -> None:
    print(f"\n{header}\n")
    print(
        f"{'Condition':<10} {'Detected':>15} {'Rate':>7} {'Reports':>8} {'Precision':>9}   "
        f"{'False positives (prefetch/lookalike/normal/other)':<50} {'Methods (DNS/TLS/QUIC)'}"
    )
    for r in results:
        fp = "/".join(str(r.false_positives[k]) for k in (*TRAP_KINDS, "other"))
        methods = "/".join(str(r.methods[m]) for m in METHODS)
        print(
            f"{r.condition:<10} {f'{r.detected:,}/{r.calls:,}':>15} {_pct(r.detection_rate):>7} "
            f"{r.reports:>8,} {_pct(r.precision) if r.reports else 'n/a':>9}   {fp:<50} {methods}"
        )

    providers = sorted({p for r in results for p in r.per_provider})
    print(f"\nDetection rate by provider\n\n{'Provider':<14} {'Calls':>6} " + " ".join(f"{r.condition:>9}" for r in results))
    for provider in providers:
        total = results[0].per_provider[provider][1]
        rates = " ".join(
            f"{r.per_provider[provider][0] / r.per_provider[provider][1]:>9.1%}" if r.per_provider[provider][1] else f"{'-':>9}"
            for r in results
        )
        print(f"{provider:<14} {total:>6,} {rates}")

    checks = [r.tshark for r in results if r.tshark is not None]
    if checks:
        print("\nCross-check against tshark (every hostname in the pcap, LLM or not)\n")
        for check in checks:
            print(describe(check))


def evaluate_end_to_end(
    data: SimulatedData,
    condition: str,
    seed: int = 690,
    http3_share: float = 0.5,
    ech_hosts: tuple[str, ...] = DEFAULT_ECH_HOSTS,
    trap_rate: float = 0.25,
    dedup_window: float = DEFAULT_DEDUP_WINDOW_SECONDS,
) -> list[Evaluation]:
    """Run the behavior analytics on what the sensor recovered instead of on the simulated calls.

    Both periods are rendered and run through the sensor, so baselines are
    built from recovered traffic too. Byte counts still come from the
    simulator, since the renderer doesn't generate payloads; only call events
    differ from the ground-truth run. Every day a user really made calls is
    scored, so days the sensor missed entirely count as missed or quiet.
    """
    traffic = render([*data.baseline_events, *data.test_events], condition, seed, http3_share, ech_hosts, trap_rate)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"{condition}-end-to-end.pcap"
        write_pcap(traffic, str(path))
        reports = list(events_from_pcap(str(path), dedup_window=dedup_window))

    tz = ZoneInfo(data.timezone)
    test_start = data.test_days[0]
    recovered: dict[str, tuple[list[ApiCallEvent], list[ApiCallEvent]]] = defaultdict(lambda: ([], []))
    for report in reports:
        local_day = datetime.fromisoformat(report.timestamp).astimezone(tz).date()
        recovered[report.src_ip][local_day >= test_start].append(report)

    totals = {mode: Evaluation(mode) for mode in MODES}
    for ud in data.user_data:
        baseline_events, test_events = recovered.get(ud.user.src_ip, ([], []))
        active_days = {
            datetime.fromisoformat(e.timestamp).astimezone(tz).date().isoformat() for e, _ in ud.test_calls
        }
        per_mode = evaluate_events(
            baseline_events,
            [f for _, f in ud.baseline_calls],
            test_events,
            [f for _, f in ud.test_calls],
            ud.labels,
            data.timezone,
            days=active_days,
        )
        for mode, ev in per_mode.items():
            totals[mode].merge(ev)
    return [totals[mode] for mode in MODES]


def _minutes(seconds: float | None) -> str:
    if seconds is None:
        return "n/a"
    return f"{seconds / 60:.0f} min" if seconds < 3600 else f"{seconds / 3600:.1f} h"


def print_end_to_end(ground_truth: list[Evaluation], by_condition: dict[str, list[Evaluation]]) -> None:
    print("\nEnd to end: behavior analytics on the simulated calls vs. on what the sensor recovered")
    print("(byte counts come from the simulator in both runs; only call events differ)")
    for i, mode in enumerate(MODES):
        print(f"\n{mode}\n")
        print(f"  {'Input':<14} {'Detection':>17} {'False positives':>19} {'Median detection time':>23}")
        rows = [("ground truth", ground_truth[i]), *((c, evs[i]) for c, evs in by_condition.items())]
        for label, ev in rows:
            print(
                f"  {label:<14} {f'{ev.detection_rate:.1%} ({ev.detected}/{ev.anomalous})':>17} "
                f"{f'{ev.false_positive_rate:.1%} ({ev.false_positives}/{ev.normal})':>19} "
                f"{_minutes(ev.delay_percentile(0.5)):>23}"
            )


def write_end_to_end_csv(ground_truth: list[Evaluation], by_condition: dict[str, list[Evaluation]], path: str | Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "input", "mode", "anomalous", "detected", "detection_rate", "normal", "false_positives",
            "false_positive_rate", "median_detection_seconds",
        ])
        for label, evaluations in (("ground_truth", ground_truth), *by_condition.items()):
            for ev in evaluations:
                median = ev.delay_percentile(0.5)
                writer.writerow([
                    label, ev.mode, ev.anomalous, ev.detected, f"{ev.detection_rate:.4f}", ev.normal,
                    ev.false_positives, f"{ev.false_positive_rate:.4f}", "" if median is None else f"{median:.0f}",
                ])


def write_csv(results: list[ConditionResult], path: str | Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "condition", "provider", "calls", "detected", "detection_rate", "reports", "precision",
            *(f"fp_{k}" for k in (*TRAP_KINDS, "other")), *METHODS,
        ])
        for r in results:
            writer.writerow([
                r.condition, "ALL", r.calls, r.detected, f"{r.detection_rate:.4f}", r.reports, f"{r.precision:.4f}",
                *(r.false_positives[k] for k in (*TRAP_KINDS, "other")), *(r.methods[m] for m in METHODS),
            ])
            for provider, (hit, total) in sorted(r.per_provider.items()):
                writer.writerow([r.condition, provider, total, hit, f"{hit / total:.4f}", "", "", "", "", "", "", "", "", ""])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure the sensor on simulated LLM traffic")
    parser.add_argument("--company", choices=sorted(COMPANIES), default="small")
    parser.add_argument("--users", type=int, help="Override the company's user count")
    parser.add_argument("--seed", type=int, default=690)
    parser.add_argument("--test-days", type=int, default=7)
    parser.add_argument("--conditions", default="all", help=f"Comma-separated, or all: {', '.join(CONDITIONS)}")
    parser.add_argument("--http3-share", type=float, default=0.5, help="Share of connections over HTTP/3")
    parser.add_argument("--trap-rate", type=float, default=0.25, help="Non-LLM traps per simulated call")
    parser.add_argument("--ech-hosts", default=",".join(DEFAULT_ECH_HOSTS), help="Hosts that use ECH under ech conditions")
    parser.add_argument("--pcap-dir", help="Keep the rendered pcaps in this directory")
    parser.add_argument("--csv", help="Also write results to this CSV file")
    parser.add_argument("--cross-check", action="store_true", help="Also compare the sensor's parsing with tshark")
    parser.add_argument(
        "--end-to-end",
        action="store_true",
        help="Also run the behavior analytics on what the sensor recovered and compare with the ground truth",
    )
    args = parser.parse_args(argv)

    conditions = CONDITIONS if args.conditions == "all" else tuple(c.strip() for c in args.conditions.split(","))
    unknown = [c for c in conditions if c not in CONDITIONS]
    if unknown:
        parser.error(f"unknown condition(s): {', '.join(unknown)}")
    ech_hosts = tuple(h.strip() for h in args.ech_hosts.split(",") if h.strip())
    tshark = None
    if args.cross_check:
        try:
            tshark = find_tshark()
        except TsharkNotFound as exc:
            parser.error(str(exc))

    data = simulate(users=args.users, test_days=args.test_days, seed=args.seed, company=args.company)
    calls = data.test_events
    if args.pcap_dir:
        Path(args.pcap_dir).mkdir(parents=True, exist_ok=True)

    results = []
    for condition in conditions:
        pcap_path = Path(args.pcap_dir) / f"{condition}.pcap" if args.pcap_dir else None
        results.append(evaluate_condition(
            calls, condition, args.seed, args.http3_share, ech_hosts, args.trap_rate, pcap_path=pcap_path, tshark=tshark,
        ))

    print_results(
        results,
        f"Sensor evaluation: {args.company} company, {len(data.users)} users, "
        f"{len(calls):,} simulated LLM calls over {args.test_days} days, seed {args.seed}",
    )
    if args.csv:
        write_csv(results, args.csv)
        print(f"\nWrote {args.csv}")

    if args.end_to_end:
        ground_truth = compare_models(data)
        by_condition = {
            condition: evaluate_end_to_end(data, condition, args.seed, args.http3_share, ech_hosts, args.trap_rate)
            for condition in conditions
        }
        print_end_to_end(ground_truth, by_condition)
        if args.csv:
            e2e_path = Path(args.csv).with_name(Path(args.csv).stem + "-end-to-end.csv")
            write_end_to_end_csv(ground_truth, by_condition, e2e_path)
            print(f"\nWrote {e2e_path}")
    if any(r.tshark is not None and not r.tshark.matches for r in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
