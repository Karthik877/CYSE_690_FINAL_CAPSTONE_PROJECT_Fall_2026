"""Entry point: reads a pcap file, saved JSONL records, or a live interface and reports LLM usage.

Examples:
    # Detect LLM traffic in a pcap and score it with fixed thresholds
    python -m sensor.cli --pcap capture.pcap

    # Build per-user baselines from weeks of saved sensor output
    python -m sensor.cli --records history/*.jsonl --build-baseline baselines.json

    # Score today's traffic against those baselines and the provider policy
    python -m sensor.cli --records today.jsonl --baseline baselines.json --policy policy.json

    # Live capture with real-time alerts as each event arrives
    python -m sensor.cli --iface eth0 --baseline baselines.json --policy policy.json --output live.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import timedelta
from zoneinfo import ZoneInfo

from sensor.analytics import BehaviorAnalyzer, BehaviorResult
from sensor.agent_detector import (
    AgentDetector,
    AgentDetectionResult,
)
from sensor.baseline import (
    build_baselines,
    load_baselines,
    save_baselines,
)
from sensor.capture import (
    DEFAULT_DEDUP_WINDOW_SECONDS,
    events_from_pcap,
    live_capture,
)
from sensor.detector import ApiCallEvent
from sensor.flows import (
    DEFAULT_IDLE_TIMEOUT_SECONDS,
    FlowRecord,
    FlowTracker,
)
from sensor.policy import PolicyError, load_policy
from sensor import triage
from sensor.realtime import Alert, RealtimeScorer, replay
from sensor.records import read_records, write_record


DEFAULT_TIMEZONE = "America/New_York"


def main(argv: list[str] | None = None) -> int:

    parser = argparse.ArgumentParser(
        description="LLM API call sensor"
    )

    source = parser.add_mutually_exclusive_group(
        required=True
    )

    source.add_argument(
        "--pcap",
        help="Path to a pcap file to analyze",
    )

    source.add_argument(
        "--iface",
        help="Network interface to sniff live traffic on",
    )

    source.add_argument(
        "--records",
        nargs="+",
        help="JSONL files previously written by the sensor",
    )

    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Live capture packet count (0 = until interrupted)",
    )

    parser.add_argument(
        "--dedup-window",
        type=float,
        default=DEFAULT_DEDUP_WINDOW_SECONDS,
        help="Seconds within which duplicate detections are merged",
    )

    parser.add_argument(
        "--no-dns-confirm",
        action="store_true",
        help=(
            "Report every DNS lookup of an LLM host, even with no connection after it. "
            "By default a lookup counts only if the machine connects to its answer, which "
            "drops browser prefetches; use this for captures without DNS answers"
        ),
    )

    parser.add_argument(
        "--flow-idle-timeout",
        type=float,
        default=DEFAULT_IDLE_TIMEOUT_SECONDS,
        help="Flow inactivity timeout in seconds",
    )

    parser.add_argument(
        "--output",
        help="Output JSONL file (default: stdout)",
    )

    analytics = parser.add_argument_group(
        "behavior analytics"
    )

    baseline_mode = analytics.add_mutually_exclusive_group()

    baseline_mode.add_argument(
        "--baseline",
        help="Score activity against per-user baselines from this file",
    )

    baseline_mode.add_argument(
        "--build-baseline",
        metavar="PATH",
        help=(
            "Build per-user baselines from the input and "
            "save them here instead of scoring"
        ),
    )

    analytics.add_argument(
        "--policy",
        help="JSON file containing provider authorization policies",
    )

    analytics.add_argument(
        "--alerts",
        action="store_true",
        help="Replay PCAP or records through real-time alert scoring",
    )

    analytics.add_argument(
        "--triage",
        action="store_true",
        help=(
            "After scoring, ask the configured LLM (TRIAGE_* environment variables) "
            "to prioritize the findings; IP addresses are replaced with labels before sending"
        ),
    )

    analytics.add_argument(
        "--triage-alert",
        type=int,
        metavar="N",
        help=(
            "Ask the configured LLM to assess real-time alert number N (as numbered "
            "by --alerts), using that source's baseline, day, and other recent alerts"
        ),
    )

    analytics.add_argument(
        "--triage-preview",
        action="store_true",
        help=(
            "Print exactly what --triage (or --triage-alert N) would send to the LLM, "
            "without sending anything"
        ),
    )

    analytics.add_argument(
        "--timezone",
        help=(
            "Local timezone for working hours and day boundaries "
            f"(default: the baseline's timezone, else {DEFAULT_TIMEZONE})"
        ),
    )

    # New agent detection option
    analytics.add_argument(
        "--agent-detection",
        action="store_true",
        help=(
            "Run experimental agent-pattern analysis: request timing, plus script "
            "clients judged against --baseline when given"
        ),
    )

    args = parser.parse_args(argv)

    if args.iface and args.agent_detection:
        parser.error(
            "--agent-detection currently supports "
            "--pcap or --records only"
        )

    if args.iface and args.build_baseline:
        parser.error(
            "--build-baseline needs a finished input; "
            "save live output first"
        )

    policy = None

    if args.policy:
        try:
            policy = load_policy(args.policy)
        except (OSError, PolicyError) as exc:
            parser.error(f"--policy: {exc}")

    baselines = {}
    timezone = args.timezone or DEFAULT_TIMEZONE

    if args.baseline:
        baselines, baseline_tz = load_baselines(
            args.baseline
        )

        if args.timezone and args.timezone != baseline_tz:
            parser.error(
                f"--timezone {args.timezone} "
                f"does not match baseline timezone {baseline_tz}"
            )

        timezone = baseline_tz

    out = (
        open(args.output, "a", encoding="utf-8")
        if args.output
        else sys.stdout
    )

    flows: list[FlowRecord] = []

    def on_flow(flow: FlowRecord) -> None:
        flows.append(flow)
        write_record(flow, out)

    analyzer = BehaviorAnalyzer(
        timezone=timezone,
        baselines=baselines,
        policy=policy,
    )

    try:

        # Live capture mode
        if args.iface:

            scorer = RealtimeScorer(analyzer)

            def emit(alerts: list[Alert]) -> None:
                for alert in alerts:
                    write_record(alert, out)
                    print_alert(alert, sys.stderr)

            def on_live_event(event: ApiCallEvent) -> None:
                write_record(event, out)
                emit(scorer.process_event(event))

            def on_live_flow(flow: FlowRecord) -> None:
                write_record(flow, out)
                emit(scorer.process_flow(flow))

            live_capture(
                args.iface,
                on_event=on_live_event,
                packet_count=args.count,
                dedup_window=args.dedup_window,
                flows=FlowTracker(
                    idle_timeout=args.flow_idle_timeout
                ),
                on_flow=on_live_flow,
                confirm_dns=not args.no_dns_confirm,
            )

            return 0

        # PCAP mode
        if args.pcap:

            events: list[ApiCallEvent] = []

            for event in events_from_pcap(
                args.pcap,
                dedup_window=args.dedup_window,
                flows=FlowTracker(
                    idle_timeout=args.flow_idle_timeout
                ),
                on_flow=on_flow,
                confirm_dns=not args.no_dns_confirm,
            ):
                events.append(event)
                write_record(event, out)

        # Saved records mode
        else:
            events, flows = read_records(*args.records)

    finally:
        if args.output:
            out.close()

    # Historical baseline building
    if args.build_baseline:

        built = build_baselines(
            events,
            flows,
            tz=ZoneInfo(timezone),
            window=timedelta(minutes=60),
        )

        save_baselines(
            built,
            args.build_baseline,
            timezone,
        )

        print(
            f"\nBuilt baselines for {len(built)} "
            f"source IP(s) from {len(events)} events "
            f"and {len(flows)} flows; "
            f"saved to {args.build_baseline}"
        )

        return 0

    triage_wanted = args.triage or args.triage_preview or args.triage_alert is not None
    alerts = (
        replay(events, flows, RealtimeScorer(analyzer))
        if args.alerts or triage_wanted
        else []
    )

    if args.alerts:
        print("\n=== Real-Time Alerts ===")

        if not alerts:
            print("No alerts.")
        for number, alert in enumerate(alerts, 1):
            print_alert(alert, sys.stdout, number)

    results = analyzer.analyze(events, flows)
    print_results(results)

    # New agent detection
    if args.agent_detection:

        # Script use is judged against the same --baseline file as daily scoring.
        detector = AgentDetector(baselines=baselines, timezone=timezone)

        agent_results = detector.analyze(
            events,
            flows,
        )

        print_agent_results(agent_results)

    alert_context = None
    if args.triage_alert is not None:
        if not 1 <= args.triage_alert <= len(alerts):
            parser.error(f"--triage-alert must be between 1 and {len(alerts)} (see --alerts)")
        alert_context = alert_triage_context(alerts[args.triage_alert - 1], alerts, results, analyzer)

    if args.triage_preview:
        print("\n=== LLM Triage Preview (nothing sent) ===")
        sent = triage.preview_alert(*alert_context) if alert_context else triage.preview(results, alerts)
        print(json.dumps(sent["data"], indent=2))
        return 0

    if args.triage or alert_context:
        try:
            config = triage.TriageConfig.from_env()
            if config is None:
                parser.error("LLM triage needs TRIAGE_PROVIDER set; see sensor/triage.py")
            if args.triage:
                print_triage(triage.run_triage(results, alerts, config))
            if alert_context:
                print_alert_triage(triage.run_alert_triage(*alert_context, config))
        except triage.TriageError as exc:
            print(f"\nLLM triage failed: {exc}", file=sys.stderr)
            return 1

    return 0


def print_agent_results(
    results: list[AgentDetectionResult],
) -> None:

    print("\n=== Agent Pattern Detection (Experimental) ===")

    if not results:
        print("No LLM observations to analyze.")

    for result in results:

        print(f"\nSource IP: {result.src_ip}")

        print(
            f"Agent-likelihood heuristic score: "
            f"{result.score}/100"
        )

        print(
            f"Automation-like pattern detected: "
            f"{result.agent_likely}"
        )

        print(
            f"Events: {result.event_count}; "
            f"Flows: {result.flow_count}"
        )

        print(
            f"Signals: "
            f"{', '.join(result.signals) or 'none'}"
        )

        for item in result.evidence:
            print(f"  - {item}")

    print(
        "Note: patterns do not establish that "
        "an autonomous AI agent was used."
    )


def alert_triage_context(alert, alerts, results, analyzer):
    """The alert, its source's other alerts within 24 hours, its day's result, and its baseline."""
    from datetime import timedelta
    from zoneinfo import ZoneInfo

    from sensor.baseline import parse_timestamp

    when = parse_timestamp(alert.timestamp)
    related = [
        a for a in alerts
        if a.src_ip == alert.src_ip and abs(parse_timestamp(a.timestamp) - when) <= timedelta(hours=24)
    ]
    day = when.astimezone(ZoneInfo(analyzer.timezone.key)).date().isoformat()
    day_result = next((r for r in results if r.src_ip == alert.src_ip and r.day == day), None)
    return alert, related, day_result, analyzer.baselines.get(alert.src_ip)


def print_alert_triage(outcome: dict) -> None:
    report, meta = outcome["report"], outcome["meta"]
    benign = " (likely benign)" if report["likely_benign"] else ""
    print(f"\n=== LLM Alert Triage: {report['src_ip']} {meta['alert']['signal']} at {meta['alert']['timestamp']} ===")
    print(f"Generated by {meta['provider']} / {meta['model']}; AI-generated, verify before acting.")
    print(f"\n[{report['priority'].upper()}]{benign} {report['assessment']}")
    for title, key in (("Evidence", "evidence"), ("Questions to resolve", "questions_to_resolve")):
        if report[key]:
            print(f"\n{title}:")
            for line in report[key]:
                print(f"  - {line}")
    print(f"\nNext step: {report['recommended_action']}")


def print_triage(outcome: dict) -> None:
    report, meta = outcome["report"], outcome["meta"]
    print("\n=== LLM Triage ===")
    if meta["llm_called"]:
        print(
            f"Generated by {meta['provider']} / {meta['model']} from {meta['sources_sent']} "
            f"pseudonymized source(s); AI-generated, verify before acting."
        )
    print(f"Overall risk: {report['overall_risk'].upper()}")
    print(f"\n{report['summary']}")
    for item in report["priorities"]:
        benign = " (likely benign)" if item.get("likely_benign") else ""
        print(f"\n[{item['priority'].upper()}] {item.get('src_ip') or item['source']}{benign}")
        print(f"  {item['assessment']}")
        for evidence in item.get("evidence", []):
            print(f"  - {evidence}")
        print(f"  Next step: {item['recommended_action']}")
    for title, key in (("Patterns", "patterns"), ("Caveats", "caveats")):
        if report.get(key):
            print(f"\n{title}:")
            for line in report[key]:
                print(f"  - {line}")


def print_alert(alert: Alert, stream, number: int | None = None) -> None:
    prefix = f"{number:>3}. " if number is not None else ""
    print(
        f"{prefix}[{alert.timestamp}] {alert.severity:<6} {alert.src_ip} "
        f"{alert.signal}: {alert.reason}",
        file=stream,
        flush=True,
    )


def print_results(
    results: list[BehaviorResult],
) -> None:

    print("\n=== Behavior Analytics ===")

    if not results:
        print("No LLM behavior detected.")

    for result in results:

        print(f"\nSource IP: {result.src_ip}")
        print(f"Day: {result.day}")

        print(
            f"Total LLM Calls: {result.total_calls}"
        )

        print(
            f"Max Calls in 60 Minutes: "
            f"{result.max_calls_in_window}"
        )

        print(
            f"Providers: {', '.join(result.providers)}"
        )

        print(
            f"Provider Switches: "
            f"{result.provider_switches}"
        )

        print(
            f"Bytes Up/Down: "
            f"{result.bytes_up / 1024:.0f} KB / "
            f"{result.bytes_down / 1024:.0f} KB"
        )

        print(
            f"After-Hours Calls: "
            f"{result.after_hours_calls}"
        )

        if result.policy_violations:
            print(
                f"Policy Violations: "
                f"{', '.join(result.policy_violations)}"
            )

        if result.baseline_status == "baseline":

            print(
                f"Baseline: {result.baseline_days} "
                f"active days; "
                f"{result.unusual_hour_calls} "
                f"call(s) at unusual hours"
            )

        else:
            print(
                "Baseline: not enough history, "
                "using fixed thresholds"
            )

        print(
            f"Risk Score: {result.risk_score}/100"
        )

        print(f"Severity: {result.severity}")

        print("Reasons:")

        for reason in result.reasons:
            print(f"  - {reason}")


if __name__ == "__main__":
    raise SystemExit(main())
