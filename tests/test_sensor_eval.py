from datetime import datetime, timedelta, timezone

from sensor.packet_sim import RenderedTraffic, Trap
from sensor.sensor_eval import evaluate_condition, main, score
from tests.test_packet_sim import make_call

BASE = datetime(2026, 8, 31, 15, 0, tzinfo=timezone.utc)


def at(minutes, seconds=0.0):
    return (BASE + timedelta(minutes=minutes, seconds=seconds)).isoformat()


def report(hostname, provider, timestamp, method="tls_sni", src_ip="10.20.0.10"):
    event = make_call(hostname, provider, timestamp=timestamp, src_ip=src_ip)
    event.detection_method = method
    return event


def test_score_counts_detections_precision_and_trap_false_positives():
    calls = [
        make_call("claude.ai", "anthropic", timestamp=at(0)),
        make_call("claude.ai", "anthropic", timestamp=at(0, 3)),
        make_call("chatgpt.com", "openai", timestamp=at(10)),
    ]
    prefetch_ts = (BASE + timedelta(minutes=30)).timestamp()
    traffic = RenderedTraffic(
        condition="plain",
        calls=calls,
        traps=[Trap(kind="prefetch", src_ip="10.20.0.10", timestamp=prefetch_ts, hostname="grok.com")],
        packets=[],
    )
    reports = [
        report("claude.ai", "anthropic", at(0, 0.03), "quic_sni"),
        report("grok.com", "x_ai", at(30), "dns_query"),
    ]

    result = score(traffic, reports)

    assert result.calls == 3
    assert result.detected == 2
    assert result.per_provider["openai"] == [0, 1]
    assert result.reports == 2
    assert result.matched_reports == 1
    assert result.precision == 0.5
    assert result.false_positives["prefetch"] == 1
    assert result.methods["quic_sni"] == 1


def test_score_ignores_reports_from_other_sources():
    traffic = RenderedTraffic("plain", [make_call("claude.ai", "anthropic", timestamp=at(0))], [], [])

    result = score(traffic, [report("claude.ai", "anthropic", at(0), src_ip="10.20.0.99")])

    assert result.detected == 0
    assert result.false_positives["other"] == 1


def test_evaluate_condition_end_to_end_on_rendered_pcap(tmp_path):
    calls = [
        make_call("claude.ai", "anthropic", timestamp=at(0)),
        make_call("chatgpt.com", "openai", timestamp=at(5)),
        make_call("perplexity.ai", "perplexity", timestamp=at(10)),
        make_call("api.openai.com", "openai", "api", timestamp=at(15)),
    ]

    plain = evaluate_condition(calls, "plain", trap_rate=0, pcap_path=tmp_path / "plain.pcap")
    hidden = evaluate_condition(calls, "doh_ech", trap_rate=0)
    vpn = evaluate_condition(calls, "vpn", trap_rate=0)

    assert (tmp_path / "plain.pcap").exists()
    assert plain.detection_rate == 1.0
    assert plain.precision == 1.0
    assert hidden.per_provider["perplexity"] == [0, 1]
    assert hidden.per_provider["openai"] == [1, 2]
    assert hidden.per_provider["anthropic"] == [1, 1]
    assert vpn.detected == 0


def test_cli_prints_table_and_writes_csv(tmp_path, capsys):
    out = tmp_path / "results.csv"

    assert main(["--users", "2", "--test-days", "1", "--conditions", "plain,vpn", "--csv", str(out)]) == 0

    printed = capsys.readouterr().out
    assert "Sensor evaluation" in printed
    assert "Detection rate by provider" in printed
    rows = out.read_text(encoding="utf-8").splitlines()
    assert rows[0].startswith("condition,provider,calls,detected")
    assert any(row.startswith("vpn,ALL,") for row in rows)


def test_end_to_end_counts_every_real_day_even_when_the_sensor_sees_nothing():
    from sensor.sensor_eval import evaluate_end_to_end
    from sensor.simulate import compare_models, simulate

    data = simulate(users=3, baseline_days=7, test_days=3, anomaly_rate=0.5)
    ground_truth = compare_models(data)

    plain = evaluate_end_to_end(data, "plain", trap_rate=0)
    vpn = evaluate_end_to_end(data, "vpn", trap_rate=0)

    for gt, seen, hidden in zip(ground_truth, plain, vpn):
        assert seen.anomalous == hidden.anomalous == gt.anomalous
        assert seen.normal == hidden.normal == gt.normal
        assert hidden.detected == 0
        assert hidden.false_positives == 0


def test_cli_end_to_end_writes_second_csv(tmp_path, capsys):
    out = tmp_path / "results.csv"

    assert main([
        "--users", "2", "--test-days", "2", "--conditions", "plain", "--csv", str(out), "--end-to-end",
    ]) == 0

    assert "End to end" in capsys.readouterr().out
    rows = (tmp_path / "results-end-to-end.csv").read_text(encoding="utf-8").splitlines()
    assert rows[0].startswith("input,mode,anomalous,detected")
    assert any(row.startswith("ground_truth,") for row in rows)
    assert any(row.startswith("plain,") for row in rows)
