import json
from collections import Counter

import pytest

from sensor.cli import main
from sensor.simulate import (
    COMPANIES,
    MODES,
    SimConfig,
    compare_models,
    evaluate_company,
    main as simulate_main,
    make_users,
    simulate,
    simulate_user,
)


def test_simulation_is_reproducible():
    a = simulate(users=5, baseline_days=7, test_days=2, seed=1)
    b = simulate(users=5, baseline_days=7, test_days=2, seed=1)

    assert a.test_events == b.test_events
    assert a.labels == b.labels


@pytest.mark.parametrize("company", sorted(COMPANIES))
def test_company_presets_have_the_right_size_and_mix(company):
    spec = COMPANIES[company]
    roster = make_users(company=company)

    assert len(roster) == spec.users
    assert len({u.src_ip for u in roster}) == spec.users
    counts = Counter(u.profile.name for u in roster)
    assert set(counts) == set(spec.mix)
    for name, share in spec.mix.items():
        assert abs(counts[name] - share * spec.users) <= 1


def test_larger_companies_have_more_developers_and_shift_staff():
    def share(company, profile):
        roster = make_users(company=company)
        return sum(u.profile.name == profile for u in roster) / len(roster)

    assert share("small", "night_shift") == 0
    assert share("small", "developer_api") < share("medium", "developer_api") < share("large", "developer_api")
    assert share("medium", "night_shift") < share("large", "night_shift")


def test_a_users_traffic_does_not_depend_on_the_rest_of_the_company():
    # Each user has their own random generator, so generating one user alone
    # gives the same traffic as generating them as part of the whole company.
    config = SimConfig(baseline_days=7, test_days=2)
    user = make_users(60, "large")[42]

    alone = simulate_user(user, config)
    in_company = simulate(company="large", users=60, baseline_days=7, test_days=2).user_data[42]

    assert alone.test_calls == in_company.test_calls
    assert alone.labels == in_company.labels


def test_parallel_evaluation_matches_single_process():
    config = SimConfig(baseline_days=14, test_days=3)

    single = evaluate_company("small", config=config, workers=1)
    parallel = evaluate_company("small", config=config, workers=2)

    for a, b in zip(single, parallel):
        assert (a.detected, a.anomalous, a.false_positives, a.normal) == (b.detected, b.anomalous, b.false_positives, b.normal)
        assert sorted(a.delays) == sorted(b.delays)


def test_baseline_models_beat_fixed_thresholds_on_simulated_users():
    # A regression check on the model's design, not a claim about real-world accuracy.
    fixed, daily, realtime = compare_models(simulate(company="small", seed=690))

    assert [e.mode for e in (fixed, daily, realtime)] == list(MODES)
    assert daily.anomalous > 50
    for model in (daily, realtime):
        assert model.detection_rate >= 0.95
        assert model.false_positive_rate <= 0.03
        assert fixed.false_positive_rate > model.false_positive_rate


def test_real_time_detects_much_sooner_than_daily_scoring():
    _, daily, realtime = compare_models(simulate(company="small", seed=690))

    # Daily scoring waits for the day to end; real-time alerts within the hour.
    assert realtime.delay_percentile(0.5) < 30 * 60
    assert daily.delay_percentile(0.5) > 3 * 3600


def test_generated_files_drive_the_cli_end_to_end(tmp_path, capsys):
    simulate_main(["generate", "--out-dir", str(tmp_path), "--users", "5", "--test-days", "2"])
    baselines = tmp_path / "cli_baselines.json"
    roster = make_users(5, "small", 690)

    main(["--records", str(tmp_path / "baseline.jsonl"), "--build-baseline", str(baselines)])
    assert set(json.loads(baselines.read_text())["sources"]) == {u.src_ip for u in roster}

    labels = json.loads((tmp_path / "labels.json").read_text())
    assert all({"src_ip", "profile", "day", "anomaly", "first_anomalous_call"} <= set(l) for l in labels)

    capsys.readouterr()
    main(["--records", str(tmp_path / "test.jsonl"), "--baseline", str(baselines), "--alerts"])
    out = capsys.readouterr().out

    assert "=== Real-Time Alerts ===" in out
    assert "=== Behavior Analytics ===" in out
    assert f"Source IP: {roster[0].src_ip}" in out
    assert "Baseline: not enough history" not in out
