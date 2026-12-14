import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from sensor.analytics import BehaviorAnalyzer
from sensor.baseline import build_baselines
from sensor.cli import main
from sensor.detector import ApiCallEvent
from sensor.policy import APPROVED, BLOCKED, UNLISTED, PolicyError, ProviderPolicy, load_policy

NOON = datetime(2026, 9, 18, 12, tzinfo=timezone.utc)


def event(provider="openai", usage_type="api", when=NOON, src_ip="10.0.0.5"):
    return ApiCallEvent(
        timestamp=when.isoformat(),
        src_ip=src_ip,
        dst_ip="1.2.3.4",
        dst_port=443,
        hostname="example",
        provider=provider,
        usage_type=usage_type,
        detection_method="tls_sni",
        packet_bytes=500,
    )


def policy(**data):
    return ProviderPolicy.from_dict(data)


def test_specific_entry_beats_provider_entry():
    p = policy(approved=["openai"], blocked=["openai:web"])

    assert p.decide("u", "openai", "api") == APPROVED
    assert p.decide("u", "openai", "web") == BLOCKED
    assert p.decide("u", "anthropic", "api") == UNLISTED


def test_group_rules_override_organization_rules():
    p = policy(
        blocked=["deepseek"],
        groups={"research": {"members": ["10.0.0.7"], "approved": ["deepseek"]}},
    )

    assert p.decide("10.0.0.7", "deepseek", "web") == APPROVED
    assert p.decide("10.0.0.8", "deepseek", "web") == BLOCKED


def test_group_falls_back_to_organization_rules():
    p = policy(
        blocked=["x_ai"],
        groups={"research": {"members": ["10.0.0.7"], "approved": ["google"]}},
    )

    assert p.decide("10.0.0.7", "x_ai", "web") == BLOCKED


@pytest.mark.parametrize(
    "data, message",
    [
        ({"blocked": ["deepseak"]}, "unknown provider 'deepseak'"),
        ({"approved": ["openai:mobile"]}, "must end in :api or :web"),
        ({"approved": ["openai"], "blocked": ["openai"]}, "both approves and blocks"),
        ({"unlisted": "ignore"}, '"unlisted" must be one of'),
        ({"blocklist": ["openai"]}, "Unknown policy keys: blocklist"),
        (
            {"groups": {"a": {"members": ["10.0.0.7"]}, "b": {"members": ["10.0.0.7"]}}},
            "can belong to one group",
        ),
        ({"groups": {"a": {"members": ["10.0.0.300"]}}}, "'10.0.0.300' is not an IP address"),
        ({"groups": {"a": {"members": ["research-laptop"]}}}, "is not an IP address"),
        ({"groups": {" ": {"members": ["10.0.0.7"]}}}, "Group names can't be empty"),
    ],
)
def test_invalid_policies_are_rejected(data, message):
    with pytest.raises(PolicyError, match=message):
        ProviderPolicy.from_dict(data)


def test_load_policy_reports_bad_json(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text("{not json", encoding="utf-8")

    with pytest.raises(PolicyError, match="not valid JSON"):
        load_policy(path)


def test_example_policy_is_valid():
    load_policy(Path(__file__).parent.parent / "config" / "policy.example.json")


def test_blocked_provider_is_high_on_its_own():
    analyzer = BehaviorAnalyzer(timezone="UTC", policy=policy(approved=["openai"], blocked=["deepseek"]))

    result = analyzer.analyze([event("openai"), event("deepseek", "web", NOON + timedelta(minutes=5))])[0]

    assert result.signals == ["blocked_provider"]
    assert result.severity == "HIGH"
    assert result.policy_violations == ["deepseek:web blocked"]
    assert result.reasons[0] == "Blocked provider(s): deepseek (web): 1 call(s), first at 12:05"


def test_unlisted_provider_is_flagged_by_default():
    analyzer = BehaviorAnalyzer(timezone="UTC", policy=policy(approved=["openai"]))

    result = analyzer.analyze([event("openai"), event("mistral")])[0]

    assert result.signals == ["unapproved_provider"]
    assert result.severity == "MEDIUM"


def test_unlisted_provider_can_be_allowed():
    analyzer = BehaviorAnalyzer(timezone="UTC", policy=policy(unlisted="allow", blocked=["deepseek"]))

    result = analyzer.analyze([event("mistral")])[0]

    assert result.signals == []


def test_no_policy_means_no_policy_signals():
    result = BehaviorAnalyzer(timezone="UTC").analyze([event("deepseek", "web")])[0]

    assert result.policy_violations == []
    assert result.signals == []


def test_policy_catches_provider_that_is_normal_for_the_user():
    # This user has used DeepSeek every day, so the baseline alone sees nothing unusual.
    history = [event("deepseek", "web", NOON - timedelta(days=d)) for d in range(1, 11)]
    baselines = build_baselines(history, tz=timezone.utc)
    today = [event("deepseek", "web", NOON + timedelta(days=1))]

    without_policy = BehaviorAnalyzer(timezone="UTC", baselines=baselines).analyze(today)[0]
    with_policy = BehaviorAnalyzer(
        timezone="UTC", baselines=baselines, policy=policy(blocked=["deepseek"])
    ).analyze(today)[0]

    assert without_policy.baseline_status == "baseline"
    assert without_policy.signals == []
    assert with_policy.signals == ["blocked_provider"]


def test_group_membership_applies_by_source_ip():
    p = policy(blocked=["deepseek"], groups={"research": {"members": ["10.0.0.5"], "approved": ["deepseek"]}})
    analyzer = BehaviorAnalyzer(timezone="UTC", policy=p)

    results = {
        r.src_ip: r
        for r in analyzer.analyze([event("deepseek", "web"), event("deepseek", "web", src_ip="10.0.0.6")])
    }

    assert results["10.0.0.5"].signals == []
    assert results["10.0.0.6"].signals == ["blocked_provider"]


def test_cli_rejects_invalid_policy(tmp_path, capsys):
    records = tmp_path / "events.jsonl"
    records.write_text(json.dumps(event().to_dict()) + "\n", encoding="utf-8")
    bad = tmp_path / "policy.json"
    bad.write_text('{"blocked": ["deepseak"]}', encoding="utf-8")

    with pytest.raises(SystemExit):
        main(["--records", str(records), "--policy", str(bad)])

    assert "unknown provider 'deepseak'" in capsys.readouterr().err
