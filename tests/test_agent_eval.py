import random
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from sensor.agent_detector import AgentDetector
from sensor.agent_eval import (
    AGENT_KINDS,
    _agent_calls,
    build_population,
    main,
    run_sensor,
    score_sources,
    summarize,
    detector_results,
)

TZ = ZoneInfo("America/New_York")
DAYS = [date(2026, 8, 31) + timedelta(days=i) for i in range(5)]


def times(calls):
    return [datetime.fromisoformat(c.timestamp) for c in calls]


def test_population_has_people_and_every_agent_kind():
    sources, days, tz = build_population(users=4, agents_per_kind=2, test_days=3)

    people = [s for s in sources if not s.is_agent]
    agents = [s for s in sources if s.is_agent]
    assert len(people) <= 4 and people
    assert sorted({s.population for s in agents}) == sorted(f"agent:{k}" for k in AGENT_KINDS)
    assert len(agents) == 2 * len(AGENT_KINDS)
    assert len({s.src_ip for s in sources}) == len(sources)


def test_agent_kinds_have_their_designed_shape():
    rng = random.Random(1)
    rotating = _agent_calls("rotating", "10.99.0.10", DAYS, TZ, rng)
    pooled = _agent_calls("pooled", "10.99.2.10", DAYS, TZ, rng)
    browser = _agent_calls("browser_driven", "10.99.3.10", DAYS, TZ, rng)

    gaps = [(b - a).total_seconds() for a, b in zip(times(rotating), times(rotating)[1:]) if (b - a).total_seconds() < 3600]
    assert max(gaps) <= 90 * 1.1 + 1
    pooled_gaps = [(b - a).total_seconds() for a, b in zip(times(pooled), times(pooled)[1:]) if (b - a).total_seconds() < 3600 * 3]
    assert min(pooled_gaps) >= 5 * 60 - 1
    assert {c.usage_type for c in rotating} == {"api"}
    assert {c.usage_type for c in browser} == {"web"}
    assert len({c.timestamp[:10] for c in rotating}) == 3


def test_sdk_agents_carry_script_fingerprints_and_browser_agents_do_not():
    sources, _, _ = build_population(users=2, agents_per_kind=1, test_days=2)
    agents = [s for s in sources if s.is_agent]
    events, flows = run_sensor(agents, trap_rate=0)

    scores = {s.population: s for s in score_sources(agents, events, flows)}

    for kind in ("rotating", "bursty", "pooled"):
        assert scores[f"agent:{kind}"].script_flag
        assert scores[f"agent:{kind}"].browser_connections == 0
    assert not scores["agent:browser_driven"].script_flag
    assert scores["agent:browser_driven"].browser_connections > 0


def test_rotating_agent_is_caught_per_day_but_not_over_the_whole_period():
    sources, _, _ = build_population(users=1, agents_per_kind=1, test_days=7)
    rotating = [s for s in sources if s.population == "agent:rotating"]
    events, flows = run_sensor(rotating, trap_rate=0)
    detector = AgentDetector()

    per_day = detector_results(events, flows, detector, TZ, "day")
    whole = detector_results(events, flows, detector, TZ, "all")

    src = rotating[0].src_ip
    assert per_day[src][0] is True
    assert "regular_timing" in per_day[src][2]
    assert whole[src][0] is False


def test_summary_counts_each_signal_and_combination():
    sources, _, _ = build_population(users=3, agents_per_kind=1, test_days=2)
    events, flows = run_sensor(sources, trap_rate=0)

    rows = {r["population"]: r for r in summarize(score_sources(sources, events, flows))}

    for r in rows.values():
        assert max(r["timing"], r["script"], r["combined"]) <= r["sources"]
    assert rows["agent:pooled"]["script"] == 1


def test_cli_prints_the_table_and_writes_csv(tmp_path, capsys):
    out = tmp_path / "agents.csv"

    assert main(["--users", "4", "--agents-per-kind", "1", "--test-days", "2", "--csv", str(out)]) == 0

    printed = capsys.readouterr().out
    assert "Agent detection" in printed and "All agents (caught)" in printed
    assert "on their own addresses" in printed and "on employees' machines" in printed
    rows = out.read_text(encoding="utf-8").splitlines()
    assert rows[0].startswith("placement,src_ip,population,host,is_agent")
    assert any(row.startswith("own_ip,") and ",agent:pooled," in row for row in rows)
    assert any(row.startswith("hosted,") and ",agent:pooled," in row for row in rows)


def test_hosted_agents_share_their_hosts_address_and_traffic():
    own, _, _ = build_population(users=6, agents_per_kind=1, test_days=2)
    hosted, _, _ = build_population(users=6, agents_per_kind=1, test_days=2, placement="hosted")

    people = {s.src_ip: s for s in own if not s.is_agent}
    agents = [s for s in hosted if s.is_agent]
    assert len(agents) == len(AGENT_KINDS)
    for agent in agents:
        assert agent.src_ip in people and agent.host
        assert {c.timestamp for c in people[agent.src_ip].calls} < {c.timestamp for c in agent.calls}
    assert not {s.src_ip for s in hosted if not s.is_agent} & {a.src_ip for a in agents}


def test_hosted_placement_needs_a_person_per_agent():
    with pytest.raises(ValueError, match="hosted agents"):
        build_population(users=2, agents_per_kind=1, test_days=2, placement="hosted")
