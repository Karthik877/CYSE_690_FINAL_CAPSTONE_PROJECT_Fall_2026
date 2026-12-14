import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

from dashboard.app import create_app
from sensor import triage, triage_claude, triage_openai
from sensor.analytics import BehaviorResult
from sensor.realtime import Alert
from sensor.triage import Pseudonymizer, TriageConfig, TriageError, build_digest, run_triage
from tests.test_dashboard import INGEST as INGEST_HEADERS, VIEWER, app_config

ANTHROPIC = TriageConfig("anthropic", "claude-opus-5-5")


def result(src_ip="10.0.0.5", day="2026-09-20", signals=("usage_increase",), risk=40, severity="MEDIUM",
           reasons=None, status="baseline"):
    return BehaviorResult(
        src_ip=src_ip, day=day, total_calls=45, max_calls_in_window=30, providers=["openai"],
        after_hours_calls=0, unusual_hour_calls=0, provider_switches=0, policy_violations=[],
        bytes_up=2_000_000, bytes_down=5_000_000, baseline_status=status, baseline_days=20,
        signals=list(signals), risk_score=risk, severity=severity,
        reasons=reasons or [f"LLM calls: 45 vs. typical 10 (seen from {src_ip})"],
    )


def alert(src_ip="10.0.0.5", signal="blocked_provider", severity="HIGH", ts="2026-09-20T14:00:00+00:00"):
    return Alert(timestamp=ts, src_ip=src_ip, signal=signal, severity=severity, baseline_status="baseline",
                 reason=f"Blocked provider: deepseek (web) at 10:00 from {src_ip}", provider="deepseek")


def report(*sources, risk="high"):
    return {
        "summary": f"{sources[0]} needs attention first." if sources else "Nothing notable.",
        "overall_risk": risk,
        "priorities": [
            {"source": s, "priority": "high", "assessment": f"{s} used a blocked provider.",
             "evidence": [f"{s}: 3 blocked calls"], "recommended_action": "Check the policy exception list.",
             "likely_benign": False}
            for s in sources
        ],
        "patterns": [],
        "caveats": ["Simulated data."],
    }


# -----------------------------------------
# Pseudonymization and the digest
# -----------------------------------------

def test_pseudonymizer_labels_scrubs_and_restores():
    p = Pseudonymizer()
    assert p.label("10.0.0.5") == "SRC-01"
    assert p.label("10.0.0.6") == "SRC-02"
    assert p.label("10.0.0.5") == "SRC-01"

    text = "10.0.0.5 talked to 1.2.3.4 and fe80::1, then 10.0.0.6 at 12:05"
    scrubbed = p.scrub(text)

    assert scrubbed == "SRC-01 talked to [IP] and [IP], then SRC-02 at 12:05"
    assert p.restore("SRC-02 first, then SRC-01 and SRC-99") == "10.0.0.6 first, then 10.0.0.5 and SRC-99"


def test_digest_contains_no_ip_addresses():
    results = [result("10.0.0.5"), result("192.168.1.20", risk=70, severity="HIGH")]
    alerts = [alert("10.0.0.5"), alert("2001:db8::7")]

    digest, pseudo = build_digest(results, alerts)
    blob = json.dumps(digest)

    for ip in ("10.0.0.5", "192.168.1.20", "2001:db8::7"):
        assert ip not in blob
    assert pseudo.ip_for("SRC-01") == "192.168.1.20"  # highest risk is ranked first
    assert {s["source"] for s in digest["sources"]} == {"SRC-01", "SRC-02", "SRC-03"}


def test_digest_groups_alerts_and_caps_sources():
    many = [result(f"10.0.1.{i}") for i in range(triage.MAX_SOURCES + 10)]
    alerts = [alert("10.0.1.0", ts=f"2026-09-20T1{i}:00:00+00:00") for i in range(4)]

    digest, _ = build_digest(many, alerts)

    assert len(digest["sources"]) == triage.MAX_SOURCES
    assert digest["overview"]["sources_flagged"] == triage.MAX_SOURCES + 10
    grouped = next(s for s in digest["sources"] if s["realtime_alerts"])["realtime_alerts"]
    assert grouped == [{
        "signal": "blocked_provider", "count": 4, "severity": "HIGH",
        "first": "2026-09-20T10:00:00+00:00", "last": "2026-09-20T13:00:00+00:00",
        "examples": ["Blocked provider: deepseek (web) at 10:00 from SRC-01"],
    }]


def test_nothing_flagged_means_no_llm_call(monkeypatch):
    monkeypatch.setattr(triage, "_complete", lambda *a: pytest.fail("LLM should not be called"))

    out = run_triage([result(signals=())], [], ANTHROPIC)

    assert out["meta"]["llm_called"] is False
    assert out["report"]["priorities"] == []


def test_run_triage_restores_ips_locally(monkeypatch):
    sent = {}

    def fake_complete(config, system, user):
        sent["user"] = user
        return report("SRC-01")

    monkeypatch.setattr(triage, "_complete", fake_complete)
    out = run_triage([result("10.0.0.5")], [alert("10.0.0.5")], ANTHROPIC)

    assert "10.0.0.5" not in sent["user"]
    item = out["report"]["priorities"][0]
    assert (item["src_ip"], item["label"]) == ("10.0.0.5", "SRC-01")
    assert item["assessment"] == "10.0.0.5 used a blocked provider."
    assert out["report"]["summary"].startswith("10.0.0.5")
    assert out["meta"] | {"generated_at": None} == {
        "provider": "anthropic", "model": "claude-opus-5-5", "endpoint": "provider default",
        "generated_at": None, "scope": "all", "sources_sent": 1, "alerts_sent": 1, "ip_addresses_sent": False,
        "llm_called": True,
    }


@pytest.mark.parametrize("bad", [[], {"summary": "x"}, {**report("SRC-01"), "priorities": [{"x": 1}]}])
def test_malformed_answers_are_rejected(monkeypatch, bad):
    monkeypatch.setattr(triage, "_complete", lambda *a: bad)

    with pytest.raises(TriageError):
        run_triage([result()], [], ANTHROPIC)


# -----------------------------------------
# Configuration
# -----------------------------------------

def test_config_is_off_without_a_provider():
    assert TriageConfig.from_env({}) is None


def test_config_defaults_and_validation():
    config = TriageConfig.from_env({"TRIAGE_PROVIDER": "anthropic", "TRIAGE_API_KEY": "sk-secret"})
    assert (config.model, config.timeout) == ("claude-opus-5-5", 90.0)
    assert "sk-secret" not in json.dumps(config.describe())

    with pytest.raises(TriageError, match="must be one of"):
        TriageConfig.from_env({"TRIAGE_PROVIDER": "bard"})
    with pytest.raises(TriageError, match="TRIAGE_MODEL is required"):
        TriageConfig.from_env({"TRIAGE_PROVIDER": "openai-compatible", "TRIAGE_BASE_URL": "http://x"})
    with pytest.raises(TriageError, match="TRIAGE_BASE_URL is required"):
        TriageConfig.from_env({"TRIAGE_PROVIDER": "openai-compatible", "TRIAGE_MODEL": "llama3"})
    with pytest.raises(TriageError, match="TRIAGE_TIMEOUT"):
        TriageConfig.from_env({"TRIAGE_PROVIDER": "anthropic", "TRIAGE_TIMEOUT": "soon"})


# -----------------------------------------
# Claude connector (SDK replaced by a fake)
# -----------------------------------------

class FakeAnthropic:
    calls: list = []
    response = None
    error = None

    def __init__(self, **kwargs):
        FakeAnthropic.calls.append({"client": kwargs})
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **request):
        FakeAnthropic.calls[-1]["request"] = request
        if FakeAnthropic.error:
            raise FakeAnthropic.error
        return FakeAnthropic.response


def claude_response(text=None, stop_reason="end_turn", category=None):
    content = [SimpleNamespace(type="thinking", thinking="")]
    if text is not None:
        content.append(SimpleNamespace(type="text", text=text))
    return SimpleNamespace(
        content=content, stop_reason=stop_reason,
        stop_details=SimpleNamespace(category=category) if category else None,
    )


@pytest.fixture
def fake_anthropic(monkeypatch):
    import anthropic
    FakeAnthropic.calls, FakeAnthropic.response, FakeAnthropic.error = [], None, None
    monkeypatch.setattr(anthropic, "Anthropic", FakeAnthropic)
    return FakeAnthropic


def test_claude_request_uses_schema_effort_and_fallbacks(fake_anthropic):
    fake_anthropic.response = claude_response(json.dumps(report("SRC-01")))

    answer = triage_claude.complete(ANTHROPIC, "system", "user", triage.TRIAGE_SCHEMA)

    assert answer["priorities"][0]["source"] == "SRC-01"
    call = fake_anthropic.calls[0]
    assert call["client"]["api_key"] is None  # the SDK finds ANTHROPIC_API_KEY itself
    request = call["request"]
    assert request["model"] == "claude-opus-5-5"
    assert request["output_config"] == {"effort": "medium", "format": {"type": "json_schema", "schema": triage.TRIAGE_SCHEMA}}
    assert (request["betas"], request["fallbacks"]) == (["server-side-fallback-2026-07-01"], "default")
    assert "thinking" not in request and "temperature" not in request


def test_claude_gateway_requests_skip_fallbacks(fake_anthropic):
    fake_anthropic.response = claude_response(json.dumps(report("SRC-01")))
    config = TriageConfig("anthropic", "claude-opus-5-5", api_key="k", base_url="https://gateway.corp/anthropic")

    triage_claude.complete(config, "s", "u", triage.TRIAGE_SCHEMA)

    assert "fallbacks" not in fake_anthropic.calls[0]["request"]
    assert fake_anthropic.calls[0]["client"]["base_url"] == "https://gateway.corp/anthropic"


@pytest.mark.parametrize("response, message", [
    (claude_response(stop_reason="refusal", category="cyber"), "declined.*cyber"),
    (claude_response('{"summary": "trunc', stop_reason="max_tokens"), "cut off"),
    (claude_response("not json"), "not valid JSON"),
    (claude_response(None), "no answer"),
])
def test_claude_bad_responses(fake_anthropic, response, message):
    fake_anthropic.response = response

    with pytest.raises(TriageError, match=message):
        triage_claude.complete(ANTHROPIC, "s", "u", triage.TRIAGE_SCHEMA)


def test_claude_api_errors_become_readable(fake_anthropic):
    import anthropic
    import httpx2

    request = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
    fake_anthropic.error = anthropic.AuthenticationError(
        "invalid x-api-key", response=httpx2.Response(401, request=request), body=None)
    with pytest.raises(TriageError, match="API key was rejected"):
        triage_claude.complete(ANTHROPIC, "s", "u", triage.TRIAGE_SCHEMA)

    fake_anthropic.error = anthropic.APITimeoutError(request=request)
    with pytest.raises(TriageError, match="within 90 seconds"):
        triage_claude.complete(ANTHROPIC, "s", "u", triage.TRIAGE_SCHEMA)


# -----------------------------------------
# OpenAI-compatible connector (local test server)
# -----------------------------------------

class FakeServer:
    """A local HTTP server that answers chat completion requests with queued responses."""

    def __init__(self):
        self.requests = []
        self.replies = []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                server.requests.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
                status, payload = server.replies.pop(0)
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/v1"

    def config(self, timeout=5, **kw):
        return TriageConfig("openai-compatible", "llama3", base_url=self.url, timeout=timeout, **kw)


@pytest.fixture
def server():
    s = FakeServer()
    yield s
    s.httpd.shutdown()


def chat_reply(content, finish="stop"):
    return 200, {"choices": [{"message": {"content": content}, "finish_reason": finish}]}


def test_openai_compatible_sends_schema_and_key(server):
    server.replies.append(chat_reply(json.dumps(report("SRC-01"))))

    answer = triage_openai.complete(server.config(api_key="k-123"), "sys", "user", triage.TRIAGE_SCHEMA)

    assert answer["overall_risk"] == "high"
    req = server.requests[0]
    assert (req["path"], req["auth"]) == ("/v1/chat/completions", "Bearer k-123")
    assert req["body"]["response_format"]["json_schema"]["schema"] == triage.TRIAGE_SCHEMA
    assert [m["role"] for m in req["body"]["messages"]] == ["system", "user"]


def test_openai_compatible_falls_back_to_json_mode(server):
    server.replies += [(400, {"error": {"message": "response_format json_schema not supported"}}),
                       chat_reply("```json\n" + json.dumps(report("SRC-01")) + "\n```")]

    answer = triage_openai.complete(server.config(), "sys", "user", triage.TRIAGE_SCHEMA)

    assert answer["priorities"][0]["source"] == "SRC-01"
    assert server.requests[1]["body"]["response_format"] == {"type": "json_object"}
    assert server.requests[1]["auth"] is None  # local servers often need no key


@pytest.fixture
def no_wait(monkeypatch):
    monkeypatch.setattr(triage_openai.time, "sleep", lambda seconds: None)


@pytest.mark.parametrize("reply, message", [
    ((401, {"error": "bad key"}), "rejected the API key"),
    ((502, {"error": {"message": "bad gateway"}}), "HTTP 502: bad gateway"),
    (chat_reply('{"summary": "x', finish="length"), "cut off"),
    (chat_reply(""), "empty answer"),
])
def test_openai_compatible_errors(server, no_wait, reply, message):
    # Retryable failures are answered every time, so retries end in the same error.
    server.replies.extend([reply] * 3)

    with pytest.raises(TriageError, match=message):
        triage_openai.complete(server.config(timeout=30), "s", "u", triage.TRIAGE_SCHEMA)


def test_openai_compatible_unreachable_endpoint():
    config = TriageConfig("openai-compatible", "llama3", base_url="http://127.0.0.1:9/v1", timeout=2)

    with pytest.raises(TriageError, match="Could not reach"):
        triage_openai.complete(config, "s", "u", triage.TRIAGE_SCHEMA)


# -----------------------------------------
# Dashboard endpoint
# -----------------------------------------

def triage_client(tmp_path, monkeypatch, config=ANTHROPIC, answer=None):
    from tests.test_dashboard import INGEST, event, jsonl
    sent = []

    def fake_complete(cfg, system, user):
        sent.append(user)
        return answer or report("SRC-01")

    monkeypatch.setattr(triage, "_complete", fake_complete)
    client = create_app(app_config(tmp_path, TRIAGE=config)).test_client()
    late = [event(ts=f"2026-09-17T23:{m:02d}:00+00:00", src="10.0.0.5") for m in range(0, 50, 10)]
    client.post("/api/events", data=jsonl(*late), headers=INGEST, content_type="application/x-ndjson")
    return client, sent


def test_triage_endpoint_sends_pseudonymized_findings(tmp_path, monkeypatch):
    client, sent = triage_client(tmp_path, monkeypatch)

    res = client.post("/api/triage", json={}, headers=VIEWER)

    assert res.status_code == 200, res.get_json()
    assert res.get_json()["report"]["priorities"][0]["src_ip"] == "10.0.0.5"
    assert len(sent) == 1 and "10.0.0.5" not in sent[0]


def test_triage_endpoint_requires_login_and_json(tmp_path, monkeypatch):
    client, sent = triage_client(tmp_path, monkeypatch)

    assert client.post("/api/triage", json={}).status_code == 401
    form = client.post("/api/triage", data={"hours": "24"}, headers=VIEWER)
    assert form.status_code == 400
    assert client.post("/api/triage", json={"hours": True}, headers=VIEWER).status_code == 400
    assert sent == []


def test_triage_endpoint_when_not_configured(tmp_path, monkeypatch):
    client, _ = triage_client(tmp_path, monkeypatch, config=None)

    res = client.post("/api/triage", json={}, headers=VIEWER)
    summary = client.get("/api/summary", headers=VIEWER).get_json()

    assert res.status_code == 503
    assert summary["triage"]["available"] is False and summary["triage"]["profiles"] == []


def test_triage_endpoint_reports_llm_errors(tmp_path, monkeypatch):
    client, _ = triage_client(tmp_path, monkeypatch)
    monkeypatch.setattr(triage, "_complete", lambda *a: (_ for _ in ()).throw(TriageError("rate limit reached")))

    res = client.post("/api/triage", json={}, headers=VIEWER)

    assert (res.status_code, res.get_json()["error"]) == (502, "rate limit reached")


def test_summary_describes_triage_without_the_key(tmp_path, monkeypatch):
    config = TriageConfig("openai-compatible", "llama3", api_key="secret-key-123", base_url="http://llm.corp/v1")
    client, _ = triage_client(tmp_path, monkeypatch, config=config)

    summary = client.get("/api/summary", headers=VIEWER).get_json()

    [env] = summary["triage"]["profiles"]
    assert (env["id"], env["provider"], env["model"], env["endpoint"], env["read_only"]) == (
        "env", "openai-compatible", "llama3", "http://llm.corp/v1", True)
    assert "secret-key-123" not in json.dumps(summary)


def test_bad_triage_settings_stop_the_dashboard(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIAGE_PROVIDER", "openai-compatible")
    monkeypatch.delenv("TRIAGE_BASE_URL", raising=False)

    with pytest.raises(RuntimeError, match="LLM triage settings"):
        create_app(app_config(tmp_path))


# -----------------------------------------
# Gemini preset
# -----------------------------------------

def test_gemini_preset_needs_only_a_key():
    config = TriageConfig.from_env({"TRIAGE_PROVIDER": "gemini", "GEMINI_API_KEY": "g-key"})

    assert (config.model, config.base_url, config.api_key) == (
        "gemini-3.8-flash", "https://generativelanguage.googleapis.com/v1beta/openai/", "g-key")
    with pytest.raises(TriageError, match="needs TRIAGE_API_KEY or GEMINI_API_KEY"):
        TriageConfig.from_env({"TRIAGE_PROVIDER": "gemini"})


def test_gemini_uses_the_openai_compatible_connector(server, monkeypatch):
    server.replies.append(chat_reply(json.dumps(report("SRC-01"))))
    config = TriageConfig.from_env({
        "TRIAGE_PROVIDER": "gemini", "TRIAGE_API_KEY": "g-key", "TRIAGE_MODEL": "gemini-x",
        "TRIAGE_BASE_URL": server.url,  # stands in for Google's endpoint
    })

    out = run_triage([result("10.0.0.5")], [], config)

    assert out["meta"]["provider"] == "gemini"
    req = server.requests[0]
    assert (req["auth"], req["body"]["model"]) == ("Bearer g-key", "gemini-x")


# -----------------------------------------
# One alert
# -----------------------------------------

def alert_report():
    return {"priority": "medium", "likely_benign": True, "assessment": "SRC-01 worked late once.",
            "evidence": ["SRC-01 is usually active 08:00-17:00"], "recommended_action": "Ask SRC-01's manager.",
            "questions_to_resolve": ["Was SRC-01 on call?"]}


def test_alert_digest_has_context_and_no_ips():
    target = alert("10.0.0.5", ts="2026-09-20T14:00:00+00:00")
    related = [target, alert("10.0.0.5", signal="off_hours", ts="2026-09-20T13:00:00+00:00"), alert("10.0.0.9")]

    digest, pseudo = triage.build_alert_digest(target, related, result("10.0.0.5"), None)

    blob = json.dumps(digest)
    assert "10.0.0.5" not in blob and "10.0.0.9" not in blob
    assert digest["alert"]["source"] == "SRC-01"
    assert [a["signal"] for a in digest["other_alerts_within_24h"]] == ["off_hours"]  # same source, not itself
    assert digest["that_day"]["calls"] == 45 and digest["source_baseline"] is None


def test_alert_digest_summarizes_the_baseline():
    from datetime import datetime, timedelta, timezone

    from sensor.baseline import build_baselines
    from tests.test_dashboard import event as raw_event
    from sensor.detector import ApiCallEvent

    base = datetime(2026, 9, 1, 9, tzinfo=timezone.utc)
    events = [ApiCallEvent(**{**raw_event(ts=(base + timedelta(days=d, hours=h)).isoformat()), "usage_type": "web"})
              for d in range(10) for h in range(8)]
    baseline = build_baselines(events)["10.0.0.5"]

    digest, _ = triage.build_alert_digest(alert(), [], None, baseline)

    summary = digest["source_baseline"]
    assert summary["active_days"] == 10 and summary["typical_calls_per_day"] == 8
    assert summary["usual_hours"] == list(range(9, 17)) and summary["providers_normally_used"] == ["openai"]


def test_run_alert_triage_restores_ips(monkeypatch):
    sent = {}

    def fake(config, system, user, schema):
        sent.update(system=system, user=user, schema=schema)
        return alert_report()

    monkeypatch.setattr(triage, "_complete", fake)
    out = triage.run_alert_triage(alert("10.0.0.5"), [], None, None, ANTHROPIC)

    assert sent["schema"] is triage.ALERT_SCHEMA and "one real-time alert" in sent["system"]
    assert "10.0.0.5" not in sent["user"]
    assert out["report"]["assessment"] == "10.0.0.5 worked late once."
    assert out["report"]["src_ip"] == "10.0.0.5"
    assert out["meta"]["alert"] == {"timestamp": "2026-09-20T14:00:00+00:00", "src_ip": "10.0.0.5",
                                    "signal": "blocked_provider"}


def test_alert_triage_rejects_incomplete_answers(monkeypatch):
    monkeypatch.setattr(triage, "_complete", lambda *a: {"priority": "low"})

    with pytest.raises(TriageError, match="missing"):
        triage.run_alert_triage(alert(), [], None, None, ANTHROPIC)


def alert_client(tmp_path, monkeypatch):
    sent = []

    def fake(config, system, user, schema=triage.TRIAGE_SCHEMA):
        sent.append(user)
        return alert_report() if schema is triage.ALERT_SCHEMA else report("SRC-01")

    client, _ = triage_client(tmp_path, monkeypatch)
    monkeypatch.setattr(triage, "_complete", fake)
    alerts = client.get("/api/summary?hours=0", headers=VIEWER).get_json()["alerts"]
    return client, alerts, sent


def test_alert_triage_endpoint(tmp_path, monkeypatch):
    client, alerts, sent = alert_client(tmp_path, monkeypatch)
    target = alerts[0]

    res = client.post("/api/triage/alert", headers=VIEWER,
                      json={k: target[k] for k in ("timestamp", "src_ip", "signal")})

    assert res.status_code == 200, res.get_json()
    assert res.get_json()["report"]["src_ip"] == "10.0.0.5"
    assert len(sent) == 1 and "10.0.0.5" not in sent[0]


def test_alert_triage_endpoint_validates_input(tmp_path, monkeypatch):
    client, alerts, sent = alert_client(tmp_path, monkeypatch)
    target = {k: alerts[0][k] for k in ("timestamp", "src_ip", "signal")}

    assert client.post("/api/triage/alert", json=target).status_code == 401
    assert client.post("/api/triage/alert", data=target, headers=VIEWER).status_code == 400
    assert client.post("/api/triage/alert", json={**target, "signal": ""}, headers=VIEWER).status_code == 400
    assert client.post("/api/triage/alert", json={**target, "timestamp": "soon"}, headers=VIEWER).status_code == 400
    missing = client.post("/api/triage/alert", json={**target, "signal": "made_up"}, headers=VIEWER)
    assert missing.status_code == 404
    assert sent == []


def test_cli_triage_alert_preview_and_bounds(tmp_path, capsys):
    from sensor.cli import main
    from tests.test_dashboard import event as raw_event

    records = tmp_path / "events.jsonl"
    late = [{**raw_event(ts=f"2026-09-17T23:{m:02d}:00+00:00"), "usage_type": "web"} for m in range(0, 50, 10)]
    records.write_text("\n".join(json.dumps(e) for e in late) + "\n", encoding="utf-8")

    main(["--records", str(records), "--timezone", "UTC", "--alerts", "--triage-alert", "1", "--triage-preview"])
    out = capsys.readouterr().out
    assert "  1. [" in out and '"source": "SRC-01"' in out and "10.0.0.5\"" not in out.split("Preview")[1]

    with pytest.raises(SystemExit):
        main(["--records", str(records), "--timezone", "UTC", "--triage-alert", "99", "--triage-preview"])


# -----------------------------------------
# Profiles configured from the dashboard
# -----------------------------------------

from tests.test_dashboard import ADMIN  # noqa: E402

GEMINI = {"name": "Gemini flash", "provider": "gemini", "model": "gemini-x", "api_key": "AIza-gemini-secret-1234"}
CLAUDE = {"name": "Claude", "provider": "anthropic", "api_key": "sk-ant-claude-secret-9876"}


def profiles_client(tmp_path, monkeypatch):
    """No environment setup: everything comes from admin-saved profiles."""
    used = []

    def fake(config, system, user, schema=triage.TRIAGE_SCHEMA):
        used.append((config.provider, config.model, config.api_key, config.base_url))
        return alert_report() if schema is triage.ALERT_SCHEMA else report("SRC-01")

    client, _ = triage_client(tmp_path, monkeypatch, config=None)
    monkeypatch.setattr(triage, "_complete", fake)
    return client, used


def add(client, profile):
    res = client.post("/api/triage/profiles", json=profile, headers=ADMIN)
    assert res.status_code == 200, res.get_json()
    return res.get_json()


def test_only_admins_can_change_profiles(tmp_path, monkeypatch):
    client, _ = profiles_client(tmp_path, monkeypatch)

    assert client.post("/api/triage/profiles", json=GEMINI).status_code == 401
    assert client.post("/api/triage/profiles", json=GEMINI, headers=VIEWER).status_code == 401
    assert client.post("/api/triage/profiles", json=GEMINI, headers=INGEST_HEADERS).status_code == 401
    assert client.put("/api/triage/settings", json={"viewers_choose": True}, headers=VIEWER).status_code == 401
    assert client.post("/api/triage/profiles", data=GEMINI, headers=ADMIN).status_code == 400


def test_keys_are_write_only_and_encrypted_at_rest(tmp_path, monkeypatch):
    client, used = profiles_client(tmp_path, monkeypatch)

    saved = add(client, GEMINI)
    settings = client.get("/api/triage/settings", headers=VIEWER).get_json()
    summary = client.get("/api/summary", headers=VIEWER).get_json()

    assert (saved["key_status"], saved["key_hint"]) == ("set", "1234")
    for page_data in (saved, settings, summary):
        assert "AIza-gemini-secret" not in json.dumps(page_data)
    # SQLite in WAL mode keeps recent writes in test.db-wal, so check every database file.
    db_files = list(tmp_path.glob("test.db*"))
    assert db_files and not any(b"AIza-gemini-secret" in f.read_bytes() for f in db_files)
    assert any(b"Gemini flash" in f.read_bytes() for f in db_files)  # the check can see stored data

    client.post("/api/triage", json={}, headers=VIEWER)
    assert used == [("gemini", "gemini-x", "AIza-gemini-secret-1234",
                     "https://generativelanguage.googleapis.com/v1beta/openai/")]


def test_profiles_are_validated(tmp_path, monkeypatch):
    client, _ = profiles_client(tmp_path, monkeypatch)

    for bad, message in [
        ({**GEMINI, "api_key": ""}, "needs an API key"),
        ({**GEMINI, "provider": "bard"}, "Provider must be one of"),
        ({"name": "Local", "provider": "openai-compatible", "model": "llama3"}, "Endpoint URL is required"),
        ({"name": "Local", "provider": "openai-compatible", "model": "llama3", "base_url": "ftp://x"}, "http:// or https://"),
        ({**CLAUDE, "name": ""}, "Name is required"),
    ]:
        res = client.post("/api/triage/profiles", json=bad, headers=ADMIN)
        assert res.status_code == 400 and message in res.get_json()["error"], (bad, res.get_json())


def test_updating_a_profile_keeps_its_key_unless_replaced(tmp_path, monkeypatch):
    client, used = profiles_client(tmp_path, monkeypatch)
    profile_id = add(client, GEMINI)["id"]

    res = client.put(f"/api/triage/profiles/{profile_id}", headers=ADMIN,
                     json={"name": "Gemini pro", "provider": "gemini", "model": "gemini-pro-x"})
    client.post("/api/triage", json={}, headers=VIEWER)

    assert res.get_json()["name"] == "Gemini pro"
    assert used[-1][1:3] == ("gemini-pro-x", "AIza-gemini-secret-1234")


def test_admin_sets_a_fixed_llm_per_kind_of_triage(tmp_path, monkeypatch):
    client, used = profiles_client(tmp_path, monkeypatch)
    gemini, claude = add(client, GEMINI)["id"], add(client, CLAUDE)["id"]
    client.put("/api/triage/settings", headers=ADMIN, json={"range_profile": claude, "alert_profile": gemini})
    alerts = client.get("/api/summary?hours=0", headers=VIEWER).get_json()["alerts"]

    client.post("/api/triage", json={}, headers=VIEWER)
    client.post("/api/triage/alert", headers=VIEWER, json={k: alerts[0][k] for k in ("timestamp", "src_ip", "signal")})
    blocked = client.post("/api/triage", json={"profile": gemini}, headers=VIEWER)

    assert [u[0] for u in used] == ["anthropic", "gemini"]
    assert blocked.status_code == 403 and "admin has set" in blocked.get_json()["error"]


def test_viewers_can_pick_when_the_admin_allows(tmp_path, monkeypatch):
    client, used = profiles_client(tmp_path, monkeypatch)
    gemini, claude = add(client, GEMINI)["id"], add(client, CLAUDE)["id"]
    client.put("/api/triage/settings", headers=ADMIN, json={"viewers_choose": True})

    res = client.post("/api/triage", json={"profile": claude}, headers=VIEWER)
    unknown = client.post("/api/triage", json={"profile": "nope"}, headers=VIEWER)

    assert res.get_json()["meta"]["profile"] == "Claude"
    assert used[-1][0] == "anthropic"
    assert unknown.status_code == 404


def test_deleting_a_default_profile_falls_back(tmp_path, monkeypatch):
    client, used = profiles_client(tmp_path, monkeypatch)
    gemini, claude = add(client, GEMINI)["id"], add(client, CLAUDE)["id"]
    client.put("/api/triage/settings", headers=ADMIN, json={"range_profile": claude})

    assert client.delete(f"/api/triage/profiles/{claude}", headers=ADMIN).status_code == 200
    client.post("/api/triage", json={}, headers=VIEWER)

    assert used[-1][0] == "gemini"
    settings = client.get("/api/triage/settings", headers=VIEWER).get_json()
    assert [p["id"] for p in settings["profiles"]] == [gemini] and settings["range_profile"] == gemini
    assert client.put("/api/triage/settings", headers=ADMIN, json={"range_profile": claude}).status_code == 400


def test_environment_profile_is_read_only_and_listed_first(tmp_path, monkeypatch):
    client, _ = triage_client(tmp_path, monkeypatch)  # ANTHROPIC from the environment
    add(client, GEMINI)

    settings = client.get("/api/triage/settings", headers=VIEWER).get_json()

    assert [p["id"] for p in settings["profiles"]][0] == "env"
    assert client.put("/api/triage/profiles/env", json=GEMINI, headers=ADMIN).status_code == 400
    assert client.delete("/api/triage/profiles/env", headers=ADMIN).status_code == 400


def test_rotating_the_admin_token_makes_saved_keys_unreadable(tmp_path, monkeypatch):
    client, _ = profiles_client(tmp_path, monkeypatch)
    add(client, GEMINI)
    rotated = create_app(app_config(tmp_path, TRIAGE=None, ADMIN_TOKEN="a-brand-new-admin-token-0001")).test_client()

    settings = rotated.get("/api/triage/settings", headers=VIEWER).get_json()
    res = rotated.post("/api/triage", json={}, headers=VIEWER)

    assert settings["profiles"][0]["key_status"] == "unreadable"
    assert res.status_code == 502 and "enter it again" in res.get_json()["error"]


GEMINI_BUSY = (503, [{"error": {"code": 503, "status": "UNAVAILABLE",
                                "message": "This model is currently experiencing high demand."}}])


def test_busy_model_is_retried_then_succeeds(server, no_wait):
    server.replies += [GEMINI_BUSY, GEMINI_BUSY, chat_reply(json.dumps(report("SRC-01")))]

    answer = triage_openai.complete(server.config(timeout=30), "s", "u", triage.TRIAGE_SCHEMA)

    assert answer["overall_risk"] == "high"
    assert len(server.requests) == 3


def test_gemini_list_shaped_errors_show_the_providers_message(server, no_wait):
    server.replies += [GEMINI_BUSY] * 3

    with pytest.raises(TriageError) as err:
        triage_openai.complete(server.config(timeout=30), "s", "u", triage.TRIAGE_SCHEMA)

    assert "experiencing high demand" in str(err.value)
    assert "switch to another model" in str(err.value)
    assert len(server.requests) == 3


def test_retries_stop_when_the_timeout_would_be_exceeded(server, monkeypatch):
    waits = []
    monkeypatch.setattr(triage_openai.time, "sleep", waits.append)
    server.replies += [GEMINI_BUSY] * 3

    with pytest.raises(TriageError, match="unavailable"):
        triage_openai.complete(server.config(timeout=3), "s", "u", triage.TRIAGE_SCHEMA)

    assert waits == [] and len(server.requests) == 1


# -----------------------------------------
# Scoped whole-range triage and one-source triage
# -----------------------------------------

def test_scoped_digests_send_only_their_half():
    results = [result("10.0.0.5"), result("10.0.0.7", day="2026-09-21")]
    alerts = [alert("10.0.0.9")]

    only_alerts, _ = build_digest(results, alerts, "alerts")
    only_sources, _ = build_digest(results, alerts, "sources")

    assert [s["source"] for s in only_alerts["sources"]] == ["SRC-01"]
    assert all(set(s) == {"source", "realtime_alerts"} for s in only_alerts["sources"])
    assert "first_day" not in only_alerts["overview"]
    assert len(only_sources["sources"]) == 2
    assert all("realtime_alerts" not in s for s in only_sources["sources"])
    assert "realtime_alerts_by_severity" not in only_sources["overview"]
    with pytest.raises(TriageError, match="scope"):
        build_digest(results, alerts, "everything")


def test_scoped_triage_uses_its_own_task(monkeypatch):
    systems = []

    def fake(config, system, user):
        systems.append(system)
        return report("SRC-01")

    monkeypatch.setattr(triage, "_complete", fake)
    out = run_triage([result()], [alert()], ANTHROPIC, "alerts")
    run_triage([result()], [alert()], ANTHROPIC, "sources")

    assert systems == [triage.ALERTS_SYSTEM_PROMPT, triage.SOURCES_SYSTEM_PROMPT]
    assert out["meta"]["scope"] == "alerts" and out["meta"]["alerts_sent"] == 1


def test_scoped_triage_with_nothing_in_scope_skips_the_llm(monkeypatch):
    monkeypatch.setattr(triage, "_complete", lambda *a: pytest.fail("LLM should not be called"))

    out = run_triage([result()], [], ANTHROPIC, "alerts")

    assert out["meta"]["llm_called"] is False
    assert out["report"]["summary"].startswith("No real-time alerts")


def test_triage_endpoint_scope(tmp_path, monkeypatch):
    client, sent = triage_client(tmp_path, monkeypatch)

    alerts_only = client.post("/api/triage", json={"scope": "alerts"}, headers=VIEWER)
    bad = client.post("/api/triage", json={"scope": "everything"}, headers=VIEWER)

    assert alerts_only.status_code == 200, alerts_only.get_json()
    assert alerts_only.get_json()["meta"]["scope"] == "alerts"
    assert bad.status_code == 400
    assert len(sent) == 1 and "daily_reasons" not in sent[0]


def test_source_digest_has_context_and_no_ips():
    day = result("10.0.0.5", reasons=["Bytes uploaded: 9 MB vs. typical 1 MB from 10.0.0.5"])
    alerts = [alert("10.0.0.5"), alert("10.0.0.9")]

    digest, pseudo = triage.build_source_digest(day, alerts, None)

    blob = json.dumps(digest)
    assert "10.0.0." not in blob
    assert digest["source"] == "SRC-01"
    assert len(digest["realtime_alerts_that_day"]) == 1
    assert digest["day"]["reasons"] == ["Bytes uploaded: 9 MB vs. typical 1 MB from SRC-01"]


def test_run_source_triage_restores_ips(monkeypatch):
    calls = []

    def fake(config, system, user, schema):
        calls.append((system, schema))
        return alert_report()

    monkeypatch.setattr(triage, "_complete", fake)
    out = triage.run_source_triage(result("10.0.0.5"), [alert("10.0.0.5")], None, ANTHROPIC)

    assert calls == [(triage.SOURCE_SYSTEM_PROMPT, triage.ALERT_SCHEMA)]
    assert out["report"]["src_ip"] == "10.0.0.5"
    assert "10.0.0.5" in out["report"]["assessment"]
    assert out["meta"]["source"] == {"src_ip": "10.0.0.5", "day": "2026-09-20"}


def test_source_triage_endpoint(tmp_path, monkeypatch):
    client, alerts, sent = alert_client(tmp_path, monkeypatch)
    row = client.get("/api/summary?hours=0", headers=VIEWER).get_json()["sources"][0]
    target = {"src_ip": row["src_ip"], "day": row["day"]}

    res = client.post("/api/triage/source", json=target, headers=VIEWER)

    assert res.status_code == 200, res.get_json()
    assert res.get_json()["report"]["src_ip"] == "10.0.0.5"
    assert len(sent) == 1 and "10.0.0.5" not in sent[0]


def test_source_triage_endpoint_validates_input(tmp_path, monkeypatch):
    client, alerts, sent = alert_client(tmp_path, monkeypatch)
    row = client.get("/api/summary?hours=0", headers=VIEWER).get_json()["sources"][0]
    target = {"src_ip": row["src_ip"], "day": row["day"]}

    assert client.post("/api/triage/source", json=target).status_code == 401
    assert client.post("/api/triage/source", data=target, headers=VIEWER).status_code == 400
    assert client.post("/api/triage/source", json={**target, "day": "Tuesday"}, headers=VIEWER).status_code == 400
    assert client.post("/api/triage/source", json={**target, "src_ip": ""}, headers=VIEWER).status_code == 400
    assert client.post("/api/triage/source", json={**target, "src_ip": "10.9.9.9"}, headers=VIEWER).status_code == 404
    assert sent == []
