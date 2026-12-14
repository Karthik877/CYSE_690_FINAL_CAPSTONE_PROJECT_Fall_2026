"""Threat model fixes: uploads the sensor couldn't have written are refused (S1), and HTTP Basic
sign-in failures count toward the same limit as the login form (S2)."""

import base64
from datetime import datetime, timedelta, timezone

import pytest

from dashboard.app import LOGIN_MAX_FAILURES, create_app
from tests.test_dashboard import INGEST, PASSWORD, VIEWER, app_config, event, flow, jsonl

JA4 = "t13d181100_85036bcba153_d41ae481755e"


@pytest.fixture
def client(tmp_path):
    return create_app(app_config(tmp_path)).test_client()


def stored(client):
    return client.get("/api/summary", headers=VIEWER).get_json()["totals"]["events"]


def basic(password, user="soc"):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


@pytest.mark.parametrize("change, message", [
    ({"provider": "not-a-provider"}, "unknown provider"),
    ({"src_ip": "10.0.0.300"}, "src_ip is not an IP address"),
    ({"src_ip": "<script>"}, "src_ip is not an IP address"),
    ({"dst_ip": ""}, "dst_ip is not an IP address"),
    ({"dst_port": 70000}, "dst_port out of range"),
    ({"usage_type": "desktop"}, "usage_type must be one of"),
    ({"detection_method": "guess"}, "detection_method must be one of"),
    ({"hostname": ""}, "hostname must be 1 to"),
    ({"packet_bytes": -1}, "packet_bytes must not be negative"),
    ({"client_type": "robot"}, "client_type must be empty or one of"),
    ({"client_fingerprint": "not-ja4"}, "client_fingerprint is not a JA4 fingerprint"),
])
def test_refuses_events_the_sensor_could_not_write(client, change, message):
    res = client.post("/api/events", data=jsonl(event(), {**event(src="10.0.0.6"), **change}), headers=INGEST)
    assert res.status_code == 400
    assert "line 2" in res.get_json()["error"] and message in res.get_json()["error"]
    # The whole upload is refused, so a bad line can't hide among good ones.
    assert stored(client) == 0


@pytest.mark.parametrize("change, message", [
    ({"protocol": "icmp"}, "protocol must be one of"),
    ({"bytes_up": -5}, "must not be negative"),
    ({"provider": "nobody"}, "unknown provider"),
    ({"src_ip": "host"}, "src_ip is not an IP address"),
])
def test_refuses_bad_flows(client, change, message):
    res = client.post("/api/events", data=jsonl({**flow(), **change}), headers=INGEST)
    assert res.status_code == 400 and message in res.get_json()["error"]


def test_refuses_future_and_backwards_timestamps(client):
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    res = client.post("/api/events", data=jsonl(event(ts=future)), headers=INGEST)
    assert res.status_code == 400 and "in the future" in res.get_json()["error"]
    res = client.post("/api/events", data=jsonl(flow(end=future)), headers=INGEST)
    assert res.status_code == 400 and "in the future" in res.get_json()["error"]
    res = client.post("/api/events", data=jsonl(flow(start="2026-09-17T14:05:00+00:00")), headers=INGEST)
    assert res.status_code == 400 and "ends before it starts" in res.get_json()["error"]


def test_allows_small_clock_drift(client):
    soon = (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat()
    assert client.post("/api/events", data=jsonl(event(ts=soon)), headers=INGEST).status_code == 200


def test_accepts_every_kind_of_record_the_sensor_writes(client):
    records = [
        event(),
        {**event(ts="2026-09-17T14:01:00+00:00"), "client_fingerprint": JA4, "client_type": "script"},
        {**event(ts="2026-09-17T14:02:00+00:00"), "detection_method": "quic_sni", "dst_ip": "2606:4700::1",
         "client_fingerprint": "q13d0314h3_55b375c5d22e_dea800f94266", "client_type": "browser"},
        {**event(ts="2026-09-17T14:03:00+00:00"), "detection_method": "dns_query", "dst_port": 0},
        {**event(ts="2026-09-17T14:04:00+00:00"), "client_fingerprint": None, "client_type": None},
        {**event(ts="2026-09-17T14:05:00+00:00"), "hostname": "chatgpt.com", "usage_type": "web"},
        flow(),
        {**flow(start="2026-09-17T15:00:00+00:00", end="2026-09-17T15:00:00+00:00"), "protocol": "udp"},
    ]
    res = client.post("/api/events", data=jsonl(*records), headers=INGEST)
    assert res.status_code == 200, res.get_json()
    assert res.get_json()["inserted"] == 6 and res.get_json()["flows_inserted"] == 2


def test_basic_auth_failures_are_limited(client):
    for _ in range(LOGIN_MAX_FAILURES):
        assert client.get("/api/summary", headers=basic("wrong-guess")).status_code == 401
    assert client.get("/api/summary", headers=basic("wrong-guess")).status_code == 429
    # Blocked means blocked, even with the right password, as on the login form.
    assert client.get("/api/summary", headers=basic(PASSWORD)).status_code == 429
    res = client.post("/login", data={"username": "soc", "password": PASSWORD})
    assert res.status_code == 429
    # Other addresses aren't affected.
    other = {"REMOTE_ADDR": "10.1.1.1"}
    assert client.get("/api/summary", headers=VIEWER, environ_overrides=other).status_code == 200


def test_login_form_failures_also_block_basic_auth(client):
    for _ in range(LOGIN_MAX_FAILURES):
        client.post("/login", data={"username": "soc", "password": "wrong-guess"})
    assert client.get("/api/summary", headers=VIEWER).status_code == 429


def test_basic_auth_below_the_limit_still_works(client):
    for _ in range(LOGIN_MAX_FAILURES - 1):
        client.get("/api/summary", headers=basic("wrong-guess"))
    assert client.get("/api/summary", headers=VIEWER).status_code == 200
