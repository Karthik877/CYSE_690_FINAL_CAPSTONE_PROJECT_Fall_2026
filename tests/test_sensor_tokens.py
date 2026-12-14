"""Per-sensor upload tokens tied to each sensor's networks (threat model S1)."""

import json

import pytest

from dashboard.sensor_tokens import SensorTokenError, parse_networks
from tests.test_dashboard import ADMIN, INGEST, VIEWER, client, event, flow, jsonl  # noqa: F401 (client is a fixture)


def add(client, name="lab-1", networks="10.0.0.0/24"):
    res = client.post("/api/sensors", json={"name": name, "networks": networks}, headers=ADMIN)
    assert res.status_code == 201, res.get_json()
    data = res.get_json()
    return {"Authorization": f"Bearer {data['token']}"}, data


def stored_events(client):
    return client.get("/api/summary?hours=0", headers=VIEWER).get_json()["totals"]["events"]


def test_without_sensor_tokens_the_shared_token_still_uploads(client):
    assert client.get("/api/sensors", headers=ADMIN).get_json() == {"sensors": [], "shared_token_accepted": True}
    assert client.post("/api/events", data=jsonl(event()), headers=INGEST).status_code == 200


def test_a_sensor_token_uploads_for_its_own_networks(client):
    headers, data = add(client)

    res = client.post("/api/events", data=jsonl(event(src="10.0.0.5"), flow(src="10.0.0.9")), headers=headers)

    assert res.status_code == 200, res.get_json()
    assert res.get_json()["inserted"] == 1
    listed = client.get("/api/sensors", headers=ADMIN).get_json()
    assert listed["shared_token_accepted"] is False
    sensor = listed["sensors"][0]
    assert (sensor["name"], sensor["networks"], sensor["uploads"], sensor["records"]) == ("lab-1", ["10.0.0.0/24"], 1, 2)
    assert sensor["hint"] == data["token"][-4:]
    assert "token_sha256" not in sensor and data["token"] not in json.dumps(listed)


def test_a_sensor_token_cannot_name_machines_outside_its_networks(client):
    headers, _ = add(client)

    for record in (event(src="10.0.1.5"), flow(src="10.0.1.5")):
        res = client.post("/api/events", data=jsonl(event(src="10.0.0.5"), record), headers=headers)
        assert res.status_code == 400
        assert "10.0.1.5" in res.get_json()["error"] and "lab-1" in res.get_json()["error"]
    # One stray record refuses the whole upload, including the good one.
    assert stored_events(client) == 0


def test_the_shared_token_stops_uploading_once_sensor_tokens_exist(client):
    add(client)

    res = client.post("/api/events", data=jsonl(event()), headers=INGEST)

    assert res.status_code == 401
    assert "per-sensor tokens" in res.get_json()["error"]
    assert client.post("/api/events", data=jsonl(event()), headers={"Authorization": "Bearer made-up"}).status_code == 401


def test_removing_a_sensor_revokes_its_token(client):
    headers, _ = add(client)

    assert client.delete("/api/sensors/lab-1", headers=ADMIN).get_json() == {"deleted": True}
    assert client.delete("/api/sensors/lab-1", headers=ADMIN).get_json() == {"deleted": False}

    assert client.post("/api/events", data=jsonl(event()), headers=headers).status_code == 401
    # With no sensor tokens left, the shared token works again.
    assert client.post("/api/events", data=jsonl(event()), headers=INGEST).status_code == 200


def test_each_sensor_has_its_own_token_and_networks(client):
    lab, _ = add(client, "lab-1", "10.0.0.0/24")
    office, _ = add(client, "office", ["10.0.1.0/24", "fd00::/8"])

    assert client.post("/api/events", data=jsonl(event(src="10.0.1.5")), headers=office).status_code == 200
    assert client.post("/api/events", data=jsonl(event(src="fd00::5")), headers=office).status_code == 200
    assert client.post("/api/events", data=jsonl(event(src="10.0.1.5")), headers=lab).status_code == 400


def test_sensor_management_needs_the_admin_token_and_valid_input(client):
    assert client.get("/api/sensors", headers=INGEST).status_code == 401
    assert client.post("/api/sensors", json={"name": "x", "networks": "10.0.0.0/8"}, headers=INGEST).status_code == 401
    assert client.delete("/api/sensors/x", headers=VIEWER).status_code == 401
    for body in ({"name": "", "networks": "10.0.0.0/8"}, {"name": "bad name", "networks": "10.0.0.0/8"},
                 {"name": "x", "networks": ""}, {"name": "x", "networks": "not-a-network"}, {"name": "x"}):
        assert client.post("/api/sensors", json=body, headers=ADMIN).status_code == 400, body
    add(client, "x")
    assert client.post("/api/sensors", json={"name": "x", "networks": "10.0.0.0/8"}, headers=ADMIN).status_code == 409


def test_parse_networks_normalizes_and_dedupes():
    assert parse_networks("10.20.0.1/16, 10.20.0.0/16 192.168.1.0/24") == ["10.20.0.0/16", "192.168.1.0/24"]
    with pytest.raises(SensorTokenError):
        parse_networks([])
