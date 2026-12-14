"""Per-employee enrollment tokens for the browser extension (threat model S1)."""

import json

import pytest

from dashboard.app import create_app
from tests.test_dashboard import ADMIN, VIEWER, app_config
from tests.test_prompts import PROMPT, PROMPT_TOKEN, record


@pytest.fixture
def client(tmp_path):
    return create_app(app_config(tmp_path, PROMPT_TOKEN=PROMPT_TOKEN)).test_client()


def add(client, name="Dana Smith"):
    res = client.post("/api/employees", json={"name": name}, headers=ADMIN)
    assert res.status_code == 201, res.get_json()
    data = res.get_json()
    return {"Authorization": f"Bearer {data['token']}"}, data


def post(client, headers, *records):
    return client.post("/api/prompts", json={"records": list(records)}, headers=headers)


def stored_users(client):
    return [p["user_name"] for p in client.get("/api/prompts", headers=VIEWER).get_json()["prompts"]]


def test_without_employee_tokens_the_shared_token_still_works(client):
    listed = client.get("/api/employees", headers=ADMIN).get_json()
    assert listed == {"employees": [], "shared_token_accepted": True, "shared_token_set": True}
    assert post(client, PROMPT, record(user="Jordan Lee")).status_code == 200
    assert stored_users(client) == ["Jordan Lee"]


def test_an_employee_token_stores_exchanges_under_the_registered_name(client):
    headers, data = add(client)

    # The extension sends whatever name was typed at opt-in; the registered name wins.
    res = post(client, headers, record(user="Someone Else"), record(prompt="Second question", user="Someone Else"))

    assert res.status_code == 200 and res.get_json()["inserted"] == 2
    assert stored_users(client) == ["Dana Smith", "Dana Smith"]
    check = client.get("/api/prompts/check", headers=headers).get_json()
    assert check["user"] == "Dana Smith"
    listed = client.get("/api/employees", headers=ADMIN).get_json()
    assert listed["shared_token_accepted"] is False
    employee = listed["employees"][0]
    assert (employee["name"], employee["uploads"], employee["records"]) == ("Dana Smith", 1, 2)
    assert employee["hint"] == data["token"][-4:]
    assert "token_sha256" not in employee and data["token"] not in json.dumps(listed)


def test_the_shared_token_is_retired_once_employee_tokens_exist(client):
    add(client)

    res = post(client, PROMPT, record())

    assert res.status_code == 401 and "per-employee tokens" in res.get_json()["error"]
    assert client.get("/api/prompts/check", headers=PROMPT).status_code == 401
    assert post(client, {"Authorization": "Bearer not-a-real-token-at-all-xyz"}, record()).status_code == 401
    assert stored_users(client) == []


def test_removing_an_employee_stops_their_token_and_the_last_removal_restores_the_shared_one(client):
    dana, _ = add(client)
    lee, _ = add(client, "lee@example.com")
    assert client.delete("/api/employees/Dana Smith", headers=ADMIN).get_json() == {"deleted": True}

    assert post(client, dana, record()).status_code == 401
    assert post(client, lee, record(prompt="still works")).status_code == 200
    client.delete("/api/employees/lee@example.com", headers=ADMIN)
    assert post(client, PROMPT, record(prompt="shared again")).status_code == 200


def test_employee_tokens_turn_on_capture_without_a_shared_token(tmp_path):
    client = create_app(app_config(tmp_path)).test_client()
    assert client.get("/api/prompts/check", headers=PROMPT).status_code == 503
    headers, _ = add(client)

    assert client.get("/api/prompts/check", headers=headers).status_code == 200
    assert post(client, headers, record()).status_code == 200
    assert client.get("/api/prompts", headers=VIEWER).get_json()["enabled"] is True


@pytest.mark.parametrize("body, status", [
    ({"name": ""}, 400),
    ({"name": "x" * 81}, 400),
    ({"name": "<script>"}, 400),
    ({}, 400),
])
def test_bad_employee_names_are_refused(client, body, status):
    assert client.post("/api/employees", json=body, headers=ADMIN).status_code == status


def test_duplicate_names_are_refused_and_admin_is_required(client):
    add(client)
    assert client.post("/api/employees", json={"name": "dana  SMITH"}, headers=ADMIN).status_code == 409
    for headers in ({}, VIEWER, PROMPT):
        assert client.get("/api/employees", headers=headers).status_code == 401
        assert client.post("/api/employees", json={"name": "Lee"}, headers=headers).status_code == 401
