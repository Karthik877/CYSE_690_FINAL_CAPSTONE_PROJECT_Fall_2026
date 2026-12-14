import json

import pytest

from sensor.detector import ApiCallEvent
from sensor.flows import FlowRecord
from sensor.records import read_records, write_records

EVENT = ApiCallEvent(
    timestamp="2026-09-18T21:15:16+00:00",
    src_ip="10.0.0.5",
    dst_ip="1.2.3.4",
    dst_port=443,
    hostname="api.openai.com",
    provider="openai",
    usage_type="api",
    detection_method="tls_sni",
    packet_bytes=500,
)
FLOW = FlowRecord(
    start="2026-09-18T21:15:16+00:00",
    end="2026-09-18T21:15:20+00:00",
    src_ip="10.0.0.5",
    dst_ip="1.2.3.4",
    dst_port=443,
    protocol="tcp",
    hostname="api.openai.com",
    provider="openai",
    usage_type="api",
    bytes_up=1200,
    bytes_down=34000,
    packets=30,
)


def test_events_and_flows_round_trip(tmp_path):
    path = tmp_path / "out.jsonl"

    write_records([EVENT, FLOW], path)
    events, flows = read_records(path)

    assert events == [EVENT]
    assert flows == [FLOW]


def test_reads_events_written_before_usage_type_existed(tmp_path):
    legacy = EVENT.to_dict()
    del legacy["usage_type"]
    path = tmp_path / "old.jsonl"
    path.write_text(json.dumps(legacy) + "\n\n", encoding="utf-8")

    events, flows = read_records(path)

    assert events[0].usage_type == "api"
    assert flows == []


def test_rejects_lines_that_are_not_sensor_records(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text('{"hello": "world"}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="bad.jsonl:1"):
        read_records(path)
