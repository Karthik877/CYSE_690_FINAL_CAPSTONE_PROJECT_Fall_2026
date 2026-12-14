"""Reads and writes the sensor's JSONL output.

Each line is an ApiCallEvent, a FlowRecord marked with "record": "flow", or a
real-time alert marked with "record": "alert" (skipped when reading). Lines
without a "record" key are events, so JSONL written before flow tracking
existed still loads.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import TextIO

from sensor.detector import ApiCallEvent
from sensor.flows import FlowRecord


def write_record(record: ApiCallEvent | FlowRecord, out: TextIO) -> None:
    out.write(json.dumps(record.to_dict()) + "\n")
    out.flush()


def write_records(records: Iterable[ApiCallEvent | FlowRecord], path: str | Path) -> None:
    with open(path, "w", encoding="utf-8") as out:
        for record in records:
            out.write(json.dumps(record.to_dict()) + "\n")


def read_records(*paths: str | Path) -> tuple[list[ApiCallEvent], list[FlowRecord]]:
    """Load events and flows from one or more JSONL files."""
    events: list[ApiCallEvent] = []
    flows: list[FlowRecord] = []
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for line_no, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    kind = data.pop("record", "event")
                    if kind == "alert":
                        # Real-time alerts are output, not input history.
                        continue
                    if kind == "flow":
                        flows.append(FlowRecord(**data))
                    else:
                        # Events written before usage_type existed were API-only detections.
                        data.setdefault("usage_type", "api")
                        events.append(ApiCallEvent(**data))
                except (json.JSONDecodeError, TypeError) as exc:
                    raise ValueError(f"{path}:{line_no}: not a sensor record ({exc})") from exc
    return events, flows
