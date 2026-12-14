# Unauthorized LLM Usage Detector

Group 5 (Claude Cult) capstone project for CYSE 690 003, George Mason University, Fall 2026.

The system finds use of large language model (LLM) services on a company network from network traffic alone, learns each user's normal pattern of use, and alerts the security team to unauthorized providers and unusual behavior: more calls or uploads than usual, use outside working hours, switching between providers, and automated AI agents.

All accuracy numbers so far come from simulated traffic. See [presentation/04-results-and-evidence.md](presentation/04-results-and-evidence.md) for every measured result, its conditions, and how to reproduce it.

## How it works

```
 company network                     sensor (sensor/)                         dashboard (dashboard/)
 ───────────────                     ────────────────                         ──────────────────────
 DNS queries          ─┐
 TLS ClientHello (TCP) ├─ pcap file ─▶ detect LLM hosts ─▶ events + flows ──▶ POST /api/events ─▶ SQLite
 QUIC Initial (HTTP/3) ┘  or live      (17 providers)       (JSONL)                                │
                          interface    fingerprint client                                         ▼
                                       track bytes per flow                   score against baselines
                                                                              and provider policy
 opt-in browser extension (extension/) ── prompts and replies ─▶ POST /api/prompts ─▶ sensitive-content scan
                                                                                      │
                                                     SOC analyst ◀── HTTPS ── alerts, risk ranking, LLM triage
```

1. **Sensor** ([sensor/](sensor/)). Reads a pcap or sniffs an interface and reports each connection to a known LLM provider. Traffic is encrypted, so it reads only what stays in plaintext: DNS query names, the server name (SNI) in TLS ClientHellos over TCP, and the SNI in QUIC Initial packets, which it decrypts with the public keys QUIC defines. It reassembles ClientHellos split across TCP segments or QUIC packets, merges duplicate sightings of the same visit, tags each handshake with its JA4 TLS fingerprint and whether the client looks like a browser or a script, and counts bytes up and down per connection as a stand-in for token usage.
2. **Behavior analytics** ([sensor/baseline.py](sensor/baseline.py), [sensor/analytics.py](sensor/analytics.py), [sensor/realtime.py](sensor/realtime.py)). Builds a per-user baseline (per source IP) from past days, then scores each day, or each event as it arrives, against that user's own history: call and byte spikes, off-hours use, provider switching, and providers the user has never used. Users with too little history fall back to fixed thresholds.
3. **Provider policy** ([sensor/policy.py](sensor/policy.py), example in [config/policy.example.json](config/policy.example.json)). Lists approved, blocked, and unlisted providers, overall and per group of addresses, so a blocked provider is flagged even if it's part of someone's normal routine.
4. **Agent detection** ([sensor/agent_detector.py](sensor/agent_detector.py), experimental). Flags automated clients from request timing (regular intervals, bursts, sustained activity) and from script fingerprints judged against each user's baseline.
5. **LLM triage** ([sensor/triage.py](sensor/triage.py)). Optionally asks an LLM the organization chooses (Claude, Gemini, or any OpenAI-compatible endpoint) to summarize and prioritize the findings, with IP addresses replaced by labels before anything is sent.
6. **Dashboard** ([dashboard/](dashboard/)). A Flask app, served by Waitress with data in SQLite, that runs on-premises behind the company firewall. Sensors upload events to it; it shows real-time alerts, a daily risk ranking, usage charts, and opt-in prompt findings, and holds the admin settings (retention, policy, severities, upload limits, triage LLMs). Details: [dashboard/README.md](dashboard/README.md).
7. **Opt-in prompt monitoring** ([extension/](extension/)). A Chrome and Edge extension employees can choose to install. It sends their ChatGPT, Claude, and Gemini prompts and replies to the dashboard, which checks them for keys, passwords, personal data, and attempts to get around monitoring. Details: [extension/README.md](extension/README.md).

What it can't see: traffic inside a VPN, sites whose name is hidden by both encrypted DNS and Encrypted Client Hello (ECH), local LLMs, and personal devices off the company network. The full list is in [presentation/05-limitations-and-future-work.md](presentation/05-limitations-and-future-work.md).

## Setup

Requires Python 3.10 or later.

```bash
pip install -r requirements.txt              # sensor, analytics, simulator
pip install -r dashboard/requirements.txt    # adds Flask and Waitress for the dashboard
pip install pytest                           # for the tests
```

Live capture (`--iface`) needs administrator or root rights, and on Windows the [Npcap](https://npcap.com/) driver. Reading pcap files needs neither. The Wireshark cross-check in the evaluations needs `tshark` on the PATH (or in `C:\Program Files\Wireshark` on Windows).

## Usage

Run every command from the repository root.

**Detect LLM use in a capture**

```bash
python -m sensor.cli --pcap tests/fixtures/consolidated.pcap --output events.jsonl
python -m sensor.cli --iface eth0 --count 0 --output events.jsonl   # live, until Ctrl+C
```

**Build baselines, then score new activity against them and the policy**

```bash
python -m sensor.cli --records history/*.jsonl --build-baseline baselines.json --timezone America/New_York
python -m sensor.cli --records today.jsonl --baseline baselines.json --policy config/policy.example.json
python -m sensor.cli --records today.jsonl --baseline baselines.json --alerts            # real-time alerts
python -m sensor.cli --records today.jsonl --baseline baselines.json --agent-detection   # experimental
```

`python -m sensor.cli --help` lists every option, including LLM triage (`--triage`, `--triage-preview`), which reads its settings from `TRIAGE_*` environment variables (see [sensor/triage.py](sensor/triage.py)).

**Try it on simulated data**

```bash
python -m sensor.simulate generate --company small --out-dir sim
python -m sensor.cli --records sim/test.jsonl --baseline sim/baselines.json
python -m sensor.demo_data --out demo.jsonl   # dashboard demo: baseline history plus a test week with agents
```

**Run the dashboard locally**

```bash
export DASHBOARD_PASSWORD=... DASHBOARD_INGEST_TOKEN=... DASHBOARD_ADMIN_TOKEN=...
python -m dashboard.serve --port 8000
```

Generate each secret with `python -c "import secrets; print(secrets.token_urlsafe(32))"` and never commit them. Open http://127.0.0.1:8000 and sign in as `soc`. [dashboard/README.md](dashboard/README.md) covers PowerShell, uploading events and baselines, settings, and on-premises deployment with nginx and systemd ([deploy/](deploy/)).

## Evaluation

Each measurement is reproducible from a fixed seed:

```bash
python -m sensor.simulate evaluate --company small                                  # model accuracy and detection time
python -m sensor.sensor_eval --company small --seed 690 --cross-check --end-to-end  # sensor by network condition, checked against tshark
python -m sensor.agent_eval --company small --seed 690                              # agent detection (about 3 minutes)
```

The simulator ([sensor/simulate.py](sensor/simulate.py)) generates users with different habits and planted anomalies; the packet renderer ([sensor/packet_sim.py](sensor/packet_sim.py)) turns their calls into packets using real ClientHellos recorded from browsers and SDKs ([tests/fixtures/client_hellos/](tests/fixtures/client_hellos/)), under six network conditions: plain, HTTP/3 off, encrypted DNS, ECH, encrypted DNS plus ECH, and VPN.

## Tests

```bash
python -m pytest -q
```

GitLab CI is defined in [.gitlab-ci.yml](.gitlab-ci.yml) (pytest, SAST, Secret Detection) but paused: GMU's GitLab has no runner for this project, so jobs never started. Remove the `workflow` block at the top of the file once a runner is available. Until then, run the tests locally before opening a merge request.

## Repository layout

| Path | Contents |
|---|---|
| [sensor/](sensor/) | Sensor, analytics, policy, agent detection, triage, simulators, and evaluations |
| [dashboard/](dashboard/) | On-premises web dashboard |
| [extension/](extension/) | Opt-in prompt monitoring browser extension |
| [deploy/](deploy/) | nginx, systemd, and environment file examples for the dashboard |
| [config/](config/) | Example provider policy |
| [tests/](tests/) | Test suite; [tests/fixtures/](tests/fixtures/) holds team captures and real ClientHellos |
| [presentation/](presentation/) | Working documents and drafts for the final presentation |
| [updates/](updates/) | Weekly status updates (Markdown, Word, PowerPoint) |
| [CHANGELOG.md](CHANGELOG.md) | Dated record of every change |
| [CLAUDE.md](CLAUDE.md) | Project and course requirements, workflow, and writing rules |

## Contributing

`main` is the stable branch and `dev` is the shared working branch. Create feature branches from `dev`, record each change in [CHANGELOG.md](CHANGELOG.md), and open a merge request into `dev` that another team member reviews and merges. GitLab (`origin`) is the only remote. [CLAUDE.md](CLAUDE.md) has the full workflow and writing rules.

## AI disclosure

This project was built with the help of Claude Code (Anthropic), which was used to write and revise code, tests, and documentation, including this README. The team reviewed its work and is responsible for it. See [presentation/06-ai-disclosure.md](presentation/06-ai-disclosure.md).
