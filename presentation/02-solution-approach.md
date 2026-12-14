# Solution Approach

What the system does, how it's built, and why we made the main decisions. Use this for the architecture and approach slides (storyline slides 4 to 18) and for Q&A on "why did you do it this way?"

Last updated: 3 Dec 2026 (matches the finished deck; threat IDs follow the 3 Dec renumbering of the threat model).

## Problem and scope

Employees use LLM tools (ChatGPT, Claude, Gemini, DeepSeek, and others) that their organization hasn't approved, sometimes pasting in code, documents, or customer data. Security teams need to know who is using which AI tools, when usage changes in a way that suggests risk, and whether policy is being followed.

**In scope**: detecting LLM use from network traffic at the organization's network, scoring it for anomalies, checking it against policy, and presenting it to a SOC analyst.

**Out of scope**: reading prompts or responses from network traffic (it's encrypted and we don't decrypt it; prompt text comes only from employees who opt in to the browser extension), blocking traffic (the sensor is passive), and identifying people (everything is keyed by source IP address).

## Approach in one paragraph

A passive **sensor** watches network traffic and recognizes connections to LLM providers from metadata that stays unencrypted: DNS lookups and the website name in TLS and QUIC handshakes (SNI). It writes one event per LLM call and one flow record per connection with bytes sent and received, which stand in for token usage. A **behavior model** learns each source IP's normal usage over several weeks and flags days and moments that break from it: more calls or bytes, unusual hours, new or rapidly switching providers. It also checks every call against the organization's **provider policy** and **upload limits**. A **dashboard**, run on-premises, collects sensor uploads, scores them in real time, and gives the SOC a ranked list, live alerts, and optional **LLM triage** that explains and prioritizes findings with IP addresses pseudonymized.

## Architecture

```mermaid
flowchart LR
    subgraph net["Company network"]
        tap["Network tap or<br/>mirror port"] --> sensor["Sensor<br/>(sensor/cli.py)"]
        sensor -- "JSONL events + flows<br/>POST /api/events<br/>(ingest token)" --> dash["Dashboard<br/>(Flask + Waitress)"]
        dash --- db[("SQLite")]
        nginx["nginx (HTTPS)"] --> dash
        soc["SOC analyst<br/>(browser)"] -- "login" --> nginx
        admin["Admin"] -- "admin token:<br/>policy, baselines,<br/>settings" --> nginx
    end
    dash -. "optional, pseudonymized<br/>findings only" .-> llm["Triage LLM<br/>(cloud or local)"]
    history["Saved history<br/>(weeks of JSONL)"] --> cli["CLI --build-baseline"] -- "baselines.json" --> admin
```

Everything except the optional triage call stays inside the company network.

## Components and functions

| Component | Files | What it does |
|---|---|---|
| Provider catalog | `sensor/providers.py` | Hostname patterns for 17 providers, split into API endpoints and browser chat sites, plus display names |
| Packet parsing | `sensor/tls.py`, `sensor/quic.py`, `sensor/detector.py` | Extracts SNI from TLS ClientHello and from QUIC (HTTP/3) Initial packets, which requires decrypting the QUIC Initial with keys derived from public values; reads DNS queries (not responses) |
| Capture and deduplication | `sensor/capture.py` | Reads pcaps (streamed) or a live interface; merges repeat detections from one visit within 5 seconds, preferring the TLS or QUIC handshake over the DNS lookup |
| TLS fingerprinting | `sensor/fingerprint.py`, `sensor/tcp_stream.py` | JA4 fingerprint and browser or script type for every TLS and QUIC connection; reassembles handshakes split across TCP packets |
| Flow tracking | `sensor/flows.py` | One record per connection with bytes up and down, packets, start and end; the token usage proxy |
| Records | `sensor/records.py` | Reads and writes JSONL history (events, flows, alerts) |
| Baselines | `sensor/baseline.py`, `dashboard/baseline_builder.py` | Built with the CLI, or in the dashboard from stored data over a training window an admin picks, by hand or on a schedule, optionally leaving out records that alerted. Per-source-IP baselines from history: daily calls, peak calls in a 60-minute window, bytes up and down (daily and peak window), active hours, providers used, switch rate; median and MAD per metric |
| Daily scoring | `sensor/analytics.py` | Scores each source per local day: usage increase, off hours, provider switching, policy violations, upload limits; risk score 0 to 100 and LOW, MEDIUM, or HIGH with readable reasons. Fixed thresholds for sources with under 5 days of history |
| Real-time scoring | `sensor/realtime.py` | Same rules, checked per event and per flow as they arrive, with rolling windows and once-per-episode alerts; binomial test for window switch rate |
| Provider policy | `sensor/policy.py` | Approved and blocked providers, per usage type, for the organization and for groups of IPs; unlisted providers flagged or allowed |
| LLM triage | `sensor/triage.py`, `sensor/triage_claude.py`, `sensor/triage_openai.py` | Builds a compact digest of findings, replaces IPs with labels, asks the configured LLM for a prioritized assessment with structured output, maps labels back. In the dashboard: "Triage all alerts" and "Triage all sources" for the whole range, and a Triage button on each alert and each source-day |
| Agent detection (experimental) | `sensor/agent_detector.py` | Scores each source on connection timing (regular intervals, bursts, sustained activity) and on script clients judged against its own baseline (script use it never shows, or far more than usual) to spot automated agents; in the CLI and, per source per day, as a dashboard card; not calibrated on real agent traffic |
| Simulation and evaluation | `sensor/simulate.py`, `sensor/packet_sim.py`, `sensor/sensor_eval.py`, `sensor/tshark_check.py`, `sensor/agent_eval.py`, `sensor/demo_data.py` | Generates labeled traffic for 50 to 5,000 simulated users; renders it as packets from real browser and SDK handshakes under six network conditions; measures the sensor, the model, and agent detection; cross-checks against Wireshark's parser |
| CLI | `sensor/cli.py` | One entry point: pcap or live capture, build baselines, score, replay alerts, triage, agent detection |
| Dashboard | `dashboard/app.py`, `dashboard/storage.py`, `dashboard/settings.py`, `dashboard/llm_settings.py`, `dashboard/static/` | Ingest API that refuses records the sensor couldn't have written, SQLite storage (TLS fingerprints included), scoring on request, experimental agent detection, login page, Settings in its own tab (retention, provider policy, severity and risk points, upload limits, baselines, sensors, prompt monitoring and employee tokens, triage LLMs), retention cleanup. Since 2 Dec an analyst can close an alert as a true positive, benign, or a false positive, and an alert log records every close and reopen with the signed-in account |
| Opt-in prompt monitoring | `extension/`, `dashboard/prompt_analysis.py`, `dashboard/employee_tokens.py` | Chrome and Edge extension that employees turn on themselves, each with their own enrollment token since 2 Dec; sends new prompts and replies on ChatGPT, Claude, and Gemini to the dashboard, which scans them for credentials, personal data, internal addresses, code, confidentiality markers, large pastes, requests to avoid monitoring, and jailbreak phrasing. The prompt monitoring policy controls capture, storage, retention, sites, and each check. Each exchange is stored with the IP address it was uploaded from, so a real-time alert can show the exchanges from the same address between 60 minutes before and 5 minutes after it, without the person's name |
| Deployment | `deploy/` | systemd unit, nginx HTTPS config, environment file template for an on-premises Linux server |
| CI | `.gitlab-ci.yml` | SAST, secret detection, and the pytest suite on every push |

## Key decisions

Each decision with what we chose, what we didn't, and why. These make good Q&A answers.

| # | Decision | Alternatives considered | Why | Source |
|---|---|---|---|---|
| D1 | Detect from network metadata (DNS, SNI, bytes, timing) | TLS interception (decrypting traffic); endpoint agent on each laptop | No decryption means no certificate deployment and no access to prompt content, which keeps Compliance and employee privacy concerns small. Endpoint agents are more accurate but need software on every device; kept as a stretch goal. | Project plan slides 2, 5 |
| D2 | Detect browser chat sites as well as APIs | APIs only, as in the original plan | Most unauthorized use happens in a browser. Adding chat sites took detection on our capture from 2 to 7 sites. | CHANGELOG 2026-09-29 |
| D3 | Parse QUIC (HTTP/3) Initial packets | Ignore QUIC and rely on DNS | LLM providers use HTTP/3 heavily; without it the sensor missed connections and pointed events at the DNS server. | Week 5 and 6 updates |
| D4 | Count DNS queries, not responses; deduplicate within 5 seconds preferring handshakes | Count every packet | Responses double counted lookups and attributed use to the DNS resolver; one visit produces several lookups and handshakes. | CHANGELOG 2026-09-29, 2026-10-01 |
| D5 | Use bytes up and down per connection as the token usage proxy | Estimate tokens from packet sizes; no volume measure | Token counts aren't visible in encrypted traffic. Bytes track volume closely enough to spot large uploads and spikes. | CHANGELOG 2026-09-30 |
| D6 | Per-user baselines with a median-based (robust) z-score, a 2x ratio, and a minimum absolute increase | One set of company-wide thresholds | Fixed thresholds had 40 to 60% false positives on simulated data because normal usage varies widely between people. Requiring all three conditions keeps small, noisy users quiet. | CHANGELOG 2026-09-30, 2026-10-08 |
| D7 | Keep fixed thresholds as a fallback for users with under 5 days of history | Ignore new users until they have a baseline | New users and new machines are still covered from day one. | `sensor/analytics.py` |
| D8 | Score in real time as well as daily | Daily scoring only | Daily scoring meant a median 13.5 hours to detection; real-time brought it to 4 to 6 minutes. Daily scoring stays as the end-of-day summary and risk ranking. | CHANGELOG 2026-10-08 |
| D9 | Policy checks independent of the baseline | Rely on the baseline to flag unusual providers | A user who has used a blocked provider since day one looks normal to their own baseline. Policy answers "is it allowed?", the baseline answers "is it normal?". | `sensor/policy.py` |
| D10 | Policy with separate API and browser chat rules and IP groups | One allow or block list per provider | Companies often allow a provider's API for developers but not its consumer chat site, and give research teams different rules. | `sensor/policy.py`; CHANGELOG 2026-09-30 |
| D11 | Simulated traffic for accuracy numbers | Collect weeks of real traffic from teammates | Baselines need weeks of history, and capturing people's traffic raises consent issues. The professors recommended continuing with simulated data (Week 7). Every number is labeled as simulated. | Week 6 and 7 updates |
| D12 | Measure the sensor itself under six network conditions and cross-check with Wireshark | Assume the sensor sees everything | It changed our claims: 100% in plain traffic, 61% with encrypted DNS plus ECH, 0% over VPN, and DNS prefetches raised false positives to 11%. | CHANGELOG 2026-10-18 |
| D13 | Dashboard on-premises (Flask, Waitress, SQLite, nginx) | AWS Lambda and DynamoDB (the first version) | Monitoring data says which employees use which AI tools; keeping it inside the company network removes a data-handling question for Compliance. | CHANGELOG 2026-10-16 |
| D14 | Separate ingest and admin tokens; refuse weak secrets; login page with rate limiting | One shared token; browser popup login | Code review found the token every sensor holds could also change detection rules. A stolen sensor token can now only add data, and since 16 Nov only well-formed data from the sensor subnet; the sign-in limit covers HTTP Basic auth too (threat model S1, S2). Since 2 Dec each employee who opts in to prompt monitoring has their own token too (also S1). | CHANGELOG 2026-10-16, 2026-10-28, 2026-11-16, 2026-12-02 |
| D15 | LLM triage sends only aggregated, pseudonymized findings, only on click | Send raw events; run automatically | Keeps employee data exposure and API cost low; a local model keeps everything internal. The answer is labeled as AI advice and nothing acts on it automatically. | CHANGELOG 2026-10-21 |
| D16 | Retention period with secure deletion | Keep data forever | Compliance needs a data lifetime. | CHANGELOG 2026-10-29 |
| D17 | Organization-set severity and upload limits | Fixed severities; volume only relative to baseline | Different companies weigh risks differently. A fixed upload cap catches data leaving even on approved providers and for users without a baseline. | CHANGELOG 2026-10-29 |
| D18 | Reordered the timeline: Potential Improvements before Testing and Threat Modeling | Original order from the plan | The threat model should cover the finished system, improvements included. | Week 8 update |
| D19 | Prompt analysis through an opt-in browser extension | A company LLM gateway (the project plan's version); TLS interception | Works with the public chat sites people actually use, without rerouting traffic; consent is explicit in the popup. Only covers people who opt in, in that browser. | CHANGELOG 2026-10-29 |
| D20 | Prompt monitoring policy in the dashboard, with pause and ignored sites discarding rather than refusing | Environment variables only; refusing uploads while paused | Lets Compliance minimize what is kept (findings only, shorter retention, fewer checks) without redeploying. The extension retries refused uploads, so refusing would leave employees' prompts queued in their browsers. | CHANGELOG 2026-10-29 |
| D21 | Show captured prompts beside real-time alerts, matched by source IP and time, without names | Keep prompts and network alerts separate; match by the employee's name | Gives the SOC context for an alert without putting a name on it. Matching is by address and time, so a prompt shown with an alert didn't necessarily cause it. Hiding the name is a display choice: a viewer can find the same exchange in the prompt list. Exchanges are kept out of LLM triage. | CHANGELOG 2026-11-05 |
| D23 | Build baselines in the dashboard, leaving out the records that alerted, not whole days | Upload files built with the CLI only; drop every day with an alert | A schedule keeps baselines current without manual steps. Rebuilding from recent data invites poisoning, so each build can leave out what alerted against the previous baseline; dropping only those records keeps the rest of a person's normal use on a bad day. A new provider is kept, since the policy decides which providers are allowed | CHANGELOG 2026-11-16 |
| D22 | Judge script clients against each user's baseline in agent detection | Flag any script client; keep an approved list of developers | A script alone flagged 42% of simulated people, since every developer and API user runs scripts. Against the baseline it added 2 of 50 while catching all 10 connection-reusing agents on employees' machines. A source with no history scores lower, so new machines running an SDK are mostly missed (9 of 10). | CHANGELOG 2026-11-10 |

## How each stakeholder's need is met

| Stakeholder | Need (project plan) | How the design answers it |
|---|---|---|
| SOC | Timely, low-noise alerts | Real-time alerts in minutes; per-user baselines cut false positives; risk ranking; LLM triage; severity and risk point settings; alert decisions logged (deck slide 18) |
| IT / Network administration | Minimal performance impact | Passive sensor on a mirror port, no inline device; streamed pcap reading (peak memory on a 40 MB capture went from 79 MB to 1 MB). Load on a busy network isn't measured yet. |
| Compliance / Legal | Monitoring within data-handling and privacy policy | No content collected; on-prem; retention with secure deletion; pseudonymized triage; admin-only policy changes |
| Employees | Transparency, few false flags | Baselines judge people against their own habits; reasons on every flag; prompt analysis only for people who opt in, with a consent notice, pause, and opt-out in the extension. The notice says the IP address is stored and that exchanges may appear beside network alerts. What employees are told about monitoring is an organizational policy question, not yet addressed. |
