# Results and Evidence

Every number the deck may use, with the conditions it was measured under, how to reproduce it, and its caveats. The fact checker verifies each slide against this file. If a number isn't here, it doesn't go on a slide.

Last updated: 3 Dec 2026. Checked against the finished deck: every measured result on its slides is in this file. Design settings on the slides (the 5-second merge, 5 active days, signal points, retention) come from [02-solution-approach.md](02-solution-approach.md) and the code. Threat IDs follow the 3 Dec renumbering of the threat model (password guessing is now S2).

**All accuracy and detection-time numbers come from simulated traffic.** The professors recommended continuing with simulated data (Week 7 update), and real long-term traffic was never collected. Say "on simulated traffic" every time one of these numbers is shown or spoken.

## Results by success metric

The project plan's success metrics (plan slide 6), and what we measured for each.

| Success metric | Result | Measured on | Source |
|---|---|---|---|
| Anomaly detection rate | Per-user baselines detected **100%** of anomalous user-days for small (50), medium (500), and large (5,000-user) companies. Fixed thresholds: **77 to 79%**. | Simulator, seed 690, 28 baseline days, 7 test days | CHANGELOG 2026-10-08 |
| False positive rate | Daily baseline scoring **0.0 to 0.3%**; real-time **0.4 to 0.6%**. Fixed thresholds **40 to 60%**. | Same | CHANGELOG 2026-10-08 |
| Detection time | Real-time: median **4 to 6 minutes**, 90th percentile 22 to 26 minutes, from the first anomalous call to the first alert. Daily scoring (run at midnight): median about **13.5 hours**. | Same | CHANGELOG 2026-10-08; Week 7 update |
| Unauthorized LLM detection rate (sensor) | **100%** of LLM calls in plain traffic, **61.2%** with encrypted DNS plus ECH, **0%** over a VPN (full table below) | Packet simulation with real browser and SDK handshakes, segmented like real TCP; small company, 5,869 calls, seed 690; rerun 5 Nov 2026 after the TCP reassembly fix and 11 Nov with real QUIC handshakes, same results | `python -m sensor.sensor_eval`; CHANGELOG 2026-10-18, 2026-11-05, and 2026-11-11 |
| Detection accuracy (sensor precision) | **100%** precision under every network condition with the DNS prefetch fix (!34, !35); before it, **92.3%** in plain traffic, every false report a browser DNS prefetch (488), and lookalike domains caused none | Same, rerun 16 Nov 2026 | `python -m sensor.sensor_eval --company small --seed 690 --cross-check --end-to-end`; CHANGELOG 2026-11-16 (!35) |
| Detection accuracy (end to end) | With the model fed what the sensor actually recovered (not the simulated ground truth), daily baseline, plain traffic: with the DNS fix, detection **100%** and false positives **0.0%**, the same as on the ground truth; before it, detection **99.1%** and false positives rose from **0.0% to 11.2%**, caused by DNS prefetches. Under encrypted DNS plus ECH, detection is **58.2%** | Same, rerun 16 Nov 2026 | CHANGELOG 2026-11-16 (!35) |

Earlier, smaller result worth knowing (superseded by the table above): with 50 users across 5 seeds, the first baseline model detected 97 to 100% at 0 to 1% false positives, versus 73 to 84% at 46 to 49% for fixed thresholds (CHANGELOG 2026-09-30).

## Sensor detection by network condition

Small company, 50 users, 5,869 simulated LLM calls over 7 days, seed 690, rerun 11 Nov 2026. Every handshake is a real ClientHello recorded from a real program, with only the site name changed: Chrome, Edge, or Firefox for chat sites, and the OpenAI or Anthropic SDK, httpx, requests, or curl for API calls. TCP handshakes are split into packets of at most 1,448 bytes, as on a real network. HTTP/3 uses real QUIC handshakes, which differ from a browser's TCP ones; we have them only from Firefox (3 from the team's captures), so about half of Firefox users' visits use HTTP/3 while Chrome and Edge users stay on TCP, and scripts don't use it. Before 11 Nov, every browser sent its TCP handshake over HTTP/3 too, which put 1,931 connections on QUIC in plain traffic instead of 226; detection and precision didn't change. 0.25 non-LLM traps (prefetches, lookalike domains, ordinary sites) per call.

| Condition | Detected | Rate | Precision | False reports (all DNS prefetches) | How it was seen (DNS / TLS / QUIC) |
|---|---|---|---|---|---|
| Plain | 5,869 / 5,869 | 100.0% | 100.0% | 0 (488 before the fix) | 0 / 5,594 / 226 |
| HTTP/3 off | 5,869 / 5,869 | 100.0% | 100.0% | 0 (488 before the fix) | 0 / 5,820 / 0 |
| Encrypted DNS (DoH) | 5,869 / 5,869 | 100.0% | 100.0% | 0 | 0 / 5,589 / 231 |
| ECH | 5,869 / 5,869 | 100.0% | 100.0% | 0 (488 before the fix) | 2,255 / 3,483 / 82 |
| DoH plus ECH | 3,591 / 5,869 | 61.2% | 100.0% | 0 | 0 / 3,475 / 90 |
| VPN | 0 / 5,869 | 0.0% | n/a | 0 | 0 / 0 / 0 |

What the table shows:

- **Either encryption alone doesn't hurt detection**: with ECH, DNS still reveals the site; with DoH, SNI still does. Losing both is what costs coverage.
- **The 61.2% depends on which sites use ECH.** The simulation assumes only `chatgpt.com` and `perplexity.ai` do (`DEFAULT_ECH_HOSTS` in `sensor/packet_sim.py`). By provider under DoH plus ECH: OpenAI 39.4% (its API is still visible, its chat site isn't), Perplexity 0%, everyone else 100%. If more providers adopt ECH, the rate falls toward 0%.
- **A VPN hides everything**, as expected.
- **Measuring with real browser handshakes exposed a sensor gap, now fixed.** A current browser's handshake is about 2 KB, so it arrives in two TCP packets, and Chrome and Edge put the site name in the second one 46% and 60% of the time (Firefox 17%; measured on 164 real handshakes). The sensor read each packet on its own, so before the fix it caught 79.9% of calls under encrypted DNS and 54.2% under DoH plus ECH, and 1,147 plain-traffic reports came from DNS alone, with no connection and no fingerprint. Reassembling TCP handshakes (`sensor/tcp_stream.py`) restored the numbers in the table. The earlier simulation sent each handshake as one oversized packet, which is why it hadn't shown this (CHANGELOG 2026-11-05).

Cross-check: Wireshark's tshark, an independent parser, agreed with the sensor on all **99,864** hostnames across the six conditions (`--cross-check`), on the real-handshake traffic too, and again on 11 Nov with real QUIC handshakes. It found two bugs in our evaluation tooling, both fixed, and on realistic traffic before the fix it found 1,367 to 2,779 hostnames per condition that the sensor missed: the TCP gap above.

## Agent detection on simulated agents

The small company's 50 people plus 10 simulated agents of each of four kinds, rendered with real handshakes and run through the sensor with connection records, seed 690, plain traffic, rerun 10 Nov 2026 and again 11 Nov with real QUIC handshakes, with identical results. Rotating agents open a new connection per request at a steady rhythm; bursty agents send 12 to 20 requests within 40 seconds, several times a day; pooled agents reuse connections and reconnect every 5 to 20 minutes at irregular times, which is how most API clients work; browser-driven agents drive a real browser at a steady rhythm. Every agent works 3 days of the week. Per-user baselines come from the people's 28 baseline days, run through the sensor the same way, so they record how many script connections each person normally makes.

Three ways of scoring, each run one local day at a time:

- **Timing only**: regular intervals, bursts, and sustained activity.
- **Script fingerprint**: any connection from a script client, with no baseline (the 5 Nov measurement).
- **Combined**: the agent detector as built on 10 Nov, timing plus script use judged against the source's own baseline. Script use the source has never shown (5 or more script connections in a day) or far more than usual is enough on its own; script use from a source with no fingerprinted history needs a timing signal too, since a new developer looks the same.

**Agents on their own addresses** (a server or new machine, no history):

| | Timing only | Script fingerprint | Combined |
|---|---|---|---|
| Rotating agents | 10 / 10 | 10 / 10 | 10 / 10 |
| Bursty agents | 0 / 10 | 10 / 10 | 10 / 10 |
| Pooled agents (connection reuse) | 0 / 10 | 10 / 10 | 1 / 10 |
| Browser-driven agents | 10 / 10 | 0 / 10 | 10 / 10 |
| **All agents caught** | **20 / 40 (50%)** | **30 / 40 (75%)** | **31 / 40 (78%)** |
| **People flagged** | **11 / 50 (22%)** | **21 / 50 (42%)** | **13 / 50 (26%)** |

**Agents on employees' machines** (each on a different employee's computer, sharing that person's address, baseline, and traffic):

| | Timing only | Script fingerprint | Combined |
|---|---|---|---|
| Rotating agents | 3 / 10 | 10 / 10 | 10 / 10 |
| Bursty agents | 2 / 10 | 10 / 10 | 8 / 10 |
| Pooled agents (connection reuse) | 1 / 10 | 10 / 10 | 10 / 10 |
| Browser-driven agents | 4 / 10 | 3 / 10 | 4 / 10 |
| **All agents caught** | **10 / 40 (25%)** | **33 / 40 (82%)** | **32 / 40 (80%)** |

By the employee each agent ran on, the combined detector caught 16 of 19 on light web users, 9 of 11 on researchers, 3 of 3 on part-time API users, and 4 of 7 on developers. Only 10 people were left without an agent in this run, so use the first table for the false flag rate; a person's flags don't depend on other machines' agents.

What the tables show:

- **The baseline is what makes the fingerprint usable.** On its own the script fingerprint flags 42% of people, because every developer and API user runs scripts. Judged against each person's history, it adds 2 people to the 11 that timing already flags. Both were part-time API users flagged for far more script connections than usual, on days the simulator gave them an anomaly (extra off-hours calls or a usage increase) that daily scoring flags too. The 5 Nov "either signal" figure, 40 of 40 agents at 46% of people, counted any script as an agent.
- **On employees' machines the fingerprint does almost all the work.** The person's own traffic breaks up the agent's rhythm, so timing alone caught 10 of 40. Script use the person never shows, or far more of it, was part of 28 of the 32 catches, and the only signal in 15.
- **What the combined detector misses.** 9 of 10 pooled agents on their own addresses: with no history and no timing signal, a new machine running an SDK looks like a new developer, so it scores below the line. 2 bursty agents on developers' machines: the developer's normal script use is already high enough that the agent didn't stand out. 6 browser-driven agents on employees' machines: their fingerprint is a browser, and the person's own browsing hides their rhythm.
- **Timing is still the main source of false flags.** Run per day, the timing signals flag 11 of 50 people (22%) on their own; the fingerprint didn't change that.
- **Timing only works per day or per session.** Run over the whole week at once, the timing detector flagged 0 of 40 agents, because the gaps between an agent's sessions make its rhythm look irregular.
- **The agents are designed, not observed.** These numbers show how each signal behaves on each kind of traffic, not real-world rates.

Source: `python -m sensor.agent_eval`; CHANGELOG 2026-11-05 and 2026-11-10. The timing and script fingerprint columns of the first table match the 5 Nov measurement. The fingerprints come from 9 real clients, and our JA4 matched Wireshark's for all 9 (CHANGELOG 2026-11-04).

## Sensor accuracy on real captures

| Result | Capture | Source |
|---|---|---|
| Detected all **7** chat sites visited (ChatGPT, Claude, Grok, Gemini, Perplexity, Hugging Face, Groq), up from 2 before browser chat detection | `tests/fixtures/consolidated.pcap` (team capture) | CHANGELOG 2026-09-29 |
| HTTP/3 support recovered hostnames from all **165** QUIC connections in the team's captures | Team captures | Week 6 update |
| Before the deduplication fix, **24 of 25** events in a capture pointed at the DNS server | Team capture | Week 6 update |
| Streaming pcap reading cut peak memory on `consolidated.pcap` (about 40 MB) from **79 MB to 1 MB** | `consolidated.pcap` | CHANGELOG 2026-09-29 |

## Other numbers

| Number | Context | Source |
|---|---|---|
| 17 providers | Recognized by the sensor, API and browser chat | `sensor/providers.py` |
| 565 automated tests | Collected by pytest on 3 Dec 2026, the number on the deck's technology backup ("565 pytest tests run locally (2 Dec)"); grew from 6 in Week 4, 484 on 11 Nov, and 537 on 16 Nov | `python -m pytest --collect-only -q` |
| 68.2% to 48.2% | Fixed-threshold false positives after tightening the provider switching rule, still catching all 277 switching anomalies (10 seeds) | CHANGELOG 2026-10-16 |
| 9 of 9 | Real clients (Chrome, Edge, Firefox, Python ssl, requests, httpx, Anthropic SDK, OpenAI SDK, curl) whose JA4 fingerprint matched Wireshark's and whose type (browser or script) was classified correctly | `tests/fixtures/client_hellos/`; CHANGELOG 2026-11-04 |
| 3 of 3, and 165 of 165 | Real Firefox QUIC handshakes from the team's captures: our JA4 matched Wireshark's for all 3 kinds and the QUIC rule classifies them as browsers. Before the 11 Nov fix, all 165 QUIC handshakes in the captures were classified "unknown", because the browser rule expected HTTP/2 and more extensions, which browsers don't send over QUIC | `tests/fixtures/client_hellos/`; CHANGELOG 2026-11-11 |
| 46%, 60%, 17% | Chrome, Edge, and Firefox handshakes with the site name past the first TCP packet (164 real handshakes) | CHANGELOG 2026-11-05 |
| 197 of 200 to 0 of 200 | Simulated human browsing falsely flagged by agent detection, before and after review fixes, while still catching simulated agents | CHANGELOG 2026-10-21 |
| About 21,000 input tokens, about $0.09 per click | Whole-range LLM triage for 40 flagged sources on Claude Opus 5.5, before output, with alerts and daily results sent together (the API's and CLI's default). The dashboard's "Triage all alerts" and "Triage all sources" (16 Nov) each send part of this; not re-measured | `dashboard/README.md` |
| About 9,000 packets a second (8,500 to 10,100), about 55 to 65 Mbit/s, on one CPU core at 100% | Full sensor with flow tracking reading `consolidated.pcap` (49,323 packets) and `grokandgpt.pcap` (13,476 packets) from disk on the team's dev desktop, 3 runs each, 14 Nov 2026. Mbit/s uses these captures' average packet size, about 790 bytes; smaller packets mean fewer Mbit/s. Scapy's parsing alone ran at about 15,000 packets a second, and peak Python memory was 1.3 to 1.8 MB (measured in a separate run with `tracemalloc`, which slows the code, so not timed). Offline, not live: live capture adds copying from the kernel, so this is probably a best case, and dropped packets can't be measured offline. Cause: live capture calls `sniff()` with no BPF filter, so every packet is decoded in Python | Benchmark run 14 Nov 2026; command under Reproducing the numbers |
| 18,043 of 18,043 | Records the real sensor produced from a simulated week (small company plus 12 agents) that passed the dashboard's new upload checks (S1 fix); forged records are refused | CHANGELOG 2026-11-16; `tests/test_threat_fixes.py` |
| 10 failures in 15 minutes; 30 uploads a minute | Sign-in limit now shared by the login page and HTTP Basic auth (S2 fix; a blocked address gets 429 even with the right password); nginx upload rate limit per address, bursts of 20, from the sensor subnet only (S1 and D1 fix; written but not run, since nginx isn't installed on the team's machines) | CHANGELOG 2026-11-16; `deploy/nginx.conf` |
| 10 seconds; 1 hour | DNS prefetch fix (T4): a lookup counts as a visit only if the machine connects to an address it resolved to within 10 seconds; answered addresses are remembered for an hour. Both team captures give the same events with it on and off. Remeasured with it (and !35's fix for repeat visits): precision 100% and end-to-end false positives 0.0%; the table above shows both | CHANGELOG 2026-11-16; `sensor/dns_confirm.py` |
| About 62 seconds | Dashboard "All time" page load for one week of the large company (856,000 events); the known scaling limit | `dashboard/README.md` |
| 28 source-days | Flagged by a 5 MB per day chat-site upload limit on the small company; median day is 0.7 MB, the busiest 5% about 20 MB | CHANGELOG 2026-10-29 |

## Not measured yet

Say so if asked; don't estimate.

- **Sensor performance on a busy network, live** (CPU and dropped packets at high traffic rates). Offline throughput is measured (about 9,000 packets a second on one core, under Other numbers), which suggests a busy link would overwhelm the current sensor, but the live drop rate is untested. This is the IT stakeholder's main concern and the biggest evidence gap.
- **Accuracy on real traffic** over weeks.
- **Agent detection accuracy** on real agent traffic (simulated results above).
- **Policy violation detection rate** as its own metric (it follows from the sensor detection rate, since a policy check fires on any detected call to a blocked provider).
- **LLM triage quality**: tested against fake providers for correctness, not evaluated for answer quality.
- **Prompt monitoring on the live sites**: the extension's site readers haven't been tested against the live ChatGPT, Claude, and Gemini pages, and the pattern scan hasn't been measured for missed or false findings.

## Reproducing the numbers

From the repository root:

```bash
# Model accuracy and detection time, per company size
python -m sensor.simulate evaluate --company small    # also: medium, large

# Sensor detection by network condition, with the Wireshark cross-check and end-to-end run
python -m sensor.sensor_eval --company small --seed 690
python -m sensor.sensor_eval --company small --seed 690 --cross-check --end-to-end

# Agent detection: timing, TLS fingerprint, and both against baselines, agents on own addresses and on employees' machines (about 3 minutes)
python -m sensor.agent_eval --company small --seed 690

# Sensor throughput, offline on one core (consolidated.pcap has 49,323 packets)
python -c "import time; from sensor.capture import events_from_pcap; from sensor.flows import FlowTracker; t=time.perf_counter(); list(events_from_pcap('tests/fixtures/consolidated.pcap', flows=FlowTracker(), on_flow=lambda f: None)); print(round(49323/(time.perf_counter()-t)), 'packets/s')"

# Test suite
python -m pytest -q
```
