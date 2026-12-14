# Project Timeline

Planned versus actual, week by week, from the project plan and the weekly status updates in `updates/`. For the deck's timeline backup (backup 4 of 5, "Planned versus actual") and for questions about schedule changes.

Last updated: 3 Dec 2026, to match the finished deck. Threat IDs follow the 3 Dec renumbering of the threat model.

## Planned versus actual

| Deliverable (project plan estimate) | Actual |
|---|---|
| LLM API Call Sensor (1 to 2 weeks) | First version in Week 4; accuracy, browser chat, and HTTP/3 in Week 6; measured in Week 9; TLS fingerprinting and TCP handshake reassembly in Week 11 |
| User LLM Behavior Analytics Model (2 to 3 weeks) | First model in Week 5, about one week in; per-user baselines Week 6; real-time scoring Week 7; reviewed and merged with the dashboard Week 8 |
| Potential Improvements (2 to 4 weeks) | Moved ahead of threat modeling in Week 8. LLM triage and experimental agent detection Week 9; dashboard hardening, retention, and policy controls Week 10, plus opt-in prompt analysis as a browser extension with a prompt monitoring policy. Week 11: TLS fingerprinting, used in agent detection against each user's baseline. Agents and baselines in the dashboard 16 Nov; per-employee extension tokens, SOC-set risk points, and alert closing with an alert log 2 Dec. The plan's endpoint sensor remains future work. |
| Testing and Threat Modeling (1 to 2 weeks) | Testing ran throughout (6 tests in Week 4, 288 by Week 10, 565 by 2 Dec). Threat model started Week 7, drafted after the improvements in Weeks 11 and 12, and merged 14 Nov (!30). S1 (forged uploads), S2 (password guessing), and T4 (DNS prefetch false flags) fixed 16 Nov; per-employee tokens, the prompt half of S1, 2 Dec. |

## Week by week

| Week (update date) | Status | Highlights |
|---|---|---|
| 3 (10 Sep) | | Project plan presented |
| 4 (17 Sep) | On Track | GitLab repo with SAST and secret detection; sensor detects LLM APIs from TLS SNI and DNS; 6 tests |
| 5 (24 Sep) | On Track | Behavior analytics model (risk score, three signals) integrated in the CLI; found the HTTP/3 detection gap |
| 6 (1 Oct) | Ahead | Browser chat and HTTP/3 detection (7 of 7 chat sites in our capture); per-user baselines, bytes as token proxy, provider policy; simulator; CI test job; 87 tests; dashboard started |
| 7 (8 Oct) | Ahead | Real-time scoring (4 to 6 minute median detection); small, medium, and large company simulation; 112 tests; threat model started; professors recommended simulated data |
| 8 (16 Oct) | On Track | Dashboard scored with baselines and policy, real-time alerts, merged; moved from AWS to on-premises; separate admin token; timeline reordered |
| 9 (22 Oct) | On Track | LLM triage (Claude, Gemini, OpenAI-compatible) with dashboard LLM settings; experimental agent detection; sensor measured under six network conditions with Wireshark cross-check; 225 tests |
| 10 (28 to 29 Oct) | On Track | Opt-in browser extension for prompt monitoring (merged); dashboard login page; table scrolling; data retention; tabbed Settings panel with provider policy editor, per-alert severity, daily upload limits, and prompt monitoring policy; 348 tests (dashboard work not yet merged) |
| 11 (4 to 10 Nov) | On Track | TLS fingerprinting (JA4) from 9 real clients, and sensor events tagged browser or script; TCP handshake reassembly fixed a gap that hid the site name on about half of Chrome and Edge connections; packet simulation with real handshakes; agent detection measured (40 of 40 simulated agents caught by timing plus fingerprint); 389 tests on the fingerprinting branch (not yet merged); captured prompts shown beside real-time alerts, without names (444 tests with it merged into `dev`); agent detection judges script clients against each user's baseline (31 of 40 simulated agents on their own address and 32 of 40 on employees' machines, 26% of people flagged; 467 tests) |
| 12 (11 to 12 Nov) | On Track | Agent detection judges script use against each user's baseline (31 of 40 and 32 of 40 simulated agents, 26% of people flagged); threat model drafted on its own branch; browser detection over HTTP/3 fixed with real Firefox QUIC handshakes; project README written and GitLab CI paused (no runner); presentation Draft 2; 484 tests |
| 13 (16 Nov onward) | | Threat model's two confirmed weaknesses fixed (S1 upload validation and sensor-subnet rule, S2 sign-in limit on HTTP Basic); agent detection shown in the dashboard per source per day; baselines built in the dashboard from stored data, by hand or on a schedule, leaving out records that alerted; dashboard demo data; 518 tests. Planned: class debrief, project review, critical takeaways (syllabus) |
| 19 Nov to 3 Dec | | Deck restructured after Professor Wheeler's 16 Nov review (19 Nov); team edits (30 Nov); Settings in its own tab; optional prompt monitoring slide and dashboard demo video added (1 Dec); per-employee extension tokens, SOC-set risk points, alert closing with an alert log (2 Dec); deck finished at 23 slides plus 5 backup; threat model renumbered to match it; 565 tests (3 Dec) |
| 14 | Planned | Final presentation (syllabus; confirm the date in Canvas) |
