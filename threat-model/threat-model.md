# Threat Model: Unauthorized LLM Usage Detector

Group 5 (Claude Cult), CYSE 690 003, Fall 2026. Professors Wheeler and Horine.

Draft of 10 Nov 2026, for team review; updated 16 Nov 2026 after S1 and S2 were fixed, and again for per-sensor upload tokens (S1); updated 3 Dec 2026 to match the final presentation. On 3 Dec the two upload spoofing threats were merged into S1 (prompts sent under another employee's name was S2), the threats after it moved up one (password guessing, S3, is now S2; S4 and S5 are now S3 and S4), and alert closing, added 2 Dec, was added as T5. Older CHANGELOG entries and weekly updates use the earlier numbers. This is the threat modeling half of the "Testing and Threat Modeling" deliverable in the project plan.

## 1. Summary

We modeled the finished system (sensor, behavior analytics, dashboard, LLM triage, opt-in browser extension, and agent detection) with STRIDE applied to each element of a data flow diagram, and listed evasion separately, since the most likely threat to a detector is a user avoiding it, not attacking it.

The five highest risks:

1. **A personal VPN hides all LLM use** (measured: 0% of calls detected). This is inherent to network monitoring; only policy, firewall rules, or the planned endpoint sensor address it.
2. **Encrypted DNS plus Encrypted Client Hello (ECH) hides part of it** (measured: 61.2% detected), and the share falls as more providers adopt ECH.
3. **DNS prefetches created false reports** (measured: 92.3% precision; end-to-end false positives rose from 0% to 11.2%), which could be used to get someone else flagged. Fixed 16 Nov: a DNS lookup now counts only if a connection to the provider follows. Remeasured: 100% precision under every network condition and 0% end-to-end false positives.
4. **Anyone holding the sensor upload token could upload fabricated events naming any machine**, and anyone holding the shared prompt enrollment token could submit prompts under any employee's name. We confirmed the dashboard accepted a forged event with a made-up source IP and provider. Fixed 16 Nov: uploads are now validated, nginx accepts them only from the sensor subnet, and each sensor has its own token tied to its networks. Fixed 2 Dec for prompts: each employee who opts in has their own token.
5. **Personal devices on cellular data are invisible**, as is any LLM run locally.

Two findings were cheap to fix and were fixed first, on 16 Nov: uploaded events are validated, uploads are restricted to the sensor network, and each sensor has its own upload token tied to the networks it watches (threat S1), and HTTP Basic authentication failures now count toward the sign-in limit, which they didn't, allowing unlimited password guesses (threat S2). The prompt half of S1 was fixed on 2 Dec with per-employee extension tokens.

## 2. Scope and method

**In scope:** the system as deployed by `deploy/` (dashboard behind nginx on an internal server, sensor on a mirror port), the sensor and its parsers, the dashboard and its API, LLM triage, the opt-in browser extension, and the command-line tools that build baselines.

**Out of scope:** the security of the LLM providers themselves, the company's general network and endpoint security, and physical security of the servers.

**Method:**

- **STRIDE per element.** For each element and trust boundary in the data flow diagram (section 4), we asked how it could be subject to spoofing, tampering, repudiation, information disclosure, denial of service, or elevation of privilege.
- **Evasion analysis.** For a detector, a user who avoids detection is as important as an attacker who breaks the system, so evasion has its own table (section 6), filled from our measurements wherever we have them.
- **Privacy review.** A short pass for the Compliance and Employees stakeholders (section 7), since the system monitors people.
- **Rating.** Likelihood and impact are each rated 1 (low) to 3 (high), considering the controls that already exist. Risk is likelihood times impact: 6 to 9 is High, 3 or 4 Medium, 1 or 2 Low.
- **Evidence.** Each threat cites what supports it: a measurement, a test, or the code. Two findings (S1 and S2) were confirmed by running them against a test instance of the dashboard on 10 Nov 2026.

## 3. Assets, actors, and assumptions

**Assets:**

| Asset | Why it matters |
|---|---|
| Detection integrity | Alerts must be correct: a missed alert hides misuse, a false one wrongly implicates an employee |
| Monitoring data | Which machine used which AI provider, when, and how much; sensitive about employees |
| Captured prompts | Full text of opted-in employees' prompts and replies, which may itself contain secrets or personal data |
| Secrets | Sensor upload token, admin token, prompt enrollment token, viewer password, saved LLM API keys |
| Availability | The sensor must keep up with traffic, and the SOC must be able to use the dashboard |
| Employee trust | Monitoring that oversteps privacy policy or flags people unfairly harms employees and the company |

**Actors (threat sources):**

| Actor | Goal | Access |
|---|---|---|
| A1: Employee avoiding detection | Use an unapproved AI tool without being flagged | Their own machine and network connection |
| A2: Malicious insider | Send company data to an LLM and hide it, or get a coworker flagged | Their own machine; possibly network access |
| A3: Attacker inside the network | Corrupt or read monitoring data, or disable it | A foothold on the internal network; may steal a token from a sensor or admin machine |
| A4: Viewer or admin misusing access | Read prompts or monitoring data beyond their role, or change rules quietly | A valid login or admin token |

**Assumptions:**

- The dashboard is reachable only from the internal network, through nginx with TLS 1.2 or 1.3, as `deploy/nginx.conf` sets up.
- The sensor receives a copy of traffic from a mirror port or tap and sends nothing onto the monitored network.
- Secrets are generated as the dashboard README says (at least 24 random characters for tokens, 16 for the password); the dashboard refuses to start with placeholder, short, or shared secrets.
- Identity is the source IP address. Mapping an IP to a person (through DHCP or directory logs) is the organization's responsibility and outside the system.

## 4. Data flow diagram

![Data flow diagram with trust boundaries](data-flow-diagram.png)

**Elements:**

| ID | Element | Type |
|---|---|---|
| E1 | Employee machine: browsers, scripts, AI agents | External entity |
| E2 | LLM providers (17 recognized) | External entity |
| E3 | SOC analyst (viewer login) | External entity |
| E4 | Admin (admin token, command-line tools) | External entity |
| E5 | Triage LLM: Claude, Gemini, or an OpenAI-compatible model, possibly local | External entity |
| P1 | Sensor: DNS, TLS, and QUIC parsing, TCP reassembly, fingerprints, flow records | Process |
| P2 | Dashboard ingest and scoring, including the prompt scan | Process |
| P3 | Dashboard web interface and API, including the triage client | Process |
| P4 | Opt-in browser extension on the employee's browser | Process |
| D1 | Dashboard database (SQLite): events, flows, prompts, settings, encrypted API keys | Data store |
| D2 | Baseline and policy files on the admin's machine | Data store |
| D3 | Extension queue of unsent prompts (browser storage) | Data store |

**Data flows:**

| ID | From, to | What | Protection |
|---|---|---|---|
| F1 | E1 to E2 | Employees' LLM traffic | Encrypted by the provider; the sensor sees a mirrored copy |
| F2 | P1 to P2 | Events and flow records (JSON lines or a pcap) | HTTPS; sensor upload (ingest) token |
| F3 | P4 to P2 | Opted-in prompts and replies | HTTPS; prompt enrollment token |
| F4 | P3 to E3 | Alerts, rankings, prompts | HTTPS; viewer login session |
| F5 | E4 to P3 | Baselines, policy, settings, LLM API keys | HTTPS; admin token |
| F6 | P3 to E5 | Pseudonymized findings for triage, on click | HTTPS to the provider; IPs replaced by labels |

**Trust boundaries:**

- **TB1:** the monitored network and the sensor (mirror port, one-way).
- **TB2:** the sensor host and the dashboard server (F2).
- **TB3:** employees' browsers and the dashboard server (F3).
- **TB4:** SOC and admin workstations and the dashboard server (F4, F5).
- **TB5:** the company network and the internet (F1, F6).

## 5. STRIDE threats

| ID | Element | Threat | Existing controls | Risk | Next step |
|---|---|---|---|---|---|
| S1 | F2, F3, P2, P4 | Forged or impersonated uploads: someone holding the sensor upload token uploads fabricated events naming any source IP, to get an employee flagged or bury real alerts in noise; or anyone with the shared prompt enrollment token submits prompts under any employee's name. **Confirmed:** a forged event with a made-up IP, hostname, and provider was accepted | Tokens of 24+ characters, each distinct, and the sensor token is separate from the admin token, so it can't change rules; uploads only add records; duplicates are dropped; the prompt's source IP comes from the connection, not the record; prompt capture is off until a token is set; HTTPS. **Fixed 16 Nov:** every sensor record is validated (valid IPs, known provider, known detection method, no future timestamps) and one bad record refuses the upload; nginx accepts uploads only from the sensor subnet by default. **Then, also 16 Nov:** each sensor gets its own token, tied to the networks it watches; an upload with a record from outside them is refused, so a stolen token can only speak for machines that sensor already sees, and once sensor tokens exist the shared token stops uploading. **Fixed 2 Dec for prompts:** an admin gives each employee who opts in their own token, and exchanges sent with it are stored under the registered name whatever name is sent; once any exist, the shared prompt token stops working | 2 Low (L1, I2) with per-sensor and per-employee tokens; 3 Medium (L1, I3) with only the shared sensor token; 6 High (L2) before the fix | Replace a lost token by removing and re-adding the sensor or employee; a stolen personal token can still submit as that one person |
| S2 | F4, P3 | Guessing the viewer password through HTTP Basic authentication on any API call, which the sign-in limit doesn't cover. **Confirmed:** 25 wrong guesses got 401, never 429, and the right password still worked | Password of 16+ characters; placeholders refused; constant-time comparison; HTTPS. The login page locks out after 10 failures in 15 minutes. **Fixed 16 Nov:** Basic authentication failures count toward the same limit, and a blocked address gets 429 on both | 3 Medium (L1, I3): impact unchanged, and guessing is now limited to 10 tries per 15 minutes per address | Individual accounts through the company's identity provider (R1) |
| S3 | E1 | An employee changes their machine's IP address to appear as a new source with no baseline, or as a coworker | New sources are scored with fixed thresholds; policy and upload limits apply to every source | 4 Medium (L2, I2) | Map IPs to people with DHCP or directory logs; flag sources new to the network |
| S4 | F4 | Forging a session cookie to sign in as a viewer | Cookie signed with a key derived from the admin token and password; HttpOnly, SameSite=Strict, Secure behind the proxy; fixed lifetime, 12 hours by default | 3 Medium (L1, I3) | None needed now |
| T1 | P1 | An attacker with access to the sensor host edits or drops its output before upload | Dashboard on a separate host; sensor is passive | 3 Medium (L1, I3) | Run the sensor as a dedicated service account with only packet-capture rights, like the dashboard's service unit |
| T2 | D2, F5 | A tampered baseline or policy makes heavy use look normal or allows a blocked provider | Upload needs the admin token; policy and baseline files are validated | 3 Medium (L1, I3) | Audit log of admin changes (R1) |
| T3 | P2 | Baseline poisoning: an employee raises their use slowly so their baseline accepts it, or the baseline is built from history that already includes misuse | Policy and upload limits don't depend on the baseline; the spike rule uses medians, which resist outliers. Since 16 Nov, baselines built in the dashboard can leave out every event and connection that alerted against the previous baseline, and every call at an hour it doesn't cover, so a rebuild doesn't learn misuse; scheduled rebuilds are each judged against the one before. Growth too slow to alert is still learned | 4 Medium (L2, I2) | Compare people with peer groups; cap how far one rebuild can move a baseline |
| T4 | P1, F1 | DNS prefetches (a browser looking up sites linked on a page) create reports for providers the user never visited; someone could plant such links to get coworkers flagged. **Measured before the fix:** 92.3% precision in plain traffic; end-to-end false positives 0% to 11.2% | Fixed 16 Nov: a DNS lookup counts only if a TLS or QUIC connection to the provider follows. **Remeasured:** 100% precision under every network condition; end-to-end false positives 0% | 2 Low (L1, I2) | None needed now |
| T5 | P3, D1 | A viewer closes real alerts to hide them; closed alerts drop out of both alert tables unless "Show closed alerts" is ticked | Every close and reopen goes to an alert log with the resolution, the signed-in account, the time, the note, and the browser's IP address; the log is kept separately from data retention and, by default, forever; the high severity card says how many of its alerts are closed. With the one shared viewer login, the log can't say which analyst closed an alert (R1) | 2 Low (L1, I2) | Individual accounts (R1); require a note to close a High alert |
| R1 | P3, D1 | Changes to policy, baselines, settings, triage LLMs, and prompt deletions aren't recorded with who made them, and everyone shares one admin token and one viewer login | Upload times are stored for baselines and the policy; since 2 Dec, closing and reopening alerts is logged with the signed-in account, which today is always the shared viewer login | 4 Medium (L2, I2) | Append-only audit log; individual accounts |
| R2 | E1 | An employee credibly denies an alert, since a source IP can be a shared machine, NAT, or a reassigned DHCP address | Every flag has a reason; triage is told not to recommend discipline | 4 Medium (L2, I2) | Map IPs to people at the time of the alert |
| I1 | D1 | The database file holds each machine's usage history and, in full-text mode, employees' prompts and replies, unencrypted | On-premises; dedicated service account with a read-only system; retention (90 days, 30 for prompts) with secure deletion; findings-only mode | 3 Medium (L1, I3) | Encrypt the server's disk; set a retention period for backups |
| I2 | F6, E5 | Triage sends findings to an outside LLM provider | Only on click; aggregated; IPs replaced by labels; prompts never sent; a local model is an option | 2 Low (L2, I1) | None needed now |
| I3 | P3, F4 | Any signed-in viewer can read every captured prompt; names are hidden beside alerts only on screen | Prompt list doesn't show the address; findings-only mode keeps no text | 4 Medium (L2, I2) | Role-based access to the prompt list |
| I4 | D3 | The extension keeps unsent prompts in browser storage, unencrypted, on the employee's machine | Sent within a minute when the dashboard is reachable; deleted on opt-out | 2 Low (L1, I2) | None needed now |
| I5 | D1 | Saved LLM API keys are exposed if both the database and the admin token leak | Keys are write-only through the API and encrypted with a key derived from the admin token | 2 Low (L1, I2) | None needed now |
| I6 | P3 | Script injected into the dashboard page reads data or the admin token typed into Settings | Content Security Policy allows only the site's own scripts; values are rendered as text, not HTML; framing is refused | 3 Medium (L1, I3) | None needed now |
| D1 | F2, P2 | Flooding uploads with the sensor token fills the disk and slows the dashboard | 50 MB per request; retention drops old records; since 16 Nov, uploads only from the sensor subnet and at most 30 a minute per address (bursts of 20) in nginx | 2 Low (L1, I2); 4 Medium (L2) before 16 Nov | Alert on disk space |
| D2 | P2 | A malicious pcap upload exploits or exhausts the server-side packet parser | Needs the sensor token; 50 MB limit | 2 Low (L1, I2) | Parse captures on the sensor only and turn off pcap upload in production |
| D3 | P1 | A busy network or a flood of partial handshakes overloads the sensor, so calls go unseen | Reassembly limited to 1,024 pending connections and 16 KB per handshake; flow table limited to 10,000 | 4 Medium (L2, I2) | Load test the sensor (IT's main open question) |
| D4 | P3 | Failed sign-ins from one address lock out every analyst behind the same NAT for 15 minutes | Lockout is per address and expires | 2 Low (L1, I2) | None needed now |
| E1 | F2, P3 | A stolen sensor token changes detection rules. **Found in code review and fixed:** the admin token is now separate | Regression test `test_ingest_token_cannot_change_detection_rules` | 3 Medium (L1, I3) | None needed now |
| E2 | P1 | A parser bug in the sensor, which reads untrusted traffic with capture privileges, lets an attacker take over the sensor host | Size limits on reassembly; parsing tested on real and simulated captures | 3 Medium (L1, I3) | Least-privilege service account (T1); fuzz the TLS, QUIC, and TCP parsers |
| E3 | P3 | A viewer changes rules or settings | Every change needs the admin token, which the viewer login doesn't grant | 2 Low (L1, I2) | None needed now |

## 6. Evasion threats

Ways a user (actors A1 and A2) avoids being detected. Where we measured an effect, it comes from `presentation/04-results-and-evidence.md`: a simulated 50-person company with real browser and SDK handshakes, seed 690.

| ID | Evasion | Measured effect | Existing controls | Risk | Next step |
|---|---|---|---|---|---|
| EV1 | Personal VPN | 0% of calls detected | None in the system | 9 High (L3, I3) | Policy forbidding personal VPNs, enforced at the firewall; endpoint sensor |
| EV2 | Encrypted DNS plus ECH | 61.2% detected; either one alone left detection at 100% | Each signal covers the other when only one is hidden | 6 High (L2, I3) | Block unmanaged encrypted DNS resolvers through firewall or managed browser settings; endpoint sensor |
| EV3 | Personal phone or laptop on cellular data | Not visible | None in the system | 6 High (L3, I2) | Acceptable-use policy; data loss prevention; out of scope for a network sensor |
| EV4 | LLM running locally | Not visible | None in the system | 4 Medium (L2, I2) | Endpoint sensor |
| EV5 | Provider not in the catalog, or reached through another service (an AI feature inside another app, a self-hosted proxy) | Not detected | 17 providers recognized; catalog easy to extend | 4 Medium (L2, I2) | Custom providers in the dashboard; category-based policy |
| EV6 | Staying under thresholds: small uploads spread over days | Not measured | Upload limits and the baseline spike rule | 4 Medium (L2, I2) | Weekly totals alongside daily ones |
| EV7 | A script that imitates a browser's handshake, combined with connection reuse | Not measured; such agents would look like the browser-driven ones, of which 4 of 10 on employees' machines were caught | Timing signals | 4 Medium (L2, I2) | Endpoint sensor |
| EV8 | AI agent on a developer's machine | 4 of 7 caught | Script spikes against the developer's baseline | 4 Medium (L2, I2) | Flag script clients a developer has never used before |
| EV9 | AI agent on a new machine with no history | 1 of 10 connection-reusing agents caught | Timing signals; script use alone scores low | 4 Medium (L2, I2) | Inventory of approved servers that may call LLM APIs |
| EV10 | Avoiding the opt-in extension: not installing it, pausing it, using another browser, or disguising secrets so the pattern scan misses them | Scan accuracy not measured | Opt-in by design; network monitoring still sees the LLM use | 3 Medium (L3, I1) | Managed-browser rollout with clear communication |
| EV11 | Domain fronting: a handshake that names one site while the request goes to another | Not measured | Major CDNs refuse domain fronting | 3 Medium (L1, I3) | None needed now |

## 7. Privacy

The system monitors people, so it can harm them as well as protect the company. Using LINDDUN's privacy threat categories as a checklist:

- **Identifiability:** the system keys on IP addresses, but an organization can map them to people through DHCP or directory logs. Who may do that, and when, needs an organizational policy.
- **Unawareness:** employees aren't told about network monitoring by the system; that is the organization's decision and is still open. The extension shows a consent notice that explains what it captures, where it goes, how long it's kept, and how to stop.
- **Data minimization:** the network side collects no content; prompt capture can keep findings only; retention defaults to 90 days, and 30 for prompts.
- **Unfair flags:** DNS prefetches (T4) and IP misattribution (R2) can implicate the wrong person. Every flag carries its reason, and triage is instructed not to recommend discipline.

## 8. Risk summary and recommended actions

| Priority | Action | Threats | Effort |
|---|---|---|---|
| 1 | Validate uploaded events, enable the sensor-subnet rule in nginx, rate limit uploads, and give each sensor its own token tied to its networks (all done 16 Nov) | S1, D1 | Small |
| 2 | Apply the sign-in limit to HTTP Basic authentication, or remove it (done 16 Nov) | S2 | Small |
| 3 | Count a provider only after a TLS or QUIC connection (done 16 Nov) | T4 | Medium |
| 4 | Audit log of admin actions, and individual accounts with roles | R1, I3, T2, T5 | Medium |
| 5 | Deployment guidance: block personal VPNs and unmanaged encrypted DNS at the firewall | EV1, EV2 | Small (documentation) |
| 6 | Harden and measure the sensor: service account, parser fuzzing, load test | T1, E2, D3 | Medium |
| 7 | Per-employee enrollment tokens for the extension (done 2 Dec) | S1 | Medium |
| 8 | Endpoint sensor, the project plan's stretch goal | EV1 to EV4, EV7 | Large |

**Accepted risks:** personal devices on cellular data (EV3) and domain fronting (EV11) are accepted as outside what a network sensor can address. Sending pseudonymized findings to a triage LLM (I2) is accepted because it happens only on click and a local model is supported.

## 9. Validation

| Threat | How it was checked |
|---|---|
| EV1, EV2 | Sensor measured under six network conditions (`python -m sensor.sensor_eval --cross-check`); Wireshark's parser agreed on all 99,864 hostnames |
| T4 | Same measurement, with the model fed what the sensor recovered (`--end-to-end`) |
| EV7, EV8, EV9 | Agent measurement (`python -m sensor.agent_eval`) with agents on their own machines and on employees' machines |
| S1, S2 | Run against a test instance of the dashboard on 10 Nov 2026; the fixes are covered by `tests/test_threat_fixes.py`, for per-sensor tokens `tests/test_sensor_tokens.py` (16 Nov), and for per-employee tokens `tests/test_employee_tokens.py` (2 Dec). The nginx rules haven't been run, since nginx isn't installed on the team's machines |
| E1 | Regression test in `tests/test_dashboard.py` |
| Others | Reviewed against the code in `sensor/`, `dashboard/`, `extension/`, and `deploy/`; not tested |

## 10. Limitations of this threat model

- It was written by the team that built the system, so it shares the team's blind spots. A review by someone outside the team would strengthen it.
- Every measured effect comes from simulated traffic; real networks may differ.
- Likelihood ratings are judgment, not measured frequencies.
- It covers the system as of 10 Nov 2026, updated for the S1, S2, and D1 fixes on 16 Nov, per-employee tokens (S1) and alert closing (T5) on 2 Dec, and needs updating when the system changes.

## AI use disclosure

This document was drafted with the assistance of Claude Code (Anthropic). Claude was used to review the project's code and measurements for threats, draft the threat tables and data flow diagram, and confirm two findings against a test instance of the dashboard. The team reviewed, edited, and is responsible for all content.
