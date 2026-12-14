# Limitations and Future Work

What the system can't do, why, and what would fix it. Feeds the deck's slides 9, 10, 19, 20, and 21, backup 5 ("Not measured yet"), and the threat model. Being plain about these is part of the pitch (the syllabus's "failure by hesitation and overcompensation": don't undersell what works or oversell what doesn't).

Last updated: 3 Dec 2026, to match the finished deck.

## Limitations

| Limitation | Impact | Evidence | Mitigation now | Fix later |
|---|---|---|---|---|
| VPNs hide all traffic | 0% detection over a VPN | Sensor measurement | Policy can forbid personal VPNs; firewall blocks | Endpoint sensor |
| Encrypted DNS plus ECH hides the site name | 61.2% detection with both (depends on which sites use ECH) | Sensor measurement | Either one alone didn't reduce detection | Endpoint sensor; company DNS resolver logs |
| Local LLMs make no network calls | Invisible | By design | None | Endpoint sensor |
| Personal devices on cellular networks | Invisible | By design | Acceptable-use policy | Out of scope for network tools |
| DNS prefetches looked like visits (fixed 16 Nov) | End-to-end false positives were 0% to 11.2%; now 0% | Sensor measurement, end to end | A lookup counts only if the machine connects to an address it resolved to within 10 seconds (threat model T4) | Tune a byte threshold so an unused preconnect doesn't confirm a lookup |
| Accuracy is simulated | Real-world accuracy unknown | Every accuracy number | Sensor measured separately; Wireshark cross-check; real captures | Consented pilot on real traffic |
| Identity is per IP, not per person | DHCP changes, shared machines, NAT | By design | Sensor names and IP groups | Map IPs to users with DHCP or Active Directory logs |
| Unknown providers aren't detected | New or niche LLMs missed | 17-provider catalog | Update `sensor/providers.py` | Custom providers in the dashboard; category-based policy |
| Prompt monitoring covers only people who opt in | Anyone who doesn't install or turn on the extension, pauses it, or uses another browser or site isn't covered | `extension/README.md` | Network sensor still sees their LLM use | Managed-browser rollout with clear communication; endpoint sensor |
| Extension site readers mostly untested on live sites | Capture may silently stop when a site changes its page | `extension/README.md`; demo video | A live Gemini chat was captured in the demo; ChatGPT and Claude are untested live | Test on the live sites; monitor capture counts per site |
| Prompts beside alerts are matched by IP and time | An exchange shown with an alert may be unrelated, and on a shared or NAT address it may be someone else's | By design (CHANGELOG 2026-11-05) | Blocked and unapproved provider alerts match only that provider's site; the panel says it's a possible match by address and time, not proof | Map IPs to users with DHCP or Active Directory logs |
| Names hidden beside alerts only on the page | A viewer can still find who wrote an exchange by its time and text in the prompt list, so this isn't pseudonymization | `dashboard/README.md` | Prompt list doesn't show the address; findings-only storage keeps no text | Role-based access to the prompt list |
| Pattern-based prompt scan | Misses sensitive content it has no pattern for; flags harmless text that looks like a key | `dashboard/prompt_analysis.py` | Each check can be tuned or turned off in the prompt monitoring policy | Measure on real samples; add an LLM classifier |
| Agents over long-lived connections | Timing invisible | Agent detection review; agent measurement | Script use judged against each user's baseline: caught all 10 simulated connection-reusing agents on employees' machines, while flagging 2 more of 50 people than timing alone instead of 10 more | New machines with no history: 9 of 10 connection-reusing agents on their own address were missed, since they look like a new developer. An inventory of approved servers, or a stronger signal for sources with no browser use |
| Timing detector run over a whole week | Gaps between an agent's sessions hide its rhythm: 0 of 40 simulated agents flagged | Agent measurement | Run per day, it caught all 20 rotating and browser-driven agents. The dashboard's agent card scores per source per day (16 Nov) | Score per day or per session in the CLI too |
| Agents driving a real browser | Browser fingerprint, so the script signal misses them | Agent measurement | Timing per day caught all 10 on their own address, but only 4 of 10 on an employee's machine, where the person's own browsing hides the rhythm | Endpoint sensor; separate timing per browser session |
| Agents on a developer's machine | The developer's normal script use hides the agent's: 4 of 7 caught | Agent measurement | A large jump in script connections is still flagged | Fingerprint novelty (a script client the developer never used); endpoint sensor |
| Browser classification over QUIC checked on Firefox only | Chrome's and Edge's QUIC handshakes may not match the QUIC rule (ECH plus HTTP/3); a mismatch makes them "unknown", never "script", so it can't cause a false agent flag, but it undercounts browser use | 3 real Firefox QUIC handshakes; before the 11 Nov fix, all 165 QUIC handshakes in the team's captures were "unknown" | The simulator keeps Chrome and Edge on TCP rather than guess their QUIC handshake | Capture Chrome's and Edge's QUIC handshakes in the VM and add them to the fixtures |
| Clients the fingerprint rules haven't seen | Node.js and other SDKs, Safari, mobile apps, and Electron desktop apps (ChatGPT and Claude desktop, Cursor, VS Code) are untested; Electron apps use Chromium's TLS code and may look like browsers, hiding a coding agent from the script signal; a company policy that turns off ECH in Chrome would make Chrome "unknown" | Untested; fixtures cover 9 TCP clients and Firefox over QUIC | Script use is judged against each user's baseline, and timing signals still apply | Collect fixtures for those clients; treat "unknown" as its own baseline metric |
| Baseline drift (gradual poisoning) | A user can slowly normalize heavy use | Inherent to baselines | Policy and fixed upload limits don't depend on the baseline. Baselines built in the dashboard (by hand or on a schedule, 16 Nov) can leave out the records that alerted against the previous baseline, so a rebuild doesn't learn a spike or a new hour; growth too slow to alert is still learned | Peer-group comparison; cap how far one rebuild moves a baseline |
| Byte counts approximate tokens | Overhead and attachments inflate counts | By design | Limits set with headroom | Gateway or endpoint token counts |
| Dashboard rescoring on each page load | About 62 seconds for a week of the 5,000-user company | `dashboard/README.md` | Defaults to 7 days | Score once on arrival; PostgreSQL |
| One shared viewer login; no audit log | No record of who viewed or changed what | `dashboard/README.md` | Separate admin token; rate-limited login | Company sign-on (Entra ID, Okta); audit log of policy and settings changes |
| No push alerting | Alerts only visible with the page open | Dashboard design | Real-time alerts on the page | Webhook to MS Teams or syslog to a SIEM |
| Sensor throughput is low | About 9,000 packets a second on one core offline (about 55 to 65 Mbit/s): enough for a small office, not a busy link, where packets would be dropped. Live drop rate untested | Benchmark 14 Nov; [04-results-and-evidence.md](04-results-and-evidence.md) | Passive design, not inline | BPF filter so only DNS, handshakes, and LLM-server traffic reach Python; live load test with `tcpreplay`; one process per core, or Zeek in front, for scale |
| Severity and upload limits are dashboard-only | CLI scoring uses defaults | `dashboard/README.md` | Documented | Read the same settings in the CLI |

## Future work, in priority order

The deck's slide 21, "Future extensions", in its order:

1. **Endpoint sensor** (project plan stretch goal): sees through VPNs, ECH, personal devices, and local models, the evasion gaps (threat model EV1 to EV4).
2. **Real-traffic pilot**: with consent, to replace simulated accuracy with real accuracy.
3. **Live sensor load test**: IT's main concern; offline the sensor runs about 9,000 packets a second on one core. If live capture can't keep up, filter in the kernel (a BPF filter on `sniff()`) so only DNS and handshakes reach Python.
4. **Identity and Access Management connection**: pull employee accounts from the organization's IAM, for individual dashboard accounts (threat model R1, which would also make the alert log name each analyst).
5. **Push alerts**: alerts that reach the SOC without the dashboard open.

Done since the threat model, and no longer on the list:

- **Threat model** (planned deliverable): in `threat-model/`, merged 14 Nov (!30); the basis of slides 19 and 20. Its two confirmed findings were fixed 16 Nov: uploaded events weren't validated, so the sensor token could name any source IP (S1; now validated, nginx takes uploads only from the sensor subnet, rate limited, and each sensor has its own token tied to its networks, merged 30 Nov in !37), and HTTP Basic sign-in wasn't covered by the sign-in limit (S2; now it is). The nginx rules are written but untested, since nginx isn't installed on the team's machines.
- **DNS prefetch false positives** (T4): fixed 16 Nov (!34); remeasured with !35's fix for repeat visits: precision 92.3% to 100%, end-to-end false positives 11.2% to 0.0%.
- **Per-employee extension tokens** (the prompt half of S1): done 2 Dec.
- **Alert decisions**: since 2 Dec an analyst can close or reopen an alert with a resolution, and an alert log records each one (threat model T5). A full audit log of admin changes is still open (R1).
- **Opt-in prompt analysis** (project plan stretch goal): built in Week 10 as a browser extension rather than a company gateway. Remaining: test on the live ChatGPT and Claude sites and measure the scan's accuracy.
- **TLS fingerprints in agent detection**: built 10 Nov, shown in the dashboard per source per day since 16 Nov. Next: run the timing detector per day in the CLI, and flag script clients a user has never used before.

Other candidates, not on the slide: custom providers, subnet groups, and ignored sources (policy features suggested on 29 Oct).

Week 9 next steps also listed stopping the same real-time alert from repeating for one machine within an hour, and showing agent detection in the dashboard (done 16 Nov) and triage (not done).
