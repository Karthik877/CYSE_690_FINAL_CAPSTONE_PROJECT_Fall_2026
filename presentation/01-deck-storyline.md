# Deck Storyline

The slide-by-slide plan for the final presentation (Week 14, "Project Final Presentations" in the syllabus schedule). Each row is one slide: the headline the audience should remember, what goes on it, the visual, which commitment or question it answers, and where the facts come from.

Last updated: 3 Dec 2026, to match the finished deck (`G - Group 5 - Final Presentation Draft - Presentation - 3 Dec 2026.pptx`): 23 numbered slides, a full-screen demo video after slide 16, and 5 backup slides. Headlines below are the deck's own slide titles. Update this file whenever a feature, result, or decision changes; see [README.md](README.md).

## How to read the columns

- **Headline**: an action title, a full sentence stating the slide's point. If someone reads only the headlines in order, they should get the whole story.
- **Content**: the 2 to 4 points the slide supports the headline with. Detail beyond that goes in speaker notes.
- **Visual**: the one image, chart, diagram, or screenshot that carries the slide.
- **Responds to**: the commitment or question the slide answers. In a consulting pitch this column is "Responds to RFI" (Request for Information): each slide maps to a question the client asked. We have no client RFI, so the equivalent is what we committed to in the project plan (`G - Group 5 - Project Plan - Presentation - 10 Sep 2026 (1).pptx`), referenced as **Plan: <slide>**, plus the syllabus's Week 8 Pitch Discussion topics, referenced as **Pitch: <topic>**, and questions we asked or were asked in status reviews, referenced as **Review: Week N**. Every plan commitment should be answered by at least one slide; the coverage check at the bottom tracks that.
- **Sources**: where the facts on the slide come from, so anyone can verify or update them.

## Narrative arc

Restructured 19 Nov 2026 after Professor Wheeler's 16 Nov review of the deck (meeting transcript, and his edited copy of the draft), then edited by the team through 3 Dec. His points, and where each is answered in the finished deck:

- **Manage the audience's attention**: show one block at a time. Slide 2 reveals its three problems one card at a time; slide 3 shows the four groups, then their needs. Build steps are duplicated slides that share one slide number.
- **The audience can't time travel**: nothing is named before it's introduced. The stakeholders slide doesn't mention "the design", and the detector is defined (slide 4) before any part of it is described.
- **Introduced ideas must be resolved**: the four stakeholder groups (slide 3) are resolved explicitly on slide 18 with the same wording, and results slides are labeled with the group they serve. Prompt monitoring and LLM triage, introduced as optional boxes on slide 5, are resolved on slide 7 and in the demo video (slide 16) and privacy table (slide 17). The admin is introduced where the rules are (slide 13); the Admin box left slide 5 on 1 Dec.
- **Connect each part back to the whole**: slide 5's workflow reappears with one part highlighted to open each section (slides 6, 11, 15).
- **Use the same terms throughout**: "encrypted traffic" (slides 2, 6, 8), "detector", "sensor", "behavior model", "dashboard", "SOC", "admin".
- **Agent detection is part of the sensor**: it sits in the sensor section (slide 10) and says so.
- **Say which threats are evasion**: slide 19 labels each row Evasion, Accuracy, or Attack.

The syllabus's Week 8 pitch elements still map: challenge articulation (slides 2 and 3), solution and connection (slides 4 to 18), avoiding hesitation and overcompensation (results and limits stated plainly on slides 9, 14, 19, and 20), and opt-in (slides 7 and 17). Reverse storytelling has no slide. "What we learned", planned as a closing slide, was cut.

## Slides

| # | Headline | Content | Visual | Responds to | Sources |
|---|---|---|---|---|---|
| 1 | Unauthorized LLM Usage Detector | Group 5, course, professors; no date | Title slide | Course format | Syllabus |
| 2 | Employees use AI tools their company hasn't approved, and security teams can't see it | Data leaves; rules go unchecked; encrypted traffic (the SOC sees connections, not prompts). SOC defined here. No statistic | Three cards revealed one at a time (4 build steps) | Plan: Project Overview; Pitch: challenge articulation | Plan slide 2 |
| 3 | Four groups need different things | SOC, IT / Network administration, Compliance / Legal, Employees; then each one's need | Four cards: names, then needs (2 build steps) | Plan: Stakeholders | Plan slide 3 |
| 4 | Unauthorized LLM Usage Detector (the solution) | Its three parts: sensor, behavior model, dashboard | Three boxes with arrows | Plan: Deliverables | [02-solution-approach.md](02-solution-approach.md) |
| 5 | How the detector works inside a company network | Network tap, sensor, behavior model, dashboard, SOC analyst; optional prompt monitoring (opt-in browser extension); optional LLM triage (on click, IPs replaced by labels) | Workflow diagram | Plan: Deliverables | [02-solution-approach.md](02-solution-approach.md) |
| 6 | The Sensor turns network traffic into LLM-use events | Section opener, merged with the old "what stays visible" slide: DNS lookup and handshake (SNI) visible; request and reply hidden; bytes and timing visible | Slide 5's workflow with the sensor highlighted, and one HTTPS connection split into visible and hidden parts | Professor review, 16 Nov; Plan: Limitations (encrypted traffic) | [02-solution-approach.md](02-solution-approach.md) |
| 7 | Optional Prompt Monitoring sees the prompt itself | Opt in (extension and notice); capture the prompt and reply before encryption; pattern scan for API keys, personal data, source code; masked findings linked to network alerts by IP and time | Four-step flow | Plan: Potential Improvements (prompt analysis, opt-in) | [02-solution-approach.md](02-solution-approach.md) |
| 8 | How the Sensor reads encrypted traffic | TLS handshake, HTTP/3 (QUIC), DNS (counts only if a connection follows); 2 to 7 chat sites; 165 of 165 QUIC connections; 5-second merge (24 of 25 events pointed at the DNS server before the fix). Notes: API and browser chat labeled separately | Three cards, three stat callouts | Plan: Deliverables (sensor) | [04-results-and-evidence.md](04-results-and-evidence.md) |
| 9 | The Sensor tested against network setups | 100% precision in every setup after the DNS fix (was 92.3%); end-to-end false positives 11.2% to 0%; 99,864 hostnames agreed with Wireshark. Notes: 50 people, 5,869 calls, seed 690; 61.2% depends on which sites use ECH | Bar chart by network setup, three callouts | Plan: Success Metrics (detection rate, accuracy) | [04-results-and-evidence.md](04-results-and-evidence.md) |
| 10 | The Sensor's AI agent detection | 31 of 40 on their own machines (timing alone 20); 32 of 40 on employees' laptops (timing alone 10); 26% of people flagged (42% treating any script as an agent); agents designed, not observed | Three stat callouts | Plan: Potential Improvements; Professor review (agent detection is part of the sensor) | [04-results-and-evidence.md](04-results-and-evidence.md) |
| 11 | The Behavior model decides what is unusual or not allowed | Section opener | Slide 5's workflow, behavior model highlighted | Professor review, 16 Nov | None |
| 12 | Each user is compared with their own normal | Baseline contents; fixed thresholds under 5 active days; six signals with default points (70, 40, 40, 30, 30, 70). Notes: points add up to at most 100; 70+ High, 40+ Medium | Signal table | Plan: Project Overview (anomaly signals) | `sensor/analytics.py` |
| 13 | The admin sets the rules | Provider policy (API and chat rules, IP groups, unlisted providers); upload limits (5 MB a day flagged 28 source-days, median day 0.7 MB); severity. Notes: blocked means flagged, not stopped; policy is checked apart from the baseline | Three cards | Plan: Stakeholders (Compliance) | `sensor/policy.py`; [04-results-and-evidence.md](04-results-and-evidence.md) |
| 14 | Behavioral Model per-user baselines results | 100% of anomalous user-days caught (fixed: 77 to 79%); 0.0 to 0.3% of normal days flagged (real time 0.4 to 0.6%, fixed 40 to 60%); 4 to 6 minute median alert (daily: 13.5 hours). Labeled simulated and "for the SOC and employees" | Three stat callouts | Plan: Success Metrics; Plan: Stakeholders (SOC, Employees) | [04-results-and-evidence.md](04-results-and-evidence.md) |
| 15 | The Dashboard puts the results in front of the SOC | Section opener | Slide 5's workflow, dashboard highlighted | Professor review, 16 Nov | None |
| 16 | The Dashboard demo video | Title slide for the video; the next slide plays a 3:05 screen recording of the dashboard (recorded 2 Dec) full screen, with no slide number | Video | Plan: Stakeholders (SOC); Plan: Potential Improvements | Live dashboard on demo data |
| 17 | Built to keep data inside the company | Where data lives, what's collected, retention (90 days, 30 for prompts), what leaves, who changes the rules, who can view. Labeled "for compliance / legal" | Concern and control table | Plan: Stakeholders (Compliance, Employees) | `dashboard/README.md` |
| 18 | Each group's need, and how the detector meets it | The four needs from slide 3, word for word: SOC (alerts in 4 to 6 minutes, under 1% false positives, triage, alert decisions logged); IT (passive sensor on a mirror port); Compliance (metadata only, on-premises, retention, labels not IPs); Employees (own history, a reason on every flag, prompts only with consent) | Four cards, as on slide 3 | Plan: Stakeholders; Professor review (resolve what you introduce) | [04-results-and-evidence.md](04-results-and-evidence.md) |
| 19 | Where the detector falls short | Evasion EV1 (VPN, 0%), EV2 (encrypted DNS plus ECH, 61.2%), EV3 and EV4 (personal device, local LLM); Accuracy T4 (DNS prefetch, fixed); Attack S1 (forged uploads, fixed), S2 (password guessing, fixed). Notes: STRIDE found 24 threats and 11 ways to evade | Threat table | Plan: Deliverables (Testing and Threat Modeling); Plan: Limitations (user evasion) | [threat-model/threat-model.md](../threat-model/threat-model.md) |
| 20 | Three threat model findings are now fixed | S1 forged uploads (per-sensor and per-employee tokens, upload checks), S2 password guessing (sign-in limit covers the API), T4 DNS prefetch (a lookup needs a connection); what changed and how each was checked | Three-row table | Plan: Deliverables (Testing and Threat Modeling) | CHANGELOG 2026-11-16 and 2026-12-02; [04-results-and-evidence.md](04-results-and-evidence.md) |
| 21 | Future extensions | In priority order: endpoint sensor; real-traffic pilot; live sensor load test; Identity and Access Management connection; push alerts | Numbered list | Plan: Potential Improvements (Endpoint Sensor) | [05-limitations-and-future-work.md](05-limitations-and-future-work.md) |
| 22 | How we used AI to build this project | Claude Code for code, tests, review, weekly updates, documentation, and slides; teammate review of every merge request; LLM triage is part of the product | Text slide | Syllabus: Generative AI disclosure | [06-ai-disclosure.md](06-ai-disclosure.md) |
| 23 | Questions | Repository link | Closing slide | Course format | None |

**Backup slides** (after Questions, numbered "Backup N of 5"): key decisions 1 and 2 (from [02-solution-approach.md](02-solution-approach.md)); detection techniques and their tradeoffs, with the stack and 565 tests (from [03-technologies-and-tradeoffs.md](03-technologies-and-tradeoffs.md)); planned versus actual (from [07-project-timeline.md](07-project-timeline.md)); not measured yet (from [04-results-and-evidence.md](04-results-and-evidence.md)).

**Other slides in the file**: two hidden slides (a copy of slide 2's last build step, and the old dashboard slide, "The dashboard shows the SOC what to look at first", which the demo video replaced), and a visible copy of slide 5 after the backups.

## Coverage check: does every plan commitment have a slide?

| Plan commitment (project plan slide) | Answered on | Status |
|---|---|---|
| Detector for unauthorized LLM use from network traffic (2) | 2, 4, 5, 6 | Covered |
| Anomaly signals: more calls or tokens, off-hours, provider switching (2) | 12, 14 | Covered |
| SOC: timely, low-noise alerts (3) | 3, 14, 16, 18 | Covered, and resolved by name on 18 |
| IT: minimal performance impact (3) | 3, 5, 18 | Partly: passive sensor on a mirror port. Throughput (about 9,000 packets a second offline) and the untested live load are only on backup 5 |
| Compliance: within data-handling and privacy policy (3) | 3, 13, 17, 18 | Covered |
| Employees: transparency, few false positives (3) | 3, 7, 14, 18 | Partly: false positives and consent covered; what employees are told about network monitoring is an organizational policy decision, not on a slide |
| Deliverable: LLM API Call Sensor (4) | 6 to 10 | Covered |
| Deliverable: Behavior Analytics Model (4) | 11 to 14 | Covered |
| Deliverable: Potential Improvements (4, 5) | 7, 10, 13, 16 | Covered |
| Deliverable: Testing and Threat Modeling (4) | 9, 19, 20 | Covered; test count on backup 3 |
| Success metric: detection accuracy (6) | 9, 14 | Covered |
| Success metric: detection time (6) | 14 | Covered |
| Success metric: unauthorized LLM detection rate (6) | 9, 19 | Partly: sensor detection rate (100%, 61.2%, 0%) on the chart and slide 19; policy violation rate not measured separately (backup 5) |
| Success metric: anomaly detection rate (6) | 14 | Covered |
| Success metric: false positive rate (6) | 9, 14 | Covered |
| Limitation: acquiring or simulating data (7) | 14 | Covered; also backup 5 |
| Limitation: user evasion (7) | 19, 21 | Covered |
| Limitation: encrypted traffic (7) | 2, 6, 8, 19 | Covered |
| Limitation: less common LLMs (7) | None | Gap: the 17-provider catalog and EV5 aren't on a slide; answer from [05-limitations-and-future-work.md](05-limitations-and-future-work.md) if asked |
| Limitation: false positives (7) | 9, 14, 20 | Covered |

## Open decisions

- **Script**: the only full script (`old presentation drafts/G - Group 5 - Final Presentation - Draft1 Script.txt`) was written for the 19 Nov draft and doesn't match the finished deck: it has no section for prompt monitoring or the demo video and still has "What we learned". The 1 Dec demo video scripts were written for the earlier 6:29 video and are no longer in the folder.
- **Length**: Professor Wheeler said about 15 minutes. With the 3:05 video, the talk must fit about 12 minutes of speaking across 23 slides; not yet timed.
- **File name**: the deck is named as a draft. At submission it should follow the syllabus convention, `G - Group 5 - Final Presentation - DD Mon YYYY.pptx`, with the submission date.
- **Threat IDs on backup 4**: the timeline backup still says "S1, S3, and T4 fixed 16 Nov; S2 fixed 2 Dec", the numbering before 3 Dec. With the renumbered threat model it should read "S1, S2, and T4 fixed 16 Nov; per-employee tokens (S1) 2 Dec".
- **Extra slide 5 copy**: the visible copy of slide 5 after the backups shows "Slide 5 of 23"; hide or delete it unless it's there on purpose.
- **Presenter order**: who presents each section.
