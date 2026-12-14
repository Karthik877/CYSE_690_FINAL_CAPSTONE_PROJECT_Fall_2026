# Weekly Project Update, Week 6

Team: Claude Cult  
Date: 01 Oct 2026  
Professors: Professor Wheeler, Professor Horine  

## Project Status
**Ahead**: The sensor finished on schedule, and the behavior analytics model, budgeted for two to three weeks after it, already has its per-user baseline version built. The HTTP/3 gap from Week 5 is closed.

## Recap of Last Week's Plan
- (Done) Update the sensor to detect HTTP/3 (QUIC) traffic, hostnames recovered from all 165 QUIC connections in the team's captures
- (Done) Build a per-user baseline instead of hardset thresholds, baselines per source IP, with the old thresholds kept for users with under 5 days of history
- (In Progress) Build a comprehensive dataset of LLM API traffic, a synthetic traffic generator is built; real long-term traffic is not collected yet

## Achievements
- Improved sensor accuracy: added browser chat site and HTTP/3 detection, stopped counting DNS responses, and merged repeat detections from one visit; the sensor now finds all 7 chat sites in our capture instead of 2
- Moved behavior analytics to per-user baselines covering call volume, token usage (estimated from bytes sent and received), off-hours activity, and provider switching, plus an approved/blocked provider policy
- On simulated traffic, the baseline model caught 97-100% of anomalies with 0-1% false positives, versus about 80% and 48% for fixed thresholds
- Added a GitLab CI test job and grew the test suite from 14 to 87 tests; started a web dashboard for viewing results

## Blockers
- No real long-term traffic data: baselines need several weeks of history, and all current accuracy numbers come from simulated traffic
- Found in testing and now fixed: duplicate detection kept the DNS lookup and dropped the TLS/HTTP/3 connection that followed, so 24 of 25 events in our capture pointed at the DNS server

## Next Steps
- Update the dashboard to the new analytics results format and merge it into dev
- Start collecting real LLM traffic over several weeks to evaluate the baselines
- Begin the Testing and Threat Modeling deliverable

## Questions for the Professors
- Is simulated traffic acceptable for reporting our success metrics, or should we collect real traffic, and are there consent or privacy requirements for capturing teammates' traffic?
- Should we keep identifying users by source IP, or build user identity mapping?
- What potential improvements do you see that could be added to this project?

## AI Disclosure
This document was drafted with the assistance of Claude Code (Anthropic). Claude was used to format and structure the team's reported status, achievements, blockers, next steps, and questions into this update, and to generate the document, slide deck, and markdown files from that content. All reported content reflects the team's actual work and was reviewed by the team before submission.
