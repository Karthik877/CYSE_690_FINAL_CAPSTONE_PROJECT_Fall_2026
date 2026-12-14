# Weekly Project Update, Week 5

Team: Claude Cult  
Date: 24 Sep 2026  
Professors: Professor Wheeler, Professor Horine  

## Project Status
**On Track**: The User LLM Behavior Analytics Model deliverable (estimated 2-3 weeks) shipped in about one week and is integrated with the sensor CLI. This will be improved in the coming weeks. In the process the team surfaced a real detection gap (HTTP/3) worth addressing before moving further.

## Recap of Last Week's Plan
- (Done) Begin design of the User LLM Behavior Analytics Model deliverable, Went beyond design; shipped a full working implementation (BehaviorAnalyzer) integrated into the CLI.

## Achievements
- Completed the User LLM Behavior Analytics Model deliverable: added a BehaviorAnalyzer that scores detected LLM API activity per source IP against the three anomaly signals from the project plan producing a 0-100 risk score mapped to LOW/MEDIUM/HIGH severity with human-readable reasons
- Integrated the behavior analytics model into the sensor CLI so PCAP processing reports behavior analysis results alongside raw detection events
- Added 6 unit tests for the analytics model covering normal behavior, high-frequency usage, timezone conversion, provider switching, suspicious activity, and multiple source IPs, all passing

## Blockers
- The sensor does not currently detect HTTP/3 (QUIC) traffic, which is heavily used by LLM providers, leaving a gap versus traffic that still negotiates over TLS-over-TCP
- Still no comprehensive dataset of real or simulated LLM API network traffic to validate detection and behavior analytics accuracy at scale

## Next Steps
- Update the sensor to detect HTTP/3 (QUIC) traffic to close the current detection gap
- Update the behavior analytics model to build a per-user baseline instead of relying on the current hardset thresholds
- Build a comprehensive dataset of LLM API traffic for validation

## Questions for the Professors
- When do we want to meet next week?

## AI Disclosure
This document was drafted with the assistance of Claude Code (Anthropic). Claude was used to format and structure the team's reported status, achievements, blockers, next steps, and questions into this update, and to generate the document, slide deck, and markdown files from that content. All reported content reflects the team's actual work and was reviewed by the team before submission.
