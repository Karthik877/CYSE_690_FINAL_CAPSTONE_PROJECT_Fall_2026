# Weekly Project Update, Week 11

Team: Claude Cult  
Date: 05 Nov 2026  
Professors: Professor Wheeler, Professor Horine  

## Project Status
**On Track**: Potential Improvements is in the third week of its 2 to 4 week estimate, and this week's work gave agent detection a second signal that covers the cases timing misses. Threat modeling starts next week as planned, alongside the final presentation.

## Recap of Last Week's Plan
- (In Progress) Improve agent detection, TLS fingerprints are built and measured but not yet used by agent detection
- (In Progress) Work on the final presentation, presentation docs and the draft deck were updated for this week's work

## Achievements
- Added TLS fingerprinting (JA4) that tells browsers from scripts, and it matched Wireshark on all 9 real clients tested
- Measured agent detection on simulated agents: timing and fingerprint together caught 40 of 40, versus 20 for timing alone and 30 for the fingerprint alone
- Testing with real browser handshakes found and fixed a sensor gap that missed site names split across two packets, raising detection under encrypted DNS from 79.9% to 100%
- Real-time alerts now show related opt-in prompts from the same IP address without names, and the test suite is at 444 tests

## Blockers
- None

## Next Steps
- Use the script fingerprint in agent detection, combined with each user's baseline
- Start the threat model
- Keep building the final presentation

## Questions for the Professors
- None

## AI Disclosure
This document was drafted with the assistance of Claude Code (Anthropic). Claude was used to format and structure the team's reported status, achievements, blockers, next steps, and questions into this update, and to generate the document, slide deck, and markdown files from that content. All reported content reflects the team's actual work and was reviewed by the team before submission.
