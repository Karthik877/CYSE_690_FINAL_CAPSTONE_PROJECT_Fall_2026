# Weekly Project Update, Week 12

Team: Claude Cult  
Date: 12 Nov 2026  
Professors: Professor Wheeler, Professor Horine  

## Project Status
**On Track**: Potential Improvements is in the fourth and last week of its 2 to 4 week estimate. This week, agent detection started judging script use against each user's baseline, and the team drafted the threat model for the Testing and Threat Modeling deliverable. The second draft of the final presentation is ready for team review.

## Recap of Last Week's Plan
- (Done) Use the script fingerprint in agent detection, combined with each user's baseline, built, measured, reviewed, and merged into the team's shared code
- (Done) Start the threat model, a draft with 24 STRIDE threats, 11 evasion threats, and a privacy review is written on its own branch; its merge request for team review is still to be opened
- (In Progress) Keep building the final presentation, Draft 2 has spoken scripts for a 20-minute talk and a new agent detection slide

## Achievements
- Agent detection now judges script use against each user's own history. It caught 31 of 40 simulated agents on their own machines and 32 of 40 on employees' laptops, while flagging 26% of people. Counting any script as an agent flagged 42%, which is why last week's "40 of 40" with either signal isn't the number we'll use
- Drafted the threat model, with a data flow diagram and five trust boundaries. Testing found two dashboard weaknesses to fix: uploaded events aren't checked against the sensor that sent them, and one sign-in path has no limit on failed attempts
- Fixed browser detection over HTTP/3: real Firefox handshakes from our captures showed all 165 were labeled "unknown", so HTTP/3 now has its own rule; measured detection didn't change
- Wrote the project README and paused GitLab CI, which never ran because no runner is available; the 484 tests run locally before each merge request
- Built the second draft of the final presentation, timed at about 20 minutes with a 2.5-minute demo, and every real-time alert now shows a Triage button

## Blockers
- None

## Next Steps
- Open the threat model's merge request, review it as a team, and fix the two dashboard weaknesses it found
- Measure the sensor's performance on a busy network
- Reduce false positives from DNS prefetches
- Finish the final presentation and decide on a live demo or a recording

## Questions for the Professors
- How long should the final presentation be, and is the Week 14 date confirmed?

## AI Disclosure
This document was drafted with the assistance of Claude Code (Anthropic). Claude was used to format and structure the team's reported status, achievements, blockers, next steps, and questions into this update, and to generate the document, slide deck, and markdown files from that content. All reported content reflects the team's actual work and was reviewed by the team before submission.
