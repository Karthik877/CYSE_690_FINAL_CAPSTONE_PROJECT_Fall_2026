# Weekly Project Update, Week 7

Team: Claude Cult  
Date: 08 Oct 2026  
Professors: Professor Wheeler, Professor Horine  

## Project Status
**Ahead**: The behavior analytics model is past its planned scope early and can now alert in real time. The Testing and Threat Modeling phase opens this week, and the threat model is already underway.

## Recap of Last Week's Plan
- (In Progress) Update the dashboard to the new analytics results format and merge it into dev, the dashboard now shows per-day results and API versus browser use; the merge is waiting on review
- (In Progress) Begin the Testing and Threat Modeling deliverable, threat model started

## Achievements
- Added real-time scoring that checks each event as it arrives; on simulated traffic it caught every anomaly in a median of 4-6 minutes, versus about 13.5 hours when scoring once per day, with 0.4-0.6% false positives
- Expanded the traffic simulator to small, medium, and large companies (50, 500, and 5,000 users with different mixes of user types); the per-user baseline caught 100% of simulated anomalies at every size
- Updated the dashboard for the new analytics results and fixed the CI test job so all 112 tests run on the same Python version as the CI pipeline
- Tightened the fixed-threshold provider switching rule, cutting its false positives on simulated data from about 68% to 48% without missing any switching anomalies

## Blockers
- The dashboard does not yet show bytes sent and received (our token usage measure) or real-time alerts
- Real traffic collection is on hold: the professors recommended continuing with simulated data for now, so all accuracy and detection-time numbers remain simulated

## Next Steps
- Review and merge the dashboard update, the switching rule fix, and real-time scoring into dev
- Add byte totals and real-time alerts to the dashboard
- Continue the threat model

## Questions for the Professors
- Is there an expected format or level of depth for the Threat Modeling deliverable, such as STRIDE?

## AI Disclosure
This document was drafted with the assistance of Claude Code (Anthropic). Claude was used to format and structure the team's reported status, achievements, blockers, next steps, and questions into this update, and to generate the document, slide deck, and markdown files from that content. All reported content reflects the team's actual work and was reviewed by the team before submission.
