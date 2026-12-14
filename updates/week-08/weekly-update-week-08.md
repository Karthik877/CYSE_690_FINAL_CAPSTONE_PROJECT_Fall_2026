# Weekly Project Update, Week 8

Team: Claude Cult  
Date: 16 Oct 2026  
Professors: Professor Wheeler, Professor Horine  

## Project Status
**On Track**: The behavior analytics model and the dashboard are finished, reviewed, and merged, which matches the plan. We reordered the timeline so Potential Improvements comes next and Testing and Threat Modeling follows, so the threat model covers the finished system, improvements included.

## Recap of Last Week's Plan
- (Done) Review and merge the dashboard update, the switching rule fix, and real-time scoring into dev, all three were reviewed and merged
- (Done) Add byte totals and real-time alerts to the dashboard, the dashboard shows real-time alerts and bytes sent and received per user per day

## Achievements
- Reviewed and merged real-time scoring, the provider switching fix, and the updated dashboard into the team's shared code
- The dashboard now scores each user against their own baseline and the provider policy, and on simulated data it matches the command-line tool exactly
- Moved the dashboard from AWS to an on-premises server inside the company network, so monitoring data about employees' AI use never leaves it
- Code review found that the upload key every sensor holds could also change the detection rules; a separate admin key now protects them, and the dashboard refuses default or weak passwords

## Blockers
- Real traffic collection is still on hold on the professors' recommendation, so all accuracy and detection-time numbers remain simulated

## Next Steps
- Add LLM analysis that summarizes and triages usage data and alerts for the SOC, with the option to use the organization's chosen LLM through its own API key
- Research how to detect automated AI agents, such as coding agents, and tell them apart from people using LLM chat

## Questions for the Professors
- Any suggestions for agent detection?

## AI Disclosure
This document was drafted with the assistance of Claude Code (Anthropic). Claude was used to format and structure the team's reported status, achievements, blockers, next steps, and questions into this update, and to generate the document, slide deck, and markdown files from that content. All reported content reflects the team's actual work and was reviewed by the team before submission.
