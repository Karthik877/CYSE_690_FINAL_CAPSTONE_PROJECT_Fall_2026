# Weekly Project Update, Week 9

Team: Claude Cult  
Date: 22 Oct 2026  
Professors: Professor Wheeler, Professor Horine  

## Project Status
**On Track**: Both Potential Improvements planned in Week 8, LLM triage and AI agent detection, are now in the team's shared code, with agent detection still experimental. Testing and Threat Modeling follows once the improvements are finished.

## Recap of Last Week's Plan
- (Done) Add LLM analysis that summarizes and triages usage data and alerts for the SOC, using the organization's chosen LLM, works with Claude, Gemini, or any OpenAI-compatible endpoint, for a whole time range or a single alert
- (In Progress) Research how to detect automated AI agents and tell them apart from people using LLM chat, an experimental timing-based detector is built and reviewed, but not yet calibrated on real agent traffic

## Achievements
- Added LLM triage: an analyst can ask the organization's chosen LLM to prioritize the flagged machines in a time range or explain a single alert, with IP addresses replaced by labels before anything is sent
- Admins can now save several LLMs in the dashboard, with API keys stored encrypted, and choose which one triage uses or let analysts pick
- Added experimental AI agent detection that scores each machine on the timing of its LLM connections; a review fix cut false flags of simulated people browsing from 197 of 200 runs to 0 while still catching simulated agents
- Measured the sensor on simulated traffic: it caught 100% of LLM calls in plain traffic, 61% when DNS and the website name are both encrypted, and 0% over a VPN, Wireshark's own parser agreed with ours on all 99,864 website names, and the test showed browser DNS prefetches raise the behavior model's false positives from 0% to 11%
- Grew the test suite from 148 to 225 tests, all passing, with 21 more for the sensor measurement awaiting review

## Blockers
- Agent detection can't see agents and developer tools that send many requests over one connection, which is how most of them work, so their timing is invisible to it
- Found in testing and now fixed: newer Gemini models were overloaded on the free tier, which showed up as an unexplained error; triage now shows the provider's message and retries

## Next Steps
- Use the TLS handshake fingerprint to tell web browsers apart from developer tools and agents, covering the detection gap above
- Show agent detection results in the dashboard and include them in LLM triage
- Stop the same real-time alert from repeating for one machine within an hour
- Design an opt-in feature that lets employees agree to have their prompts monitored

## Questions for the Professors
- Any ideas on how to improve agent detection?
- Any specific threat model technique we should use?

## AI Disclosure
This document was drafted with the assistance of Claude Code (Anthropic). Claude was used to format and structure the team's reported status, achievements, blockers, next steps, and questions into this update, and to generate the document, slide deck, and markdown files from that content. All reported content reflects the team's actual work and was reviewed by the team before submission.
