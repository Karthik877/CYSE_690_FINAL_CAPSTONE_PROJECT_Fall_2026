# Final Presentation Workspace

Source material for Group 5's final presentation (CYSE 690 003, Week 14). These files are the single place the team keeps the story, the facts, and the plan for the deck. The finished deck is `G - Group 5 - Final Presentation Draft - Presentation - 3 Dec 2026.pptx`; at submission, name it per the syllabus, `G - Group 5 - Final Presentation - DD Mon YYYY.pptx`, with the date of submission. As of 3 Dec 2026 every file here matches the finished deck.

These are working documents, not submissions. Anything copied from them into a submitted file needs the AI disclosure ([06-ai-disclosure.md](06-ai-disclosure.md)).

## Files

| File | What it's for | Status |
|---|---|---|
| [01-deck-storyline.md](01-deck-storyline.md) | Slide-by-slide plan: headline, content, visual, what each slide responds to, sources; coverage check against the project plan | Matches the finished deck (3 Dec); open decisions listed at the end |
| [02-solution-approach.md](02-solution-approach.md) | Problem, approach, architecture, components and functions, key decisions with alternatives, stakeholder mapping | Current as of 3 Dec |
| [03-technologies-and-tradeoffs.md](03-technologies-and-tradeoffs.md) | Detection techniques and software stack, each with tradeoffs and alternatives | Current as of 3 Dec |
| [04-results-and-evidence.md](04-results-and-evidence.md) | Every number the deck may use, with conditions, caveats, and how to reproduce it | Current as of 3 Dec |
| [05-limitations-and-future-work.md](05-limitations-and-future-work.md) | What the system can't do, mitigations, and prioritized next steps | Current as of 3 Dec |
| [06-ai-disclosure.md](06-ai-disclosure.md) | Disclosure slide text, as the syllabus requires | **Each member adds other AI tools used** |
| [07-project-timeline.md](07-project-timeline.md) | Planned versus actual, week by week | Current as of 3 Dec |
| `G - Group 5 - Final Presentation Draft - Presentation - 3 Dec 2026.pptx` | The finished deck: 23 numbered slides, a full-screen 3:05 dashboard demo video after slide 16, and 5 backup slides. Problem and stakeholders revealed one block at a time; the detector and its three parts; one section per part (sensor, behavior model, dashboard), each opened by the workflow with that part highlighted; optional prompt monitoring; privacy; each stakeholder's need resolved by name; threat model and fixes; future extensions. See the storyline. The file also holds two hidden slides and a visible copy of slide 5 after the backups | Finished 3 Dec; presentation date not set |
| `old presentation drafts/G - Group 5 - Final Presentation - Draft1 Script.txt` | The spoken script for the 19 Nov draft, with click cues and timing | Out of date: doesn't cover prompt monitoring or the demo video, and still has the cut "What we learned" slide |
| `G - Group 5 - How LLM Usage Detector Works - Document - 3 Dec 2026.docx` | Five-page written explainer for the professors and class: the sensor, behavior model (signals and default points), dashboard, opt-in prompt monitoring, privacy controls, simulated results, and what the detector can't see, with the AI use disclosure. Built from `02`, `04`, `05`, and the 3 Dec deck | Draft as of 3 Dec |
| `old presentation drafts/` | The 19 Nov draft (`Draft1.pptx`) and its script, and the original slide template (`Unauthorized LLM Usage Detector template.pptx`) | Superseded, except the script |

## Open items before presenting

1. **Script and timing**: no script matches the finished deck (see the storyline's open decisions). With the 3:05 video, the spoken part has about 12 minutes of Professor Wheeler's roughly 15.
2. **IT stakeholder evidence**: sensor performance on a busy network isn't measured; the deck says so on backup 5.
3. **Presentation date and file name**: the title slide has no date; rename the deck per the syllabus at submission.
4. **Backup 4's threat IDs**: still in the numbering used before 3 Dec (see the storyline's open decisions).

Resolved: the threat model (slides 19 and 20, from `threat-model/`, renumbered 3 Dec to match the deck); the slide 2 statistic (the deck has none).

## Keeping these current

These files are meant to be updated continuously, not written once at the end.

- **When a feature, result, or decision changes**, update the file that covers it in the same merge request: a new number goes in `04`, a new decision in `02`, a new limitation in `05`. If it changes what a slide says, update `01` too.
- **Each week until the presentation**, add a row to `07` and check the storyline's coverage table.
- **Every number** on a slide must appear in `04` with its source. If it isn't there, it doesn't go on a slide.
- **Update the "Last updated" line** at the top of any file you change, and record the change in `CHANGELOG.md` as for any other project change.
- Follow `CLAUDE.md`'s writing rules: no em dashes, US English, direct wording, simulated results labeled as simulated.
