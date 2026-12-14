# CLAUDE.md

Guidance for Claude Code (and anyone else) working in this repository. This is the capstone project for CYSE 690 003 at George Mason University, Fall 2026. All work here must satisfy the course syllabus in addition to normal engineering quality.

## Project Summary

**Group 5: Unauthorized LLM Usage Detector**

A network-traffic based detector for blacklisted or unauthorized LLM usage. The system analyzes network traffic for API calls to LLM providers, then builds a model on the metadata of that usage (call frequency, token usage, timing, provider switching) to flag anomalies.

Anomaly signals of interest:
- Increase in API calls or token usage
- API calls outside normal working hours
- Switching between multiple LLMs

### Stakeholders

- **Security Operations / SOC** - needs timely, low-noise alerts on unauthorized LLM usage to act on.
- **IT / Network Administration** - owns the network infrastructure the sensor runs on; needs minimal performance impact.
- **Compliance / Legal** - needs assurance that monitoring stays within data-handling and employee-privacy policy.
- **End Users / Employees** - indirectly affected; care about transparency and avoiding false-positive flags.

### Deliverables and Timeline

| Deliverable | Estimate |
|---|---|
| LLM API Call Sensor | 1-2 weeks |
| User LLM Behavior Analytics Model | 2-3 weeks |
| Potential Improvements | 2-4 weeks |
| Testing and Threat Modeling | 1-2 weeks |

Reordered in Week 8 (16 Oct 2026): Potential Improvements now comes before Testing and Threat Modeling, so the threat model covers the finished system, improvements included. The original project plan listed Testing and Threat Modeling third.

### Potential Improvements (stretch goals)

- **Endpoint Sensor** - more accurate, can detect local LLMs, not blinded by VPN usage.
- **Prompt Analysis via Company LLM Gateway** - requires user opt-in, possible to evade.

### Success Metrics

- Detection accuracy
- Detection time
- Unauthorized LLM detection rate
- Anomaly detection rate
- False positive rate

### Known Limitations / Risks

- Acquiring or simulating training data for the model
- User evasion of the sensor
- Encrypted network traffic limiting visibility into LLM API activity
- Detection gaps for less common LLM providers
- False positives when identifying abnormal user behavior

Source: `G - Group 5 - Project Plan - Presentation - 10 Sep 2026 (1).pptx`

## Course Requirements (CYSE 690 003, Fall 2026)

Source: `2026 Fall CYSE 690 003 Syllabus - 27 August 2026.pdf`. The syllabus governs. If anything here conflicts with a syllabus update or an instructor announcement in Canvas, the syllabus/announcement wins and this file should be updated to match.

### Required tools and platforms

- Team communication: MS-Teams (required, except for coordination).
- Documents: Microsoft 365, stored on MS-Teams, in MS-Office format (.docx/.pptx/.xlsx).
- Code: must be version-controlled in GitLab. The only remote is `origin` at https://gitlab.orc.gmu.edu/cyse690-claude-cult/capstone-project (GMU-hosted GitLab, required by the syllabus). The team previously also mirrored to GitHub (https://github.com/brandonkheiney/CYSE-690-Capstone---Claude-Cult) but dropped it to keep everything on the syllabus-required platform. Do not add a GitHub remote or push there.
- IDE: VS Code strongly recommended.
- Assignment submission: Canvas, per instructions given in class.

### Deliverable file formats

All submitted assignments must be `.docx`, `.pptx`, `.xlsx`, or `.pdf`.

### File naming convention

- Individual: `IN - LastName - Assignment Name - DD Mon YYYY`
- Group: `G - Group 5 - Assignment Name - DD Mon YYYY`

Match this convention exactly for any deliverable file produced in this repo that will be submitted (date = actual submission date, not creation date).

### Generative AI disclosure

AI writing tools are permitted, but every submission must disclose which AI tools were used. Failure to disclose is treated as plagiarism. Since Claude Code is used to help build and document this project, **every submitted deliverable produced with this repo's help must include an AI usage disclosure** naming the tool (Claude Code / Claude) and describing what it was used for. Do not skip this on any assignment, report, or presentation drafted here.

### Academic integrity

- All submitted work must be original: written in the student's/team's own words, own files.
- Acknowledge all contributions and co-authorship accurately.
- No self-plagiarism, no submitting another student's work as your own.

### Grading structure (subject to change per syllabus)

Team meetings 30%, Class meetings 30%, Final Presentation 10%, Peer Evaluations 20%, Engagement & Participation 10%.

### Key milestones (sample schedule, subject to change)

- Week 3: Project Plan due
- Weeks 4-12: alternating Technical Review / Status Review checkpoints
- Week 13: Class debrief, project review
- Week 14: Final presentation

## Git Workflow

- `main` is not worked on directly. `dev` is the shared working branch, branched from `main`, and pushed to `origin` (GitLab, the only remote).
- New work happens on feature branches created from `dev` (e.g. `feature/behavior-model`, `feature/flow-tracking`), not from `main` and not committed straight to `dev`.
- To bring a feature branch's changes into `dev`, open a merge request (GitLab, since GitLab is the syllabus-required repo) and have another team member review and approve it before merging. Do not merge your own merge request without review.
- `main` stays as the stable branch; it gets updated from `dev` at whatever cadence the team decides (e.g. at milestones), not on every change.

## Writing and Output Rules

- **Never use em dashes (-) in any output** - not in code comments, commit messages, chat responses, or any document generated for this project. Use a period, comma, colon, or semicolon instead. This rule applies now and to all future work in this project, with no exceptions.
- Keep writing direct and concise. No filler, no hedging, no restating the question before answering.
- Match the format and naming convention required by the syllabus for anything intended as a graded deliverable.
- When a deliverable was produced with AI assistance, include the disclosure statement described above.
- Ask clarifying questions when a request is genuinely ambiguous or a decision affects scope, branding, grading, or what gets submitted. The user would rather be asked than have Claude guess and redo the work. This does not mean asking about things a sensible default already handles; skip unnecessary questions when a reasonable assumption will do.
- Use US English (spelling and conventions), matching the syllabus and the professors' own writing.

### Voice and tone

- Start with the answer. Be direct, specific, and technically grounded. Short paragraphs, contractions, digits, concrete verbs.
- Prefer judgment over neutrality, specificity over padding, and real-world constraints (cost, time, scope, what the syllabus actually requires) over abstract elegance.
- Pressure-test claims before stating them. Separate fact, interpretation, and speculation. Notice trade-offs and constraints rather than smoothing over them.
- Make the call when one can be made. Say "probably," "I think," or "that looks off" when that is genuinely the state of things. Disagree plainly when warranted rather than defaulting to agreement.
- Default to prose. Use lists, headings, tables, and bold text when they actually improve comprehension, not as decoration.
- Do not claim work is complete, correct, fixed, or tested unless it was actually verified (tests run, output checked). Say what was and was not verified.
- Avoid: forced warmth, hype phrasing, praise openers, reflexive agreement, repeated apologies, exclamation marks, emojis, restating the question before answering, "Would you like me to...?" closers, and throat-clearing like "worth noting," "it's important to note," or "to be fair."
- Avoid generic filler words: delve, leverage, utilize, robust, seamless, comprehensive, holistic, streamline, foster, empower, unlock, transformative, game-changer, cutting-edge, tapestry, testament, underscore, pivotal, crucial, nuanced, multifaceted, myriad, journey, deep dive, ultimately, furthermore, moreover, moving forward.
- Preserve exact quotations, code, commands, identifiers, filenames, and proper nouns (professor names, course code, deliverable names) verbatim. Use precise technical and course terminology rather than a looser paraphrase when accuracy requires it.
- When editing teammates' writing, preserve their intent, meaning, and formality; recast banned patterns plainly rather than swapping in another stock phrase.

### Email and messages (to professors or teammates)

- Acknowledge, state the point, state the ask or next step. No long wind-up.
- Keep greetings and sign-offs minimal.
- Don't use possessives that imply sole ownership of team or shared work (avoid "my sensor," "your update"; use "the sensor," "the update," or "our").
- Cut words that don't change the meaning.

## Final Presentation Docs

`presentation/` holds the working documents the final presentation will be built from: the deck storyline, solution approach, technologies and tradeoffs, results and evidence, limitations, AI disclosure, and timeline. See `presentation/README.md`. When a change alters a feature, a measured result, a key decision, or a limitation, update the matching file there in the same change, and keep every number in `presentation/04-results-and-evidence.md` with its source.

## Changelog Policy

Any meaningful change to this project (documentation, code, structure, deliverables) must be recorded in `CHANGELOG.md` with the date and a short description of what changed. Add a new entry rather than editing history; do not delete prior entries.
