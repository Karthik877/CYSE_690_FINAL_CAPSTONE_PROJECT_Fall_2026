---
name: weekly-update
description: Generates this team's recurring CYSE 690 capstone weekly project update as Markdown, Word (.docx), and PowerPoint (.pptx), formatted per the course syllabus and George Mason branding. Use this whenever the user asks for a weekly update, status update, project status report, team check-in, or invokes /weekly-update, even if they only mention one of the three output formats, since all three are always produced together. Also use it when the user wants to report progress to Professor Wheeler or Professor Horine, prepare for a Status Review or Technical Review checkpoint, or asks to summarize this week's achievements, blockers, or next steps for the capstone project.
---

# Weekly Project Update

Produces the team's weekly status update in three formats at once: Markdown (kept in the repo), Word, and PowerPoint (the two submittable formats per the syllabus). The three files always carry the same content, just laid out natively per format.

## Why this skill exists

These updates are a recurring, structured deliverable, not a one-off document. Two things make that tricky to get right by freehanding it each time: the branding and layout need to look the same every week (so a bundled script renders the files deterministically instead of Claude composing a slide deck from scratch each time), and each week's content should build on the last one, so the team and the professors can see progress as a thread rather than seven disconnected snapshots. That's the "rolling" part: every update recaps what the previous update's Next Steps were and reports what happened to each of them.

## Step 1: Figure out the week number and date

The course's Week 1 started Thursday, 2026-08-27. Compute the current week as:

```
week_number = floor((today - 2026-08-27).days / 7) + 1
```

Use today's actual date unless the user names a different week or date explicitly (e.g. "generate last week's update" or "week 6"). Format the date for display as `DD Mon YYYY` (e.g. `24 Sep 2026`), matching the syllabus's required date format for file naming.

## Step 2: Find the previous update for rolling continuity

Look in `updates/` in the repo root for the most recent prior week's folder (e.g. `updates/week-03/data.json`). If one exists, read its `next_steps` array. That becomes this week's `previous_recap` source: for each item, you'll need the user to tell you the outcome (done, in progress, or blocked) and, if useful, a short note.

If no previous update exists (this is the first one, or the team skipped straight to a later week with nothing recorded before it), skip the recap section entirely. Don't invent a prior update.

## Step 3: Gather this week's content from the user

Ask the user (in normal conversation, not a rigid form) for whatever isn't already in their request:

- **Status**: On Track, Behind, or Ahead, compared against the deliverables/timeline table in `CLAUDE.md`. Ask them to justify it briefly, don't just pick one.
- **Achievements** this week
- **Blockers**
- **Next Steps** (this is what next week's update will recap)
- **Questions for the Professors**

Do not fabricate any of these. If the user seems unsure what counts as an achievement, it's fine to point out things visible in `git log` or `CHANGELOG.md` in the repo, but confirm with them before including it. Never guess at a blocker or a question they didn't raise.

Also check `CLAUDE.md` for the current project state (deliverables table, stakeholders, etc.) so the Status comparison is grounded in the actual plan, not a guess.

### Keep it condensed

The team trimmed the Week 5 update by hand to keep it short, and every update since follows that style. Write the condensed version from the start:

- **Status notes**: 2-3 sentences. Say how the work compares to the timeline and why; don't list the week's work, that's what Achievements is for.
- **Recap**: only items with progress (Done or In Progress), each with a short note on what happened. Leave Not Started items out; if they still matter, carry them into Next Steps.
- **Achievements**: 3-4 items. Group related work into one item (e.g. all sensor accuracy work in one bullet) instead of one bullet per commit. Lead with the outcome, and include one concrete number where there is one (detection counts, test counts, accuracy figures).
- **Blockers**: 1-3 items, each stating the problem and its impact. A problem found and fixed this week can be listed as "Found in testing and now fixed: ..." when the team wants it on record.
- **Next Steps**: about 3 items, each an action someone can start next week.
- **Questions**: only what the user wants to ask; usually 1-3.
- **Every item**: one sentence, plain language, no internal identifiers (function names, commit hashes, branch names) unless the professors need them.

Week 5 (`updates/week-05/data.json`) and Week 6 (`updates/week-06/data.json`) are reference examples of the right length.

## Step 4: Build data.json

Write `updates/week-<NN>/data.json` (zero-padded week number, e.g. `week-04`) with this shape:

```json
{
  "week_number": 4,
  "date": "17 Sep 2026",
  "team_name": "Claude Cult",
  "professors": ["Professor Wheeler", "Professor Horine"],
  "status": "On Track",
  "status_notes": "One or two sentences justifying the status against the timeline.",
  "previous_recap": [
    {"item": "text of last week's next-step item", "outcome": "Done", "note": "optional short note"}
  ],
  "achievements": ["...", "..."],
  "blockers": ["...", "..."],
  "next_steps": ["...", "..."],
  "questions": ["...", "..."],
  "ai_disclosure": "This document was drafted with the assistance of Claude Code (Anthropic). Claude was used to format and structure the team's reported status, achievements, blockers, next steps, and questions into this update, and to generate the document, slide deck, and markdown files from that content. All reported content reflects the team's actual work and was reviewed by the team before submission."
}
```

Set `previous_recap` to `null` (or omit it) when there's no prior update. Keep the `ai_disclosure` text as shown above unless the user wants to phrase it differently. It must still name Claude/Claude Code and say what it was used for, that's a syllabus requirement (see `CLAUDE.md`'s Generative AI disclosure section), not optional styling.

No em dashes anywhere in the content you write into this file, that rule applies project-wide.

## Step 5: Generate the files

Run the bundled script:

```
python .claude/skills/weekly-update/scripts/generate_update.py --data updates/week-<NN>/data.json --outdir updates/week-<NN>
```

If `python-pptx` or `python-docx` aren't installed, install them first with `pip install -r .claude/skills/weekly-update/scripts/requirements.txt`.

This writes three files into `updates/week-<NN>/`:

- `weekly-update-week-<NN>.md`
- `G - Group 5 - Weekly Update Week <N> - <DD Mon YYYY>.docx`
- `G - Group 5 - Weekly Update Week <N> - <DD Mon YYYY>.pptx`

The docx/pptx names follow the syllabus's group-submittal naming convention exactly (see `CLAUDE.md`). Don't rename them.

The Word document keeps one heading per section (Project Status, Recap, Achievements, Blockers, Next Steps, Questions, AI Disclosure). The PowerPoint is a short 3-slide deck:

1. **Overview**: the same green header as the other slides (the title is "Weekly Project Update, Week N"), a line with team, date, and professors just below it, the status badge centered vertically beside the status notes, and the recap of last week's plan
2. **This Week**: Achievements and Blockers side by side
3. **Next Week**: Next Steps and Questions for the Professors side by side, with the AI disclosure at the bottom

Font sizes shrink to fit the content, but they can only shrink so far (11 pt minimum), which is another reason to keep items condensed. If PowerPoint is installed, check the slides visually before handing them over, e.g. by exporting each slide to PNG through PowerPoint's COM interface (`Slide.Export`), and fix any overflow by tightening the wording rather than shrinking the layout.

## Step 6: Confirm and log it

Briefly show the user what got generated (the status line and section headers are enough, they don't need the full content pasted back). Ask if anything needs correcting before they submit or share it.

If they're happy with it, add an entry to `CHANGELOG.md` noting the new weekly update was generated, per this repo's changelog policy. This is ordinary project work, so it follows the same branching workflow as everything else: don't commit straight to `main`, and if `dev` already has other unmerged work in progress, use a feature branch and open a merge request rather than pushing directly to `dev`.

## Design notes for anyone editing the generation script

`scripts/generate_update.py` renders all three formats from the same `data.json`, so there's exactly one source of truth per week. The PowerPoint uses George Mason's official brand colors (Mason Green `#005239`, Mason Gold `#FFC733`, confirmed from GMU's own brand guidelines after their 2024 rebrand, not the older approximate colors you'll find on sports fan sites) as a green title band per slide with a gold accent bar, and both the Word footer and every slide carry a page number. If you change the color values, change the `MASON_GREEN` / `MASON_GOLD` constants at the top of the script rather than hardcoding colors elsewhere.

The deck layout lives in `render_pptx()`, built from `_add_title_bar()` (the green header with gold accent bar, used on every slide including the first, so all three headers match) and `_add_column()` (a green heading, gold underline, and bullets). On the first slide, the status notes box has a fixed height whether or not there is a recap, its text is anchored to the middle, and the status badge is placed at the same vertical center, so the badge lines up with the notes and the block always sits just under the header. python-pptx can't measure rendered text and PowerPoint only applies its own shrink-to-fit after the text is edited, so `_fit_font_size()` estimates wrapped line counts to pick a font size, and side-by-side columns share the smaller of their two sizes so a slide doesn't mix sizes.
