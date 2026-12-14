# AI Use Disclosure

The syllabus permits AI writing tools but requires every submission to disclose which tools were used; failing to disclose is treated as plagiarism. The final presentation needs a disclosure slide (slide 22 of the finished deck), and any submitted document needs the statement too.

Last updated: 3 Dec 2026.

**Before submitting: each member adds any other AI tool they used** (for example ChatGPT, GitHub Copilot, or Gemini for research, writing, or code). The draft below only covers what's recorded in the repository.

## Text on the disclosure slide (slide 22, as presented)

> This project used Claude Code (Anthropic's AI coding assistant, running Claude models) throughout. It was used to write and revise code and tests for the sensor, behavior analytics, real-time scoring, simulator, and dashboard; to review code for bugs and security issues; to draft and format the weekly status updates; and to draft the documentation and build the slides for this presentation.
>
> Every code change was reviewed and approved by a teammate through a GitLab merge request before merging, and the team checked all reported results against the measurements in the repository.
>
> Separately, the system includes an optional LLM triage feature that asks an organization's chosen LLM (Claude, Gemini, or an OpenAI-compatible model) to prioritize findings. That is part of the product, not a tool used to author this work.

## Short version (for a footer or document end)

> Prepared with the assistance of Claude Code (Anthropic) for drafting code, documentation, and slides. All content was reviewed by Group 5, which takes responsibility for its accuracy.

## Records

- Each weekly status update in `updates/` carries its own disclosure statement.
- Commit history and `CHANGELOG.md` record what changed and when; merge requests on GitLab record each review.
