# Threat Model

The threat modeling half of the project plan's "Testing and Threat Modeling" deliverable.

| File | What it is |
|---|---|
| [threat-model.md](threat-model.md) | The threat model itself. **Edit this file**, not the Word document |
| [data-flow-diagram.png](data-flow-diagram.png) | Data flow diagram with trust boundaries, drawn by `build.py` |
| `G - Group 5 - Threat Model - Draft.docx` | The submittable Word version, generated from `threat-model.md` |
| [build.py](build.py) | Draws the diagram and generates the Word document |

## Method

STRIDE applied to each element of the data flow diagram, a separate table of ways users avoid detection (filled from the sensor and agent measurements in `presentation/04-results-and-evidence.md`), and a short privacy pass using LINDDUN's categories. Risk is likelihood times impact, each rated 1 to 3: 6 to 9 is High, 3 or 4 Medium, 1 or 2 Low.

## Rebuilding

After editing `threat-model.md` or the diagram code:

```bash
python threat-model/build.py                       # writes the Draft .docx
python threat-model/build.py --date "17 Nov 2026"  # the submission copy, named per the syllabus
```

It needs `matplotlib` and `python-docx`. The converter handles the Markdown used here: headings, paragraphs, bullet and numbered lists, tables, **bold**, `code`, and one image.

## Keeping it current

Update the threat model when a change adds a component, a data flow, a secret, or an external connection, or changes a measured result it cites. Its two confirmed code issues, S1 (uploaded events weren't validated) and S2 (HTTP Basic authentication wasn't rate limited), were fixed on 16 Nov and their rows and the risk summary updated; rebuild the .docx after editing. The presentation's threat model slides (19 and 20 of the final deck) are built from sections 5, 6, and 8.

Threat IDs were renumbered on 3 Dec 2026 to match the final presentation: prompts sent under another employee's name (S2) became part of S1, password guessing moved from S3 to S2, and the old S4 and S5 became S3 and S4. Alert closing (2 Dec) was added as T5. CHANGELOG entries and weekly updates before 3 Dec use the old numbers.
