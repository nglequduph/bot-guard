# CLAUDE.md

Documentation rules for this repo. They apply to every `.md` file.

This repo is docs-only: no code, everything here is design on paper.

## Five principles

1. **One file under 500 lines.** Split when it grows past that; never cut content to fit.
2. **Draw it if it can be drawn.** Diagrams and tables instead of prose.
3. **Explain in as few words as possible.** If one sentence does the job, do not write three. No preamble, no summary.
4. **One design only.** The doc describes the current state; it does not narrate history or speculate about the future.
5. **English throughout**, including technical terms.

## Choosing the form

| To express | Use |
|---|---|
| A flow, an ordering, who calls whom | ASCII sequence diagram |
| A multi-dimensional comparison | table |
| A list of conditions | table, never nested bullets |
| The reason behind a decision | 1–3 sentences, placed directly under that decision |
| A warning | one **bold** line |
| A data format | code block |

Do not write a paragraph where a table works. Do not write a bullet where one sentence works.

## Diagrams

Three-party sequence diagram — lifelines fixed at **columns 8 / 53 / 78**:

```
   Left party                                  Middle party            Right party
        │                                            │                        │
   A1   │── call ───────────────────────────────────►│                        │
        │◄── return ─────────────────────────────────│                        │
        │                                            │                        │
   A2   │──┐ work done locally on this side          │                        │
        │◄─┘ second line of that same work           │                        │
        │                                            │                        │
   A3   │── call straight out to the right ──────────────────────────────────►│
        │                                            │──┐ middle party's      │
        │                                            │◄─┘ own local work      │
```

**Three rules, all three learned from mistakes already made:**

1. **Local work is a self-loop `──┐ / ◄─┘`, and every other lifeline stays intact.** Running the text across the page erases a lifeline, and the reader assumes all parties were involved.
2. **A network call must be an arrow.** Writing it as text inside a column hides a round-trip — including when the caller is our own server.
3. **Work that never leaves the machine must never have an outbound arrow.** Drawing it the other way is wrong about the mechanism, not merely ugly.

The rest:

- Number steps per platform: `A1…An` for Android, `I1…In` for iOS.
- `✅ ❌ ⚠️` occupy **2 columns** when aligning. Generate with a script and assert, never count by hand.
- No open-bellied boxes like `┌── TITLE ──┐`. Use markdown headings.
- After drawing, re-read every arrow: **who calls, who signs, does it leave the machine.** A wrong diagram is worse than no diagram.

## When to split a file

- The file reaches 500 lines.
- Two topics are independent of each other.
- A section is true for one platform only.

Name it `docs/NN-topic.md` and add a row to the README's §Docs table.

When two files would overlap, **keep it in one place and link from the other** — with the section number, e.g. `[docs/01 §3.1](docs/01-platform-feasibility.md)`.

## Evidence

Every conclusion links to the primary source at the point where it is stated — vendor documentation, an RFC, or a reachable endpoint. No separate sources section; the link belongs where the claim is.

Verify a URL resolves before pasting it, and verify the anchor exists, not just the page.

Mark anything without an official source as `⚠️` and say what has to be measured or dumped from a real device before it can be trusted.

## Prohibited

| | Replace with |
|---|---|
| "In this section we will…" | the content itself |
| "As mentioned above…" | a link to that section |
| "Previously", "used to be", "was changed to" | describe the current state |
| "Later we could", "in a future version" | leave it out entirely |
| Duplicating another file's content | a link |
| Decorative emoji | none. `✅ ❌ ⚠️` are status markers in tables only |
| A three-sentence paragraph explaining a table | one sentence, or nothing |

## Implementation detail

The README states the idea and whether it is technically feasible. Field-level encodings, normalisation quirks, library choices, and error-code handling belong in the code, not here.

## Open questions

Write them into the doc, never hide them. Mark with `⚠️` and state the question inline where it bites. If it is a cell in a diagram, put `???` so it reads as a gap rather than an oversight.
