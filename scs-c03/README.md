# SCS-C03 Study Console

Interactive study dashboard built from the notes in the parent folder. Offline, no build step.

## Open it
- **Quickest:** double-click `index.html`. Everything works from `file://` in Chrome/Safari/Firefox; progress is saved in the browser's localStorage.
- Progress is per browser and per way of opening (`file://` and `http://localhost` keep separate progress).

## What's inside
| Area | What it does |
|---|---|
| **Dashboard** | Weighted readiness, radar by domain, today's queue (due cards, open errors, next topics), exam countdown |
| **6 domains / 98 topics** | Each topic: a diagram / mind map / flow / decision tree / widget + scenario→answer rows + traps + source pointer |
| **Flashcards** | Every scenario row and number becomes a card; Leitner spaced repetition (1 · 3 · 7 · 16 · 35 days) |
| **Practice quiz / Exam simulator** | Scenario questions incl. multiple-response; option order is shuffled each attempt; exam mode is timed at 2.5 min/question with flagging |
| **Ordering / Matching** | The two non-multiple-choice C03 formats |
| **Error log** | Everything missed lands here automatically; re-drill exactly those cards/questions |
| **Reference** | Exam technique + "which service?" decision tree, service periodic table, lookalikes, "configured but doesn't work", numbers, golden rules |

Keys: `⌘K` / `/` search · `Space` flip card · `1 2 3` grade card · `Esc` leave a card session.

## Layout
```
index.html          entry; lists the data files to load
css/style.css       theme + components (dark/light)
js/core.js          helpers, storage, domain registry, readiness, error log
js/diagram.js       diagram DSL + mind map renderer
js/blocks.js        block renderers (scenarios, compare, flow, decision, ...)
js/practice.js      flashcards, quiz/exam, ordering, matching, error log
js/app.js           router, pages, search
js/lint.js          SCS.lint() / SCS.lintGeometry() authoring checks
data/_AUTHORING.md  the content schema + diagram rules (read this before editing data)
data/00-reference.js        cross-cutting pages
data/d1…d6 (+ d3b d4b d5b)  one content module per exam domain
```

## Adding / fixing content
Edit the relevant `data/*.js` file following `data/_AUTHORING.md`, reload, then in the browser console run `SCS.lint()` and `await SCS.lintGeometry()`: both should return only `ℹ` stat lines / `[]`.

## Notes
- Content is distilled from the owner's notes plus the Quick Recap. Items beyond the notes are marked **gap** (e.g. IAM Access Analyzer, Policy Simulator). Verify gap content against the official exam guide.
- To preview over HTTP from Claude Code, `.claude/launch.json` in the parent folder starts a static server (name `study-dashboard`); it is only a preview helper and can be deleted.

## Community question bank (credits)

`data/community-questions.js` holds 1,526 practice questions converted from the public, MIT-licensed repo
[RaduLupan/aws-security-specialist-study-guide](https://github.com/RaduLupan/aws-security-specialist-study-guide)
(Copyright (c) 2020-2026 Radu Lupan; licence text in `data/LICENSE-community.txt`).

- Every item carries `src:'community'` and shows a "👥 community" pill. They are **not independently verified**; a 14-question spot check found no errors, but check the AWS docs if an answer looks wrong.
- Quiz and exam setup has a **Question source** filter (All / My notes, reviewed / Community bank).
- Domain comes from the source quiz's subject. The 325 untagged practice-exam questions were sorted into domains by keyword, so a few may sit in the wrong domain (this only affects per-domain stats).
- `fixed:1` marks 13 questions whose explanation cites option letters; their options are not shuffled.
- Load order matters: this file loads last so existing question ids (`dN#qI`) stay stable.
- Regenerate: converter script lives outside the project (scratchpad); re-run it to change mappings.
