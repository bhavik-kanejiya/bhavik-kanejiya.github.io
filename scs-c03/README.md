# SCS-C03 Study Console

Interactive study dashboard built from the notes in the parent folder. Offline, no build step.

## Open it
- **Quickest:** double-click `index.html`. Everything works from `file://` in Chrome/Safari/Firefox; progress is saved in the browser's localStorage.
- Progress is per browser and per way of opening (`file://` and `http://localhost` keep separate progress).

## What's inside
| Area | What it does |
|---|---|
| **Dashboard** | Weighted readiness, radar by domain, today's queue (due cards, open errors, next topics), exam countdown |
| **Practice hub** | A recommended study plan (flashcards, reviewed quiz, weak-domain drill, timed exam, error log) with one-click presets |
| **6 domains / 122 topics** | Each topic: a diagram / mind map / flow / decision tree / widget + scenario→answer rows + traps + source pointer |
| **Flashcards** | Every scenario row and number becomes a card; Leitner spaced repetition (1 · 3 · 7 · 16 · 35 days) |
| **Practice quiz / Exam simulator** | 1,742 questions (216 reviewed + 1,526 community) incl. multiple-response; filter by domain and source; option order is shuffled each attempt; exam mode is timed at 2.5 min/question with flagging |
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
data/01-foundations.js      the Foundations primer
data/d1…d6 (+ d3b d4b d5b)  one content module per exam domain (from the owner's notes)
data/gap-d1…gap-d6.js       24 topics for exam-guide skills the notes lack (see below)
data/gap-quiz-audit.js      90 flashcards from the quiz gap audit (extend existing topics)
data/gap-depth.js           "Also know" blocks + 44 flashcards: details from the notes that topics were missing (uses SCS.extendTopic)
data/placement.js           re-homes 5 topics to the domain the official guide uses (ids unchanged)
data/ex-*.js                14 worked examples (diagram + real policies + 'break it' simulator)
data/community-questions.js 1,526 community questions (see credits); loads last
```

## Adding / fixing content
Edit the relevant `data/*.js` file following `data/_AUTHORING.md`, reload, then in the browser console run `SCS.lint()` and `await SCS.lintGeometry()`: both should return only `ℹ` stat lines / `[]`.
Both take **one** domain id as a string (`SCS.lint('d4')`) or nothing for everything. Do not pass an array: it matches no domain and passes without checking anything.
New data files must be listed in `index.html` (domain files before `placement.js` and `community-questions.js`, which stays last so question ids do not shift).

## Notes
- The markdown notes were rebuilt in the exam-guide order in `../SCS-C03 Notes/`. The old-order originals now live in `../Archive - SCS-C02 order/`. Dashboard `source` pointers still name the **original** file names and section titles (look in the archive folder).
- Content is distilled from the owner's notes plus the Quick Recap. Items beyond the notes are marked **gap**. Verify gap content against the official exam guide.

## Gap topics (not in the owner's notes)
Found by comparing every topic with the official SCS-C03 exam guide (`security-specialty-03.pdf` in the parent folder). Each has a "not in your notes yet" callout and was **self-reviewed only** (no independent fact-check), so confirm specifics in the AWS docs.

| File | Topics |
|---|---|
| `gap-d1.js` | OpenSearch Service + Managed Grafana · troubleshooting missing logs and alerts · network log sources (Flow Logs, transit gateway flow logs, Resolver query logs) · health checks and scheduled assessments |
| `gap-d2.js` | Fault Injection Service + Resilience Hub · Application Recovery Controller · Automated Forensics Orchestrator · OpsCenter and runbooks |
| `gap-d3.js` | Verified Access · EC2 Image Builder · container security (ECR/ECS/EKS) · Q Developer + CodeGuru Security · edge extras (CORS, response headers, Bot Control, IoT policies) |
| `gap-d4.js` | IAM Roles Anywhere · Verified Permissions (Cedar) · ABAC with tags |
| `gap-d5.js` | AWS Backup + DLM + DataSync · data lifecycle (S3/EFS/FSx for Lustre) · Private CA |
| `gap-d6.js` | Audit Manager · Well-Architected Tool · IaC guardrails (Guard, cfn-lint, Hooks) · StackSets and tag policies · root user management |

Domain placement follows the exam guide, not the notes' chapter order: `data/placement.js` moves AWS WAF (D3), Artifact (D6), the two GenAI topics (D3) and Object Lock/versioning (D5) while keeping their original ids, so saved progress is unaffected.
- To preview over HTTP from Claude Code, `.claude/launch.json` in the parent folder starts a static server (name `study-dashboard`); it is only a preview helper and can be deleted.

## Community question bank (credits)

`data/community-questions.js` holds 1,526 practice questions converted from the public, MIT-licensed repo
[RaduLupan/aws-security-specialist-study-guide](https://github.com/RaduLupan/aws-security-specialist-study-guide)
(Copyright (c) 2020-2026 Radu Lupan; licence text in `data/LICENSE-community.txt`).

- Every item carries `src:'community'` and shows a "👥 community" pill. They are **not independently verified**; a 14-question spot check found no errors, but check the AWS docs if an answer looks wrong.
- Quiz and exam setup has a **Question source** filter (All / My notes, reviewed / Community bank).
- Domain comes from the source quiz's subject (or from the linked topic, once a question is attached to one: about 600 are linked to existing topics and about 270 to the new gap topics). The 325 untagged practice-exam questions were sorted into domains by keyword, so a few may sit in the wrong domain (this only affects per-domain stats).
- `fixed:1` marks 13 questions whose explanation cites option letters; their options are not shuffled.
- Load order matters: this file loads last so existing question ids (`dN#qI`) stay stable.
- Regenerate: converter script lives outside the project (scratchpad); re-run it to change mappings.

## SEO and publishing (GitHub Pages)
The console is a single page with `#/` routes, which search engines do not index. `node tools/build-seo.js` writes plain HTML pages for crawlers from the same data files:
`topics/`, `domains/`, `examples/`, `practice/` (reviewed questions with answers), `browse.html`, plus `sitemap.xml`, `robots.txt`, `favicon.svg`, and the SEO `<head>` block and a static fallback inside `index.html`. Public address is set at the top of the script (`BASE`).
- **Re-run it after changing any `data/*.js`**, then upload the whole folder again (including the generated folders, `css/seo.css`, `og-image.png`).
- In Google Search Console add the URL-prefix property for the live address, verify it, and submit `sitemap.xml`. `robots.txt` is only honoured at the root of a host, so it matters only if this folder is the site root.
- The menu button (top left) shows or hides the sidebar on desktop and opens the drawer on phones.
- Preview helper: `.claude/launch.json` + `.claude/serve.js` (safe to delete).
