# Authoring guide: SCS-C03 Study Console content modules

You are writing **one content file** for a self-contained HTML study dashboard (no build step). Read this whole file, then read `d2-incident-response.js` (the reference example, ~400 lines), then write your file.

**Goal:** turn the owner's markdown notes into *exam-ready visual study material*. The owner studies for AWS Certified Security – Specialty **SCS-C03** and their first practice paper went badly. Their notes are thorough, so the weakness is **recall and question technique**, not coverage. So every topic must help them *retrieve* and *discriminate*, not just reread:

- A **visual** (diagram, mind map, flow, decision tree or interactive widget) for every topic.
- **Scenario → answer** rows phrased the way exam questions are worded (they become spaced-repetition flashcards automatically).
- **Traps** (wrong belief vs reality) and **must-know facts / numbers**.
- Practice content: **quiz** questions (scenario style, with explanations), **ordering** drills, **matching** drills, extra **flashcards**.

Do **not** paste the notes. Compress, restructure, and make it *memorable*. Keep the exam angle: "which answer wins and why".

---

## 0. Rules of engagement

1. **You own exactly the file(s) named in your brief.** Do **not** edit the engine (`js/`, `css/`, `index.html`), `00-reference.js`, other domains' files, or this guide. If you think the engine needs a change or a new block type, **don't change it**: say so in your final report.
2. **Source of truth = the owner's notes** (originals now in `../Archive - SCS-C02 order/`; rebuilt copy in `../SCS-C03 Notes/`; was `../` relative to this folder: `/Users/bhavikkanejiya/Documents/GitHub/Personal-Notes/AWS/AWS Security Specialist/`). Read your assigned slice of the domain file **and** the matching section of `7.1 Exam Quick Recap.md` (it's the owner's own distillation: scenario tables, facts, numbers). Don't invent facts. Where you add something the notes lack, put it in a topic or callout marked as a **gap** (see §4) and only include things you are confident are correct for the exam.
3. **Don't duplicate what `00-reference.js` already owns:** the lookalike-service tables, the "configured but it doesn't work" list, the numbers-to-memorise page, golden rules, exam technique, the service periodic table. You may reference them; don't rebuild them. Domain-specific numbers that belong in a topic are fine (`numbers` block).
4. **Never commit, never switch branch.** Other sessions are writing sibling files in the same checkout at the same time.
5. Plain, accurate, concise prose. No filler, no emojis in titles (emojis are OK inside diagram node `icon`s and sparingly in cards).
6. Mini-markdown is available in all text fields: `**bold**`, `*italic*`, `` `code` ``, `- bullets` (only in `md` fields), blank line = new paragraph. HTML is escaped.

## 1. Run it and check it

The dashboard is served by a tiny static server (launch config already exists: `.claude/launch.json` in the parent folder).

```
mcp__Claude_Browser__preview_start  name: "study-dashboard"     → opens http://localhost:8765 (reuses it if already running)
```

If the pane denies navigation, tell the user rather than retrying forever. Then open `http://localhost:8765/index.html?r=<anything>#/domain/<dN>` (the query string defeats caching) and use `mcp__Claude_Browser__javascript_tool` to run the linters **after every substantial edit** (reload the page first):

```js
SCS.lint('d4')                 // schema/content problems for one domain; entries starting "ℹ" are just stats
await SCS.lintGeometry('d4')   // renders every topic and reports diagram overlaps / text wider than its node
```

Both must return **no problems** (the `ℹ` line is fine). Also click through a few topics with a screenshot, because a diagram that lints clean can still look cramped. Use `resize_window` width 1400 to test desktop, and `preset: "desktop"` to reset when done.

If the preview pane can't be opened, still run the linters by loading the page any way you can; at minimum run `node --check <yourfile>` for syntax and re-read your file for the schema rules.

## 2. File skeleton

```js
(function () {
  'use strict';

  // (optional) custom interactive widget, registered once, used via {t:'widget', id:'dN-something'}
  SCS.registerWidget('d4-something', function (box, block) { /* build DOM into `box` using SCS.h(...) */ });

  SCS.registerDomain({          // FIRST file of a domain. Second file of the same domain: SCS.extendDomain({id, topics, quiz, ordering, matching, flashcards}) and NOTHING else.
    id: 'd4',
    tagline: 'One sentence on what this domain tests.',      // first file only
    overview: [ /* blocks shown above the topic grid, e.g. a domain-wide mindmap */ ],   // first file only
    topics: [ { id:'d4-policy-eval', title:'…', difficulty:2, summary:'…', tags:['…'], gap:false, blocks:[ … ] }, … ],
    quiz: [ … ], ordering: [ … ], matching: [ … ], flashcards: [ … ],
  });
})();
```

- Topic `id`: must start with `dN-`, lowercase kebab-case, **globally unique**. `difficulty`: `1` easy, `2` medium, `3` hard (how hard it is to get right on the exam). `summary`: one line shown on the topic card. `gap: true` marks a topic that is **not in the owner's notes** (shows a "gap" pill).
- Order topics in the order a learner should study them (foundations first).
- Reference file for the pattern: `d2-incident-response.js`.

## 3. Block reference (`blocks: [ … ]`)

All blocks accept `title` (shown as heading). `**md**` = mini-markdown allowed.

| `t` | Fields | Use it for |
|---|---|---|
| `text` | `md` | Short explanation. Keep it brief; prefer other blocks. |
| `callout` | `kind`: `tip` · `warn` · `memo` · `exam` · `gap`; `title?`, `md` | `memo` = the rule to remember. `exam` = how it's tested. `warn` = pitfall. `gap` = content beyond the owner's notes (shows "not in your notes yet"). |
| `facts` | `items: [md,…]` | "Must-knows": single-line facts that get tested. |
| `scenarios` | `rows: [[scenario, answer, note?],…]` | **The most important block.** Exam-style "if the question says X → answer Y". Each row becomes a flashcard. Write the scenario as a question stem fragment; answer short + bold the key term. 4–10 rows per topic. |
| `compare` | `cols:[…]`, `rows:[[…],…]`, `hl?: colIndex` | Side-by-side (SG vs NACL). First column is the row label. |
| `table` | `cols?`, `rows`, `rowHead?: true` | Generic table. |
| `traps` | `items: [[wrongBelief, reality],…]` | Distractors the exam uses. |
| `numbers` | `items: [[value, label],…]` | Big-number tiles for limits/timeouts/sizes. |
| `mnemonic` | `phrase`, `letters:[[letter, meaning],…]` | Only when a genuinely useful one exists. |
| `layers` | `layers:[{label, detail?},…]` | Ordered precedence / ladder (staircase). |
| `cards` | `items:[{front, back},…]` | Tap-to-flip quick checks (not part of SRS). |
| `flow` | `steps:[{label, detail},…]`, `vertical?` | Ordered process the learner clicks through. |
| `decision` | `start`, `nodes:{id:{q, opts:[{l,to}]} \| {answer, why}}` | Interactive "which service/option?" tree. Every `to` must exist. |
| `diagram` | `spec:{…}` (see §5), `caption?` | Architecture / data-flow / sequence. Numbered edges give a ▶ Step walkthrough. |
| `mindmap` | `center`, `branches:[{label, children:[str \| {label, note}]}]` | Overview of a topic cluster. Leaf `note` shows on click. |
| `code` | `code`, `lang?`, `caption?` | IAM/bucket/key policy JSON, CLI. Keep ≤ 20 lines. |
| `widget` | `id` | Custom interactive simulator you registered with `SCS.registerWidget`. |
| `source` | `files:[…]`, `sections?:[…]` | Last block of each topic: where the full notes live. |

(`periodic` is reserved for the Service Map page. Don't use it.)

## 4. Quality bar per topic

Every topic must have, in roughly this order:
1. A **visual** that actually teaches the topic (diagram/mindmap/flow/decision/widget). Not decoration.
2. A **`callout kind:'memo'`** or `facts` with the 1–3 things that decide exam questions.
3. A **`scenarios`** block (≥ 4 rows), in exam wording.
4. **`traps`** or `compare` where the topic has lookalikes or common wrong beliefs.
5. A closing **`source`** block naming the note file + section headings.

Aim for **3–8 blocks per topic**. Mix block types: don't make every topic look the same. A "hard" topic deserves a diagram *and* a widget or decision tree. At least **2 `widget`s** per file where the content allows (e.g. policy evaluation stepper, KMS key-policy checker, NACL/SG packet tracer, envelope-encryption animation, SCP effective-permissions calculator). Widgets are small vanilla-JS DOM (see the revoke simulator in the D2 reference).

**Gap content** (not in the notes): only if you're confident it's exam-relevant and correct for SCS-C03. Put it in its own topic with `gap: true` or a `callout kind:'gap'`, and keep it short and factual. If unsure, leave it out and mention it in your final report.

## 5. Diagram spec (the `diagram` block's `spec`)

Coordinates are a **grid**, not pixels. One cell is 220 × 112 px. Nodes are centred in their cell.

```js
spec: {
  cols: 5, rows: 3,                          // optional (auto from nodes). KEEP cols ≤ 6, prefer 5; wider shrinks the text.
  groups: [ { x:0, y:0, w:3, h:3, kind:'vpc', label:'VPC 10.0.0.0/16' } ],   // background boxes; w/h in cells
  nodes:  [ { id:'a', x:0, y:1, label:'ALB', sub:'public subnet', kind:'service', icon:'⚖️', shape:'rect', note:'Shown when clicked' } ],
  edges:  [ { from:'a', to:'b', label:'443', style:'ok', n:1, say:'Sentence shown in step mode', dir:'->', flow:true } ],
}
```

**Node**: `id, x, y` (cell; fractions like `x:1.5` are allowed), `label` (use `\n` to force a line break; text wraps automatically), `sub?` (small second line), `icon?` (one emoji prepended to the label), `note?` (**the exam angle; shown when the node is clicked: fill these in, they're the point**), `w?`/`h?` (px, rarely), `dx?/dy?` (px nudge), `badge?` (small number on the corner), `shape`: `rect` (default) · `pill` · `diamond` (decisions) · `cyl` (data stores).
**`kind`** (colour): `service` (default blue) · `actor` (grey: users, internet, on-prem) · `store` (violet: S3/RDS/EBS) · `key` (amber: keys, secrets) · `danger` (red: attacker, bad path) · `ok` (green: allowed/secure) · `warn` (orange) · `gate` (teal: filters, policy checks) · `ghost` (dashed: removed/optional) · `d1`…`d6` (the six domain colours).
**Group `kind`**: `vpc` · `subnet` · `account` · `region` · `internet` · `secure` · `onprem` · `aws` · `zone` (default grey).
**Edge**: `from`, `to` are node ids; add an anchor with a dot to control where the line attaches: `'a.r'`, `'b.l'`, `'a.t'`, `'a.b'` (right/left/top/bottom). With anchors on both ends the line is routed as an orthogonal elbow (`mid: ±px` shifts the middle segment). `via:[[col,row],…]` forces waypoints (cell coordinates). `style`: space-separated tokens: `dash`, `danger`, `ok`, `key` (colours/dashes). `dir`: `'->'` default, `'<->'`, `'-'` (no arrow), `'<-'`. `flow:true` animates "traffic". `n: 1,2,3…` numbers the edge and **turns the diagram into a ▶ Step walkthrough**: give each numbered edge a `say` sentence (mini-markdown) describing that step. `lx/ly` nudge the label.

**Layout rules (these are the things that go wrong; the linter catches most):**
- **One node per cell.** Leave empty cells for edges to travel through. Lines are straight between node edges: **don't route an edge across another node.** Use anchors+`mid`, `via`, or move nodes.
- **Edge labels: ≤ 18 characters.** Horizontal gaps between adjacent nodes are only ~60 px, so a long label sits on top of the nodes. Put detail into the node `note` or the edge `say` instead.
- Node `label` ≲ 22 characters per line, `sub` ≲ 26. Long text wraps and makes the node tall.
- ≤ 6 columns, ≤ 5 rows. If a story needs more, split it into two diagrams.
- Use **groups** to show boundaries (VPC, account, region, on-prem vs AWS). A group rectangle should enclose whole cells.
- Left→right or top→bottom reading order. Put the "attacker/bad path" on its own row in `danger`.
- Prefer **numbered steps with `say`** for any *sequence* (auth flows, handshakes, request paths, key hierarchies). Prefer plain edges for static architecture.

## 6. Mind maps

`{t:'mindmap', center:'KMS', branches:[{label:'Key types', children:['AWS owned','AWS managed',{label:'Customer managed', note:'You control the key policy. Needed for cross-account sharing.'}]}, …]}`
4–7 branches, 2–5 leaves each, short leaf labels (≲ 24 chars). Use leaf `note`s for the exam angle. Great as a domain `overview` block.

## 7. Practice content (owned by your file)

```js
quiz: [{ q:'Scenario-style question stem (mini-markdown OK).', opts:['…','…','…','…'], ans:[1], explain:'Why the right one is right AND why each distractor is wrong.', topic:'d4-policy-eval' }, …]
```
- `ans` is an **array of correct option indexes**. One element = single answer; two or more = "select N" multiple response (the UI says "Select TWO"). Include some multi-response questions (C03 has them).
- Write like AWS exam questions: realistic situation, a requirement with an **overall criteria** (least operational overhead / most secure / cost-effective), 4 options (5 for multi-response), plausible distractors that exploit the trap list. **Randomise the position of the correct answer** (don't always make it B).
- `topic` must be one of your topic ids (so the error log can link back).
- Targets per domain file: **≥ 8 questions per file** (≥ 15 per domain), at least 2 multi-response per file.

```js
ordering: [{ title:'…', prompt:'…', steps:['first','second',…], why:'one-line takeaway' }]   // steps listed in CORRECT order; UI shuffles. 4–7 steps; ≥ 1 per file where a real sequence exists
matching: [{ title:'…', pairs:[['left','right'],…] }]                                      // 4–8 pairs; each right side unique and discriminating. ≥ 1 per file
flashcards: [{ q:'…', a:'…', topic:'d4-…' }]                                                // facts that don't fit a scenarios row. ≥ 8 per file
```
(Every `scenarios` row is already a flashcard; don't duplicate those.)

## 8. Your slice of the notes

All paths relative to `/Users/bhavikkanejiya/Documents/GitHub/Personal-Notes/AWS/AWS Security Specialist/`. Line numbers are approximate section starts in the `.md` files (the table of contents at the top of each file is long; skip it).

| Session | Output file | Notes slice | Quick Recap lines in `7.1 Exam Quick Recap.md` |
|---|---|---|---|
| D1 Detection (16%) | `data/d1-detection.js` (`registerDomain`) | `2. Security Logging and Monitoring.md` (all) + `1. Threat Detection and Incident Response.md` **GuardDuty (≈111–178) and Security Hub (≈179–226) only** (Detective, revocation, AUP/abuse are already in D2) | 56–93 (lookalikes, skip dup), 94–173 |
| D3 Infra A (18%) | `data/d3-infrastructure.js` (`registerDomain`, **owns the domain tagline + overview**) | `3. Infrastructure Security.md` ≈385–2325: public/private services, VPC, subnets, DHCP, router, stateful vs stateless, NACL, SG, IGW, egress-only IGW, bastion, port forwarding, NAT instance/gateway, IPsec/VGW/Site-to-Site VPN + troubleshooting, Direct Connect, Client VPN, gateway & interface endpoints, endpoint policies, DNS/Resolver, DNS Firewall, peering, TGW, network analysis tools. Also `3.1 Lab - VPC Peering Demo.md` | 174–355, the VPC/hybrid/endpoints parts |
| D3 Infra B | `data/d3b-edge-compute.js` (`extendDomain`) | `3. Infrastructure Security.md` ≈2326–end: EBS encryption & sanitisation, EC2 hardening/patching, S3 Access Points, CloudFront (+ACM, TLS/SNI, OAC/OAI, geo, signed URLs/cookies, field-level encryption, Lambda@Edge), DDoS 101, Shield, Network Firewall, Firewall Manager, DNSSEC. Also `3.2 Lab - EBS Volume Encryption.md` | 174–355, the edge/DDoS/compute parts |
| D4 IAM A (20%) | `data/d4-iam.js` (`registerDomain`, **owns tagline + overview**) | `4. Identity and Access Management.md` ≈207–1102: identity policies, users/ARNs, groups, roles, when to use roles, SLRs, STS, instance roles/profiles, policy variables, the 3 policy-interpretation deep dives, **policy evaluation logic**, permission boundaries & delegation, external ID. Also `4.1 Lab - Permission Boundary.md`. **Plus two `gap: true` topics: IAM Access Analyzer and the IAM Policy Simulator** (exam-guide skills 4.2.4/4.2.5 the owner is missing) | 356–441 |
| D4 IAM B | `data/d4b-federation-s3.js` (`extendDomain`) | `4. Identity and Access Management.md` ≈1103–end: Directory Service (Managed AD, AD Connector), ID federation, Cognito, SAML, IAM Identity Center, S3 presigned URLs, S3 security, Object Lock, versioning & MFA delete, cross-account S3, instance metadata (IMDS). Also `4.2 Lab - Implementing Web Identity Federation.md`, `4.3 Cross Account Access to S3.md` | 356–441 |
| D5 Data A (18%) | `data/d5-data-protection.js` (`registerDomain`, **owns tagline + overview**) | `5. Data Protection.md` ≈228–1060: HSM, KMS, CloudHSM, S3 SSE/CSE, envelope encryption, bucket keys, AWS-managed vs customer-managed keys, importing key material, asymmetric keys, digital signing, Encryption SDK & data key caching, **key policy & KMS security model, grants, encryption context**, multi-Region keys, KMS vs CloudHSM, custom key stores | 442–541, the encryption/KMS parts |
| D5 Data B | `data/d5b-data-services.js` (`extendDomain`) | `5. Data Protection.md` ≈1061–end: Secrets Manager, RDS encryption & IAM auth, DynamoDB, EMR, EKS, SageMaker, Nitro/Nitro Enclaves, CloudWatch Logs data protection, SNS data protection, choosing a masking service, ELB/ALB vs NLB, SSL offload & stickiness, LB security policies, generative-AI security, Bedrock Guardrails | 442–541, secrets/DB/compute/transit/sensitive-data/GenAI parts |
| D6 Governance (14%) | `data/d6-governance.js` (`registerDomain`) | `6. Management and Security Governance.md` (all): Organizations/SCPs, Control Tower, Config, Service Catalog, RAM, AZ IDs, Trusted Advisor, CloudFormation (templates, intrinsic functions, mappings, outputs, conditions, DependsOn, wait conditions/cfn-signal, nested stacks, cross-stack refs, DeletionPolicy, stack roles, change sets, custom resources) | 542–583 |

Targets: D1 and D6 and each "A" file: **8–12 topics**; each "B" file: **6–10 topics**. Quality over count: a topic can cover several adjacent sections in the notes (e.g. "NAT instance vs NAT gateway" is one topic). Cover **everything the exam could test** from your slice, but merge small sections.

## 9. Finish checklist

- [ ] `SCS.lint('<domain>')` and `await SCS.lintGeometry('<domain>')` return no problems.
- [ ] You opened ≥ 3 topics in the browser and looked at the diagrams (screenshots), and tried each widget.
- [ ] Each topic has a visual, memo/facts, scenarios (≥ 4 rows), traps/compare, a source block.
- [ ] Quiz/ordering/matching/flashcards meet the targets, answers are correct, and the correct option position varies.
- [ ] Facts are traceable to the notes (or marked gap). No invented numbers.
- [ ] `node --check data/<yourfile>.js` passes.
- [ ] Final report (short): file(s) written, counts (topics, visuals, scenario rows, quiz, ordering, matching, flashcards, widgets), anything you were unsure about, any engine limitation you hit, and any facts in the notes that look wrong or contradictory. **Do not commit.**

---

## 10. The `overview` block (REQUIRED as the first block of EVERY topic)

Added after the first review: the topics were exam-recall sheets with no plain-language "what is this". Every topic now **must start with an `overview` block** (the lint enforces it). It is a compact card the learner reads first, then collapses.

```js
{ t: 'overview',
  what:   'Definition: 2-4 lines, plain language. **Bold** the key nouns. Say what the thing IS and what it is FOR.',   // 40-600 chars
  why:    'One or two sentences: the problem it solves / why it exists. Memorable.',                                       // >= 15 chars
  how:    ['Short step or bullet 1', 'Step 2', 'Step 3', 'Step 4'],                                                       // 3-6 items, each one line
  recall: 'ONE sentence the learner can repeat on exam day (<= 260 chars).',                                              // the notes\' "One-Line Exam Recall" where it exists
  terms:  [['Term', 'plain meaning'], ['Term 2', 'meaning']],                                                             // optional: only real jargon, 2-5 items
  needs:  [['d1-config', 'why it depends on it (<= 6 words)']],                                                           // optional: depends on / works with (topic ids that EXIST)
  related:[['d5-kms-keypolicy', 'why related'], 'd4-roles'],                                                              // optional: look-alikes, neighbours
}
```

Rules:
1. **Source the definition from the owner's notes.** Most sections in the notes open with a "What is X?" paragraph, a "Core concept", an overview table, or a "One-Line Exam Recall" quote. Reword it (don't paste), keep their meaning and bolded terms. Where the topic merges several note sections, define the topic's umbrella concept, not each sub-service.
2. **`what` = what it is, not how to pass the exam.** No "the exam asks…" here. Assume the reader has *never met the service*. Spell out an acronym once. Mention the category (detect / prevent / identity / encryption…).
3. **`how` = the mechanism in 3-6 plain steps** (request path, lifecycle, data flow, evaluation order). It is the *basic* mechanism, not the exam-trap version (the diagram and traps below cover that). Don't repeat the diagram as prose; give the underlying idea.
4. **`recall`**: prefer the notes' own "One-Line Exam Recall" / "One Liner" quote (shortened). If none, write one in the same spirit: "X does Y so that Z; the catch is W".
5. **`needs`** = hard dependencies / prerequisites (Security Hub needs AWS Config; GuardDuty findings feed Detective; KMS key policy gates S3 SSE-KMS). **`related`** = look-alikes and neighbours the learner should compare. 0-4 links each; omit rather than pad. Use real ids from `data/_TOPIC_INDEX.md` (links across domains are encouraged: e.g. IAM ↔ KMS key policy ↔ S3). Never link to itself.
6. **Don't touch the rest of the topic.** Insert the overview as the first element of `blocks`. If while reading you find an existing sentence that **contradicts** your source notes or is clearly wrong, you may fix it (list it in your report). Do not rewrite sound content. Do not reorder other blocks.
7. Terms that the existing blocks assume (e.g. "stack", "change set", "principal", "ENI") belong in `terms` the first time they're needed in this topic.
8. If the notes truly have no basis for a definition (gap topics), write it from what you are certain of and keep it short; mention in your report.
9. After the edit, the topic's `summary` should still read as a one-line teaser, not a duplicate of `what`.

`SCS.lint('<domain>')` now reports `first block must be an overview block` for any topic that lacks one, and validates all the fields above (including that `needs`/`related` ids exist).

---

## 11. Tier 2: `handson` blocks, `numbers` tiles, and the Foundations page

### 11a. The `handson` block (a lab checklist)
For topics where the owner's notes contain a **lab or demo**, add ONE `handson` block just before the topic's final `source` block (or at the end if there is none). It is a *do-it-yourself checklist*, not a copy of the lab.

```js
{ t: 'handson', title: 'Hands-on: revoke a role\'s sessions', time: '~15 min',
  goal: 'One sentence: what you will see/prove by doing this.',
  prereq: ['An EC2 instance with an instance role', 'AWS CLI configured'],          // optional, short items
  steps: ['Step 1 (mini-markdown, imperative)', 'Step 2', 'Step 3', 'Step 4'],     // 3-8 steps, each one action
  commands: [ { label: 'What this command does', lang: 'bash', code: 'aws sts get-caller-identity' } ],   // optional; label + code
  verify: 'What you should see if it worked (mini-markdown). Include the exam lesson it demonstrates.',
  cleanup: 'What to delete/stop so it does not cost money or leave risky access.',                         // always include when resources are created
  source: '4.1 Lab - Permission Boundary.md' }
```
Rules:
1. **Base it on the notes' lab** (the note file and its `2.Labs Notes/…` helper files). Keep the same scenario, but write it so it works in **any** account: use placeholders like `<ROLE_NAME>`, `<BUCKET_NAME>`, `<ACCOUNT_ID>`.
2. **Never include real account IDs, access keys, sign-in URLs or the course's lab/template URLs.** The lint rejects 12-digit numbers (except `111122223333` / `123456789012`), `AKIA…`/`ASIA…` keys and `signin.aws` / `learn-cantrill` URLs. The file `7.3 Extra.md` in the notes holds real-looking account IDs and URLs: **do not read or use it**.
3. Commands come from the notes' lab (adapted); do not invent CLI syntax you aren't sure of. Keep each command block ≤ 8 lines.
4. `verify` should state the **exam lesson** (what the result proves), not just "it works".
5. `cleanup` is mandatory when the lab creates billable resources (NAT, EC2, KMS keys pending deletion, etc.). Mention cost where relevant (e.g., "NAT Gateway bills hourly").
6. If a topic's lab is in the notes but too UI-click-heavy to express as steps, summarise the key decisions as steps and say which console pages to use.
7. Topics with no lab in the notes get **no** `handson` block (don't invent labs).

### 11b. `numbers` tiles (limits worth memorising)
Where the notes contain concrete **limits, quotas, timeouts, sizes, prices or retention periods** relevant to a topic and the topic has no `numbers` block yet, add a `numbers` block after the topic's memo/facts block (before `scenarios`): `{ t: 'numbers', title: 'Limits to know', items: [['5', 'reserved IPs per subnet'], ['/16 to /28', 'allowed VPC CIDR range']] }`.
- Value (first element) **≤ 22 characters** and visually short (`'55,000'`, `'7-30 days'`, `'/64'`); put the unit and meaning in the label. 3-8 tiles; only numbers that appear in the owner's notes (or `7.1 Exam Quick Recap.md`) for that topic. No invented or "from memory" numbers. If a number is already in an existing `numbers` block of the topic, don't repeat it. Don't duplicate numbers that only make sense on the global Numbers page.

### 11c. The Foundations page (separate file `data/01-foundations.js`)
A reference page (not a domain), registered with `SCS.registerPage('foundations', { title: 'Foundations', icon: '🧱', order: 0, blurb: '…', blocks: [...] })` plus optional `SCS.registerExtra({ cards: [...], matching: [...] })` using `domain: 'd6'`. It is the "start here" primer for someone new to AWS security. Pages use the normal block types (not `overview`/`handson`).

---

## 12. Worked examples (`SCS.registerExample`), one scenario with the picture, the real policies and a "break it" panel

An example teaches ONE concrete setup end to end. File: `data/ex-<name>.js` (the names are pre-registered in `index.html`). **Reference implementation: `data/ex-xacct-s3-kms.js`: read it first and copy its structure.** Page template (rendered by `js/examples.js`): 1 scenario, 2 step-through diagram, 3 tabbed policies + "break it" switches side by side, 4 exam twists (flip cards), take-away, links to topics.

```js
SCS.registerExample({
  id: 'ex-something', title: '...', domain: 'd4', difficulty: 3, tags: ['...'],
  topics: ['d4-eval-cross-account', ...],         // existing topic ids (see _TOPIC_INDEX.md): shown as "Go deeper" and as a chip on those topics
  summary: 'One or two sentences, **bold** the hook.',
  scenario: '2-4 short paragraphs (md): who/what/where, the goal, and the question to answer. Use placeholder accounts 111122223333 / 444455556666 / 777788889999 only.',
  diagram: { cols: 5, rows: 3, groups: [...], nodes: [...], edges: [ {from,to,n:1,label,say}, ... ] },   // same DSL as §5: NUMBERED edges with `say` (it becomes a ▶ Step walkthrough)
  files: [ { id, label, lang: 'JSON', where: 'where it is attached (md)', code: '<the policy>', notes: [ {lines:[a,b], text} ] } ],   // 1-5 files
  sim: { request: '...', success: '...', layers: [ { id, label, kind?:'deny', on?, file, lines:[a,b], node, whyOff | whyOn, fix } ] },
  twists: [ { q: 'What if ...?', a: 'Exact, short answer.' } ],                // 4-6
  takeaway: '1-3 sentences (md).',
});
```
**Files (the policies).** `lang:'JSON'` is parsed by the lint: valid JSON only (no comments, no trailing commas); use `lang:'YAML'`/`'text'`/`'python'` for anything else. Each file <= 40 lines; **line numbers in `notes` and in `sim.layers[].lines` are 1-based lines of that file's `code`** (the lint checks ranges, but check the meaning yourself). `notes` ranges must not overlap; annotate every statement and the lines that carry the lesson (Principal, Condition, Resource scope, Effect). Placeholders in ARNs: `<...>` inside a JSON string is fine. Real account IDs, keys, sign-in URLs are rejected by lint.
**Simulator semantics (keep it simple and honest).** `sim.layers` are independent switches that are **AND-ed**: with every `allow` layer ON and every `deny` layer OFF the request succeeds. If any `deny` layer is ON the request fails by explicit Deny; otherwise the **first allow layer (in listed order) that is OFF** is reported with its `whyOff` and `fix`. So choose a scenario where each control is genuinely **required** (cross-account access, SCP chain + IAM, endpoint policy + bucket policy + identity policy, trust + permissions). Do NOT try to model OR logic (e.g. same-account identity OR resource policy) in layers: explain the OR cases in `twists`. 3-8 layers, at least one `kind:'deny'` (default OFF) that corresponds to a real policy file/lines, and order the allow layers the way a learner should check them. Optional `verdict` on an allow layer changes the red headline from the default 'Denied' when nothing is literally denied (e.g. `verdict:'Automation does not run'`, `verdict:'Request times out'`, `verdict:'Not delivered'`): use it wherever 'Denied' would be wrong. The viewer switches to the layer's policy tab automatically when you toggle it. Tie every layer to `file`+`lines` where a policy exists (it dims those lines when the layer is removed and highlights them when a deny is added) and to a diagram `node` id (it flags the node red when that layer blocks). Non-IAM controls (a route-table entry, a rule being enabled, a Region enabled) are fine as layers: put the config in a small `text`/`JSON` file or leave `file` out.
**Correctness is the whole point.** Every policy must be valid and behave exactly as you claim in `notes`, `whyOff`, `whyOn`, `success` and `twists`. Use the owner's notes for the topic (the listed sections) and make sure nothing contradicts the existing topic blocks in the dashboard; if you are not certain of an AWS behaviour, leave it out or hedge it, and mention it in your report. Don't include course lab URLs or real identifiers. Prefer the exam-relevant behaviour (what the exam asks about this setup), not an exhaustive tour.
**Checks before finishing.** `node --check data/ex-<name>.js`; in the browser `SCS.lint('examples')` returns `[]` and `await SCS.lintGeometry('examples')` returns `[]`; open `#/example/<id>` at 1400px width; step through the diagram; toggle every switch and confirm the result text, the dimmed/highlighted policy lines and the red node make sense; click every annotated line; read each twist critically. Screenshot at least the diagram and one broken state.
