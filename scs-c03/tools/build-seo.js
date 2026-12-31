#!/usr/bin/env node
/* ============================================================
   build-seo.js: generates crawlable static pages for search engines.

   The study console is a single-page app with #/hash routes, which Google does not index.
   This script writes plain HTML pages (no JavaScript needed) from the same data files:
     topics/<id>.html, domains/<d>.html, examples/<id>.html, practice/<d>-questions.html,
     browse.html, sitemap.xml, robots.txt, favicon.svg, and the SEO <head> block of index.html.

   Usage (from the Study Dashboard folder):   node tools/build-seo.js
   Re-run it whenever data/*.js changes, then upload the whole folder again.
   ============================================================ */
'use strict';
const fs = require('fs'), path = require('path'), vm = require('vm');

const ROOT = path.join(__dirname, '..');
const BASE = 'https://bhavik-kanejiya.github.io/scs-c03/';   // public address (must end with /)
const SITE = 'AWS Security Specialty (SCS-C03) Study Guide';
const TODAY = new Date().toISOString().slice(0, 10);

/* ---------- load the data files with a capturing stub ---------- */
const topics = [], quiz = [], examples = [], placement = {}, ext = [];
const noop = () => {};
const SCS = new Proxy({}, { get: (t, k) => {
  if (k === 'placement') return placement;
  if (k === 'registerDomain' || k === 'extendDomain') return (c) => {
    (c.topics || []).forEach((tp) => { tp._dom = c.id; topics.push(tp); });
    (c.quiz || []).forEach((q) => quiz.push(Object.assign({ _dom: c.id }, q)));
  };
  if (k === 'registerExample') return (e) => examples.push(e);
  if (k === 'extendTopic') return (id, blocks) => ext.push([id, blocks]);
  return noop; } });
const order = ['d1-detection', 'd2-incident-response', 'd3-infrastructure', 'd3b-edge-compute', 'd4-iam', 'd4b-federation-s3', 'd5-data-protection', 'd5b-data-services', 'd6-governance',
  'gap-d1', 'gap-d2', 'gap-d3', 'gap-d4', 'gap-d5', 'gap-d6', 'gap-quiz-audit', 'gap-depth', 'placement'];
fs.readdirSync(path.join(ROOT, 'data')).filter((f) => f.startsWith('ex-')).sort().forEach((f) => order.push(f.replace(/\.js$/, '')));
for (const f of order) {
  const p = path.join(ROOT, 'data', f + '.js'); if (!fs.existsSync(p)) continue;
  vm.runInNewContext(fs.readFileSync(p, 'utf8'), { SCS, window: {}, console });
}
topics.forEach((t) => { t.dom = placement[t.id] || t._dom; });
ext.forEach(([id, blocks]) => { const t = topics.find((x) => x.id === id); if (t) { const i = (t.blocks || []).map((b) => b.t).lastIndexOf('source'); t.blocks.splice(i < 0 ? t.blocks.length : i, 0, ...blocks); } });
const reviewed = quiz.filter((q) => q.src !== 'community');
const byId = Object.fromEntries(topics.map((t) => [t.id, t]));

const DOM = {
  d1: { n: 1, name: 'Detection', w: 16, slug: 'detection', blurb: 'Monitoring, alerting and logging: CloudWatch, CloudTrail, GuardDuty, Security Hub, Security Lake, Athena and troubleshooting missing logs.' },
  d2: { n: 2, name: 'Incident Response', w: 14, slug: 'incident-response', blurb: 'Incident response plans and runbooks, forensics, automated remediation, Detective and testing recovery with Fault Injection Service.' },
  d3: { n: 3, name: 'Infrastructure Security', w: 18, slug: 'infrastructure-security', blurb: 'Edge protection (CloudFront, WAF, Shield), compute hardening, containers and VPC network security.' },
  d4: { n: 4, name: 'Identity and Access Management', w: 20, slug: 'identity-and-access-management', blurb: 'IAM policies and evaluation, roles and STS, federation, Cognito, Identity Center, ABAC and access analysis.' },
  d5: { n: 5, name: 'Data Protection', w: 18, slug: 'data-protection', blurb: 'Encryption in transit and at rest, KMS and CloudHSM, secrets, certificates, backups and data lifecycle.' },
  d6: { n: 6, name: 'Security Foundations and Governance', w: 14, slug: 'security-foundations-and-governance', blurb: 'Organizations, SCPs and RCPs, Control Tower, Config, CloudFormation, Service Catalog and compliance evidence.' },
};

/* ---------- tiny helpers ---------- */
const esc = (s) => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const strip = (s) => String(s == null ? '' : s).replace(/\*\*/g, '').replace(/`/g, '').replace(/\*/g, '').replace(/\s+/g, ' ').trim();
const clip = (s, n) => { s = strip(s); return s.length <= n ? s : s.slice(0, n - 1).replace(/\s+\S*$/, '') + '…'; };
function mdi(s) {          /* inline mini-markdown */
  let t = esc(s);
  t = t.replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>').replace(/(^|[\s(])\*([^*\s][^*]*)\*/g, '$1<em>$2</em>');
  return t;
}
function md(s) {           /* blocks: paragraphs and "- " lists */
  const out = []; let list = null;
  String(s == null ? '' : s).split('\n').forEach((ln) => {
    if (/^\s*- /.test(ln)) { if (!list) { list = []; } list.push('<li>' + mdi(ln.replace(/^\s*- /, '')) + '</li>'); return; }
    if (list) { out.push('<ul>' + list.join('') + '</ul>'); list = null; }
    if (ln.trim()) out.push('<p>' + mdi(ln) + '</p>');
  });
  if (list) out.push('<ul>' + list.join('') + '</ul>');
  return out.join('\n');
}
const table = (cols, rows) => '<table>' + (cols && cols.length ? '<thead><tr>' + cols.map((c) => '<th>' + mdi(c) + '</th>').join('') + '</tr></thead>' : '') +
  '<tbody>' + rows.map((r) => '<tr>' + r.map((c) => '<td>' + mdi(c) + '</td>').join('') + '</tr>').join('') + '</tbody></table>';
const h2 = (t) => '<h2>' + mdi(t) + '</h2>';
const label = (n) => String(n.label || '').replace(/\\n|\n/g, ' ');

function diagramHtml(b) {
  const sp = b.spec || {}; const nodes = Object.fromEntries((sp.nodes || []).map((n) => [n.id, n]));
  const steps = (sp.edges || []).filter((e) => e.n && e.say).sort((a, c) => a.n - c.n);
  let h = '';
  if (steps.length) h += '<ol class="steps">' + steps.map((e) => '<li>' + mdi(e.say) + '</li>').join('') + '</ol>';
  const notes = (sp.nodes || []).filter((n) => n.note);
  if (notes.length) h += '<details open><summary>Components and the exam angle</summary><ul>' + notes.map((n) => '<li><strong>' + esc(strip(label(n))) + '</strong>: ' + mdi(n.note) + '</li>').join('') + '</ul></details>';
  return h;
}
function mind(b) { return '<ul>' + (b.branches || []).map((br) => '<li><strong>' + mdi(br.label) + '</strong><ul>' + (br.children || []).map((c) => '<li>' + (typeof c === 'string' ? mdi(c) : '<strong>' + mdi(c.label) + '</strong>' + (c.note ? ': ' + mdi(c.note) : '')) + '</li>').join('') + '</ul></li>').join('') + '</ul>'; }
function decision(b) {
  const n = b.nodes, seen = new Set();
  const walk = (id) => { const x = n[id]; if (!x) return ''; if (x.answer) return '<li><strong>Answer: ' + mdi(x.answer) + '</strong>. ' + mdi(x.why) + '</li>'; return '<li>' + mdi(x.q) + '<ul>' + x.opts.map((o) => '<li><em>' + mdi(o.l) + '</em><ul>' + (seen.has(o.to) ? '' : (seen.add(o.to), walk(o.to))) + '</ul></li>').join('') + '</ul></li>'; };
  return '<ul>' + walk(b.start) + '</ul>';
}
function block(b) {
  const T = b.title ? h2(b.title) : '';
  switch (b.t) {
    case 'overview': return '<section class="overview"><h2>What it is</h2>' + md(b.what) + '<h2>Why it exists</h2>' + md(b.why) + '<h2>How it works</h2><ol>' + (b.how || []).map((x) => '<li>' + mdi(x) + '</li>').join('') + '</ol>' +
      '<p class="recall"><strong>Exam recall:</strong> ' + mdi(b.recall) + '</p>' + ((b.terms || []).length ? '<h2>Key terms</h2><dl>' + b.terms.map((x) => '<dt>' + mdi(x[0]) + '</dt><dd>' + mdi(x[1]) + '</dd>').join('') + '</dl>' : '') + '</section>';
    case 'text': return T + md(b.md);
    case 'callout': return '<aside class="callout">' + (b.kind === 'gap' ? '' : (b.title ? '<strong>' + mdi(b.title) + '</strong>' : '')) + md(b.md) + '</aside>';
    case 'facts': return T + '<ul>' + b.items.map((x) => '<li>' + mdi(x) + '</li>').join('') + '</ul>';
    case 'scenarios': return h2(b.title || 'Scenario to answer') + table(['If the question says…', 'Answer'], b.rows.map((r) => [r[0], r[1] + (r[2] ? ' (' + r[2] + ')' : '')]));
    case 'compare': case 'table': return T + table(b.cols, b.rows);
    case 'traps': return h2(b.title || 'Exam traps') + table(['Wrong belief', 'Reality'], b.items);
    case 'numbers': return T + table(['Value', 'What it is'], b.items);
    case 'layers': return T + '<ol>' + b.layers.map((l) => '<li><strong>' + mdi(String(l.label).replace(/^\d+\.\s*/, '')) + '</strong>' + (l.detail ? ': ' + mdi(l.detail) : '') + '</li>').join('') + '</ol>';
    case 'flow': return T + '<ol>' + b.steps.map((s) => '<li><strong>' + mdi(s.label) + '</strong>: ' + mdi(s.detail) + '</li>').join('') + '</ol>';
    case 'cards': return T + '<dl>' + b.items.map((c) => '<dt>' + mdi(c.front) + '</dt><dd>' + mdi(c.back) + '</dd>').join('') + '</dl>';
    case 'mnemonic': return T + '<p><strong>' + esc(b.phrase) + '</strong></p><ul>' + b.letters.map((l) => '<li><strong>' + esc(l[0]) + '</strong>: ' + mdi(l[1]) + '</li>').join('') + '</ul>';
    case 'decision': return T + decision(b);
    case 'diagram': return T + (b.caption ? '<p><em>' + mdi(b.caption) + '</em></p>' : '') + diagramHtml(b);
    case 'mindmap': return T + mind(b);
    case 'code': return T + '<pre><code>' + esc(b.code) + '</code></pre>' + (b.caption ? '<p><em>' + mdi(b.caption) + '</em></p>' : '');
    case 'handson': return h2(b.title || 'Hands-on lab') + '<p><strong>Goal:</strong> ' + mdi(b.goal) + '</p><ol>' + (b.steps || []).map((x) => '<li>' + mdi(x) + '</li>').join('') + '</ol>' +
      (b.commands || []).map((c) => '<p><em>' + esc(c.label) + '</em></p><pre><code>' + esc(c.code) + '</code></pre>').join('') + (b.verify ? '<p><strong>You should see:</strong> ' + mdi(b.verify) + '</p>' : '') + (b.cleanup ? '<p><strong>Clean up:</strong> ' + mdi(b.cleanup) + '</p>' : '');
    default: return '';   /* source, widget, periodic */
  }
}

/* ---------- page shell ---------- */
const CSS_REL = (depth) => (depth ? '../' : '') + 'css/seo.css';
function page({ file, depth, title, desc, h1, body, type = 'article', crumbs = [], extraLd = [] }) {
  const url = BASE + file;
  const up = depth ? '../' : '';
  const ld = [
    { '@context': 'https://schema.org', '@type': 'BreadcrumbList', itemListElement: [{ name: 'Home', item: BASE }].concat(crumbs).map((c, i) => ({ '@type': 'ListItem', position: i + 1, name: c.name, item: c.item || url })) },
    { '@context': 'https://schema.org', '@type': type === 'article' ? 'LearningResource' : 'WebPage', name: h1, description: desc, url, inLanguage: 'en',
      educationalLevel: 'Advanced', learningResourceType: 'Study notes', teaches: 'AWS Certified Security - Specialty (SCS-C03)', isPartOf: { '@type': 'WebSite', name: SITE, url: BASE }, dateModified: TODAY },
  ].concat(extraLd);
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<meta name="description" content="${esc(desc)}">
<link rel="canonical" href="${url}">
<meta name="robots" content="index,follow,max-snippet:-1,max-image-preview:large">
<meta property="og:type" content="article"><meta property="og:site_name" content="${esc(SITE)}"><meta property="og:title" content="${esc(title)}"><meta property="og:description" content="${esc(desc)}"><meta property="og:url" content="${url}"><meta property="og:image" content="${BASE}og-image.png">
<meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${esc(title)}"><meta name="twitter:description" content="${esc(desc)}"><meta name="twitter:image" content="${BASE}og-image.png">
<link rel="icon" href="${up}favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="${CSS_REL(depth)}">
<script type="application/ld+json">${JSON.stringify(ld)}</script>
</head>
<body>
<header class="site"><a class="brand" href="${up}index.html">SCS-C03 Study Console</a><nav aria-label="Main"><a href="${up}browse.html">All topics</a>${Object.keys(DOM).map((d) => `<a href="${up}domains/${d}-${DOM[d].slug}.html">D${DOM[d].n}</a>`).join('')}<a class="cta" href="${up}index.html">Open the interactive app</a></nav></header>
<main>
<nav class="crumbs" aria-label="Breadcrumb"><a href="${up}index.html">Home</a>${crumbs.map((c) => ' / ' + (c.href ? `<a href="${up}${c.href}">${esc(c.name)}</a>` : esc(c.name))).join('')}</nav>
<h1>${esc(h1)}</h1>
${body}
</main>
<footer class="site"><p>Study notes for the AWS Certified Security - Specialty (SCS-C03) exam. Independent study material, not affiliated with or endorsed by Amazon Web Services. Verify details in the official AWS documentation.</p><p><a href="${up}index.html">Interactive app: flashcards, quizzes and exam simulator</a> · <a href="${up}browse.html">Browse all topics</a></p></footer>
</body>
</html>
`;
}
const write = (rel, text) => { const p = path.join(ROOT, rel); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, text); };
const urls = [];   /* for sitemap: [loc, priority] */
const domFile = (d) => `domains/${d}-${DOM[d].slug}.html`;

/* ---------- topic pages ---------- */
const topicsByDom = {}; topics.forEach((t) => { (topicsByDom[t.dom] = topicsByDom[t.dom] || []).push(t); });
topics.forEach((t) => {
  const ov = (t.blocks || []).find((b) => b.t === 'overview') || {};
  const d = DOM[t.dom];
  const title = clip(strip(t.title), 48) + ' | SCS-C03 Notes';
  const desc = clip(strip(t.summary || '') + ' ' + strip(ov.recall || ''), 158);
  const sib = (topicsByDom[t.dom] || []).filter((x) => x.id !== t.id).slice(0, 8);
  const body = (t.blocks || []).map(block).join('\n') +
    `<section class="more"><h2>Practise this topic</h2><p><a class="btn" href="../index.html#/topic/${esc(t.id)}">Open this topic in the interactive study console</a> for flashcards, quiz questions and a self-test.</p>` +
    (sib.length ? `<h2>More in Domain ${d.n}: ${esc(d.name)}</h2><ul>${sib.map((x) => `<li><a href="${esc(x.id)}.html">${esc(strip(x.title))}</a></li>`).join('')}</ul>` : '') + '</section>';
  write(`topics/${t.id}.html`, page({ file: `topics/${t.id}.html`, depth: 1, title, desc, h1: strip(t.title), body,
    crumbs: [{ name: `Domain ${d.n}: ${d.name}`, href: domFile(t.dom), item: BASE + domFile(t.dom) }, { name: strip(t.title) }] }));
  urls.push([`topics/${t.id}.html`, 0.8]);
});

/* ---------- domain pages ---------- */
Object.keys(DOM).forEach((dk) => {
  const d = DOM[dk]; const ts = topicsByDom[dk] || [];
  const title = `SCS-C03 Domain ${d.n}: ${d.name} (${d.w}%)`;
  const desc = clip(`${d.blurb} ${ts.length} study topics for the SCS-C03 exam, domain ${d.n} (${d.w}% of the exam).`, 158);
  const body = `<p>${esc(d.blurb)} This domain carries <strong>${d.w}%</strong> of the scored questions on the AWS Certified Security - Specialty (SCS-C03) exam.</p>` +
    `<h2>Topics in this domain</h2><ul class="toc">${ts.map((t) => `<li><a href="../topics/${esc(t.id)}.html">${esc(strip(t.title))}</a><br><span>${esc(clip(t.summary || '', 170))}</span></li>`).join('')}</ul>` +
    `<p><a class="btn" href="../practice/${dk}-questions.html">Practice questions for domain ${d.n}</a> <a class="btn" href="../index.html#/domain/${dk}">Open this domain in the interactive app</a></p>`;
  write(domFile(dk), page({ file: domFile(dk), depth: 1, title, desc, h1: `Domain ${d.n}: ${d.name} (${d.w}%)`, body, type: 'page', crumbs: [{ name: `Domain ${d.n}: ${d.name}` }] }));
  urls.push([domFile(dk), 0.9]);
});

/* ---------- worked examples ---------- */
examples.forEach((e) => {
  const d = DOM[e.domain]; const file = `examples/${e.id}.html`;
  const title = clip(strip(e.title), 46) + ' | SCS-C03 Example';
  const desc = clip(strip(e.summary), 158);
  let body = `<aside class="callout"><strong>Worked example</strong> · Domain ${d.n}: ${esc(d.name)} · difficulty ${e.difficulty || 2}/3. ${mdi(e.summary)}</aside>` + h2('The scenario') + md(e.scenario);
  if (e.diagram) body += h2('How the request flows') + diagramHtml({ spec: e.diagram });
  body += h2('The policies');
  (e.files || []).forEach((f) => {
    const code = Array.isArray(f.code) ? f.code.join('\n') : f.code;
    body += `<h3>${esc(f.label)}</h3><p><em>${mdi(f.where)}</em></p><pre><code>${esc(code)}</code></pre>` +
      ((f.notes || []).length ? '<ul>' + f.notes.map((n) => `<li><strong>Lines ${n.lines[0]}${n.lines[1] !== n.lines[0] ? '-' + n.lines[1] : ''}:</strong> ${mdi(n.text)}</li>`).join('') + '</ul>' : '');
  });
  if (e.sim) body += h2('What flips the answer') + '<p>' + mdi(e.sim.request) + '</p><ul>' + (e.sim.layers || []).map((l) => `<li><strong>${l.kind === 'deny' ? 'If this Deny is present, the request is blocked' : 'If this Allow is missing, the request is blocked'}:</strong> ${mdi(l.label)}${l.fix ? ' <em>Fix:</em> ' + mdi(l.fix) : ''}</li>`).join('') + '</ul>';
  if ((e.twists || []).length) body += h2('Exam twists') + '<dl>' + e.twists.map((t) => `<dt>${mdi(t.q)}</dt><dd>${mdi(t.a)}</dd>`).join('') + '</dl>';
  body += h2('Takeaway') + `<aside class="callout">${md(e.takeaway)}</aside><p><a class="btn" href="../index.html#/example/${esc(e.id)}">Try the interactive "break it" simulator</a></p>`;
  write(file, page({ file, depth: 1, title, desc, h1: strip(e.title), body, crumbs: [{ name: `Domain ${d.n}: ${d.name}`, href: domFile(e.domain), item: BASE + domFile(e.domain) }, { name: strip(e.title) }] }));
  urls.push([file, 0.7]);
});

/* ---------- practice questions (reviewed set only) ---------- */
Object.keys(DOM).forEach((dk) => {
  const d = DOM[dk];
  const qs = reviewed.filter((q) => (q.topic && byId[q.topic] ? byId[q.topic].dom : q._dom) === dk);
  const L = (k) => String.fromCharCode(65 + k);
  const body = `<p>${qs.length} exam-style questions for Domain ${d.n}: ${esc(d.name)} with answers and explanations. Try each one before reading the answer. For multiple-response questions you must choose every correct option.</p>` +
    qs.map((q, i) => `<article class="q"><h2>Question ${i + 1}${q.ans.length > 1 ? ' (select ' + (q.ans.length === 2 ? 'TWO' : q.ans.length) + ')' : ''}</h2>${md(q.q)}<ul class="opts">${q.opts.map((o, k) => `<li><strong>${L(k)}.</strong> ${mdi(o)}</li>`).join('')}</ul><details><summary>Show the answer</summary><p><strong>Correct: ${q.ans.map(L).join(', ')}.</strong> ${mdi(q.explain)}</p></details></article>`).join('') +
    `<p><a class="btn" href="../index.html#/practice/quiz?d=${dk}">Take these as a timed quiz in the interactive app</a></p>`;
  const file = `practice/${dk}-questions.html`;
  write(file, page({ file, depth: 1, title: `SCS-C03 Practice Questions: ${d.name}`, desc: clip(`${qs.length} AWS Certified Security Specialty SCS-C03 practice questions on ${d.name.toLowerCase()}, each with the answer and an explanation of why the other options are wrong.`, 158),
    h1: `SCS-C03 practice questions: ${d.name}`, body, type: 'page', crumbs: [{ name: `Domain ${d.n}: ${d.name}`, href: domFile(dk), item: BASE + domFile(dk) }, { name: 'Practice questions' }] }));
  urls.push([file, 0.8]);
});

/* ---------- browse hub ---------- */
{
  const body = '<p>Every study topic and worked example, grouped by the six SCS-C03 exam domains. Each page is plain HTML you can read without the app.</p>' +
    Object.keys(DOM).map((dk) => `<h2><a href="${domFile(dk)}">Domain ${DOM[dk].n}: ${esc(DOM[dk].name)} (${DOM[dk].w}%)</a></h2><ul>${(topicsByDom[dk] || []).map((t) => `<li><a href="topics/${esc(t.id)}.html">${esc(strip(t.title))}</a></li>`).join('')}</ul><p><a href="practice/${dk}-questions.html">Practice questions for domain ${DOM[dk].n}</a></p>`).join('') +
    `<h2>Worked examples</h2><ul>${examples.map((e) => `<li><a href="examples/${esc(e.id)}.html">${esc(strip(e.title))}</a></li>`).join('')}</ul>`;
  write('browse.html', page({ file: 'browse.html', depth: 0, title: 'All AWS SCS-C03 Study Topics and Practice Questions', desc: 'Browse every AWS Security Specialty (SCS-C03) study topic by exam domain: IAM, KMS, VPC security, GuardDuty, incident response and governance, with worked examples and practice questions.', h1: 'SCS-C03 study notes: all topics', body, type: 'page', crumbs: [{ name: 'All topics' }] }));
  urls.unshift(['browse.html', 0.9]);
}

/* ---------- home <head> block, sitemap, robots, favicon ---------- */
{
  const homeTitle = 'AWS Security Specialty SCS-C03 Study Guide, Practice Questions';
  const homeDesc = 'Free AWS Security Specialty (SCS-C03) study guide: 120+ topics, worked IAM and KMS policy examples, 1,700+ practice questions, flashcards and an exam simulator.';
  const ld = [
    { '@context': 'https://schema.org', '@type': 'WebSite', name: SITE, url: BASE, inLanguage: 'en', description: homeDesc },
    { '@context': 'https://schema.org', '@type': 'Course', name: 'AWS Certified Security - Specialty (SCS-C03) study course', description: homeDesc, url: BASE, inLanguage: 'en', educationalLevel: 'Advanced', teaches: ['AWS IAM', 'AWS KMS', 'Amazon GuardDuty', 'AWS Security Hub', 'VPC security', 'Incident response', 'AWS Organizations'], isAccessibleForFree: true,
      provider: { '@type': 'Person', name: 'Bhavik Kanejiya' }, hasCourseInstance: { '@type': 'CourseInstance', courseMode: 'Online', courseWorkload: 'PT40H' } },
  ];
  const head = `<!--SEO:START (generated by tools/build-seo.js: do not edit by hand)-->
<title>${esc(homeTitle)}</title>
<meta name="description" content="${esc(homeDesc)}">
<link rel="canonical" href="${BASE}">
<meta name="robots" content="index,follow,max-snippet:-1,max-image-preview:large">
<meta name="keywords" content="AWS Security Specialty, SCS-C03, AWS certification, study guide, practice questions, flashcards, KMS, IAM, GuardDuty, Security Hub">
<meta property="og:type" content="website"><meta property="og:site_name" content="${esc(SITE)}"><meta property="og:title" content="${esc(homeTitle)}"><meta property="og:description" content="${esc(homeDesc)}"><meta property="og:url" content="${BASE}"><meta property="og:image" content="${BASE}og-image.png">
<meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${esc(homeTitle)}"><meta name="twitter:description" content="${esc(homeDesc)}"><meta name="twitter:image" content="${BASE}og-image.png">
<meta name="theme-color" content="#0b1020">
<link rel="icon" href="favicon.svg" type="image/svg+xml">
<script type="application/ld+json">${JSON.stringify(ld)}</script>
<!--SEO:END-->`;
  const staticHome = `<!--SEO-STATIC:START (generated; replaced by the app when JavaScript runs)-->
<div id="seo-static"><h1>AWS Certified Security - Specialty (SCS-C03) Study Guide</h1>
<p>Free study notes, diagrams, worked policy examples, practice questions and flashcards for the AWS Security Specialty exam, organised by the six exam domains.</p>
<ul>${Object.keys(DOM).map((dk) => `<li><a href="${domFile(dk)}">Domain ${DOM[dk].n}: ${esc(DOM[dk].name)} (${DOM[dk].w}%)</a> - ${esc(DOM[dk].blurb)}</li>`).join('')}</ul>
<p><a href="browse.html">Browse all ${topics.length} topics</a> · ${Object.keys(DOM).map((dk) => `<a href="practice/${dk}-questions.html">D${DOM[dk].n} practice questions</a>`).join(' · ')}</p>
<noscript><p>The interactive study console (flashcards, quizzes, exam simulator) needs JavaScript. The pages linked above work without it.</p></noscript></div>
<!--SEO-STATIC:END-->`;
  let ix = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  const re = /<!--SEO:START[\s\S]*?<!--SEO:END-->/;
  if (re.test(ix)) ix = ix.replace(re, head);
  else ix = ix.replace(/<title>[^<]*<\/title>\s*/, '').replace('</head>', head + '\n</head>');
  const re2 = /<!--SEO-STATIC:START[\s\S]*?<!--SEO-STATIC:END-->/;
  if (re2.test(ix)) ix = ix.replace(re2, staticHome); else ix = ix.replace('<div id="app"></div>', '<div id="app">' + staticHome + '</div>');
  fs.writeFileSync(path.join(ROOT, 'index.html'), ix);

  urls.unshift(['', 1.0]);
  write('sitemap.xml', '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
    urls.map(([u, p]) => `  <url><loc>${BASE}${u}</loc><lastmod>${TODAY}</lastmod><priority>${p.toFixed(1)}</priority></url>`).join('\n') + '\n</urlset>\n');
  write('robots.txt', `User-agent: *\nAllow: /\n\nSitemap: ${BASE}sitemap.xml\n`);
  write('favicon.svg', '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ff9f43"/><stop offset="1" stop-color="#ff5e62"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#g)"/><text x="32" y="41" font-family="Helvetica,Arial,sans-serif" font-size="25" font-weight="800" text-anchor="middle" fill="#fff">SCS</text></svg>\n');
}
console.log(`built ${topics.length} topic pages, ${Object.keys(DOM).length} domain pages, ${examples.length} example pages, ${Object.keys(DOM).length} practice pages (${reviewed.length} questions), sitemap with ${urls.length} URLs`);
