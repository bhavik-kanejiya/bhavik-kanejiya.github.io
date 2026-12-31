/* ============================================================
   SCS-C03 Study Console — core.js
   Namespace, DOM helpers, mini-markdown, storage, domain registry.
   Everything hangs off window.SCS. No build step, works on file://
   ============================================================ */
(function (g) {
  'use strict';
  const SCS = (g.SCS = g.SCS || {});
  const NS = 'http://www.w3.org/2000/svg';

  /* Native append()/prepend() turn null/undefined/false children into the literal text "null". Content widgets use
     `cond ? node : null` freely, so make the DOM ignore empty children (one central fix instead of every widget). */
  ['append', 'prepend'].forEach((m) => {
    const orig = Element.prototype[m];
    Element.prototype[m] = function dropFalsy(...kids) { return orig.apply(this, kids.flat(Infinity).filter((k) => k != null && k !== false)); };
  });

  /* ---------- DOM helpers ---------- */
  SCS.h = function h(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (k === 'html') e.innerHTML = v;
        else if (k === 'style' && typeof v === 'object') Object.assign(e.style, v);
        else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2), v);
        else e.setAttribute(k, v === true ? '' : v);
      }
    }
    kids.flat(Infinity).forEach((c) => {
      if (c == null || c === false) return;
      e.append(c.nodeType ? c : document.createTextNode(String(c)));
    });
    return e;
  };
  SCS.S = function S(tag, attrs, ...kids) {
    const e = document.createElementNS(NS, tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) { if (v == null || v === false) continue; e.setAttribute(k, v); }
    kids.flat(Infinity).forEach((c) => {
      if (c == null || c === false) return;
      e.append(c.nodeType ? c : document.createTextNode(String(c)));
    });
    return e;
  };
  SCS.esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  SCS.clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };
  SCS.shuffle = (a) => { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
  SCS.fmtTime = (s) => { s = Math.max(0, Math.round(s)); const m = Math.floor(s / 60); return m + ':' + String(s % 60).padStart(2, '0'); };

  /* ---------- mini markdown: **bold** *italic* `code`, "- " lists, blank-line paragraphs ---------- */
  SCS.inline = function inline(t) {
    const stash = [];
    t = String(t).replace(/`([^`]+)`/g, (_, c) => { stash.push('<code>' + SCS.esc(c) + '</code>'); return '\u0000' + (stash.length - 1) + '\u0000'; });
    t = SCS.esc(t)
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
      .replace(/(^|[^*\w])\*([^*\n]+)\*(?!\w)/g, '$1<em>$2</em>');
    return t.replace(/\u0000(\d+)\u0000/g, (_, i) => stash[+i]);
  };
  SCS.md = function md(s) {
    if (s == null) return '';
    const lines = String(s).split('\n');
    const out = []; let list = false; let para = [];
    const flushP = () => { if (para.length) { out.push('<p>' + para.map(SCS.inline).join('<br>') + '</p>'); para = []; } };
    const flushL = () => { if (list) { out.push('</ul>'); list = false; } };
    for (const ln of lines) {
      if (/^\s*[-•]\s+/.test(ln)) { flushP(); if (!list) { out.push('<ul>'); list = true; } out.push('<li>' + SCS.inline(ln.replace(/^\s*[-•]\s+/, '')) + '</li>'); }
      else if (!ln.trim()) { flushP(); flushL(); }
      else { flushL(); para.push(ln); }
    }
    flushP(); flushL();
    return out.join('');
  };
  /* single-line markdown (no <p>) for table cells / chips */
  SCS.mdi = (s) => (s == null ? '' : SCS.inline(s).replace(/\n/g, '<br>'));

  /* ---------- storage (localStorage, namespaced, failure-safe) ---------- */
  const P = 'scs03.';
  const mem = {};
  SCS.store = {
    get(k, d) { try { const v = localStorage.getItem(P + k); return v == null ? d : JSON.parse(v); } catch (e) { return k in mem ? mem[k] : d; } },
    set(k, v) { mem[k] = v; try { localStorage.setItem(P + k, JSON.stringify(v)); } catch (e) { /* private mode */ } },
  };

  /* ---------- tiny event bus ---------- */
  const handlers = {};
  SCS.on = (ev, fn) => { (handlers[ev] = handlers[ev] || []).push(fn); };
  SCS.emit = (ev, a) => (handlers[ev] || []).forEach((fn) => fn(a));

  /* ---------- domain registry (SCS-C03 exam guide domains) ---------- */
  const META = [
    { id: 'd1', num: 1, short: 'Detection', title: 'Detection', weight: 16, icon: '🔍',
      blurb: 'Logging, monitoring and threat detection: CloudWatch, CloudTrail, GuardDuty, Security Hub, Macie, Inspector, WAF, Security Lake.',
      files: ['2. Security Logging and Monitoring.md', '1. Threat Detection and Incident Response.md (GuardDuty / Security Hub / Detective)'] },
    { id: 'd2', num: 2, short: 'Incident Response', title: 'Incident Response', weight: 14, icon: '🚨',
      blurb: 'Contain, preserve, investigate, eradicate, recover. Compromised EC2 and credentials, revocation, forensics, abuse reports.',
      files: ['1. Threat Detection and Incident Response.md'] },
    { id: 'd3', num: 3, short: 'Infrastructure', title: 'Infrastructure Security', weight: 18, icon: '🧱',
      blurb: 'VPC filtering, hybrid connectivity, endpoints, DNS, edge (CloudFront / Shield / WAF), Network Firewall, EC2 hardening.',
      files: ['3. Infrastructure Security.md'] },
    { id: 'd4', num: 4, short: 'IAM', title: 'Identity and Access Management', weight: 20, icon: '🔑',
      blurb: 'Policy evaluation, roles and STS, federation, Identity Center, Cognito, permission boundaries, S3 access control.',
      files: ['4. Identity and Access Management.md'] },
    { id: 'd5', num: 5, short: 'Data Protection', title: 'Data Protection', weight: 18, icon: '🔐',
      blurb: 'KMS, CloudHSM, envelope encryption, S3 and database encryption, Secrets Manager, TLS and load balancers, GenAI security.',
      files: ['5. Data Protection.md'] },
    { id: 'd6', num: 6, short: 'Governance', title: 'Security Foundations and Governance', weight: 14, icon: '🏛️',
      blurb: 'Organizations and SCPs, Control Tower, Config, RAM, Service Catalog, Trusted Advisor, CloudFormation.',
      files: ['6. Management and Security Governance.md'] },
  ];
  SCS.domains = META.map((m) => Object.assign({ topics: [], quiz: [], flashcards: [], ordering: [], matching: [], overview: [], loaded: false }, m));
  SCS.domain = (id) => SCS.domains.find((d) => d.id === id);
  SCS.pages = {};      // reference pages: { id: {title, icon, blurb, blocks} }
  SCS.services = [];   // periodic table entries
  SCS.widgets = {};    // custom interactive widgets: id -> fn(container, block)
  SCS.loadErrors = [];

  SCS.registerDomain = function (c) {
    const d = SCS.domain(c.id);
    if (!d) { console.warn('registerDomain: unknown domain', c.id); return; }
    Object.assign(d, c, { loaded: true });
    (d.topics || []).forEach((t) => {
      t.domain = d.id;
      if (!String(t.id).startsWith(d.id + '-')) console.warn('Topic id should start with "' + d.id + '-":', t.id);
    });
  };
  /* second (third…) file for the same domain: appends instead of replacing */
  SCS.extendDomain = function (c) {
    const d = SCS.domain(c.id);
    if (!d) { console.warn('extendDomain: unknown domain', c.id); return; }
    ['topics', 'quiz', 'ordering', 'matching', 'flashcards', 'overview'].forEach((k) => { if (c[k]) d[k] = (d[k] || []).concat(c[k]); });
    d.loaded = true;
    (c.topics || []).forEach((t) => { t.domain = d.id; if (!String(t.id).startsWith(d.id + '-')) console.warn('Topic id should start with "' + d.id + '-":', t.id); });
  };
  /* Official-guide placement: { topicId: domainId } for topics whose file/id prefix differs from the exam guide's domain.
     Ids never change (so saved progress survives); only the domain a topic lives in does. Applied once after loading. */
  SCS.placement = {};
  SCS.applyPlacement = function () {
    Object.entries(SCS.placement).forEach(([tid, did]) => {
      const from = SCS.domains.find((d) => d.topics.some((t) => t.id === tid)); const to = SCS.domain(did);
      if (!from || !to || from === to) return;
      const t = from.topics.splice(from.topics.findIndex((x) => x.id === tid), 1)[0];
      t.domain = to.id; to.topics.push(t); to.loaded = true;
    });
    SCS._cards = null; SCS._qs = null;
  };
  /* append blocks to an existing topic, just before its closing `source` block (keeps big topic files untouched) */
  SCS.extendTopic = function (id, blocks) {
    const t = SCS.topicById(id); if (!t) { console.warn('extendTopic: unknown topic', id); return; }
    t.blocks = t.blocks || []; const at = t.blocks.map((b) => b.t).lastIndexOf('source');
    t.blocks.splice(at < 0 ? t.blocks.length : at, 0, ...blocks);
  };
  SCS.registerPage = (id, p) => { SCS.pages[id] = Object.assign({ id }, p); };
  SCS.registerServices = (arr) => { SCS.services.push(...arr); };
  SCS.registerWidget = (id, fn) => { SCS.widgets[id] = fn; };
  /* cross-cutting practice content that isn't owned by one domain file:
     { cards:[{domain,q,a,note?,topic?}], matching:[{domain,title,pairs}], ordering:[{domain,title,steps,why?}] } */
  SCS.extra = { cards: [], matching: [], ordering: [] };
  SCS.registerExtra = (o) => { ['cards', 'matching', 'ordering'].forEach((k) => { if (o[k]) SCS.extra[k].push(...o[k]); }); };

  /* ---------- derived: flashcards and questions ---------- */
  SCS.topicById = (id) => { for (const d of SCS.domains) { const t = d.topics.find((x) => x.id === id); if (t) return t; } return null; };
  SCS.allTopics = () => SCS.domains.flatMap((d) => d.topics);

  SCS.cards = function () {
    if (SCS._cards) return SCS._cards;
    const out = [];
    for (const d of SCS.domains) {
      for (const t of d.topics) {
        (t.blocks || []).forEach((b, bi) => {
          if (b.t === 'scenarios') b.rows.forEach((r, ri) => out.push({ id: t.id + '#s' + bi + '.' + ri, domain: d.id, topic: t.id, front: r[0], back: r[1], note: r[2] || '', kind: 'scenario' }));
        });
      }
      (d.flashcards || []).forEach((c, i) => out.push({ id: d.id + '#f' + i, domain: (c.topic && (SCS.topicById(c.topic) || {}).domain) || d.id, topic: c.topic || null, front: c.q, back: c.a, note: c.note || '', kind: 'card' }));
    }
    SCS.extra.cards.forEach((c, i) => out.push({ id: 'x#f' + i, domain: c.domain, topic: c.topic || null, front: c.q, back: c.a, note: c.note || '', kind: 'card' }));
    SCS._cards = out; return out;
  };
  SCS.questions = function () {
    if (SCS._qs) return SCS._qs;
    const out = [];
    for (const d of SCS.domains) (d.quiz || []).forEach((q, i) => out.push(Object.assign({}, q, { id: d.id + '#q' + i, domain: (q.topic && (SCS.topicById(q.topic) || {}).domain) || d.id })));
    SCS._qs = out; return out;
  };

  /* ---------- progress / readiness ---------- */
  SCS.status = {
    get: (tid) => (SCS.store.get('status', {})[tid] || 0),
    set(tid, v) { const s = SCS.store.get('status', {}); s[tid] = v; SCS.store.set('status', s); SCS.emit('progress'); },
  };
  SCS.quizStats = () => SCS.store.get('quizStats', {});
  SCS.domainReadiness = function (d) {
    const ts = d.topics;
    const topicPart = ts.length ? ts.reduce((a, t) => a + SCS.status.get(t.id) / 2, 0) / ts.length : 0;
    const q = SCS.quizStats()[d.id];
    if (q && q.total >= 5) return 0.6 * topicPart + 0.4 * (q.ok / q.total);
    return topicPart;
  };
  SCS.overallReadiness = () => SCS.domains.reduce((a, d) => a + (d.weight / 100) * SCS.domainReadiness(d), 0);

  /* ---------- error log ---------- */
  SCS.errors = {
    all: () => SCS.store.get('errors', []),
    add(e) {
      const list = SCS.errors.all();
      const ex = list.find((x) => x.ref === e.ref && !x.resolved);
      if (ex) { ex.count = (ex.count || 1) + 1; ex.ts = Date.now(); }
      else list.unshift(Object.assign({ ts: Date.now(), count: 1, resolved: false }, e));
      SCS.store.set('errors', list.slice(0, 500)); SCS.emit('errors');
    },
    resolveRef(ref) { const list = SCS.errors.all(); list.forEach((x) => { if (x.ref === ref) x.resolved = true; }); SCS.store.set('errors', list); SCS.emit('errors'); },
    open: () => SCS.errors.all().filter((x) => !x.resolved),
  };
})(window);
