/* ============================================================
   app.js — shell, router, pages, search, theme, boot
   ============================================================ */
(function () {
  'use strict';
  const { h, S } = SCS;
  const dcol = (id) => 'd-' + id;
  let view, side;

  /* ---------- small visual helpers ---------- */
  function ring(pct, size, label, cls) {
    const r = size / 2 - 6, c = 2 * Math.PI * r;
    return S('svg', { viewBox: `0 0 ${size} ${size}`, width: size, height: size, class: 'ring ' + (cls || '') },
      S('circle', { cx: size / 2, cy: size / 2, r, class: 'ring-bg' }),
      S('circle', { cx: size / 2, cy: size / 2, r, class: 'ring-fg', 'stroke-dasharray': `${c * pct} ${c}`, transform: `rotate(-90 ${size / 2} ${size / 2})` }),
      S('text', { x: size / 2, y: size / 2 + 5, 'text-anchor': 'middle', class: 'ring-t' }, label != null ? label : Math.round(pct * 100) + '%'));
  }
  function radar() {
    const ds = SCS.domains, n = ds.length, R = 105, cx = 230, cy = 148;
    const pt = (i, v) => { const a = -Math.PI / 2 + (i * 2 * Math.PI) / n; return [cx + Math.cos(a) * R * v, cy + Math.sin(a) * R * v]; };
    const poly = (f) => ds.map((d, i) => pt(i, f(d)).join(',')).join(' ');
    const svg = S('svg', { viewBox: '0 0 460 300', class: 'radar' });
    [0.25, 0.5, 0.75, 1].forEach((k) => svg.append(S('polygon', { points: poly(() => k), class: 'rd-grid' })));
    ds.forEach((d, i) => { const [x, y] = pt(i, 1); svg.append(S('line', { x1: cx, y1: cy, x2: x, y2: y, class: 'rd-axis' })); });
    svg.append(S('polygon', { points: poly(() => 0.85), class: 'rd-target' }));
    svg.append(S('polygon', { points: poly((d) => Math.max(0.03, SCS.domainReadiness(d))), class: 'rd-val' }));
    ds.forEach((d, i) => {
      const [x, y] = pt(i, Math.max(0.03, SCS.domainReadiness(d))); svg.append(S('circle', { cx: x, cy: y, r: 4, class: 'rd-dot ' + dcol(d.id) }));
      const [lx, ly] = pt(i, 1.2);
      svg.append(S('text', { x: lx, y: ly + 4, 'text-anchor': Math.abs(lx - cx) < 8 ? 'middle' : lx > cx ? 'start' : 'end', class: 'rd-lbl ' + dcol(d.id) }, 'D' + d.num + ' ' + d.short));
    });
    return svg;
  }
  const dots = (n) => h('span', { class: 'dots', title: ['', 'Easy', 'Medium', 'Hard'][n] || '' }, [1, 2, 3].map((i) => h('i', { class: i <= n ? 'on' : '' })));
  const statusLabels = ['Not started', 'Learning', 'Confident'];

  /* ---------- sidebar ---------- */
  function renderSide() {
    const route = parse();
    const dom = route.seg[0] === 'domain' ? route.seg[1] : route.seg[0] === 'topic' ? (SCS.topicById(route.seg[1]) || {}).domain : null;
    const link = (href, label, extra, active) => h('a', { class: 'nav-a' + (active ? ' on' : ''), href }, h('span', null, label), extra);
    const due = SCS.cards().filter((c) => { const s = SCS.store.get('cards', {})[c.id]; return !s || s.due <= Date.now(); }).length;
    const errs = SCS.errors.open().length;
    SCS.clear(side).append(
      h('a', { class: 'brand', href: '#/home' }, h('div', { class: 'logo' }, 'SCS'), h('div', null, h('b', null, 'C03 Study Console'), h('small', null, 'AWS Security Specialty'))),
      h('nav', null,
        link('#/home', '📊 Dashboard', null, route.seg[0] === 'home'),
        h('div', { class: 'nav-h' }, 'Exam domains'),
        SCS.domains.map((d) => {
          const active = dom === d.id;
          const wrap = h('div', { class: 'nav-d ' + dcol(d.id) + (active ? ' open' : '') });
          wrap.append(h('a', { class: 'nav-a dom' + (active && route.seg[0] === 'domain' ? ' on' : ''), href: '#/domain/' + d.id },
            h('span', { class: 'dnum' }, 'D' + d.num), h('span', { class: 'dname' }, d.short), h('span', { class: 'dw' }, d.weight + '%'),
            h('span', { class: 'mini' }, h('i', { style: { width: Math.round(SCS.domainReadiness(d) * 100) + '%' } }))));
          if (active) d.topics.forEach((t) => wrap.append(h('a', { class: 'nav-a sub' + (route.seg[1] === t.id ? ' on' : ''), href: '#/topic/' + t.id }, h('i', { class: 'st st' + SCS.status.get(t.id) }), h('span', null, t.title))));
          return wrap;
        }),
        h('div', { class: 'nav-h' }, 'Learn by example'),
        link('#/examples', '🧪 Worked examples', SCS.examples.length ? h('b', { class: 'badge' }, SCS.examples.length) : null, route.seg[0] === 'examples' || route.seg[0] === 'example'),
        h('div', { class: 'nav-h' }, 'Practice'),
        link('#/practice', '🧭 Recommended plan', null, route.seg[0] === 'practice' && !route.seg[1]),
        link('#/practice/flash', '🃏 Flashcards', due ? h('b', { class: 'badge' }, due > 99 ? '99+' : due) : null, route.seg[1] === 'flash'),
        link('#/practice/quiz', '🎯 Practice quiz', null, route.seg[1] === 'quiz'),
        link('#/practice/exam', '⏱ Exam simulator', null, route.seg[1] === 'exam'),
        link('#/practice/order', '🔢 Ordering', null, route.seg[1] === 'order'),
        link('#/practice/match', '🧩 Matching', null, route.seg[1] === 'match'),
        link('#/practice/errors', '📕 Error log', errs ? h('b', { class: 'badge red' }, errs) : null, route.seg[1] === 'errors'),
        h('div', { class: 'nav-h' }, 'Reference'),
        Object.values(SCS.pages).filter((p) => p.id !== 'home').sort((a, b) => (a.order || 9) - (b.order || 9)).map((p) => link('#/page/' + p.id, (p.icon || '•') + ' ' + p.title, null, route.seg[0] === 'page' && route.seg[1] === p.id)), h('a', { class: 'nav-a', href: 'browse.html', title: 'Every topic as a plain web page' }, '🌐 All topics (web pages)')));
  }

  /* ---------- routing ---------- */
  function parse() {
    const raw = (location.hash || '#/home').replace(/^#\/?/, '');
    const [path, qs] = raw.split('?');
    const params = {}; new URLSearchParams(qs || '').forEach((v, k) => { params[k] = v; });
    if (params.ids) params.ids = params.ids.split(',');
    return { seg: path.split('/').filter(Boolean).map(decodeURIComponent), params };
  }
  function render() {
    const r = parse(); const [a, b] = r.seg;
    SCS.clear(view); window.scrollTo(0, 0); document.body.classList.remove('nav-open');
    if (a === 'domain') pageDomain(b);
    else if (a === 'topic') pageTopic(b);
    else if (a === 'page') pageRef(b);
    else if (a === 'examples') SCS.pageExamples(view, r.params);
    else if (a === 'example') SCS.pageExample(view, b);
    else if (a === 'practice') { const p = SCS.practice; if (b === 'exam') p.quiz(view, Object.assign({}, r.params, { mode: 'exam' })); else (p[b] || p.hub)(view, r.params); }
    else pageHome();
    renderSide(); renderTop();
  }

  /* ---------- home ---------- */
  function pageHome() {
    const overall = SCS.overallReadiness();
    const due = SCS.cards().filter((c) => { const s = SCS.store.get('cards', {})[c.id]; return !s || s.due <= Date.now(); }).length;
    const errs = SCS.errors.open();
    const att = SCS.store.get('attempts', []);
    const last = att[att.length - 1];
    const examDate = SCS.store.get('examDate', '');
    const days = examDate ? Math.ceil((new Date(examDate) - new Date().setHours(0, 0, 0, 0)) / 86400000) : null;
    // next best topics: lowest status, highest domain weight, loaded first
    const next = SCS.allTopics().map((t) => ({ t, s: SCS.status.get(t.id), w: SCS.domain(t.domain).weight + (t.gap ? 10 : 0) + (t.difficulty || 1) })).filter((x) => x.s < 2).sort((a, b) => a.s - b.s || b.w - a.w).slice(0, 4);

    view.append(
      h('section', { class: 'hero' },
        h('div', { class: 'hero-l' }, h('div', { class: 'eyebrow' }, 'AWS Certified Security – Specialty · SCS-C03'), h('h1', null, 'Study Console'),
          h('p', { class: 'lead' }, '65 questions · 170 minutes · pass at 750/1000. Six weighted domains, scenario-driven. The goal here is retrieval, not rereading.'),
          h('div', { class: 'btnrow wrap' },
            h('a', { class: 'btn primary lg', href: '#/practice/flash' }, due ? '🃏 Review ' + due + ' cards' : '🃏 Flashcards'), h('a', { class: 'btn lg', href: '#/practice/quiz' }, '🎯 Quick quiz'), h('a', { class: 'btn lg', href: '#/page/strategy' }, '🧠 Exam technique'), SCS.pages.foundations ? h('a', { class: 'btn lg', href: '#/page/foundations' }, '🧱 New to AWS? Foundations') : null),
          h('div', { class: 'examdate' }, h('label', null, 'Exam date ', h('input', { type: 'date', value: examDate, onchange: (e) => { SCS.store.set('examDate', e.target.value); render(); } })), days != null ? h('span', { class: 'pill ' + (days < 14 ? 'bad' : 'good') }, days >= 0 ? days + ' days to go' : 'exam date passed') : null)),
        h('div', { class: 'hero-r' }, ring(overall, 132, null, 'big'), h('div', { class: 'ring-cap' }, 'Weighted readiness'), h('small', { class: 'muted' }, 'topic confidence + quiz accuracy, weighted by exam %'))),

      h('section', { class: 'wstrip' }, SCS.domains.map((d) => h('a', { class: 'wtile ' + dcol(d.id), href: '#/domain/' + d.id, style: { flexGrow: d.weight } },
        h('div', { class: 'wt-top' }, h('b', null, 'D' + d.num), h('span', null, d.weight + '%')), h('div', { class: 'wt-n' }, d.icon + ' ' + d.short),
        h('div', { class: 'mini' }, h('i', { style: { width: Math.round(SCS.domainReadiness(d) * 100) + '%' } })),
        h('div', { class: 'wt-s' }, d.loaded ? d.topics.length + ' topics' : 'not written yet')))),

      h('div', { class: 'grid2' },
        h('section', { class: 'panel' }, h('h3', null, 'Readiness by domain'), h('div', { class: 'radar-wrap' }, radar()), h('div', { class: 'legend' }, h('span', null, h('i', { class: 'lg-val' }), 'you'), h('span', null, h('i', { class: 'lg-tgt' }), '85% target'))),
        h('section', { class: 'panel' }, h('h3', null, 'Today\'s queue'),
          h('div', { class: 'queue' },
            h('a', { class: 'qrow', href: '#/practice/flash' }, h('span', { class: 'qi' }, '🃏'), h('span', null, h('b', null, due + ' cards'), h('small', null, 'due or new')), h('span', { class: 'go' }, '→')),
            h('a', { class: 'qrow', href: '#/practice/errors' }, h('span', { class: 'qi' }, '📕'), h('span', null, h('b', null, errs.length + ' open errors'), h('small', null, errs.length ? 'drill what you missed' : 'a clean slate')), h('span', { class: 'go' }, '→')),
            h('a', { class: 'qrow', href: '#/practice/exam' }, h('span', { class: 'qi' }, '⏱'), h('span', null, h('b', null, last ? 'Last: ' + last.score + '/' + last.total + ' (' + Math.round((last.score / last.total) * 100) + '%)' : 'No attempts yet'), h('small', null, 'take a timed set')), h('span', { class: 'go' }, '→'))),
          h('h3', null, 'Read next'),
          next.length ? h('div', { class: 'queue' }, next.map((x) => h('a', { class: 'qrow ' + dcol(x.t.domain), href: '#/topic/' + x.t.id }, h('span', { class: 'qi dd' }, 'D' + SCS.domain(x.t.domain).num), h('span', null, h('b', null, x.t.title), h('small', null, statusLabels[x.s] + (x.t.gap ? ' · gap in your notes' : ''))), h('span', { class: 'go' }, '→')))) : h('p', { class: 'muted' }, 'Topics appear here once domain content is loaded.'))));

    const hp = SCS.pages.home; if (hp) view.append(SCS.renderBlocks(hp.blocks, {}));
    const errsByDomain = SCS.domains.filter((d) => (SCS.quizStats()[d.id] || {}).total);
    if (errsByDomain.length) view.append(h('section', { class: 'panel' }, h('h3', null, 'Quiz accuracy by domain'), h('div', { class: 'dbars' }, errsByDomain.map((d) => { const q = SCS.quizStats()[d.id]; return h('div', { class: 'dbar ' + dcol(d.id) }, h('span', null, 'D' + d.num + ' ' + d.short), h('div', { class: 'bar' }, h('div', { class: 'bar-f', style: { width: (q.ok / q.total) * 100 + '%' } })), h('span', { class: 'muted' }, Math.round((q.ok / q.total) * 100) + '% · ' + q.total)); }))));
  }

  /* ---------- domain page ---------- */
  function pageDomain(id) {
    const d = SCS.domain(id); if (!d) { view.append(h('p', null, 'Unknown domain.')); return; }
    const ready = SCS.domainReadiness(d);
    view.append(h('header', { class: 'dhead ' + dcol(d.id) },
      h('div', { class: 'dh-l' }, h('div', { class: 'eyebrow' }, 'Domain ' + d.num + ' · ' + d.weight + '% of the exam'), h('h1', null, d.icon + ' ' + d.title), h('p', { class: 'lead' }, d.tagline || d.blurb),
        h('div', { class: 'btnrow wrap' }, h('a', { class: 'btn primary', href: '#/practice/flash?d=' + d.id }, '🃏 Flashcards'), h('a', { class: 'btn', href: '#/practice/quiz?d=' + d.id }, '🎯 Quiz this domain'), h('a', { class: 'btn', href: '#/practice/exam?d=' + d.id }, '⏱ Timed'))),
      h('div', { class: 'dh-r' }, ring(ready, 108, null, dcol(d.id)))));
    if (!d.loaded) { view.append(h('div', { class: 'panel center' }, h('h2', null, 'Content coming'), h('p', { class: 'muted' }, 'This domain\'s module (data/' + d.id + '-*.js) has not been written yet. Source notes: ' + d.files.join(' · ')))); return; }
    if (d.overview && d.overview.length) view.append(SCS.renderBlocks(d.overview, { domain: d }));
    view.append(h('h2', { class: 'sec-h' }, 'Topics'), h('div', { class: 'tgrid' }, d.topics.map((t) => {
      const st = SCS.status.get(t.id); const nScn = (t.blocks || []).filter((b) => b.t === 'scenarios').reduce((a, b) => a + b.rows.length, 0);
      const nDg = (t.blocks || []).filter((b) => ['diagram', 'mindmap', 'flow', 'decision', 'widget'].includes(b.t)).length;
      return h('a', { class: 'tcard st' + st, href: '#/topic/' + t.id },
        h('div', { class: 'tc-top' }, dots(t.difficulty || 1), t.gap ? h('span', { class: 'pill gap' }, 'gap') : null, h('span', { class: 'tc-st' }, statusLabels[st])),
        h('b', null, t.title), t.summary ? h('span', { class: 'muted' }, t.summary) : null,
        h('div', { class: 'tc-foot' }, nDg ? h('span', null, '◈ ' + nDg + ' visual' + (nDg > 1 ? 's' : '')) : null, nScn ? h('span', null, '❓ ' + nScn + ' scenarios') : null));
    })));
    if (d.files) view.append(h('div', { class: 'source' }, h('span', null, '📓 Source notes'), d.files.map((f) => h('code', null, f))));
  }

  /* ---------- topic page ---------- */
  function pageTopic(id) {
    const t = SCS.topicById(id); if (!t) { view.append(h('p', null, 'Topic not found.')); return; }
    const d = SCS.domain(t.domain); const idx = d.topics.indexOf(t);
    const st = SCS.status.get(t.id);
    const seg = h('div', { class: 'seg' }, statusLabels.map((l, i) => h('button', { class: 'seg-b' + (i === SCS.status.get(t.id) ? ' on s' + i : ''), onclick: () => { SCS.status.set(t.id, i); seg.querySelectorAll('.seg-b').forEach((b, k) => { b.className = 'seg-b' + (k === i ? ' on s' + k : ''); }); renderSide(); } }, l)));
    view.append(
      h('div', { class: 'crumbs ' + dcol(d.id) }, h('a', { href: '#/home' }, 'Dashboard'), ' / ', h('a', { href: '#/domain/' + d.id }, 'D' + d.num + ' ' + d.short), ' / ', h('span', null, t.title)),
      h('header', { class: 'thead ' + dcol(d.id) }, h('div', null, h('h1', null, t.title), t.summary ? h('p', { class: 'lead' }, t.summary) : null, h('div', { class: 'btnrow wrap' }, dots(t.difficulty || 1), t.gap ? h('span', { class: 'pill gap' }, 'not covered in your notes') : null, (t.tags || []).map((x) => h('span', { class: 'pill' }, x)))), seg),
      SCS.examplesFor(t.id).length ? h('div', { class: 'ex-chips' }, '🧪 Worked example:', SCS.examplesFor(t.id).map((e) => h('a', { class: 'btn sm', href: '#/example/' + e.id }, e.title))) : null,
      SCS.renderBlocks(t.blocks, { topic: t, domain: d }),
      selfTest(t, d),
      h('div', { class: 'pager' }, idx > 0 ? h('a', { class: 'btn', href: '#/topic/' + d.topics[idx - 1].id }, '← ' + d.topics[idx - 1].title) : h('span'), h('a', { class: 'btn ghost', href: '#/domain/' + d.id }, 'All topics'), idx < d.topics.length - 1 ? h('a', { class: 'btn primary', href: '#/topic/' + d.topics[idx + 1].id }, d.topics[idx + 1].title + ' →') : h('span')));
  }


  /* "Test yourself" strip at the bottom of every topic */
  function selfTest(t, d) {
    const cards = SCS.cards().filter((c) => c.topic === t.id); const qs = SCS.questions().filter((q) => q.topic === t.id);
    const pick = SCS.shuffle(cards).slice(0, 3);
    return h('section', { class: 'panel selftest ' + dcol(d.id) },
      h('h3', null, 'Test yourself'), h('p', { class: 'muted', style: { margin: 0 } }, 'Answer out loud first, then tap to check.'),
      h('div', { class: 'st-items' }, pick.length ? pick.map((c) => { const el = h('button', { class: 'st-item', onclick: () => el.classList.toggle('on') }, h('div', { html: SCS.mdi(c.front) }), h('div', { class: 'st-a', html: SCS.mdi(c.back) })); return el; }) : h('span', { class: 'muted' }, 'No cards for this topic yet.')),
      h('div', { class: 'btnrow wrap' },
        cards.length ? h('a', { class: 'btn primary', href: '#/practice/flash?t=' + t.id }, '🃏 All ' + cards.length + ' cards for this topic') : null,
        qs.length ? h('a', { class: 'btn', href: '#/practice/quiz?t=' + t.id }, '🎯 ' + qs.length + ' quiz question' + (qs.length > 1 ? 's' : '') + ' on this topic') : null));
  }

  /* ---------- reference pages ---------- */
  function pageRef(id) {
    const p = SCS.pages[id]; if (!p) { view.append(h('p', null, 'Page not found.')); return; }
    view.append(h('header', { class: 'dhead' }, h('div', { class: 'dh-l' }, h('div', { class: 'eyebrow' }, 'Reference'), h('h1', null, (p.icon || '') + ' ' + p.title), p.blurb ? h('p', { class: 'lead' }, p.blurb) : null)), SCS.renderBlocks(p.blocks, {}));
  }

  /* ---------- top bar + search + theme ---------- */
  function renderTop() { /* topbar is static; hook for future */ }
  function textOf(b) {
    const parts = [];
    ['title', 'md', 'caption', 'phrase', 'center', 'what', 'why', 'recall'].forEach((k) => b[k] && parts.push(b[k]));
    (b.how || []).forEach((x) => parts.push(x));
    (b.terms || []).forEach((x) => parts.push(x.join(' ')));
    ['goal', 'verify', 'cleanup'].forEach((k) => b[k] && parts.push(b[k]));
    (b.commands || []).forEach((c) => parts.push((c.label || '') + ' ' + (c.code || '')));
    (b.items || []).forEach((i) => parts.push(Array.isArray(i) ? i.join(' ') : typeof i === 'string' ? i : [i.front, i.back, i.label].filter(Boolean).join(' ')));
    (b.rows || []).forEach((r) => parts.push(r.join(' ')));
    (b.steps || []).forEach((s) => parts.push(typeof s === 'string' ? s : s.label + ' ' + (s.detail || '')));
    (b.layers || []).forEach((l) => parts.push(l.label + ' ' + (l.detail || '')));
    (b.letters || []).forEach((l) => parts.push(l.join(' ')));
    if (b.spec) (b.spec.nodes || []).forEach((n) => parts.push(n.label + ' ' + (n.note || '')));
    (b.branches || []).forEach((br) => { parts.push(br.label); (br.children || []).forEach((c) => parts.push(typeof c === 'string' ? c : c.label + ' ' + (c.note || ''))); });
    if (b.nodes && !Array.isArray(b.nodes)) Object.values(b.nodes).forEach((n) => parts.push((n.q || '') + ' ' + (n.answer || '') + ' ' + (n.why || '')));
    return parts.join(' ').replace(/[*`]/g, '');
  }
  let index = null;
  function buildIndex() {
    index = [];
    SCS.domains.forEach((d) => d.topics.forEach((t) => (t.blocks || []).forEach((b) => { const tx = textOf(b); if (tx.trim()) index.push({ href: '#/topic/' + t.id, topic: t.title, domain: d, kind: b.t, text: tx }); })));
    SCS.services.forEach((s) => index.push({ href: s.topic ? '#/topic/' + s.topic : '#/page/services', topic: s.name, domain: SCS.domain(s.domain), kind: 'service', text: s.name + ' ' + s.job + ' ' + (s.tell || '') }));
    SCS.examples.forEach((e) => index.push({ href: '#/example/' + e.id, topic: e.title, domain: SCS.domain(e.domain), kind: 'example', text: SCS.exampleText(e) }));
    Object.values(SCS.pages).forEach((p) => (p.blocks || []).forEach((b) => { const tx = textOf(b); if (tx.trim()) index.push({ href: '#/page/' + p.id, topic: p.title, domain: null, kind: b.t, text: tx }); }));
  }
  function openSearch() {
    if (!index) buildIndex();
    const input = h('input', { class: 'search-in', placeholder: 'Search every topic, scenario and fact…  (e.g. "ephemeral", "key policy", "revoke sessions")', autofocus: true });
    const out = h('div', { class: 'search-out' });
    const ov = SCS.modal(h('div', null, input, out), 'Search');
    const run = () => {
      SCS.clear(out); const terms = input.value.toLowerCase().split(/\s+/).filter(Boolean); if (!terms.length) return;
      const hits = index.filter((e) => terms.every((t) => (e.text + ' ' + e.topic).toLowerCase().includes(t))).slice(0, 40);
      if (!hits.length) out.append(h('p', { class: 'muted' }, 'Nothing found.'));
      hits.forEach((e) => {
        const low = e.text.toLowerCase(); const p = low.indexOf(terms[0]); const s = Math.max(0, p - 50);
        const snip = (s ? '…' : '') + e.text.slice(s, s + 170) + '…';
        out.append(h('a', { class: 'hit ' + (e.domain ? dcol(e.domain.id) : ''), href: e.href, onclick: () => ov.remove() }, h('div', { class: 'fc-meta' }, e.domain ? h('span', { class: 'pill ' + dcol(e.domain.id) }, 'D' + e.domain.num) : h('span', { class: 'pill' }, 'ref'), h('b', null, e.topic), h('span', { class: 'muted' }, e.kind)), h('div', { class: 'muted', html: SCS.esc(snip).replace(new RegExp('(' + terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') + ')', 'ig'), '<mark>$1</mark>') })));
      });
    };
    input.addEventListener('input', run); setTimeout(() => input.focus(), 30);
  }
  function setTheme(t) { document.documentElement.dataset.theme = t; SCS.store.set('theme', t); }

  /* menu button: drawer on phones (<= 860px), collapsible sidebar on larger screens (remembered) */
  function toggleNav() {
    if (window.matchMedia('(max-width: 860px)').matches) { document.body.classList.toggle('nav-open'); return; }
    const c = document.body.classList.toggle('nav-collapsed'); SCS.store.set('navCollapsed', c);
  }

  /* ---------- boot ---------- */
  SCS.boot = function (files) {
    const app = document.getElementById('app');
    setTheme(SCS.store.get('theme', (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark'));
    app.textContent = ''; /* remove the static crawler content once JavaScript runs */
    const loading = h('div', { class: 'loading' }, 'Loading study modules…'); app.append(loading);
    let i = 0;
    const next = () => {
      if (i >= files.length) return start();
      const s = document.createElement('script'); s.src = files[i++] + '?v=' + Date.now(); s.async = false;
      s.onload = next; s.onerror = () => { SCS.loadErrors.push(s.src); next(); };
      document.head.append(s);
    };
    next();
    function start() {
      SCS.applyPlacement();
      if (SCS.store.get('navCollapsed', false)) document.body.classList.add('nav-collapsed');
      SCS.domains.forEach((d) => { const n = d.topics.length; if (n) d.topics.forEach((t) => { t.blocks = t.blocks || []; }); });
      loading.remove();
      side = h('aside', { class: 'side' }); view = h('main', { class: 'view', id: 'view' });
      const top = h('header', { class: 'top' },
        h('button', { class: 'btn sm ghost burger', onclick: toggleNav, 'aria-label': 'Show or hide the menu', title: 'Show or hide the menu' }, '☰'),
        h('button', { class: 'searchbtn', onclick: openSearch }, h('span', null, '🔎 Search all notes'), h('kbd', null, navigator.platform.includes('Mac') ? '⌘K' : 'Ctrl K')),
        h('div', { class: 'spacer' }),
        h('button', { class: 'btn sm ghost', title: 'Toggle theme', onclick: () => { setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'); } }, '◐ Theme'));
      app.append(h('div', { class: 'shell' }, side, h('div', { class: 'col' }, top, view)), h('div', { class: 'scrim', onclick: () => document.body.classList.remove('nav-open') }));
      document.addEventListener('keydown', (e) => {
        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openSearch(); }
        else if (e.key === '/' && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) { e.preventDefault(); openSearch(); }
      });
      window.addEventListener('hashchange', render);
      SCS.on('progress', renderSide); SCS.on('errors', renderSide);
      render();
    }
  };
})();
