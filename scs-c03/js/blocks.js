/* ============================================================
   blocks.js — renderers for every content block type {t:'...'}
   SCS.renderBlocks(blocks, ctx) -> DocumentFragment
   ============================================================ */
(function () {
  'use strict';
  const { h, S } = SCS;

  const R = {};  // type -> (block, ctx) => Element

  const head = (b, extra) => (b.title ? h('div', { class: 'blk-h' }, h('h3', null, b.title), extra) : null);
  const wrapBlk = (b, cls, ...kids) => h('section', { class: 'blk blk-' + b.t + (cls ? ' ' + cls : '') }, ...kids);

  R.text = (b) => wrapBlk(b, '', head(b), h('div', { class: 'prose', html: SCS.md(b.md) }));

  R.callout = (b) => {
    const kind = b.kind || 'tip';
    const label = { tip: 'Tip', warn: 'Watch out', gap: 'Gap in your notes', memo: 'Remember', exam: 'Exam angle' }[kind] || kind;
    const icon = { tip: '💡', warn: '⚠️', gap: '🕳️', memo: '📌', exam: '🎯' }[kind] || '•';
    return wrapBlk(b, 'callout co-' + kind, h('div', { class: 'co-h' }, h('span', null, icon), h('strong', null, b.title || label), kind === 'gap' ? h('span', { class: 'pill gap' }, 'not in your notes yet') : null), h('div', { class: 'prose', html: SCS.md(b.md) }));
  };

  R.code = (b) => wrapBlk(b, '', head(b, b.lang ? h('span', { class: 'pill' }, b.lang) : null), h('pre', { class: 'code' }, h('code', null, b.code)), b.caption ? h('div', { class: 'hint', html: SCS.mdi(b.caption) }) : null);

  R.facts = (b) => wrapBlk(b, '', head(b), h('ul', { class: 'facts' }, (b.items || []).map((i) => h('li', { html: SCS.mdi(i) }))));

  R.source = (b) => wrapBlk(b, '', h('div', { class: 'source' }, h('span', null, '📓 Full notes'), (b.files || []).map((f) => h('code', null, f)), b.sections ? h('span', { class: 'muted' }, '→ ' + b.sections.join(' · ')) : null));

  R.table = (b) => wrapBlk(b, '', head(b), h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' },
    b.cols ? h('thead', null, h('tr', null, b.cols.map((c) => h('th', { html: SCS.mdi(c) })))) : null,
    h('tbody', null, (b.rows || []).map((r) => h('tr', null, r.map((c, i) => h(i === 0 && b.rowHead ? 'th' : 'td', { html: SCS.mdi(c) }))))))));

  R.compare = (b) => {
    const cols = b.cols || [];
    return wrapBlk(b, '', head(b), h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl cmp' },
      h('thead', null, h('tr', null, cols.map((c, i) => h('th', { class: i && b.hl === i ? 'hl' : '', html: SCS.mdi(c) })))),
      h('tbody', null, (b.rows || []).map((r) => h('tr', null, r.map((c, i) => h(i === 0 ? 'th' : 'td', { class: i && b.hl === i ? 'hl' : '', html: SCS.mdi(c) }))))))));
  };

  /* scenario -> answer rows, with cover mode (active recall) */
  R.scenarios = (b) => {
    let covered = false;
    const body = h('tbody');
    const rows = (b.rows || []).map((r) => {
      const ans = h('td', { class: 'ans', html: SCS.mdi(r[1]) + (r[2] ? '<div class="note">' + SCS.mdi(r[2]) + '</div>' : '') });
      const tr = h('tr', null, h('td', { class: 'scn', html: SCS.mdi(r[0]) }), ans);
      tr.addEventListener('click', () => { if (covered) tr.classList.toggle('revealed'); });
      body.append(tr); return tr;
    });
    const btn = h('button', { class: 'btn sm', onclick: () => { covered = !covered; rows.forEach((r) => r.classList.remove('revealed')); table.classList.toggle('covered', covered); btn.textContent = covered ? '👁 Show answers' : '🙈 Cover answers'; } }, '🙈 Cover answers');
    const table = h('table', { class: 'tbl scn-tbl' }, h('thead', null, h('tr', null, h('th', null, 'Scenario'), h('th', null, 'Answer'))), body);
    return wrapBlk(b, '', head(b, btn), h('div', { class: 'tbl-wrap' }, table), h('div', { class: 'hint' }, 'Active recall: cover the answers, say it out loud, then click a row to reveal.'));
  };

  R.traps = (b) => wrapBlk(b, '', head(b), h('div', { class: 'traps' }, (b.items || []).map((r) => h('div', { class: 'trap' },
    h('div', { class: 'trap-w' }, h('span', { class: 'tag' }, '✗ Trap'), h('span', { html: SCS.mdi(r[0]) })),
    h('div', { class: 'trap-r' }, h('span', { class: 'tag' }, '✓ Reality'), h('span', { html: SCS.mdi(r[1]) }))))));

  R.numbers = (b) => wrapBlk(b, '', head(b), h('div', { class: 'nums' }, (b.items || []).map((r) => h('div', { class: 'num' }, h('div', { class: 'num-v' }, r[0]), h('div', { class: 'num-l', html: SCS.mdi(r[1]) })))));

  R.mnemonic = (b) => wrapBlk(b, '', head(b), h('div', { class: 'mnem' }, h('div', { class: 'mnem-p' }, b.phrase), h('div', { class: 'mnem-l' }, (b.letters || []).map((l) => h('div', null, h('b', null, l[0]), h('span', { html: SCS.mdi(l[1]) }))))));

  R.layers = (b) => wrapBlk(b, '', head(b), h('div', { class: 'layers' }, (b.layers || []).map((l, i) => h('div', { class: 'layer', style: { '--i': i, '--n': b.layers.length } }, h('div', { class: 'layer-n' }, i + 1), h('div', { class: 'layer-b' }, h('strong', { html: SCS.mdi(l.label) }), l.detail ? h('span', { html: SCS.mdi(l.detail) }) : null)))));

  R.cards = (b) => wrapBlk(b, '', head(b), h('div', { class: 'flipgrid' }, (b.items || []).map((c) => {
    const el = h('button', { class: 'flip', onclick: () => el.classList.toggle('on') }, h('div', { class: 'flip-in' }, h('div', { class: 'flip-f', html: SCS.mdi(c.front) }), h('div', { class: 'flip-b', html: SCS.mdi(c.back) })));
    return el;
  })));

  /* horizontal / vertical process stepper */
  R.flow = (b) => {
    const detail = h('div', { class: 'dg-detail' });
    let cur = -1;
    const items = (b.steps || []).map((s, i) => h('button', { class: 'step', onclick: () => pick(i) }, h('span', { class: 'step-n' }, i + 1), h('span', { class: 'step-l', html: SCS.mdi(s.label) })));
    function pick(i) {
      cur = i;
      items.forEach((el, k) => { el.classList.toggle('on', k === i); el.classList.toggle('done', k < i); });
      const s = b.steps[i];
      SCS.clear(detail).append(h('strong', null, (i + 1) + '. ' + s.label.replace(/\*\*/g, '') + ' '), h('span', { html: SCS.mdi(s.detail || '') }));
    }
    const nav = h('div', { class: 'btnrow' }, h('button', { class: 'btn sm', onclick: () => pick(Math.max(0, cur - 1)) }, '◀ Back'), h('button', { class: 'btn sm primary', onclick: () => pick(Math.min(items.length - 1, cur + 1)) }, 'Next ▶'));
    SCS.clear(detail).append(h('span', { class: 'muted' }, 'Click a step, or use Next to walk through the sequence.'));
    return wrapBlk(b, '', head(b, nav), h('div', { class: 'steps' + (b.vertical ? ' vert' : '') }, items), detail);
  };

  /* decision tree: nodes map, start id. node = {q, opts:[{l,to}]} | {answer, why} */
  R.decision = (b) => {
    const box = h('div', { class: 'dtree' });
    let path = [];
    function show(id) {
      const n = b.nodes[id]; if (!n) return;
      path.push({ id, n });
      draw();
    }
    function draw() {
      SCS.clear(box);
      const trail = h('div', { class: 'dt-trail' }, path.slice(0, -1).map((p, i) => h('button', { class: 'chip', onclick: () => { path = path.slice(0, i + 1); draw(); } }, (p.n.q || '').slice(0, 42) + ((p.n.q || '').length > 42 ? '…' : ''))));
      const cur = path[path.length - 1].n;
      box.append(trail);
      if (cur.answer) {
        box.append(h('div', { class: 'dt-ans' }, h('div', { class: 'dt-ans-l' }, 'Answer'), h('div', { class: 'dt-ans-v', html: SCS.mdi(cur.answer) }), cur.why ? h('div', { class: 'dt-why', html: SCS.mdi(cur.why) }) : null));
        box.append(h('div', { class: 'btnrow' }, h('button', { class: 'btn sm', onclick: () => { path = []; show(b.start); } }, '↺ Start over')));
      } else {
        box.append(h('div', { class: 'dt-q', html: SCS.mdi(cur.q) }), h('div', { class: 'btnrow wrap' }, cur.opts.map((o) => h('button', { class: 'btn', onclick: () => show(o.to) }, o.l))));
      }
    }
    show(b.start);
    return wrapBlk(b, '', head(b), box);
  };

  /* Topic overview: separate cards for what it is · why it exists · how it works · exam recall · key terms */
  R.overview = (b, ctx) => {
    const t = ctx && ctx.topic; const key = t ? t.id : null;
    const closedMap = SCS.store.get('ovClosed', {});
    const closed = key ? (key in closedMap ? closedMap[key] : SCS.status.get(key) === 2) : false;
    const card = (cls, label, ...kids) => h('div', { class: 'ovc ' + cls }, h('div', { class: 'ov-l' }, label), kids);
    const det = h('details', { class: 'ov', ontoggle: (e) => { if (!key) return; const m = SCS.store.get('ovClosed', {}); m[key] = !e.target.open; SCS.store.set('ovClosed', m); } },
      h('summary', null, h('span', { class: 'ov-h' }, 'Overview'), h('span', { class: 'ov-recall-s', html: SCS.mdi(b.recall || '') })),
      h('div', { class: 'ov-body' },
        h('div', { class: 'ov-pair' },
          card('ovc-what', 'What it is', h('div', { class: 'prose', html: SCS.md(b.what) })),
          b.why ? card('ovc-why', 'Why it exists', h('div', { class: 'prose', html: SCS.md(b.why) })) : null),
        (b.how || []).length ? card('ovc-how', 'How it works', h('ol', { class: 'ov-how' }, b.how.map((x) => h('li', { html: SCS.mdi(x) })))) : null,
        b.recall ? h('div', { class: 'ov-recall' }, h('span', null, '📌 Exam recall'), h('b', { html: SCS.mdi(b.recall) })) : null,
        (b.terms || []).length ? card('ovc-terms', 'Key terms', h('div', { class: 'ov-terms' }, b.terms.map((x) => h('div', { class: 'ov-term' }, h('dt', { html: SCS.mdi(x[0]) }), h('dd', { html: SCS.mdi(x[1]) }))))) : null));
    if (!closed) det.setAttribute('open', '');
    return h('section', { class: 'blk blk-overview' }, det);
  };

  /* Hands-on checklist for labs: goal, prerequisites, checkable steps, copyable commands, what you should see, cleanup */
  R.handson = (b) => {
    const steps = (b.steps || []).map((x) => {
      const cb = h('input', { type: 'checkbox' });
      const li = h('label', { class: 'ho-step' }, cb, h('span', { html: SCS.mdi(x) }));
      cb.addEventListener('change', () => li.classList.toggle('done', cb.checked));
      return li;
    });
    const cmds = (b.commands || []).map((c) => {
      const copy = h('button', { class: 'btn sm ghost', onclick: (e) => { try { navigator.clipboard.writeText(c.code); e.target.textContent = 'Copied'; setTimeout(() => { e.target.textContent = 'Copy'; }, 1200); } catch (err) { e.target.textContent = 'Select + copy'; } } }, 'Copy');
      return h('div', { class: 'ho-cmd' }, h('div', { class: 'ho-cmd-h' }, h('span', { html: SCS.mdi(c.label || '') }), c.lang ? h('span', { class: 'pill' }, c.lang) : null, copy), h('pre', { class: 'code' }, h('code', null, c.code)));
    });
    return wrapBlk(b, '', head(b, h('span', { class: 'pill gap' }, '🛠 hands-on' + (b.time ? ' · ' + b.time : ''))),
      h('div', { class: 'ho' },
        b.goal ? h('p', { class: 'ho-goal', html: SCS.mdi('**Goal:** ' + b.goal) }) : null,
        (b.prereq || []).length ? h('div', { class: 'ho-pre' }, h('b', null, 'You need: '), (b.prereq || []).map((x) => h('span', { class: 'chip', html: SCS.mdi(x) }))) : null,
        h('div', { class: 'ho-steps' }, steps), cmds,
        b.verify ? h('div', { class: 'callout co-memo' }, h('div', { class: 'co-h' }, h('span', null, '✅'), h('strong', null, 'What you should see')), h('div', { class: 'prose', html: SCS.md(b.verify) })) : null,
        b.cleanup ? h('div', { class: 'callout co-warn' }, h('div', { class: 'co-h' }, h('span', null, '🧹'), h('strong', null, 'Clean up')), h('div', { class: 'prose', html: SCS.md(b.cleanup) })) : null,
        b.source ? h('div', { class: 'hint' }, '📓 Based on ' + b.source) : null));
  };

  R.diagram = (b) => wrapBlk(b, '', head(b), SCS.diagram(Object.assign({ title: b.title, caption: b.caption }, b.spec)));
  R.mindmap = (b) => wrapBlk(b, '', head(b), SCS.mindmap(Object.assign({ caption: b.caption }, b)));
  R.widget = (b) => {
    const box = h('div', { class: 'widget' });
    const fn = SCS.widgets[b.id];
    if (fn) { try { fn(box, b); } catch (e) { box.textContent = 'Widget error: ' + e.message; console.error(e); } }
    else box.append(h('div', { class: 'muted' }, 'Widget "' + b.id + '" is not registered.'));
    return wrapBlk(b, '', head(b), box);
  };

  /* periodic table of AWS security services */
  R.periodic = (b) => {
    const cats = ['All', 'Detect', 'Protect', 'Identity', 'Data', 'Network', 'Govern', 'Respond'];
    let cat = 'All', q = '';
    const grid = h('div', { class: 'ptable' });
    const info = h('div', { class: 'dg-detail' }, h('span', { class: 'muted' }, 'Hover or click an element: its single job, plus the tell-tale exam detail.'));
    function draw() {
      SCS.clear(grid);
      SCS.services.filter((s) => (cat === 'All' || s.cat === cat) && (!q || (s.name + ' ' + s.job + ' ' + s.sym).toLowerCase().includes(q))).forEach((s) => {
        const el = h('button', { class: 'pt d-' + s.domain, title: s.name + ' — ' + s.job, onclick: () => show(s), onmouseenter: () => show(s) },
          h('span', { class: 'pt-n' }, 'D' + s.domain[1]), h('span', { class: 'pt-s' }, s.sym), h('span', { class: 'pt-name' }, s.name));
        grid.append(el);
      });
    }
    function show(s) { SCS.clear(info).append(h('strong', null, s.name + ' — '), h('span', { html: SCS.mdi(s.job) }), s.tell ? h('div', { class: 'pt-tell', html: '🎯 ' + SCS.mdi(s.tell) }) : null, h('a', { class: 'btn sm', href: s.topic && SCS.topicById(s.topic) ? '#/topic/' + s.topic : '#/domain/' + s.domain }, s.topic && SCS.topicById(s.topic) ? 'Open topic →' : 'Open D' + s.domain[1] + ' →')); }
    const bar = h('div', { class: 'btnrow wrap' }, cats.map((c) => h('button', { class: 'chip' + (c === cat ? ' on' : ''), onclick: (e) => { cat = c; bar.querySelectorAll('.chip').forEach((x) => x.classList.remove('on')); e.target.classList.add('on'); draw(); } }, c)),
      h('input', { class: 'search', placeholder: 'filter services…', oninput: (e) => { q = e.target.value.toLowerCase(); draw(); } }));
    draw();
    return wrapBlk(b, '', head(b), bar, grid, info);
  };

  SCS.renderBlocks = function (blocks, ctx) {
    const f = document.createDocumentFragment();
    (blocks || []).forEach((b) => {
      const fn = R[b.t];
      if (!fn) { f.append(h('div', { class: 'blk callout co-warn' }, 'Unknown block type: ' + b.t)); return; }
      try { f.append(fn(b, ctx)); } catch (e) { console.error('block error', b, e); f.append(h('div', { class: 'blk callout co-warn' }, 'Block "' + (b.title || b.t) + '" failed: ' + e.message)); }
    });
    return f;
  };
})();
