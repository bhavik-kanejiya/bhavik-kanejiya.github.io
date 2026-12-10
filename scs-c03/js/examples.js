/* ============================================================
   examples.js — "Worked examples": one concrete scenario with a step-through
   diagram, the real policies (tabbed, click-for-explanation) and a "break it"
   simulator that shows which layer blocks the request.
   Registered by data/ex-*.js with SCS.registerExample({...}); see _AUTHORING.md §12.
   ============================================================ */
(function () {
  'use strict';
  const { h } = SCS;
  const dcol = (id) => 'd-' + id;
  const dots = (n) => h('span', { class: 'dots', title: ['', 'Easy', 'Medium', 'Hard'][n] || '' }, [1, 2, 3].map((i) => h('i', { class: i <= n ? 'on' : '' })));

  SCS.examples = [];
  SCS.registerExample = (e) => { SCS.examples.push(e); };
  SCS.exampleById = (id) => SCS.examples.find((e) => e.id === id);
  SCS.examplesFor = (tid) => SCS.examples.filter((e) => (e.topics || []).includes(tid));

  /* ---------- tabbed, annotated policy viewer ---------- */
  function viewer(files) {
    let cur = files[0].id, sel = null, states = {};
    const root = h('div', { class: 'cv' });
    const note = h('div', { class: 'cv-note' });
    const setNote = (n) => {
      SCS.clear(note);
      if (!n) { note.append(h('span', { class: 'muted' }, 'Click a highlighted line to see what it does and why it is there.')); return; }
      note.append(h('b', null, (n.lines[0] === n.lines[1] ? 'Line ' + n.lines[0] : 'Lines ' + n.lines[0] + '–' + n.lines[1]) + ': '), h('span', { html: SCS.mdi(n.text) }));
    };
    function draw() {
      SCS.clear(root);
      const tabs = h('div', { class: 'cv-tabs' }, files.map((f) => {
        const live = (states[f.id] || []).some((s) => s.cls === 'cl-deny');
        return h('button', { class: 'cv-tab' + (f.id === cur ? ' on' : '') + (live ? ' live' : ''), onclick: () => { cur = f.id; sel = null; setNote(null); draw(); } }, f.label, live ? h('span', { class: 'cv-badge' }, 'DENY') : null);
      }));
      const f = files.find((x) => x.id === cur);
      const code = h('div', { class: 'cv-code' }, f.code.split('\n').map((ln, i) => {
        const n = i + 1;
        const an = (f.notes || []).find((a) => n >= a.lines[0] && n <= a.lines[1]);
        const st = (states[f.id] || []).filter((s) => n >= s.a && n <= s.b).map((s) => s.cls).join(' ');
        const on = sel && sel.file === f.id && n >= sel.lines[0] && n <= sel.lines[1];
        return h('div', { class: 'cl' + (an ? ' has-note' : '') + (on ? ' sel' : '') + (st ? ' ' + st : ''), onclick: an ? () => { sel = { file: f.id, lines: an.lines }; setNote(an); draw(); } : null },
          h('span', { class: 'cl-n' }, n), h('code', { class: 'cl-t' }, ln === '' ? ' ' : ln));
      }));
      root.append(tabs, f.where ? h('div', { class: 'cv-where', html: SCS.mdi(f.where) }) : null, code, note);
    }
    setNote(null); draw();
    return { el: root, setStates: (m) => { states = m; draw(); }, show: (id) => { if (files.some((f) => f.id === id) && cur !== id) { cur = id; sel = null; setNote(null); draw(); } } };
  }

  /* ---------- "break it" simulator ---------- */
  function simulator(sim, api, svg) {
    const st = {}; sim.layers.forEach((l) => { st[l.id] = l.on !== undefined ? l.on : l.kind !== 'deny'; });
    const box = h('div', { class: 'sim-box' });
    const evaluate = () => {
      const deny = sim.layers.find((l) => l.kind === 'deny' && st[l.id]);
      if (deny) return { ok: false, layer: deny, why: deny.whyOn, deny: true };
      const miss = sim.layers.find((l) => l.kind !== 'deny' && !st[l.id]);
      if (miss) return { ok: false, layer: miss, why: miss.whyOff };
      return { ok: true };
    };
    function draw() {
      const res = evaluate();
      const map = {}; const add = (f, a, b, cls) => { (map[f] = map[f] || []).push({ a, b, cls }); };
      sim.layers.forEach((l) => { if (!l.file || !l.lines) return; if (l.kind === 'deny') { if (st[l.id]) add(l.file, l.lines[0], l.lines[1], 'cl-deny'); } else if (!st[l.id]) add(l.file, l.lines[0], l.lines[1], 'cl-off'); });
      api.setStates(map);
      if (svg) {
        svg.querySelectorAll('.dg-node.dg-block').forEach((n) => n.classList.remove('dg-block'));
        if (!res.ok && res.layer.node) { const n = svg.querySelector('.dg-node[data-id="' + res.layer.node + '"]'); if (n) n.classList.add('dg-block'); }
      }
      SCS.clear(box).append(
        h('div', { class: 'sim-req', html: SCS.mdi('**Request:** ' + sim.request) }),
        h('div', { class: 'sim-layers' }, sim.layers.map((l) => {
          const blocking = !res.ok && res.layer === l;
          const icon = l.kind === 'deny' ? (st[l.id] ? '🛑' : '·') : st[l.id] ? '✓' : '✗';
          return h('label', { class: 'sim-layer' + (blocking ? ' blocking' : '') + (l.kind === 'deny' ? ' denyrow' : '') },
            h('input', { type: 'checkbox', checked: st[l.id] ? true : null, onchange: (e) => { st[l.id] = e.target.checked; draw(); if (l.file) api.show(l.file); } }),
            h('span', { class: 'sim-ic' }, icon), h('span', { html: SCS.mdi(l.label) }));
        })),
        res.ok
          ? h('div', { class: 'sim-res ok' }, h('b', null, '✅ Allowed'), h('div', { html: SCS.mdi(sim.success) }))
          : h('div', { class: 'sim-res no' }, h('b', { html: SCS.mdi((res.deny ? '🛑 Denied by an explicit Deny' : '⛔ ' + (res.layer.verdict || 'Denied')) + ' · ' + res.layer.label) }), h('div', { html: SCS.mdi(res.why || '') }), res.layer.fix ? h('div', { class: 'sim-fix', html: SCS.mdi('**Fix:** ' + res.layer.fix) }) : null),
        h('div', { class: 'btnrow' }, h('button', { class: 'btn sm', onclick: () => { sim.layers.forEach((l) => { st[l.id] = l.on !== undefined ? l.on : l.kind !== 'deny'; }); draw(); } }, '↺ Reset'),
          h('span', { class: 'muted', style: { fontSize: '12.5px' } }, 'Untick an Allow to remove it; tick a Deny to add it.')));
    }
    draw();
    return box;
  }

  /* ---------- pages ---------- */
  SCS.pageExamples = function (view, params) {
    const sel = new Set(params && params.d ? params.d.split(',') : []);
    const list = h('div', { class: 'tgrid' });
    const draw = () => {
      SCS.clear(list);
      const ex = SCS.examples.filter((e) => !sel.size || sel.has(e.domain)).sort((a, b) => a.domain.localeCompare(b.domain) || a.title.localeCompare(b.title));
      if (!ex.length) list.append(h('p', { class: 'muted' }, 'No examples for this filter yet.'));
      ex.forEach((e) => {
        const d = SCS.domain(e.domain);
        list.append(h('a', { class: 'tcard ' + dcol(e.domain), href: '#/example/' + e.id },
          h('div', { class: 'tc-top' }, h('span', { class: 'pill ' + dcol(e.domain) }, 'D' + d.num + ' ' + d.short), dots(e.difficulty || 2)),
          h('b', null, e.title), h('span', { class: 'muted', html: SCS.mdi(e.summary) }),
          h('div', { class: 'tc-foot' }, h('span', null, '📄 ' + e.files.length + ' polic' + (e.files.length === 1 ? 'y' : 'ies')), h('span', null, '🔧 ' + e.sim.layers.length + ' switches'), h('span', null, '❓ ' + (e.twists || []).length + ' twists'))));
      });
    };
    view.append(h('div', { class: 'page-h' }, h('h1', null, '🧪 Worked examples')),
      h('p', { class: 'lead' }, 'One concrete setup per example: the picture, the real policies, and a "break it" panel where you remove an Allow (or add a Deny) and watch which layer blocks the request. Learn it by seeing it fail.'),
      h('div', { class: 'btnrow wrap' }, SCS.domains.map((d) => { const b = h('button', { class: 'chip ' + dcol(d.id) + (sel.has(d.id) ? ' on' : ''), onclick: () => { sel.has(d.id) ? sel.delete(d.id) : sel.add(d.id); b.classList.toggle('on'); draw(); } }, 'D' + d.num + ' ' + d.short); return b; })),
      h('div', { style: { height: '14px' } }), list);
    draw();
  };

  SCS.pageExample = function (view, id) {
    const e = SCS.exampleById(id);
    if (!e) { view.append(h('p', null, 'Example not found.'), h('a', { class: 'btn', href: '#/examples' }, '← All examples')); return; }
    const d = SCS.domain(e.domain);
    const diagramFig = e.diagram ? SCS.diagram(Object.assign({ title: e.title }, e.diagram)) : null;
    const svg = diagramFig ? diagramFig.querySelector('svg') : null;
    const v = viewer(e.files);
    const sec = (n, t) => h('h2', { class: 'sec-h ex-h' }, h('span', { class: 'ex-n' }, n), t);
    view.append(
      h('div', { class: 'crumbs ' + dcol(e.domain) }, h('a', { href: '#/home' }, 'Dashboard'), ' / ', h('a', { href: '#/examples' }, 'Worked examples'), ' / ', h('span', null, e.title)),
      h('header', { class: 'thead ' + dcol(e.domain) }, h('div', null, h('h1', null, e.title), h('p', { class: 'lead', html: SCS.mdi(e.summary) }),
        h('div', { class: 'btnrow wrap' }, dots(e.difficulty || 2), h('span', { class: 'pill ' + dcol(e.domain) }, 'D' + d.num + ' ' + d.short), (e.tags || []).map((t) => h('span', { class: 'pill' }, t))))),
      sec(1, 'The scenario'), h('div', { class: 'panel ex-scn' }, h('div', { class: 'prose', html: SCS.md(e.scenario) })),
      diagramFig ? [sec(2, 'The picture'), diagramFig] : null,
      sec(3, 'The policies, and break it'),
      h('div', { class: 'ex-grid' }, h('div', null, v.el), h('div', null, simulator(e.sim, v, svg))),
      (e.twists || []).length ? [sec(4, 'Exam twists: what if it said…'), SCS.renderBlocks([{ t: 'cards', items: e.twists.map((t) => ({ front: t.q, back: t.a })) }], {})] : null,
      e.takeaway ? h('div', { class: 'callout co-memo blk', style: { marginTop: '22px' } }, h('div', { class: 'co-h' }, h('span', null, '📌'), h('strong', null, 'Take-away')), h('div', { class: 'prose', html: SCS.md(e.takeaway) })) : null,
      h('div', { class: 'panel', style: { marginTop: '22px' } }, h('h3', null, 'Go deeper'), h('div', { class: 'btnrow wrap' }, (e.topics || []).map((t) => { const tt = SCS.topicById(t); return tt ? h('a', { class: 'btn sm ' + dcol(tt.domain), href: '#/topic/' + t }, '📘 ' + tt.title) : null; }), h('a', { class: 'btn sm ghost', href: '#/examples' }, '← All examples'))));
  };

  SCS.exampleText = (e) => [e.title, e.summary, e.scenario, e.takeaway, ...(e.tags || []), ...e.files.flatMap((f) => [f.label, ...(f.notes || []).map((n) => n.text)]), ...e.sim.layers.flatMap((l) => [l.label, l.whyOff, l.whyOn, l.fix]), ...(e.twists || []).flatMap((t) => [t.q, t.a])].filter(Boolean).join(' ').replace(/[*`]/g, '');
})();
