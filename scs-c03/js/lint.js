/* ============================================================
   lint.js — authoring checks. Run in the browser console:
     SCS.lint()            → content/schema problems for every loaded domain
     SCS.lint('d4')        → only one domain
     SCS.lintGeometry()    → visits every topic and reports diagram overlaps
   Both return an array of strings; empty array = clean.
   ============================================================ */
(function () {
  'use strict';
  const BLOCKS = ['text', 'callout', 'facts', 'source', 'table', 'compare', 'scenarios', 'traps', 'numbers', 'mnemonic', 'layers', 'cards', 'flow', 'decision', 'diagram', 'mindmap', 'widget', 'periodic', 'code', 'overview', 'handson'];


  /* ---------- worked examples ---------- */
  const OKID = (x) => ['111122223333', '444455556666', '777788889999', '123456789012'].includes(x) || /^(\d)\1{11}$/.test(x);
  SCS.lintExamples = function () {
    const out = [];
    SCS.examples.forEach((e) => {
      const w = 'example ' + e.id; const err = (m) => out.push(w + ': ' + m);
      if (!/^ex-[a-z0-9-]+$/.test(e.id || '')) err('id must look like "ex-something"');
      if (!SCS.domain(e.domain)) err('unknown domain');
      if (![1, 2, 3].includes(e.difficulty)) err('difficulty must be 1-3');
      if (!e.title || !e.summary) err('title and summary required');
      if (!e.scenario || e.scenario.length < 80) err('scenario missing or too short (2-4 sentences)');
      (e.topics || []).forEach((t) => { if (!SCS.topicById(t)) err('unknown topic "' + t + '"'); });
      if (!(e.topics || []).length) err('link at least one topic');
      const nodes = new Set(((e.diagram || {}).nodes || []).map((n) => n.id));
      if (!e.diagram || !nodes.size) err('diagram required (nodes + numbered edges)');
      else if (!(e.diagram.edges || []).some((x) => x.n != null)) err('diagram needs numbered edges (n) with `say` so it can be stepped');
      const files = e.files || []; const fids = new Set(files.map((f) => f.id));
      if (!files.length || files.length > 5) err('1-5 policy files required');
      files.forEach((f) => {
        const fw = w + ' file "' + f.id + '"';
        if (!f.label || typeof f.code !== 'string') { out.push(fw + ': needs label and code'); return; }
        const n = f.code.split('\n').length;
        if (/^json$/i.test(f.lang || '')) { try { JSON.parse(f.code); } catch (x) { out.push(fw + ': invalid JSON (' + x.message + ')'); } }
        if (n > 40) out.push(fw + ': too long (' + n + ' lines): keep each policy <= 40 lines');
        if (!(f.notes || []).length) out.push(fw + ': add click-to-explain `notes` for the key lines');
        { const rs = (f.notes || []).filter((a) => a.lines && a.lines.length === 2).slice().sort((a, b) => a.lines[0] - b.lines[0]); for (let k = 1; k < rs.length; k++) if (rs[k].lines[0] <= rs[k - 1].lines[1]) out.push(fw + ': notes overlap (lines ' + rs[k - 1].lines.join('-') + ' and ' + rs[k].lines.join('-') + '): note ranges must not overlap'); }
        (f.notes || []).forEach((a, k) => { if (!a.lines || a.lines.length !== 2 || a.lines[0] < 1 || a.lines[1] > n || a.lines[0] > a.lines[1]) out.push(fw + ': notes[' + k + '] lines out of range (file has ' + n + ' lines)'); if (!a.text) out.push(fw + ': notes[' + k + '] needs text'); });
        const blob = f.code + ' ' + (f.where || '');
        (blob.match(/\b\d{12}\b/g) || []).filter((x) => !OKID(x)).forEach((x) => out.push(fw + ': looks like a real AWS account id (' + x + '): use 111122223333 / 444455556666'));
        if (/\b(AKIA|ASIA)[A-Z0-9]{12,}/.test(blob)) out.push(fw + ': looks like an access key id');
      });
      const sim = e.sim || {};
      if (!sim.request || !sim.success) err('sim needs `request` and `success`');
      const layers = sim.layers || [];
      if (layers.length < 3 || layers.length > 8) err('sim needs 3-8 layers');
      if (!layers.some((l) => l.kind === 'deny')) err('sim needs at least one `kind:"deny"` layer (an explicit Deny to add)');
      const ids = new Set();
      layers.forEach((l, k) => {
        const lw = w + ' layer ' + (l.id || k);
        if (!l.id || ids.has(l.id)) out.push(lw + ': missing or duplicate id'); ids.add(l.id);
        if (!l.label) out.push(lw + ': needs label');
        if (l.kind === 'deny') { if (!l.whyOn) out.push(lw + ': deny layer needs whyOn'); } else if (!l.whyOff) out.push(lw + ': allow layer needs whyOff (why the request fails without it)');
        if (l.file) { const f = files.find((x) => x.id === l.file); if (!f) out.push(lw + ': file "' + l.file + '" not found'); else { const n = f.code.split('\n').length; if (!l.lines || l.lines[0] < 1 || l.lines[1] > n || l.lines[0] > l.lines[1]) out.push(lw + ': lines out of range for "' + l.file + '"'); } }
        if (l.node && !nodes.has(l.node)) out.push(lw + ': node "' + l.node + '" not in diagram');
      });
      if ((e.twists || []).length < 4 || (e.twists || []).length > 6) err('`twists` must be 4-6 ({q, a}); has ' + (e.twists || []).length);
      if (!e.takeaway) err('takeaway required');
      const all = JSON.stringify(e);
      if (/([\w-]+\.signin\.aws|learn-cantrill|aws-sec-plus)/i.test(all)) err('remove account-specific sign-in URLs / course URLs (the public SAML endpoint signin.aws.amazon.com/saml is fine)');
    });
    return out;
  };

  SCS.lint = function (only) {
    const out = []; const seenIds = new Set();
    const err = (where, msg) => out.push(where + ': ' + msg);
    SCS.domains.filter((d) => d.loaded && (!only || d.id === only)).forEach((d) => {
      if (!d.topics.length) err(d.id, 'no topics');
      d.topics.forEach((t) => {
        const w = t.id;
        if (!String(t.id).startsWith(d.id + '-')) err(w, 'topic id must start with "' + d.id + '-"');
        if (seenIds.has(t.id)) err(w, 'duplicate topic id'); seenIds.add(t.id);
        if (!t.title) err(w, 'missing title');
        if (![1, 2, 3].includes(t.difficulty)) err(w, 'difficulty must be 1, 2 or 3');
        if (!t.summary) err(w, 'missing summary');
        if (!(t.blocks || []).length) err(w, 'no blocks');
        const ov0 = (t.blocks || [])[0];
        if (!ov0 || ov0.t !== 'overview') err(w, 'first block must be an `overview` block (what / why / how / recall)');
        (t.blocks || []).forEach((b, i) => {
          const bw = w + ' block ' + i + ' (' + b.t + ')';
          if (b.t === 'overview') {
            if (i !== 0) err(bw, 'overview must be the first block');
            if (!b.what || b.what.length < 40) err(bw, '`what` (definition) missing or too short');
            if (b.what && b.what.length > 600) err(bw, '`what` is too long (> 600 chars): keep the definition to 2-4 lines');
            if (!b.why || b.why.length < 15) err(bw, '`why` missing');
            if (!Array.isArray(b.how) || b.how.length < 3 || b.how.length > 6) err(bw, '`how` must have 3-6 short steps/bullets');
            if (!b.recall || b.recall.length < 20) err(bw, '`recall` (one-line exam recall) missing');
            if (b.recall && b.recall.length > 260) err(bw, '`recall` should be ONE sentence (<= 260 chars)');
            (b.terms || []).forEach((x, k) => { if (!Array.isArray(x) || x.length !== 2) err(bw, 'terms[' + k + '] must be [term, meaning]'); });
            ['needs', 'related'].forEach((rel) => (b[rel] || []).forEach((x) => { const id = Array.isArray(x) ? x[0] : x; if (!SCS.topicById(id)) err(bw, rel + ' -> unknown topic "' + id + '"'); if (id === t.id) err(bw, rel + ' links to itself'); }));
            return;
          }
          if (!BLOCKS.includes(b.t)) { err(bw, 'unknown block type'); return; }
          if (b.t === 'handson') {
            if (!b.goal) err(bw, 'handson needs a `goal`');
            if (!Array.isArray(b.steps) || b.steps.length < 3 || b.steps.some((x) => typeof x !== 'string')) err(bw, 'handson `steps` must be >= 3 strings');
            if (!b.verify) err(bw, 'handson needs `verify` (what you should see)');
            (b.commands || []).forEach((c, k) => { if (!c || typeof c.code !== 'string' || !c.label) err(bw, 'commands[' + k + '] needs {label, code}'); });
            const blob = JSON.stringify(b);
            (blob.match(/\b\d{12}\b/g) || []).filter((x) => x !== '111122223333' && x !== '123456789012').forEach((x) => err(bw, 'looks like a real AWS account id (' + x + '): use 111122223333 or <ACCOUNT_ID>'));
            if (/\b(AKIA|ASIA)[A-Z0-9]{12,}/.test(blob)) err(bw, 'looks like an AWS access key id: use a placeholder');
            if (/https?:\/\/[^\s"']*(signin\.aws|learn-cantrill)/i.test(blob)) err(bw, 'do not include sign-in URLs or course lab URLs');
          }
          if (b.t === 'numbers' && (b.items || []).some((r) => Array.isArray(r) && String(r[0]).length > 22)) err(bw, 'numbers value too long (> 22 chars): put the unit in the label, keep the value short');
          if (b.t === 'scenarios') (b.rows || []).forEach((r, k) => { if (!Array.isArray(r) || r.length < 2 || r.length > 3 || r.some((x) => typeof x !== 'string')) err(bw, 'row ' + k + ' must be [scenario, answer, note?] strings'); });
          if (b.t === 'compare' && (b.rows || []).some((r) => r.length !== (b.cols || []).length)) err(bw, 'a row length differs from cols length');
          if (b.t === 'table' && b.cols && (b.rows || []).some((r) => r.length !== b.cols.length)) err(bw, 'a row length differs from cols length');
          if (b.t === 'traps' && (b.items || []).some((r) => !Array.isArray(r) || r.length !== 2)) err(bw, 'traps items must be [wrong, right]');
          if (b.t === 'numbers' && (b.items || []).some((r) => !Array.isArray(r) || r.length !== 2)) err(bw, 'numbers items must be [value, label]');
          if (b.t === 'widget' && !SCS.widgets[b.id]) err(bw, 'widget "' + b.id + '" not registered');
          if (b.t === 'decision') { Object.entries(b.nodes || {}).forEach(([k, n]) => { (n.opts || []).forEach((o) => { if (!b.nodes[o.to]) err(bw, 'node "' + k + '" option → missing node "' + o.to + '"'); }); if (!n.opts && !n.answer) err(bw, 'node "' + k + '" has neither opts nor answer'); }); if (!b.nodes || !b.nodes[b.start]) err(bw, 'missing start node'); }
          if (b.t === 'flow' && (b.steps || []).length < 2) err(bw, 'flow needs ≥ 2 steps');
          if (b.t === 'mindmap' && !(b.branches || []).length) err(bw, 'mindmap needs branches');
          if (b.t === 'diagram') {
            const sp = b.spec || {}; const ids = new Set((sp.nodes || []).map((n) => n.id));
            if (!(sp.nodes || []).length) err(bw, 'diagram has no nodes');
            if (ids.size !== (sp.nodes || []).length) err(bw, 'duplicate node ids');
            const pos = {}; (sp.nodes || []).forEach((n) => { const k = n.x + ',' + n.y; if (pos[k]) err(bw, 'nodes "' + pos[k] + '" and "' + n.id + '" share cell ' + k); pos[k] = n.id; });
            (sp.edges || []).forEach((e) => { ['from', 'to'].forEach((k) => { const id = String(e[k]).split('.')[0]; if (!ids.has(id)) err(bw, 'edge ' + k + ' → unknown node "' + id + '"'); }); if (e.label && e.label.length > 18) err(bw, 'edge label "' + e.label + '" is long (>18 chars): move detail to `say`'); });
            if ((sp.cols || 0) > 6 || Math.max(0, ...(sp.nodes || []).map((n) => n.x + 1)) > 6) err(bw, 'diagram wider than 6 columns: text becomes too small');
          }
        });
      });
      (d.quiz || []).forEach((q, i) => {
        const qw = d.id + ' quiz[' + i + ']';
        if (!q.q || !Array.isArray(q.opts) || q.opts.length < 3) err(qw, 'needs q and ≥ 3 opts');
        else {
          if (!Array.isArray(q.ans) || !q.ans.length || q.ans.some((a) => !Number.isInteger(a) || a < 0 || a >= q.opts.length)) err(qw, 'ans must be an array of valid option indexes');
          if (!q.explain) err(qw, 'missing explain');
          if (q.topic && !d.topics.some((t) => t.id === q.topic)) err(qw, 'topic "' + q.topic + '" does not exist');
        }
      });
      (d.ordering || []).forEach((o, i) => { if (!o.title || !Array.isArray(o.steps) || o.steps.length < 3) err(d.id + ' ordering[' + i + ']', 'needs title and ≥ 3 steps'); });
      (d.matching || []).forEach((m, i) => { if (!m.title || !Array.isArray(m.pairs) || m.pairs.length < 3 || m.pairs.some((p) => p.length !== 2)) err(d.id + ' matching[' + i + ']', 'needs title and ≥ 3 [left,right] pairs'); });
      (d.flashcards || []).forEach((c, i) => { if (!c.q || !c.a) err(d.id + ' flashcards[' + i + ']', 'needs q and a'); if (c.topic && !d.topics.some((t) => t.id === c.topic)) err(d.id + ' flashcards[' + i + ']', 'topic "' + c.topic + '" does not exist'); });
      const nScn = d.topics.reduce((a, t) => a + (t.blocks || []).filter((b) => b.t === 'scenarios').reduce((x, b) => x + b.rows.length, 0), 0);
      const nDg = d.topics.reduce((a, t) => a + (t.blocks || []).filter((b) => ['diagram', 'mindmap', 'flow', 'decision', 'widget'].includes(b.t)).length, 0);
      out.push('ℹ ' + d.id + ': ' + d.topics.length + ' topics · ' + nDg + ' visuals · ' + nScn + ' scenario rows · ' + (d.quiz || []).length + ' quiz · ' + (d.ordering || []).length + ' ordering · ' + (d.matching || []).length + ' matching · ' + (d.flashcards || []).length + ' flashcards');
    });
    if (!only || only === 'examples') out.push(...SCS.lintExamples());
    return out;
  };

  /* geometry: render each topic and test edge labels / nodes for overlaps */
  SCS.lintGeometry = async function (only) {
    const out = [];
    const overlap = (a, b, pad) => !(a.x + a.width < b.x + pad || b.x + b.width < a.x + pad || a.y + a.height < b.y + pad || b.y + b.height < a.y + pad);
    for (const d of SCS.domains.filter((x) => x.loaded && (!only || x.id === only))) {
      for (const t of d.topics) {
        location.hash = '#/topic/' + t.id; await new Promise((r) => setTimeout(r, 90));
        document.querySelectorAll('#view .dg-svg:not(.mm)').forEach((svg, i) => {
          const nodes = [...svg.querySelectorAll('.dg-node')].map((g) => ({ name: (g.querySelector('.dg-label') || {}).textContent || '?', box: g.querySelector('.dg-shape').getBBox() }));
          nodes.forEach((a, x) => nodes.slice(x + 1).forEach((b) => { if (overlap(a.box, b.box, 1)) out.push(t.id + ' diagram ' + i + ': nodes "' + a.name + '" and "' + b.name + '" overlap'); }));
          svg.querySelectorAll('.dg-elabel').forEach((l) => { const lb = l.getBBox(); nodes.forEach((n) => { if (overlap(lb, n.box, 2)) out.push(t.id + ' diagram ' + i + ': edge label "' + l.textContent + '" overlaps node "' + n.name + '" (shorten label, or move with lx/ly)'); }); });
          const vb = svg.viewBox.baseVal; svg.querySelectorAll('.dg-label,.dg-sub').forEach((tx) => { const b = tx.getBBox(); const shape = tx.closest('.dg-node').querySelector('.dg-shape').getBBox(); if (b.width > shape.width + 2) out.push(t.id + ' diagram ' + i + ': text "' + tx.textContent + '" is wider than its node (set n.w or shorten)'); });
        });
        if (/\[object /.test(document.getElementById('view').innerText)) out.push(t.id + ': page shows "[object ...]" text');
        document.querySelectorAll('#view .blk-widget .muted').forEach((m) => { if (/Widget error|not registered/.test(m.textContent)) out.push(t.id + ': ' + m.textContent); });
      }
    }
    if (!only || only === 'examples') {
      for (const e of SCS.examples) {
        location.hash = '#/example/' + e.id; await new Promise((r) => setTimeout(r, 120));
        document.querySelectorAll('#view .dg-svg:not(.mm)').forEach((svg) => {
          const nodes = [...svg.querySelectorAll('.dg-node')].map((g) => ({ name: (g.querySelector('.dg-label') || {}).textContent || '?', box: g.querySelector('.dg-shape').getBBox() }));
          nodes.forEach((a, x) => nodes.slice(x + 1).forEach((b) => { if (overlap(a.box, b.box, 1)) out.push(e.id + ' diagram: nodes "' + a.name + '" and "' + b.name + '" overlap'); }));
          svg.querySelectorAll('.dg-elabel').forEach((l) => { const lb = l.getBBox(); nodes.forEach((n) => { if (overlap(lb, n.box, 2)) out.push(e.id + ' diagram: edge label "' + l.textContent + '" overlaps node "' + n.name + '"'); }); });
          svg.querySelectorAll('.dg-label,.dg-sub').forEach((tx) => { const b = tx.getBBox(); const shape = tx.closest('.dg-node').querySelector('.dg-shape').getBBox(); if (b.width > shape.width + 2) out.push(e.id + ' diagram: text "' + tx.textContent + '" is wider than its node'); });
        });
        if (document.querySelector('#view .co-warn')) out.push(e.id + ': a block failed to render');
        if (!document.querySelector('#view .dg-svg')) out.push(e.id + ': the diagram did not render');
        if (/\[object /.test(document.getElementById('view').innerText)) out.push(e.id + ': page shows "[object ...]" text (an array/node was stringified)');
      }
    }
    return out;
  };
})();
