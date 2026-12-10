/* ============================================================
   practice.js — active-recall engines
   Flashcards (Leitner SRS) · Quiz / Exam sim · Ordering · Matching · Error log
   ============================================================ */
(function () {
  'use strict';
  const { h } = SCS;
  const DAY = 86400000;
  const INTERVALS = [0, 1, 3, 7, 16, 35]; // days per Leitner box
  const L = (i) => String.fromCharCode(65 + i);
  const dcol = (id) => 'd-' + id;

  const domainChips = (sel, onchange) => h('div', { class: 'btnrow wrap' }, SCS.domains.map((d) => {
    const el = h('button', { class: 'chip ' + dcol(d.id) + (sel.has(d.id) ? ' on' : ''), onclick: () => { sel.has(d.id) ? sel.delete(d.id) : sel.add(d.id); el.classList.toggle('on'); onchange && onchange(); } }, 'D' + d.num + ' ' + d.short);
    return el;
  }));
  const back = (to, label) => h('a', { class: 'btn sm ghost', href: '#/practice' + (to || '') }, label || '← Practice');

  /* ============================ FLASHCARDS ============================ */
  function flash(root, params) {
    params = params || {};
    const state = SCS.store.get('cards', {});
    const save = () => SCS.store.set('cards', state);
    const sel = new Set(params.d ? params.d.split(',') : SCS.domains.map((d) => d.id));
    let mode = params.mode || 'due';
    const all = SCS.cards();
    const now = () => Date.now();
    const isDue = (c) => { const s = state[c.id]; return !s || s.due <= now(); };
    const isWeak = (c) => { const s = state[c.id]; return s && (s.box <= 1 || (s.miss > 0 && s.box < 3)); };
    const pool = () => all.filter((c) => sel.has(c.domain) && (params.t ? c.topic === params.t : params.ids ? params.ids.includes(c.id) : mode === 'all' ? true : mode === 'weak' ? isWeak(c) : isDue(c)));

    function setup() {
      SCS.clear(root);
      const count = h('strong', null, '0');
      const upd = () => { count.textContent = pool().length; };
      const modes = [['due', 'Due + new'], ['weak', 'Weak only'], ['all', 'Everything']];
      const mbtns = modes.map(([m, l]) => h('button', { class: 'chip' + (m === mode ? ' on' : ''), onclick: () => { mode = m; mbtns.forEach((b, i) => b.classList.toggle('on', modes[i][0] === m)); upd(); } }, l));
      root.append(
        h('div', { class: 'page-h' }, h('h1', null, '🃏 Flashcards'), back()),
        h('p', { class: 'lead' }, 'Every scenario → answer row in the notes becomes a card. Leitner boxes: miss it and it comes back tomorrow; get it right and the gap grows (1 · 3 · 7 · 16 · 35 days).'),
        h('div', { class: 'panel' }, h('h3', null, 'Domains'), domainChips(sel, upd), h('h3', null, 'Which cards'), params.ids ? h('p', { class: 'muted' }, 'Drilling ' + params.ids.length + ' cards from your error log.') : h('div', { class: 'btnrow wrap' }, mbtns),
          h('div', { class: 'btnrow' }, h('button', { class: 'btn primary lg', onclick: start }, 'Start session ', h('span', null, '('), count, h('span', null, ' cards)')))));
      upd();
      if (!all.length) root.append(h('div', { class: 'callout co-warn blk' }, 'No cards yet: domain content is still loading or not written.'));
    }
    function start() {
      let queue = SCS.shuffle(pool()).slice(0, params.n || 40);
      if (!queue.length) { SCS.clear(root).append(h('div', { class: 'page-h' }, h('h1', null, '🃏 Flashcards')), h('div', { class: 'panel center' }, h('h2', null, '🎉 Nothing due'), h('p', { class: 'muted' }, 'You have no cards due for these filters. Switch to "Everything" for extra practice.'), h('button', { class: 'btn', onclick: setup }, '← Back'))); return; }
      const total = queue.length; let done = 0, got = 0, missed = 0; const requeued = {};
      function card() {
        SCS.clear(root);
        if (!queue.length) return finish();
        const c = queue[0]; const st = state[c.id] || { box: 0, miss: 0, seen: 0 };
        const d = SCS.domain(c.domain);
        let flipped = false;
        const face = h('div', { class: 'fc ' + dcol(c.domain), onclick: flip },
          h('div', { class: 'fc-meta' }, h('span', { class: 'pill ' + dcol(c.domain) }, 'D' + d.num + ' ' + d.short), c.topic ? h('span', { class: 'muted' }, (SCS.topicById(c.topic) || {}).title || '') : null, h('span', { class: 'pill box' }, st.box ? 'Box ' + st.box : 'New')),
          h('div', { class: 'fc-q', html: SCS.mdi(c.front) }),
          h('div', { class: 'fc-a hidden' }, h('div', { class: 'fc-sep' }), h('div', { html: SCS.mdi(c.back) }), c.note ? h('div', { class: 'note', html: SCS.mdi(c.note) }) : null),
          h('div', { class: 'fc-hint' }, 'Think first, then click or press Space to reveal'));
        const grade = h('div', { class: 'btnrow center hidden' },
          h('button', { class: 'btn bad', onclick: () => rate(0) }, '✗ Missed (1)'), h('button', { class: 'btn', onclick: () => rate(1) }, '~ Almost (2)'), h('button', { class: 'btn good', onclick: () => rate(2) }, '✓ Got it (3)'));
        function flip() { if (flipped) return; flipped = true; face.querySelector('.fc-a').classList.remove('hidden'); face.querySelector('.fc-hint').classList.add('hidden'); grade.classList.remove('hidden'); }
        function rate(r) {
          document.removeEventListener('keydown', key);
          const s = state[c.id] || { box: 0, miss: 0, seen: 0 };
          s.seen++;
          if (r === 0) { s.miss++; s.box = 1; s.due = now() + 5 * 60000; missed++; SCS.errors.add({ ref: c.id, kind: 'card', domain: c.domain, topic: c.topic, prompt: c.front, correct: c.back, note: c.note });
            requeued[c.id] = (requeued[c.id] || 0) + 1; if (requeued[c.id] <= 2) queue.push(c); }
          else if (r === 1) { s.due = now() + DAY; s.box = Math.max(1, s.box); got += 0.5; }
          else { s.box = Math.min(5, (s.box || 0) + 1); s.due = now() + INTERVALS[s.box] * DAY; got++; if (s.box >= 3) SCS.errors.resolveRef(c.id); }
          state[c.id] = s; save(); queue.shift(); done++; SCS.emit('progress'); card();
        }
        const key = (e) => { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); flip(); } else if (flipped && '123'.includes(e.key)) rate(+e.key - 1); else if (e.key === 'Escape') { document.removeEventListener('keydown', key); setup(); } };
        document.addEventListener('keydown', key);
        root.append(h('div', { class: 'page-h' }, h('h1', null, '🃏 Flashcards'), h('div', { class: 'muted' }, Math.min(done + 1, total) + ' / ' + total + (queue.length > total - done ? ' (+ retries)' : '')), h('button', { class: 'btn sm ghost', onclick: () => { document.removeEventListener('keydown', key); setup(); } }, 'End')),
          h('div', { class: 'bar' }, h('div', { class: 'bar-f', style: { width: (done / Math.max(total, done + queue.length)) * 100 + '%' } })), face, grade);
      }
      function finish() {
        SCS.clear(root).append(h('div', { class: 'page-h' }, h('h1', null, '🃏 Session complete')),
          h('div', { class: 'panel center' }, h('div', { class: 'bignum' }, Math.round((got / total) * 100) + '%'), h('p', { class: 'muted' }, got + ' of ' + total + ' recalled · ' + missed + ' missed (added to your error log)'),
            h('div', { class: 'btnrow center' }, h('button', { class: 'btn primary', onclick: setup }, 'Another round'), h('a', { class: 'btn', href: '#/practice/errors' }, 'Review error log'), back())));
      }
      card();
    }
    (params.ids || params.t) ? start() : setup();
  }

  /* ============================ QUIZ / EXAM SIM ============================ */
  function quiz(root, params) {
    params = params || {};
    const exam = params.mode === 'exam';
    const sel = new Set(params.d ? params.d.split(',') : SCS.domains.map((d) => d.id));
    let count = params.n ? +params.n : exam ? 20 : 10;
    const qs = SCS.questions();
    let source = params.src || 'all'; /* all | own | community */
    const isComm = (q) => q.src === 'community';
    const nComm = qs.filter(isComm).length;
    const avail = () => qs.filter((q) => sel.has(q.domain) && (!params.ids || params.ids.includes(q.id)) && (source === 'all' || (source === 'community') === isComm(q)));

    function setup() {
      SCS.clear(root);
      const info = h('span', { class: 'muted' });
      const upd = () => { info.textContent = avail().length + ' questions available'; };
      const counts = [10, 20, 35, 65].map((n) => h('button', { class: 'chip' + (n === count ? ' on' : ''), onclick: (e) => { count = n; counts.forEach((b) => b.classList.remove('on')); e.target.classList.add('on'); } }, String(n)));
      root.append(h('div', { class: 'page-h' }, h('h1', null, exam ? '⏱ Exam simulator' : '🎯 Practice quiz'), back()),
        h('p', { class: 'lead' }, exam ? 'Timed at the real exam pace (2.5 min per question). No feedback until you finish. Flag and revisit, like the real thing. Includes multiple-response ("choose TWO") questions.' : 'Instant feedback with an explanation after every answer. Wrong answers go straight to your error log.'),
        h('div', { class: 'panel' }, h('h3', null, 'Domains'), domainChips(sel, upd),
          nComm ? [h('h3', null, 'Question source'), h('div', { class: 'btnrow wrap' }, [['all', 'All (' + qs.length + ')'], ['own', 'My notes, reviewed (' + (qs.length - nComm) + ')'], ['community', 'Community bank (' + nComm + ')']].map(([k, label]) => h('button', { class: 'chip' + (k === source ? ' on' : ''), onclick: (e) => { source = k; e.target.parentNode.querySelectorAll('.chip').forEach((b) => b.classList.remove('on')); e.target.classList.add('on'); upd(); } }, label))), h('p', { class: 'muted small' }, 'The community bank comes from a public MIT-licensed study repo (credit: Radu Lupan). It is not independently verified: if an answer looks wrong, check the AWS docs.')] : null,
          h('h3', null, 'Number of questions'), h('div', { class: 'btnrow wrap' }, counts), info,
          h('div', { class: 'btnrow' }, h('button', { class: 'btn primary lg', onclick: () => run(SCS.shuffle(avail()).slice(0, count)) }, exam ? 'Start exam' : 'Start quiz'))));
      upd();
      if (!qs.length) root.append(h('div', { class: 'callout co-warn blk' }, 'No questions loaded yet.'));
    }

    function run(list) {
      if (!list.length) { setup(); return; }
      /* shuffle option order every attempt: no 'always B' bias, no memorising letters */
      list = list.map((q) => { if (q.fixed) return q; const ix = SCS.shuffle(q.opts.map((_, i) => i)); return Object.assign({}, q, { opts: ix.map((i) => q.opts[i]), ans: q.ans.map((a) => ix.indexOf(a)).sort((a, b) => a - b) }); });
      const picks = list.map(() => new Set()); const done = list.map(() => false); const flags = list.map(() => false);
      let i = 0; const t0 = Date.now(); const limit = list.length * 150;
      let timer = null;
      function frame() {
        SCS.clear(root);
        const q = list[i]; const multi = q.ans.length > 1; const d = SCS.domain(q.domain);
        const checked = !exam && done[i];
        const opts = q.opts.map((o, k) => {
          const on = picks[i].has(k);
          const cls = ['opt', on ? 'on' : '', checked && q.ans.includes(k) ? 'right' : '', checked && on && !q.ans.includes(k) ? 'wrong' : ''].join(' ');
          return h('button', { class: cls, disabled: checked, onclick: () => { if (checked) return; if (multi) { on ? picks[i].delete(k) : picks[i].add(k); } else { picks[i].clear(); picks[i].add(k); } frame(); } },
            h('span', { class: 'opt-k' }, multi ? (on ? '☑' : '☐') : L(k)), h('span', { html: SCS.mdi((multi ? L(k) + '. ' : '') + o) }));
        });
        const timeLeft = h('span', { class: 'timer' });
        const tick = () => { const left = limit - (Date.now() - t0) / 1000; timeLeft.textContent = '⏱ ' + SCS.fmtTime(left); if (left <= 0) finish(); };
        clearInterval(timer); if (exam) { timer = setInterval(tick, 1000); tick(); }
        root.append(
          h('div', { class: 'page-h' }, h('h1', null, 'Question ' + (i + 1) + ' / ' + list.length), exam ? timeLeft : null, h('button', { class: 'btn sm ghost', onclick: () => { if (confirm('End this attempt?')) finish(); } }, 'End')),
          h('div', { class: 'bar' }, h('div', { class: 'bar-f', style: { width: ((i + 1) / list.length) * 100 + '%' } })),
          h('div', { class: 'qcard' },
            h('div', { class: 'fc-meta' }, h('span', { class: 'pill ' + dcol(q.domain) }, 'D' + d.num + ' ' + d.short), multi ? h('span', { class: 'pill warn' }, 'Select ' + (q.ans.length === 2 ? 'TWO' : q.ans.length)) : null, flags[i] ? h('span', { class: 'pill warn' }, '🚩 flagged') : null, isComm(q) ? h('span', { class: 'pill', title: 'Imported from a public community study repo (MIT). Not independently verified.' }, '👥 community') : null),
            h('div', { class: 'q-text prose', html: SCS.md(q.q) }), h('div', { class: 'opts' }, opts),
            checked ? explain(q) : null,
            h('div', { class: 'btnrow' },
              exam ? h('button', { class: 'btn sm', onclick: () => { flags[i] = !flags[i]; frame(); } }, flags[i] ? '🚩 Unflag' : '🏳 Flag for review') : null,
              h('div', { class: 'spacer' }),
              i > 0 && exam ? h('button', { class: 'btn', onclick: () => { i--; frame(); } }, '◀ Prev') : null,
              !exam && !done[i] ? h('button', { class: 'btn primary', disabled: !picks[i].size, onclick: () => { done[i] = true; grade(q, picks[i]); frame(); } }, 'Check answer') : null,
              (exam || done[i]) ? (i < list.length - 1 ? h('button', { class: 'btn primary', onclick: () => { i++; frame(); } }, 'Next ▶') : h('button', { class: 'btn primary', onclick: finish }, 'Finish ✓')) : null)),
          exam ? h('div', { class: 'qnav' }, list.map((_, k) => h('button', { class: 'qn' + (k === i ? ' cur' : '') + (picks[k].size ? ' ans' : '') + (flags[k] ? ' flag' : ''), onclick: () => { i = k; frame(); } }, k + 1))) : null);
      }
      const explain = (q) => h('div', { class: 'explain' }, h('strong', null, 'Answer: ' + q.ans.map(L).join(', ') + '. '), h('span', { html: SCS.mdi(q.explain || '') }));
      const isRight = (q, p) => p.size === q.ans.length && q.ans.every((a) => p.has(a));
      const graded = {};
      function grade(q, p) {
        if (graded[q.id]) return; graded[q.id] = true;
        const ok = isRight(q, p);
        const st = SCS.store.get('quizStats', {}); const s = st[q.domain] || { ok: 0, total: 0 }; s.total++; if (ok) s.ok++; st[q.domain] = s; SCS.store.set('quizStats', st);
        if (!ok) SCS.errors.add({ ref: q.id, kind: 'quiz', domain: q.domain, topic: q.topic, prompt: q.q, correct: q.ans.map((a) => L(a) + '. ' + q.opts[a]).join('  |  '), your: [...p].map((a) => L(a)).join(', ') || '—', note: q.explain });
        else SCS.errors.resolveRef(q.id);
      }
      function finish() {
        clearInterval(timer);
        list.forEach((q, k) => { if (!graded[q.id]) grade(q, picks[k]); });
        const right = list.filter((q, k) => isRight(q, picks[k]));
        const secs = (Date.now() - t0) / 1000;
        const att = SCS.store.get('attempts', []); att.push({ ts: Date.now(), mode: exam ? 'exam' : 'practice', score: right.length, total: list.length, secs }); SCS.store.set('attempts', att.slice(-50)); SCS.emit('progress');
        const pct = Math.round((right.length / list.length) * 100);
        const per = SCS.domains.map((d) => { const n = list.filter((q) => q.domain === d.id); return n.length ? { d, n: n.length, ok: n.filter((q) => right.includes(q)).length } : null; }).filter(Boolean);
        SCS.clear(root).append(h('div', { class: 'page-h' }, h('h1', null, 'Results')),
          h('div', { class: 'panel center' }, h('div', { class: 'bignum ' + (pct >= 75 ? 'good' : 'bad') }, pct + '%'), h('p', { class: 'muted' }, right.length + ' / ' + list.length + ' correct · ' + SCS.fmtTime(secs) + ' · pass mark is 75% (750/1000)'),
            h('div', { class: 'dbars' }, per.map((p) => h('div', { class: 'dbar ' + dcol(p.d.id) }, h('span', null, 'D' + p.d.num + ' ' + p.d.short), h('div', { class: 'bar' }, h('div', { class: 'bar-f', style: { width: (p.ok / p.n) * 100 + '%' } })), h('span', { class: 'muted' }, p.ok + '/' + p.n))))),
          h('h3', null, 'Review'),
          list.map((q, k) => { const ok = isRight(q, picks[k]); return h('div', { class: 'qcard rev ' + (ok ? 'ok' : 'no') }, h('div', { class: 'fc-meta' }, h('span', { class: 'pill ' + (ok ? 'good' : 'bad') }, ok ? '✓ Correct' : '✗ Wrong'), h('span', { class: 'pill ' + dcol(q.domain) }, 'D' + SCS.domain(q.domain).num)), h('div', { class: 'prose', html: SCS.md(q.q) }), h('div', { class: 'opts' }, q.opts.map((o, a) => h('div', { class: 'opt static ' + (q.ans.includes(a) ? 'right' : '') + (picks[k].has(a) && !q.ans.includes(a) ? ' wrong' : '') }, h('span', { class: 'opt-k' }, L(a)), h('span', { html: SCS.mdi(o) })))), explain(q)); }),
          h('div', { class: 'btnrow' }, h('button', { class: 'btn primary', onclick: setup }, 'Another attempt'), h('a', { class: 'btn', href: '#/practice/errors' }, 'Error log'), back()));
      }
      frame();
    }
    params.ids ? run(SCS.shuffle(qs.filter((q) => params.ids.includes(q.id)))) : params.t ? run(SCS.shuffle(qs.filter((q) => q.topic === params.t))) : params.go ? run(SCS.shuffle(avail()).slice(0, count)) : setup();
  }

  /* ============================ ORDERING ============================ */
  function order(root) {
    const sets = SCS.domains.flatMap((d) => (d.ordering || []).map((o, i) => Object.assign({ domain: d.id, key: d.id + '#o' + i }, o))).concat(SCS.extra.ordering.map((o, i) => Object.assign({ key: 'x#o' + i }, o)));
    SCS.clear(root).append(h('div', { class: 'page-h' }, h('h1', null, '🔢 Ordering drills'), back()),
      h('p', { class: 'lead' }, 'C03 has ordering questions: put the steps in the right sequence. Pick a drill, then tap the steps in order.'));
    if (!sets.length) { root.append(h('div', { class: 'callout co-warn blk' }, 'No ordering drills loaded yet.')); return; }
    const list = h('div', { class: 'tiles' }, sets.map((s) => h('button', { class: 'tile ' + dcol(s.domain), onclick: () => play(s) }, h('b', null, s.title), h('span', { class: 'muted' }, s.steps.length + ' steps · D' + SCS.domain(s.domain).num))));
    root.append(list);
    function play(s) {
      SCS.clear(root);
      let pool = SCS.shuffle(s.steps.map((t, i) => ({ t, i }))); let seq = []; let checked = false;
      const view = h('div');
      const draw = () => {
        SCS.clear(view);
        view.append(h('div', { class: 'panel' }, h('h3', null, s.title), s.prompt ? h('p', { class: 'muted', html: SCS.mdi(s.prompt) }) : null,
          h('div', { class: 'ord-seq' }, seq.length ? seq.map((x, k) => h('button', { class: 'ord-chip ' + (checked ? (x.i === k ? 'right' : 'wrong') : ''), disabled: checked, onclick: () => { seq.splice(k, 1); pool.push(x); draw(); } }, h('b', null, k + 1), h('span', { html: SCS.mdi(x.t) }))) : h('span', { class: 'muted' }, 'Your sequence appears here: tap steps below, first step first.')),
          h('div', { class: 'ord-pool' }, pool.map((x) => h('button', { class: 'ord-chip', onclick: () => { pool = pool.filter((p) => p !== x); seq.push(x); draw(); } }, h('span', { html: SCS.mdi(x.t) })))),
          h('div', { class: 'btnrow' }, !checked ? h('button', { class: 'btn primary', disabled: pool.length > 0, onclick: check }, 'Check order') : null, h('button', { class: 'btn', onclick: () => play(s) }, '↺ Reshuffle'), h('button', { class: 'btn ghost', onclick: () => order(root) }, 'All drills')),
          checked ? h('div', { class: 'explain' }, h('strong', null, 'Correct order: '), h('ol', null, s.steps.map((t) => h('li', { html: SCS.mdi(t) })), ), s.why ? h('div', { html: SCS.mdi(s.why) }) : null) : null));
      };
      function check() {
        checked = true; const ok = seq.every((x, k) => x.i === k);
        if (!ok) SCS.errors.add({ ref: s.key, kind: 'order', domain: s.domain, prompt: 'Order: ' + s.title, correct: s.steps.map((t, k) => (k + 1) + '. ' + t).join('  →  '), note: s.why }); else SCS.errors.resolveRef(s.key);
        draw(); view.prepend(h('div', { class: 'toast ' + (ok ? 'good' : 'bad') }, ok ? '✓ Perfect order' : '✗ Not quite: see the correct order below'));
      }
      root.append(h('div', { class: 'page-h' }, h('h1', null, '🔢 Ordering drill')), view); draw();
    }
  }

  /* ============================ MATCHING ============================ */
  function match(root) {
    const sets = SCS.domains.flatMap((d) => (d.matching || []).map((m, i) => Object.assign({ domain: d.id, key: d.id + '#m' + i }, m))).concat(SCS.extra.matching.map((m, i) => Object.assign({ key: 'x#m' + i }, m)));
    SCS.clear(root).append(h('div', { class: 'page-h' }, h('h1', null, '🧩 Matching drills'), back()),
      h('p', { class: 'lead' }, 'Matching questions test whether you know each lookalike service\'s single job. Tap one on the left, then its partner on the right.'));
    if (!sets.length) { root.append(h('div', { class: 'callout co-warn blk' }, 'No matching drills loaded yet.')); return; }
    root.append(h('div', { class: 'tiles' }, sets.map((s) => h('button', { class: 'tile ' + dcol(s.domain), onclick: () => play(s) }, h('b', null, s.title), h('span', { class: 'muted' }, s.pairs.length + ' pairs · D' + SCS.domain(s.domain).num)))));
    function play(s) {
      SCS.clear(root);
      const left = s.pairs.map((p, i) => ({ t: p[0], i })); const right = SCS.shuffle(s.pairs.map((p, i) => ({ t: p[1], i })));
      const link = {}; let selL = null; let checked = false;
      const view = h('div', { class: 'panel' });
      const usedR = () => new Set(Object.values(link));
      const draw = () => {
        SCS.clear(view);
        const colorOf = (li) => 'var(--mm' + (li % 8) + ')';
        view.append(h('h3', null, s.title), h('div', { class: 'match' },
          h('div', null, left.map((l) => h('button', { class: 'mt' + (selL === l.i ? ' sel' : '') + (link[l.i] != null ? ' paired' : '') + (checked ? (link[l.i] === l.i ? ' right' : ' wrong') : ''), style: link[l.i] != null ? { '--c': colorOf(l.i) } : null, disabled: checked, onclick: () => { if (link[l.i] != null) { delete link[l.i]; selL = l.i; } else selL = l.i; draw(); } }, h('span', { html: SCS.mdi(l.t) })))),
          h('div', null, right.map((r) => { const owner = Object.keys(link).find((k) => link[k] === r.i); return h('button', { class: 'mt' + (owner != null ? ' paired' : ''), style: owner != null ? { '--c': colorOf(+owner) } : null, disabled: checked, onclick: () => { if (selL == null || owner != null) return; link[selL] = r.i; selL = null; draw(); } }, h('span', { html: SCS.mdi(r.t) })); }))),
          h('div', { class: 'btnrow' }, !checked ? h('button', { class: 'btn primary', disabled: Object.keys(link).length < left.length, onclick: check }, 'Check matches') : null, h('button', { class: 'btn', onclick: () => play(s) }, '↺ Reshuffle'), h('button', { class: 'btn ghost', onclick: () => match(root) }, 'All drills')),
          checked ? h('div', { class: 'explain' }, h('strong', null, 'Answer key'), h('ul', null, s.pairs.map((p) => h('li', null, h('b', { html: SCS.mdi(p[0]) }), ' → ', h('span', { html: SCS.mdi(p[1]) }))))) : null);
      };
      function check() {
        checked = true; const bad = left.filter((l) => link[l.i] !== l.i);
        if (bad.length) SCS.errors.add({ ref: s.key, kind: 'match', domain: s.domain, prompt: 'Matching: ' + s.title, correct: bad.map((l) => s.pairs[l.i].join(' → ')).join('  |  ') }); else SCS.errors.resolveRef(s.key);
        draw(); view.prepend(h('div', { class: 'toast ' + (bad.length ? 'bad' : 'good') }, bad.length ? '✗ ' + bad.length + ' wrong, see the answer key' : '✓ All matched'));
      }
      root.append(h('div', { class: 'page-h' }, h('h1', null, '🧩 Matching drill')), view); draw();
    }
  }

  /* ============================ ERROR LOG ============================ */
  function errors(root) {
    SCS.clear(root);
    const list = SCS.errors.all(); const open = list.filter((e) => !e.resolved);
    root.append(h('div', { class: 'page-h' }, h('h1', null, '📕 Error log'), back()),
      h('p', { class: 'lead' }, 'Everything you got wrong in flashcards, quizzes and drills lands here automatically. Your first practice paper went badly, and this is the fastest way to fix that: find the pattern in what you miss, then drill exactly that.'));
    if (!open.length) { root.append(h('div', { class: 'panel center' }, h('h2', null, '✨ Nothing open'), h('p', { class: 'muted' }, 'Take a quiz or run flashcards, and your misses show up here.'))); return; }
    const byD = SCS.domains.map((d) => ({ d, n: open.filter((e) => e.domain === d.id).length })).filter((x) => x.n);
    root.append(h('div', { class: 'panel' }, h('h3', null, 'Where you leak marks'), h('div', { class: 'dbars' }, byD.map((x) => h('div', { class: 'dbar ' + dcol(x.d.id) }, h('span', null, 'D' + x.d.num + ' ' + x.d.short), h('div', { class: 'bar' }, h('div', { class: 'bar-f', style: { width: (x.n / open.length) * 100 + '%' } })), h('span', { class: 'muted' }, x.n))))),
      h('div', { class: 'btnrow' },
        open.some((e) => e.kind === 'card') ? h('a', { class: 'btn primary', href: '#/practice/flash?ids=' + encodeURIComponent(open.filter((e) => e.kind === 'card').map((e) => e.ref).join(',')) }, '🃏 Drill missed cards') : null,
        open.some((e) => e.kind === 'quiz') ? h('a', { class: 'btn primary', href: '#/practice/quiz?ids=' + encodeURIComponent(open.filter((e) => e.kind === 'quiz').map((e) => e.ref).join(',')) }, '🎯 Re-take missed questions') : null,
        h('button', { class: 'btn ghost', onclick: () => { if (confirm('Clear all resolved entries?')) { SCS.store.set('errors', SCS.errors.open()); errors(root); } } }, 'Clear resolved')));
    open.forEach((e) => {
      const d = SCS.domain(e.domain); const t = e.topic && SCS.topicById(e.topic);
      const card = h('div', { class: 'errcard ' + dcol(e.domain) },
        h('div', { class: 'fc-meta' }, h('span', { class: 'pill ' + dcol(e.domain) }, 'D' + d.num + ' ' + d.short), h('span', { class: 'pill' }, e.kind), e.count > 1 ? h('span', { class: 'pill bad' }, 'missed ×' + e.count) : null, t ? h('a', { class: 'muted', href: '#/topic/' + t.id }, 'Review: ' + t.title + ' →') : null),
        h('div', { class: 'prose', html: SCS.md(e.prompt) }),
        h('div', { class: 'err-ans hidden' }, e.your ? h('div', { class: 'muted' }, 'You answered: ' + e.your) : null, h('div', null, h('strong', null, 'Correct: '), h('span', { html: SCS.mdi(e.correct) })), e.note ? h('div', { class: 'note', html: SCS.mdi(e.note) }) : null),
        h('div', { class: 'btnrow' }, h('button', { class: 'btn sm', onclick: (ev) => { card.querySelector('.err-ans').classList.toggle('hidden'); ev.target.textContent = card.querySelector('.err-ans').classList.contains('hidden') ? 'Show answer' : 'Hide answer'; } }, 'Show answer'),
          h('button', { class: 'btn sm good', onclick: () => { SCS.errors.resolveRef(e.ref); errors(root); } }, '✓ I know this now')));
      root.append(card);
    });
  }

  /* ============================ HUB ============================ */
  function hub(root) {
    SCS.clear(root);
    const cardState = SCS.store.get('cards', {});
    const due = SCS.cards().filter((c) => { const s = cardState[c.id]; return !s || s.due <= Date.now(); }).length;
    const open = SCS.errors.open().length;
    const nq = SCS.questions(); const nOwn = nq.filter((q) => q.src !== 'community').length;
    const weak = SCS.domains.slice().sort((a, b) => SCS.domainReadiness(a) - SCS.domainReadiness(b) || b.weight - a.weight)[0];
    const tile = (href, icon, title, desc, stat) => h('a', { class: 'tile big', href }, h('div', { class: 'tile-i' }, icon), h('b', null, title), h('span', { class: 'muted' }, desc), stat ? h('span', { class: 'pill' }, stat) : null);
    const step = (when, title, desc, label, href) => h('div', { class: 'plan-step' }, h('span', { class: 'plan-when' }, when), h('div', { class: 'plan-t' }, h('b', null, title), h('span', { class: 'muted' }, desc)), h('a', { class: 'btn sm primary', href }, label));
    root.append(h('div', { class: 'page-h' }, h('h1', null, 'Practice')),
      h('p', { class: 'lead' }, 'Reading notes feels productive but doesn\'t build recall. These modes force retrieval, which is what the exam tests.'),
      h('div', { class: 'panel plan' }, h('h3', null, '🧭 Recommended plan'),
        step('Daily · 10 min', 'Flashcards', due + ' due or new. Spaced repetition does the scheduling for you.', 'Start', '#/practice/flash'),
        step('After each topic', 'Topic self-test, reviewed questions only', nOwn + ' questions checked against your notes and AWS docs. Open a topic page for its own set, or pick a domain here.', 'Reviewed quiz', '#/practice/quiz?src=own'),
        step('2–3× a week', 'Weak-domain drill', 'Weakest right now: D' + weak.num + ' ' + weak.short + '. 10 questions, all sources, instant feedback.', 'Drill D' + weak.num, '#/practice/quiz?d=' + weak.id + '&n=10&go=1'),
        step('Weekly', 'Timed mini-exam, all sources', '20 mixed questions at real pace (50 min). Flag, move on, review at the end.', 'Start timed', '#/practice/exam?n=20&go=1'),
        step('Before the real thing', 'Full 65-question exam, twice', 'Run it under exam conditions. Two good runs beat ten skimmed quizzes.', 'Full exam', '#/practice/exam?n=65&go=1'),
        step('Every session', 'Clear the error log', open + ' open. Memorise why the answer is right, not which letter: options shuffle.', 'Review', '#/practice/errors'),
        h('p', { class: 'muted small' }, 'Which questions to trust: official AWS practice questions first, then "My notes, reviewed", then the community bank (credit: Radu Lupan; not independently verified). If an answer looks wrong, check the AWS docs before memorising it.')),
      h('h3', null, 'All modes'),
      h('div', { class: 'tiles' },
        tile('#/practice/flash', '🃏', 'Flashcards', 'Spaced repetition on every scenario → answer', due + ' due / new'),
        tile('#/practice/quiz', '🎯', 'Practice quiz', 'Pick domains and source, instant explanations', nq.length + ' questions'),
        tile('#/practice/exam', '⏱', 'Exam simulator', 'Timed, flag-for-review, real pacing'),
        tile('#/practice/order', '🔢', 'Ordering drills', 'Incident-response and workflow sequences'),
        tile('#/practice/match', '🧩', 'Matching drills', 'Lookalike services and single jobs'),
        tile('#/practice/errors', '📕', 'Error log', 'Everything you missed, ranked', open + ' open')));
  }

  SCS.practice = { hub, flash, quiz, order, match, errors };
})();
