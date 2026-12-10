/* ============================================================
   diagram.js — declarative SVG diagrams + mind maps
   SCS.diagram(spec) -> <figure>   SCS.mindmap(spec) -> <figure>
   See data/_AUTHORING.md for the spec reference.
   ============================================================ */
(function () {
  'use strict';
  const { h, S } = SCS;
  let uid = 0;
  const M = 24;                 // outer margin
  const CW = 220, CH = 112;     // grid cell size

  function wrap(label, maxChars) {
    const out = [];
    String(label).split('\n').forEach((para) => {
      const words = para.split(' '); let cur = '';
      words.forEach((w) => {
        if ((cur + ' ' + w).trim().length > maxChars && cur) { out.push(cur); cur = w; } else cur = (cur + ' ' + w).trim();
      });
      out.push(cur);
    });
    return out;
  }

  function anchor(n, side) {
    switch (side) {
      case 't': return [n.cx, n.cy - n.h / 2];
      case 'b': return [n.cx, n.cy + n.h / 2];
      case 'l': return [n.cx - n.w / 2, n.cy];
      default: return [n.cx + n.w / 2, n.cy];
    }
  }
  function clip(n, tx, ty) {
    const dx = tx - n.cx, dy = ty - n.cy;
    if (!dx && !dy) return [n.cx, n.cy];
    const hw = n.w / 2, hh = n.h / 2;
    const s = n.shape === 'diamond' ? 1 / (Math.abs(dx) / hw + Math.abs(dy) / hh) : 1 / Math.max(Math.abs(dx) / hw, Math.abs(dy) / hh);
    return [n.cx + dx * s, n.cy + dy * s];
  }
  function elbow(p0, p1, s0, s1, mid) {
    const hz = (s) => s === 'l' || s === 'r';
    if (hz(s0) && hz(s1)) { if (Math.abs(p0[1] - p1[1]) < 1) return [p0, p1]; const mx = (p0[0] + p1[0]) / 2 + (mid || 0); return [p0, [mx, p0[1]], [mx, p1[1]], p1]; }
    if (!hz(s0) && !hz(s1)) { if (Math.abs(p0[0] - p1[0]) < 1) return [p0, p1]; const my = (p0[1] + p1[1]) / 2 + (mid || 0); return [p0, [p0[0], my], [p1[0], my], p1]; }
    if (hz(s0)) return [p0, [p1[0], p0[1]], p1];
    return [p0, [p0[0], p1[1]], p1];
  }
  function roundPath(pts, r) {
    let d = 'M' + pts[0][0] + ',' + pts[0][1];
    for (let i = 1; i < pts.length - 1; i++) {
      const a = pts[i - 1], b = pts[i], c = pts[i + 1];
      const l1 = Math.hypot(b[0] - a[0], b[1] - a[1]), l2 = Math.hypot(c[0] - b[0], c[1] - b[1]);
      const rr = Math.min(r, l1 / 2, l2 / 2);
      const p1 = [b[0] + ((a[0] - b[0]) / l1) * rr, b[1] + ((a[1] - b[1]) / l1) * rr];
      const p2 = [b[0] + ((c[0] - b[0]) / l2) * rr, b[1] + ((c[1] - b[1]) / l2) * rr];
      d += ' L' + p1[0] + ',' + p1[1] + ' Q' + b[0] + ',' + b[1] + ' ' + p2[0] + ',' + p2[1];
    }
    const z = pts[pts.length - 1];
    return d + ' L' + z[0] + ',' + z[1];
  }

  SCS.diagram = function diagram(spec, opts) {
    opts = opts || {};
    const id = 'dg' + ++uid;
    const cw = spec.cw || CW, ch = spec.ch || CH;
    const nodes = {};
    let maxX = spec.cols || 0, maxY = spec.rows || 0;

    (spec.nodes || []).forEach((n) => {
      const cap = n.w || cw - 64;
      const maxChars = Math.max(8, Math.floor((cap - 22) / 7));
      const lines = wrap((n.icon ? n.icon + ' ' : '') + n.label, maxChars);
      const subs = n.sub ? wrap(n.sub, Math.floor((cap - 18) / 6)) : [];
      const longest = Math.max(...lines.map((l) => l.length * 7 + 22), ...subs.map((l) => l.length * 6 + 18), 92);
      let w = n.w || Math.min(cap, longest);
      let hh = n.h || Math.max(42, 18 + lines.length * 16 + subs.length * 13 + (subs.length ? 4 : 0));
      if (n.shape === 'diamond') { w = Math.min(cw - 4, w * 1.35); hh = Math.min(ch - 6, hh * 1.45); }
      nodes[n.id] = Object.assign({}, n, { w, h: hh, lines, subs, cx: M + (n.x + 0.5) * cw + (n.dx || 0), cy: M + (n.y + 0.5) * ch + (n.dy || 0) });
      maxX = Math.max(maxX, n.x + 1); maxY = Math.max(maxY, n.y + 1);
    });
    (spec.groups || []).forEach((gr) => { maxX = Math.max(maxX, gr.x + gr.w); maxY = Math.max(maxY, gr.y + gr.h); });
    const W = M * 2 + maxX * cw, H = M * 2 + maxY * ch;

    const svg = S('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'dg-svg', role: 'img', 'aria-label': spec.title || 'diagram', style: 'width:100%;height:auto;max-width:' + W + 'px' });

    /* markers */
    const defs = S('defs');
    ['base', 'danger', 'ok', 'key'].forEach((k) => {
      defs.append(S('marker', { id: id + '-m-' + k, viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 8, markerHeight: 8, orient: 'auto-start-reverse', markerUnits: 'userSpaceOnUse' }, S('path', { d: 'M0,1 L10,5 L0,9 z', class: 'dg-arrow dg-arrow-' + k })));
    });
    svg.append(defs);

    /* groups */
    const gLayer = S('g'); svg.append(gLayer);
    (spec.groups || []).forEach((gr) => {
      const x = M + gr.x * cw + 6, y = M + gr.y * ch + 4, w = gr.w * cw - 12, hh = gr.h * ch - 8;
      gLayer.append(S('rect', { x, y, width: w, height: hh, rx: 12, class: 'dg-group dg-g-' + (gr.kind || 'zone') }));
      if (gr.label) gLayer.append(S('text', { x: x + 12, y: y + 17, class: 'dg-group-label dg-gl-' + (gr.kind || 'zone') }, gr.label));
    });

    /* edges */
    const eLayer = S('g'), lLayer = S('g'), nLayer = S('g'), bLayer = S('g');
    svg.append(eLayer, nLayer, lLayer, bLayer);
    const edgeEls = [];
    (spec.edges || []).forEach((e) => {
      const ra = String(e.from).split('.'), rb = String(e.to).split('.');
      const A = nodes[ra[0]], B = nodes[rb[0]];
      if (!A || !B) { console.warn('diagram: bad edge', e); return; }
      const sa = ra[1], sb = rb[1];
      const via = (e.via || []).map(([c, r]) => [M + (c + 0.5) * cw, M + (r + 0.5) * ch]);
      let pts;
      if (sa && sb && !via.length) pts = elbow(anchor(A, sa), anchor(B, sb), sa, sb, e.mid);
      else if (sa || sb) {
        const p0 = sa ? anchor(A, sa) : clip(A, ...(via[0] || (sb ? anchor(B, sb) : [B.cx, B.cy])));
        const p1 = sb ? anchor(B, sb) : clip(B, ...(via.length ? via[via.length - 1] : p0));
        pts = [p0, ...via, p1];
      } else {
        const first = via[0] || [B.cx, B.cy], last = via.length ? via[via.length - 1] : [A.cx, A.cy];
        pts = [clip(A, ...first), ...via, clip(B, ...last)];
      }
      const toks = String(e.style || '').split(/\s+/).filter(Boolean);
      const colorTok = toks.find((t) => ['danger', 'ok', 'key'].includes(t)) || 'base';
      const dir = e.dir || '->';
      const path = S('path', { d: roundPath(pts, 12), class: 'dg-edge ' + toks.map((t) => 'e-' + t).join(' ') + (e.flow ? ' e-flow' : ''), fill: 'none' });
      if (dir.includes('>')) path.setAttribute('marker-end', 'url(#' + id + '-m-' + colorTok + ')');
      if (dir.includes('<')) path.setAttribute('marker-start', 'url(#' + id + '-m-' + colorTok + ')');
      eLayer.append(path);

      /* label at midpoint of longest segment */
      let best = 0, bi = 0;
      for (let i = 0; i < pts.length - 1; i++) { const l = Math.hypot(pts[i + 1][0] - pts[i][0], pts[i + 1][1] - pts[i][1]); if (l > best) { best = l; bi = i; } }
      const mp = [(pts[bi][0] + pts[bi + 1][0]) / 2 + (e.lx || 0), (pts[bi][1] + pts[bi + 1][1]) / 2 + (e.ly || 0)];
      const lbl = [];
      if (e.label) {
        const ls = String(e.label).split('\n');
        const t = S('text', { x: mp[0], y: mp[1] - (ls.length - 1) * 6 + 4, 'text-anchor': 'middle', class: 'dg-elabel e-t-' + colorTok });
        ls.forEach((l, i) => t.append(S('tspan', { x: mp[0], dy: i ? 13 : 0 }, l)));
        lLayer.append(t); lbl.push(t);
      }
      /* step badge */
      let badge = null;
      if (e.n != null) {
        const dx = pts[1][0] - pts[0][0], dy = pts[1][1] - pts[0][1], l = Math.hypot(dx, dy) || 1;
        const bx = pts[0][0] + (dx / l) * 15, by = pts[0][1] + (dy / l) * 15;
        badge = S('g', { class: 'dg-step' }, S('circle', { cx: bx, cy: by, r: 10 }), S('text', { x: bx, y: by + 4, 'text-anchor': 'middle' }, String(e.n)));
        bLayer.append(badge);
      }
      edgeEls.push({ e, path, lbl, badge });
    });

    /* nodes */
    const detail = h('div', { class: 'dg-detail' }, h('span', { class: 'muted' }, 'Click any node for the exam note.'));
    Object.values(nodes).forEach((n) => {
      const g = S('g', { class: 'dg-node dg-' + (n.kind || 'service') + (n.note ? ' has-note' : ''), tabindex: n.note ? 0 : null, 'data-id': n.id });
      const x = n.cx - n.w / 2, y = n.cy - n.h / 2;
      switch (n.shape) {
        case 'diamond': g.append(S('polygon', { points: [[n.cx, y], [n.cx + n.w / 2, n.cy], [n.cx, y + n.h], [n.cx - n.w / 2, n.cy]].map((p) => p.join(',')).join(' '), class: 'dg-shape' })); break;
        case 'cyl': {
          const e = 8;
          g.append(S('path', { d: `M${x},${y + e} a${n.w / 2},${e} 0 0 1 ${n.w},0 v${n.h - 2 * e} a${n.w / 2},${e} 0 0 1 ${-n.w},0 z`, class: 'dg-shape' }), S('path', { d: `M${x},${y + e} a${n.w / 2},${e} 0 0 0 ${n.w},0`, class: 'dg-cap' }));
          break;
        }
        case 'pill': g.append(S('rect', { x, y, width: n.w, height: n.h, rx: n.h / 2, class: 'dg-shape' })); break;
        default: g.append(S('rect', { x, y, width: n.w, height: n.h, rx: 9, class: 'dg-shape' }));
      }
      const total = n.lines.length * 16 + n.subs.length * 13 + (n.subs.length ? 3 : 0);
      let ty = n.cy - total / 2 + 12 + (n.shape === 'cyl' ? 4 : 0);
      n.lines.forEach((l) => { g.append(S('text', { x: n.cx, y: ty, 'text-anchor': 'middle', class: 'dg-label' }, l)); ty += 16; });
      if (n.subs.length) ty += 3;
      n.subs.forEach((l) => { g.append(S('text', { x: n.cx, y: ty - 1, 'text-anchor': 'middle', class: 'dg-sub' }, l)); ty += 13; });
      if (n.badge != null) g.append(S('circle', { cx: x + 4, cy: y + 4, r: 9, class: 'dg-nbadge' }), S('text', { x: x + 4, y: y + 8, 'text-anchor': 'middle', class: 'dg-nbadge-t' }, String(n.badge)));
      if (n.note) {
        const show = () => { SCS.clear(detail).append(h('strong', null, n.label.replace(/\n/g, ' ') + ': '), h('span', { html: SCS.mdi(n.note) })); svg.querySelectorAll('.dg-node.sel').forEach((x2) => x2.classList.remove('sel')); g.classList.add('sel'); };
        g.addEventListener('click', show);
        g.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); show(); } });
      }
      nLayer.append(g);
    });

    /* figure + toolbar */
    const fig = h('figure', { class: 'dg-wrap' });
    const bar = h('div', { class: 'dg-bar' });
    const stepped = edgeEls.filter((x) => x.e.n != null).sort((a, b) => a.e.n - b.e.n);
    if (stepped.length && !opts.big) {
      let cur = stepped.length; // all shown
      const say = h('span', { class: 'dg-say' });
      const setStep = (k) => {
        cur = k;
        stepped.forEach((x, i) => { const on = i < k; [x.path, x.badge, ...x.lbl].forEach((el) => el && el.classList.toggle('dg-hidden', !on)); x.path.classList.toggle('dg-current', i === k - 1 && k < stepped.length + 1); });
        const s = stepped[k - 1];
        SCS.clear(say);
        if (k === 0) say.append('Press ▶ to walk through the flow step by step.');
        else if (s) say.append(h('b', null, 'Step ' + s.e.n + '. '), h('span', { html: SCS.mdi(s.e.say || s.e.label || '') }));
      };
      const btn = (t, fn, title) => h('button', { class: 'btn sm', onclick: fn, title }, t);
      bar.append(
        btn('⏮', () => setStep(0), 'Start over'), btn('◀', () => setStep(Math.max(0, cur - 1)), 'Previous'),
        btn('▶ Step', () => setStep(cur >= stepped.length ? 1 : cur + 1), 'Next step'),
        btn('Show all', () => { setStep(stepped.length); SCS.clear(say).append('All steps shown.'); }, 'Show every step'), say);
      setStep(stepped.length); SCS.clear(say).append('Tip: use ▶ Step to replay this as a walkthrough.');
    }
    if (!opts.big) bar.append(h('button', { class: 'btn sm ghost push', onclick: () => SCS.modal(SCS.diagram(spec, { big: true }), spec.title), title: 'Full screen' }, '⤢ Expand'));
    fig.append(bar, h('div', { class: 'dg-scroll' }, svg), detail);
    if (spec.caption) fig.append(h('figcaption', { class: 'dg-cap-text', html: SCS.mdi(spec.caption) }));
    return fig;
  };

  /* ---------- modal helper ---------- */
  SCS.modal = function (content, title) {
    const close = () => { ov.remove(); document.removeEventListener('keydown', esc); };
    const esc = (e) => { if (e.key === 'Escape') close(); };
    const ov = h('div', { class: 'modal-ov', onclick: (e) => { if (e.target === ov) close(); } },
      h('div', { class: 'modal' }, h('div', { class: 'modal-h' }, h('strong', null, title || ''), h('button', { class: 'btn sm', onclick: close }, '✕ Close')), h('div', { class: 'modal-b' }, content)));
    document.addEventListener('keydown', esc);
    document.body.append(ov);
    return ov;
  };

  /* ============================================================
     Mind map: { center, branches:[{label, children:[str|{label,note}]}] }
     ============================================================ */
  SCS.mindmap = function mindmap(spec) {
    const leafH = 26, leafGap = 6, brH = 32, brGap = 20;
    const side = (arr) => arr.map((b) => {
      const kids = (b.children || []).map((c) => (typeof c === 'string' ? { label: c } : c));
      const bw = Math.max(90, b.label.length * 7.4 + 26);
      const stack = kids.length * (leafH + leafGap) - leafGap;
      return { b, kids, bw, hh: Math.max(brH, stack) };
    });
    const branches = spec.branches || [];
    const half = Math.ceil(branches.length / 2);
    const right = side(branches.slice(0, half)), left = side(branches.slice(half));
    const centerW = Math.max(120, spec.center.length * 9 + 34), centerH = 52;
    const colW = (arr) => arr.length ? Math.max(...arr.map((s) => s.bw + 36 + Math.max(60, ...s.kids.map((k) => k.label.length * 6.8 + 24)))) : 0;
    const rW = colW(right), lW = colW(left);
    const tot = (arr) => arr.reduce((a, s) => a + s.hh, 0) + Math.max(0, arr.length - 1) * brGap;
    const H = Math.max(tot(right), tot(left), 140) + 2 * M;
    const W = M * 2 + lW + centerW + rW + 80;
    const cx = M + lW + 40 + centerW / 2, cy = H / 2;
    const svg = S('svg', { viewBox: `0 0 ${W} ${H}`, class: 'dg-svg mm', style: 'width:100%;height:auto;max-width:' + W + 'px' });
    const detail = h('div', { class: 'dg-detail' }, h('span', { class: 'muted' }, 'Click a leaf for the exam note.'));
    const place = (arr, dir, startIdx) => {
      let y = cy - tot(arr) / 2;
      arr.forEach((s, i) => {
        const col = 'var(--mm' + ((startIdx + i) % 8) + ')';
        const by = y + s.hh / 2;
        const bx = cx + dir * (centerW / 2 + 40);
        const bxEnd = bx + dir * s.bw;
        svg.append(S('path', { d: `M${cx + dir * centerW / 2},${cy} C${cx + dir * (centerW / 2 + 22)},${cy} ${bx - dir * 18},${by} ${bx},${by}`, class: 'mm-link', stroke: col }));
        svg.append(S('rect', { x: dir > 0 ? bx : bx - s.bw, y: by - brH / 2, width: s.bw, height: brH, rx: 16, class: 'mm-branch', stroke: col, fill: col }));
        svg.append(S('text', { x: (bx + bxEnd) / 2, y: by + 4.5, 'text-anchor': 'middle', class: 'mm-bt' }, s.b.label));
        let ky = y + (s.hh - (s.kids.length * (leafH + leafGap) - leafGap)) / 2;
        s.kids.forEach((k) => {
          const lw = Math.max(60, k.label.length * 6.8 + 24), lx = bxEnd + dir * 36, kcy = ky + leafH / 2;
          svg.append(S('path', { d: `M${bxEnd},${by} C${bxEnd + dir * 18},${by} ${lx - dir * 18},${kcy} ${lx},${kcy}`, class: 'mm-link thin', stroke: col }));
          const g = S('g', { class: 'mm-leaf' + (k.note ? ' has-note' : ''), tabindex: k.note ? 0 : null });
          g.append(S('rect', { x: dir > 0 ? lx : lx - lw, y: ky, width: lw, height: leafH, rx: 7, class: 'mm-leafbox', stroke: col }), S('text', { x: dir > 0 ? lx + 10 : lx - 10, y: kcy + 4, 'text-anchor': dir > 0 ? 'start' : 'end', class: 'mm-lt' }, k.label));
          if (k.note) g.addEventListener('click', () => { SCS.clear(detail).append(h('strong', null, k.label + ': '), h('span', { html: SCS.mdi(k.note) })); });
          svg.append(g);
          ky += leafH + leafGap;
        });
        y += s.hh + brGap;
      });
    };
    place(right, 1, 0); place(left, -1, half);
    svg.append(S('rect', { x: cx - centerW / 2, y: cy - centerH / 2, width: centerW, height: centerH, rx: 14, class: 'mm-center' }), S('text', { x: cx, y: cy + 5, 'text-anchor': 'middle', class: 'mm-ct' }, spec.center));
    const fig = h('figure', { class: 'dg-wrap' }, h('div', { class: 'dg-scroll' }, svg), detail);
    if (spec.caption) fig.append(h('figcaption', { class: 'dg-cap-text', html: SCS.mdi(spec.caption) }));
    return fig;
  };
})();
