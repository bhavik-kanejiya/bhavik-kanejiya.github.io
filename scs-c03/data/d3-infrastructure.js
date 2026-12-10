/* ============================================================
   D3 — Infrastructure Security (18%) · first half: VPC fabric, filtering,
   internet paths, hybrid connectivity, endpoints, DNS, multi-VPC.
   Sources: 3. Infrastructure Security.md (≈385–2325),
            3.1 Lab - VPC Peering Demo.md, 7.1 Exam Quick Recap.md (§3, VPC/hybrid/endpoints)
   The second half (edge, DDoS, firewalls, EBS/EC2, DNSSEC) lives in d3b-edge-compute.js.
   ============================================================ */
(function () {
  'use strict';

  /* ---------- shared IPv4 helpers for the widgets ---------- */
  const ip2n = (s) => {
    const p = String(s).trim().split('.');
    if (p.length !== 4) return null;
    let n = 0;
    for (const x of p) { if (!/^\d{1,3}$/.test(x) || +x > 255) return null; n = n * 256 + +x; }
    return n;
  };
  const n2ip = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / Math.pow(2, s)) % 256).join('.');
  const parseCidr = (s) => {
    const m = String(s).trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
    if (!m) return null;
    const ip = ip2n(m[1]); const p = +m[2];
    if (ip == null || p > 32) return null;
    const size = Math.pow(2, 32 - p);
    return { ip, p, size, net: Math.floor(ip / size) * size };
  };
  const inCidr = (ip, cidr) => { const c = parseCidr(cidr); return c && ip >= c.net && ip < c.net + c.size; };

  /* ---------- widget 1: subnet / CIDR calculator ---------- */
  SCS.registerWidget('d3-cidr-calc', function (box) {
    const { h } = SCS;
    let val = '10.16.16.0/20';
    const out = h('div');
    const input = h('input', { type: 'text', value: val, spellcheck: 'false', style: { font: '600 14px var(--mono, monospace)', padding: '7px 10px', borderRadius: '8px', border: '1px solid var(--line)', background: 'var(--bg2)', color: 'var(--text)', width: '190px' }, oninput: (e) => { val = e.target.value; draw(); } });
    const preset = (c) => h('button', { class: 'chip', onclick: () => { val = c; input.value = c; draw(); } }, c);
    function draw() {
      SCS.clear(out);
      const c = parseCidr(val);
      if (!c) { out.append(h('div', { class: 'sim-log' }, 'Type an IPv4 CIDR such as 10.16.16.0/20.')); return; }
      const net = c.net; const last = net + c.size - 1;
      const notes = [];
      if (c.net !== c.ip) notes.push('Host bits were set, so the block is really **' + n2ip(c.net) + '/' + c.p + '**.');
      if (c.p < 16) notes.push('⛔ Too big: a VPC or subnet CIDR can be **/16 at most** (65,536 addresses).');
      if (c.p > 28) notes.push('⛔ Too small: **/28 is the smallest** VPC or subnet (16 addresses, 11 usable).');
      const ok = c.p >= 16 && c.p <= 28;
      const rows = [
        [n2ip(net), 'Network address', 'Identifies the subnet'],
        [n2ip(net + 1), 'Network + 1', '**VPC router** (the subnet default gateway, given out by DHCP)'],
        [n2ip(net + 2), 'Network + 2', '**DNS** (Route 53 Resolver). The VPC base +2 is also the resolver'],
        [n2ip(net + 3), 'Network + 3', 'Reserved for future use'],
        [n2ip(last), 'Last address', 'Broadcast. Reserved because VPCs do not support broadcast'],
      ];
      out.append(
        h('div', { class: 'numgrid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(130px,1fr))', gap: '10px', margin: '12px 0' } },
          [[c.size.toLocaleString(), 'total addresses'], ['− 5', 'reserved by AWS'], [(c.size - 5 > 0 ? (c.size - 5).toLocaleString() : '0'), 'usable'], [Math.pow(2, Math.max(0, 28 - c.p)) > 0 && c.p <= 28 ? Math.pow(2, 28 - c.p).toLocaleString() : '–', 'smallest (/28) subnets it could hold']].map(([v, l]) =>
            h('div', { class: 'numtile', style: { padding: '10px 12px', background: 'var(--panel2)', borderRadius: '10px', border: '1px solid var(--line)' } }, h('div', { style: { font: '700 20px var(--font)', color: ok ? 'var(--text)' : 'var(--bad)' } }, v), h('div', { class: 'muted', style: { fontSize: '12px' } }, l)))),
        h('div', { class: 'sim-log', style: notes.length ? {} : { display: 'none' }, html: SCS.mdi(notes.join('\n')) }),
        h('table', { class: 'sim-t' }, h('thead', null, h('tr', null, ['Address', 'Role', 'Used for'].map((x) => h('th', null, x)))),
          h('tbody', null, rows.map(([a, r, u]) => h('tr', null, h('td', null, h('code', null, a)), h('td', null, r), h('td', { html: SCS.mdi(u) }))))),
        h('div', { class: 'muted', style: { fontSize: '12.5px' }, html: SCS.mdi('Rule of thumb: **usable = total − 5**. /24 → 251 · /20 → 4,091 · /28 → 11. Range: **/16 to /28**, same for the VPC and each subnet. IPv6 subnets are always **/64** (up to 256 of them in a VPC /56).') }));
    }
    box.append(h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, input, preset('10.16.0.0/16'), preset('10.16.16.0/20'), preset('10.16.1.0/24'), preset('10.16.2.0/28'), preset('10.16.3.0/29')), out);
    draw();
  });

  /* ---------- widget 2: NACL + security-group packet tracer ---------- */
  SCS.registerWidget('d3-packet-tracer', function (box) {
    const { h } = SCS;
    const ANY = '0.0.0.0/0'; const BAD = '203.0.113.9/32';
    const R = (n, act, lo, hi, cidr) => ({ n, act, lo, hi, cidr: cidr || ANY });
    const ALL = [1, 65535];
    const NACLS = {
      default: { label: 'Default NACL (allow all)', in: [R(100, 'allow', 0, 65535)], out: [R(100, 'allow', 0, 65535)] },
      empty: { label: 'Custom NACL, no rules yet', in: [], out: [] },
      mistake: { label: 'Custom: tcp 443 in, tcp 443 out', in: [R(100, 'allow', 443, 443)], out: [R(100, 'allow', 443, 443)] },
      good: { label: 'Custom: 443 in, 1024–65535 out (web server)', in: [R(100, 'allow', 443, 443)], out: [R(100, 'allow', 1024, 65535)] },
      linux: { label: 'Custom: 443 in, 32768–60999 out (Linux-only range)', in: [R(100, 'allow', 443, 443)], out: [R(100, 'allow', 32768, 60999)] },
      egress: { label: 'Custom: 443 out, 1024–65535 in (client)', in: [R(100, 'allow', 1024, 65535)], out: [R(100, 'allow', 443, 443)] },
      deny: { label: 'Custom: deny attacker, allow 443 + ephemeral', in: [R(90, 'deny', 0, 65535, BAD), R(100, 'allow', 443, 443), R(110, 'allow', 1024, 65535)], out: [R(100, 'allow', 443, 443), R(110, 'allow', 1024, 65535)] },
      shadow: { label: 'Broad allow at 100, deny at 110 (shadowed)', in: [R(100, 'allow', 0, 65535), R(110, 'deny', 0, 65535, BAD)], out: [R(100, 'allow', 0, 65535)] },
    };
    const SGS = {
      https: { label: 'Allow tcp 443 from anywhere · outbound all (default)', in: [R(0, 'allow', 443, 443)], out: [R(0, 'allow', 0, 65535)] },
      ssh: { label: 'Allow tcp 22 only · outbound all', in: [R(0, 'allow', 22, 22)], out: [R(0, 'allow', 0, 65535)] },
      none: { label: 'New SG: no inbound rules · outbound all', in: [], out: [R(0, 'allow', 0, 65535)] },
      noout: { label: 'Allow tcp 443 in · NO outbound rules', in: [R(0, 'allow', 443, 443)], out: [] },
    };
    const st = { dir: 'in', ip: '198.51.100.7', port: 443, eph: 41000, nacl: 'good', sg: 'https' };
    const fmtP = (r) => (r.lo === 0 && r.hi === 65535 ? 'all' : r.lo === r.hi ? 'tcp ' + r.lo : 'tcp ' + r.lo + '–' + r.hi);
    const hit = (r, ip, port) => port >= r.lo && port <= r.hi && inCidr(ip, r.cidr);
    const naclEval = (rules, ip, port) => {
      const s = rules.slice().sort((a, b) => a.n - b.n);
      for (const r of s) if (hit(r, ip, port)) return { ok: r.act === 'allow', why: (r.act === 'allow' ? 'Rule **' + r.n + '** ALLOW (' + fmtP(r) + ' · ' + r.cidr + ') matched first.' : 'Rule **' + r.n + '** DENY matched first. Lowest number wins, so evaluation stops here.') };
      return { ok: false, why: 'No rule matched, so the implicit **`*` DENY** applies.' };
    };
    const sgEval = (rules, ip, port) => {
      const m = rules.find((r) => hit(r, ip, port));
      return m ? { ok: true, why: 'An allow rule (' + fmtP(m) + ') matches. Security groups only ever allow.' } : { ok: false, why: 'No allow rule matches. A security group can\'t deny, it just has **nothing that allows** this.' };
    };
    const tracer = h('div'); const tables = h('div');
    const sel = (key, opts, label) => h('label', { style: { display: 'flex', flexDirection: 'column', gap: '3px', fontSize: '12px', color: 'var(--mute)', flex: '1 1 210px' } }, label,
      h('select', { style: { font: '600 13px var(--font)', padding: '6px 8px', borderRadius: '8px', border: '1px solid var(--line)', background: 'var(--bg2)', color: 'var(--text)' }, onchange: (e) => { const v = e.target.value; st[key] = typeof opts[0][0] === 'number' ? +v : v; draw(); } },
        opts.map(([v, l]) => h('option', { value: v, selected: String(v) === String(st[key]) }, l))));
    function ruleTable(title, rules, isNacl) {
      return h('div', { style: { flex: '1 1 240px' } }, h('div', { class: 'muted', style: { fontSize: '12px', margin: '4px 0' } }, title),
        h('table', { class: 'sim-t', style: { margin: 0, fontSize: '12.5px' } }, h('tbody', null,
          rules.length ? rules.slice().sort((a, b) => a.n - b.n).map((r) => h('tr', null, isNacl ? h('td', null, r.n) : null, h('td', { class: r.act === 'allow' ? 'sim-ok' : 'sim-no' }, r.act.toUpperCase()), h('td', null, fmtP(r)), h('td', null, h('code', null, r.cidr))))
            : h('tr', null, h('td', { class: 'muted' }, isNacl ? '(none)' : '(no rules)')),
          isNacl ? h('tr', null, h('td', null, '*'), h('td', { class: 'sim-no' }, 'DENY'), h('td', null, 'all'), h('td', null, h('code', null, ANY))) : null)));
    }
    function draw() {
      const N = NACLS[st.nacl]; const S = SGS[st.sg];
      SCS.clear(tables).append(h('div', { style: { display: 'flex', gap: '14px', flexWrap: 'wrap', marginTop: '6px' } },
        ruleTable('NACL inbound', N.in, true), ruleTable('NACL outbound', N.out, true), ruleTable('SG inbound', S.in, false), ruleTable('SG outbound', S.out, false)));
      const steps = [];
      const push = (where, r, extra) => steps.push({ where, r, extra });
      const isIn = st.dir === 'in';
      const reqPort = isIn ? st.port : 443;
      if (isIn) {
        push('① Request: **NACL inbound** (src ' + st.ip + ' → port ' + reqPort + ')', naclEval(N.in, ip2n(st.ip), reqPort));
        push('② Request: **SG inbound** (port ' + reqPort + ')', sgEval(S.in, ip2n(st.ip), reqPort));
        push('③ Reply: **SG outbound**', { ok: true, why: 'Not evaluated. The SG is **stateful**: the reply to an allowed request is allowed with no rule.' });
        push('④ Reply: **NACL outbound** (→ ' + st.ip + ' port ' + st.eph + ')', naclEval(N.out, ip2n(st.ip), st.eph));
      } else {
        push('① Request: **SG outbound** (→ ' + st.ip + ' port 443)', sgEval(S.out, ip2n(st.ip), 443));
        push('② Request: **NACL outbound** (→ port 443)', naclEval(N.out, ip2n(st.ip), 443));
        push('③ Reply: **NACL inbound** (src ' + st.ip + ' → port ' + st.eph + ')', naclEval(N.in, ip2n(st.ip), st.eph));
        push('④ Reply: **SG inbound**', { ok: true, why: 'Not evaluated. The SG is **stateful**: the reply to an allowed request is allowed with no rule.' });
      }
      let dropped = -1;
      const rows = steps.map((s, i) => {
        if (dropped >= 0) return h('tr', null, h('td', { class: 'muted', html: SCS.mdi(s.where) }), h('td', { class: 'muted' }, '–'), h('td', { class: 'muted' }, 'not reached'));
        if (!s.r.ok) dropped = i;
        return h('tr', null, h('td', { html: SCS.mdi(s.where) }), h('td', { class: s.r.ok ? 'sim-ok' : 'sim-no' }, s.r.ok ? '✓ pass' : '✗ DROP'), h('td', { html: SCS.mdi(s.r.why) }));
      });
      let verdict; let lesson;
      if (dropped < 0) { verdict = '✅ **Connection works** end to end.'; lesson = 'Both directions cleared. Note how the SG needed **one** rule and the NACL needed **two** (request port + ephemeral reply port).';
        if (st.nacl === 'shadow' && st.ip === '203.0.113.9') lesson = 'The attacker got through: rule **100** (allow all) matches first and stops evaluation, so the **deny at 110 is shadowed**. Give the deny a **lower number** than the allow.';
      }
      else {
        const w = steps[dropped].where; const why = steps[dropped].r.why;
        verdict = '⛔ **Dropped at ' + w.replace(/\*\*/g, '').replace(/^[①②③④] /, '') + '**. A VPC Flow Log would show **REJECT**.';
        if (/DENY matched/.test(why)) lesson = 'An explicit NACL **deny** works, but only if it has a **lower number** than any allow that also matches. First match wins.';
        else if (/Reply: \*\*NACL/.test(w)) lesson = '**Requests arrive but responses never come back** is the classic stateless symptom. The NACL needs a rule for the **ephemeral port** the client picked (1024–65535 is the safe range).';
        else if (/SG/.test(w)) lesson = isIn ? 'A security group has no deny. The traffic got this far (the NACL passed it) but nothing allows it. Add an allow rule, or check which SG is on the ENI.' : 'A security group has no deny. Outbound traffic meets the **SG first** (then the NACL), and no outbound rule allows it. A SG with **no outbound rules** blocks outbound-initiated traffic, though replies to allowed inbound requests still pass.';
        else lesson = 'No rule in this NACL matches, so the implicit `*` **deny** drops it. A **custom NACL denies everything** it has no rule for, in **both** directions. The default NACL allows everything.';
      }
      SCS.clear(tracer).append(h('table', { class: 'sim-t' }, h('thead', null, h('tr', null, ['Check', 'Result', 'Why'].map((x) => h('th', null, x)))), h('tbody', null, rows)),
        h('div', { class: 'sim-log', html: SCS.mdi(verdict + '\n' + lesson) }));
    }
    const dirSel = sel('dir', [['in', 'Client → server in the subnet (inbound-initiated)'], ['out', 'Instance → internet service (outbound-initiated)']], 'Who starts the connection?');
    const ipSel = sel('ip', [['198.51.100.7', '198.51.100.7 (normal client / remote server)'], ['203.0.113.9', '203.0.113.9 (the IP the deny rule targets)']], 'Remote IP');
    const portSel = sel('port', [[443, 'tcp 443 (HTTPS)'], [22, 'tcp 22 (SSH)'], [8080, 'tcp 8080']], 'Server port (inbound flows)');
    const ephSel = sel('eph', [[41000, '41000 (Linux client range)'], [62000, '62000 (Windows range)'], [1500, '1500 (low, still “1024–65535”)']], 'Client ephemeral source port');
    const naclSel = sel('nacl', Object.entries(NACLS).map(([k, v]) => [k, v.label]), 'Subnet NACL');
    const sgSel = sel('sg', Object.entries(SGS).map(([k, v]) => [k, v.label]), 'Instance security group');
    // dirSel & friends redraw only the result; rebuild the control rows so selected values stay in sync
    const controls = h('div', { style: { display: 'flex', gap: '10px', flexWrap: 'wrap' } }, dirSel, ipSel, portSel, ephSel);
    const controls2 = h('div', { style: { display: 'flex', gap: '10px', flexWrap: 'wrap', marginTop: '8px' } }, naclSel, sgSel);
    box.append(controls, controls2, tables, tracer,
      h('div', { class: 'muted', style: { fontSize: '12.5px', marginTop: '6px' }, html: SCS.mdi('Try: **Custom: tcp 443 in, tcp 443 out** (the classic mistake) · **Linux-only range** with the Windows client · **Broad allow at 100, deny at 110** with the attacker IP · **No outbound rules** on the SG (still works: stateful).') }));
    draw();
  });

  /* ---------- widget 3: route-table "where does this packet go?" tester ---------- */
  SCS.registerWidget('d3-route-tester', function (box, block) {
    const { h } = SCS;
    const T = { local: 0, static: 1, dx: 2, vpnstatic: 3, vpnbgp: 4 };
    const TL = { local: 'local', static: 'static', dx: 'propagated · Direct Connect BGP', vpnstatic: 'propagated · VPN static', vpnbgp: 'propagated · VPN BGP' };
    const RTS = {
      public: { label: 'Public subnet', rows: [['10.16.0.0/16', 'local', 'local'], ['0.0.0.0/0', 'igw-0a1', 'static']] },
      private: { label: 'Private subnet (NAT + S3 gateway endpoint)', rows: [['10.16.0.0/16', 'local', 'local'], ['0.0.0.0/0', 'nat-0b2', 'static'], ['52.216.0.0/15', 'vpce-s3 (pl-xxxx, illustrative range)', 'static']] },
      peered: { label: 'Private subnet, peered with 10.17.0.0/16', rows: [['10.16.0.0/16', 'local', 'local'], ['10.17.0.0/16', 'pcx-ab', 'static'], ['10.17.5.0/24', 'pcx-ab', 'static'], ['0.0.0.0/0', 'nat-0b2', 'static']] },
      hybrid: { label: 'Hybrid (VGW with route propagation)', rows: [['10.16.0.0/16', 'local', 'local'], ['192.168.0.0/16', 'vgw-0c3', 'dx'], ['192.168.0.0/16', 'vgw-0c3', 'vpnstatic'], ['192.168.0.0/16', 'vgw-0c3', 'vpnbgp'], ['192.168.10.0/24', 'vgw-0c3', 'vpnbgp'], ['192.168.200.0/24', 'vgw-0c3', 'dx'], ['192.168.200.0/24', 'nat-0b2', 'static']] },
    };
    const DESTS = [['10.16.5.9', 'another subnet in this VPC'], ['8.8.8.8', 'a public internet address'], ['52.216.10.4', 'an S3 address (illustrative)'], ['10.17.5.20', 'in the peer VPC, inside the /24'], ['10.17.9.9', 'in the peer VPC, outside the /24'], ['192.168.10.7', 'on-prem inside 192.168.10.0/24'], ['192.168.77.7', 'on-prem, only the /16 covers it'], ['192.168.200.5', 'on-prem, same prefix static + DX']];
    const st = { rt: (block && block.preset) || 'private', dest: (block && block.dest) || '8.8.8.8' };
    const out = h('div');
    const selStyle = { font: '600 13px var(--font)', padding: '6px 8px', borderRadius: '8px', border: '1px solid var(--line)', background: 'var(--bg2)', color: 'var(--text)' };
    const rtSel = h('select', { style: selStyle, onchange: (e) => { st.rt = e.target.value; draw(); } }, Object.entries(RTS).map(([k, v]) => h('option', { value: k, selected: k === st.rt }, v.label)));
    const dSel = h('select', { style: selStyle, onchange: (e) => { st.dest = e.target.value; txt.value = st.dest; draw(); } }, DESTS.map(([v, l]) => h('option', { value: v, selected: v === st.dest }, v + ' · ' + l)));
    const txt = h('input', { type: 'text', value: st.dest, style: Object.assign({ width: '130px', fontFamily: 'var(--mono, monospace)' }, selStyle), oninput: (e) => { st.dest = e.target.value; draw(); } });
    function draw() {
      const rows = RTS[st.rt].rows.map(([cidr, tgt, type]) => ({ cidr, tgt, type, c: parseCidr(cidr) }));
      const d = ip2n(st.dest);
      SCS.clear(out);
      if (d == null) { out.append(h('div', { class: 'sim-log' }, 'Enter a valid IPv4 destination address.')); return; }
      const m = rows.filter((r) => d >= r.c.net && d < r.c.net + r.c.size);
      m.sort((a, b) => (b.c.p - a.c.p) || (T[a.type] - T[b.type]));
      const win = m[0];
      let why;
      if (!win) why = '⛔ **No route matches.** The packet is dropped (no route to host). There is no implicit default route.';
      else {
        const same = m.filter((r) => r.c.p === win.c.p);
        why = '➡ Goes to **' + win.tgt + '**. ' + (same.length > 1 ? 'Several routes share the longest prefix (/' + win.c.p + '), so the tie-break is **static > Direct Connect BGP > VPN static > VPN BGP**: the winner is the ' + TL[win.type] + ' route.' : (m.length > 1 ? 'Several routes match; the **longest prefix (/' + win.c.p + ')** wins, regardless of order.' : 'Only one route matches.'));
      }
      out.append(h('table', { class: 'sim-t' }, h('thead', null, h('tr', null, ['Destination', 'Target', 'Type', 'Matches ' + st.dest + '?'].map((x) => h('th', null, x)))),
        h('tbody', null, rows.map((r) => { const ma = m.includes(r); return h('tr', { style: r === win ? { background: 'color-mix(in srgb, var(--good) 16%, transparent)' } : {} }, h('td', null, h('code', null, r.cidr)), h('td', null, r.tgt), h('td', { class: 'muted' }, TL[r.type]), h('td', { class: r === win ? 'sim-ok' : ma ? '' : 'muted' }, r === win ? '✓ WINS' : ma ? 'matches, loses' : 'no')); }))),
        h('div', { class: 'sim-log', html: SCS.mdi(why) }));
    }
    box.append(h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, rtSel, dSel, txt), out);
    draw();
  });

  SCS.registerDomain({
    id: 'd3',
    tagline: 'Who can reach what, and by which path. Filters (SG, NACL), the way out (IGW, NAT), private paths to AWS (endpoints), hybrid links, and the edge. The exam asks "where is it dropped?" and "which connection type?" more than it asks for syntax.',

    overview: [
      {
        t: 'mindmap', title: 'Infrastructure Security at a glance', center: 'Infrastructure Security', branches: [
          {
            label: 'VPC fabric', children: [
              { label: 'Subnet = 1 AZ', note: 'VPC is **regional**, a subnet is **zonal**. 5 reserved IPs per subnet. /16 to /28.' },
              { label: 'Route tables', note: 'Every subnet has exactly one. **Longest prefix wins**. `local` route is automatic.' },
              { label: 'DHCP option sets', note: 'Immutable. Create a new set and associate it. Custom DNS **bypasses** the Resolver.' },
              'VPC router (+1)',
            ],
          },
          {
            label: 'Packet filters', children: [
              { label: 'Security group', note: '**Stateful**, ENI-level, allow-only, can reference SGs.' },
              { label: 'NACL', note: '**Stateless**, subnet-level, allow **and deny**, lowest number first. Needs **ephemeral ports** for replies.' },
              { label: 'Network Firewall', note: 'Part 2 (d3b): stateful inspection, IPS, domain lists.' },
              { label: 'Firewall Manager', note: 'Part 2 (d3b): pushes rules to every account.' },
            ],
          },
          {
            label: 'Way out and in', children: [
              { label: 'IGW', note: '1 per VPC. Static 1:1 NAT for IPv4. No NAT for IPv6.' },
              { label: 'NAT Gateway', note: 'Outbound-only IPv4. **No SG.** One per AZ for HA.' },
              { label: 'Egress-only IGW', note: 'Outbound-only **IPv6**.' },
              { label: 'Bastion / SSM', note: 'Session Manager = no inbound ports, no keys, IAM, logged.' },
            ],
          },
          {
            label: 'Hybrid', children: [
              { label: 'Site-to-Site VPN', note: 'IPsec over the internet. Up in under an hour. ~1.25 Gbps per tunnel.' },
              { label: 'Direct Connect', note: 'Private circuit, consistent latency, **not encrypted**. Weeks to provision.' },
              { label: 'Client VPN', note: 'OpenVPN for individual users. Routes **and** authorization rules.' },
              { label: 'Transit Gateway', note: 'Hub-and-spoke, transitive routing, ECMP for VPN.' },
            ],
          },
          {
            label: 'Private AWS access', children: [
              { label: 'Gateway endpoint', note: 'S3 + DynamoDB only. Route table entry. Free. No SG.' },
              { label: 'Interface endpoint', note: 'ENI + SG (PrivateLink). Reachable from on-prem / peering / TGW.' },
              { label: 'Endpoint policy', note: 'Filters, never grants.' },
              { label: 'Resolver + DNS Firewall', note: 'Inbound / outbound endpoints for hybrid DNS. DNS Firewall blocks bad lookups.' },
            ],
          },
          {
            label: 'Edge (part 2)', children: [
              { label: 'CloudFront', note: 'OAC, signed URLs / cookies, field-level encryption, Lambda@Edge. Written in the d3b topics.' },
              { label: 'Shield + WAF', note: 'Standard = free L3/L4. Advanced adds L7, SRT, cost protection.' },
              { label: 'EBS / EC2 hardening', note: 'Encrypt, sanitise, patch (Patch Manager), golden AMIs.' },
              { label: 'DNSSEC', note: 'Signing (our domain) vs validation (our resolver).' },
            ],
          },
        ],
      },
      {
        t: 'decision', title: 'Which connection do I pick?', start: 'start', nodes: {
          start: { q: 'What are you connecting?', opts: [{ l: 'A VPC to S3 / DynamoDB, privately', to: 's3' }, { l: 'A VPC to another AWS service, privately', to: 'iface' }, { l: 'Private subnet to the internet', to: 'egress' }, { l: 'On-premises to AWS', to: 'hybrid' }, { l: 'Remote employees', to: 'cvpn' }, { l: 'VPC to VPC', to: 'multi' }] },
          s3: { q: 'Only from inside the VPC (not on-prem / peering / TGW)?', opts: [{ l: 'Yes', to: 'gw' }, { l: 'No, on-prem or a peered / TGW network needs it too', to: 'iface' }] },
          gw: { answer: 'Gateway endpoint', why: 'Route table entry (prefix list), free, automatic HA, no security group. S3 and DynamoDB only.' },
          iface: { answer: 'Interface endpoint (PrivateLink)', why: 'ENI with a private IP in your subnet, needs a security group allowing 443, one subnet per AZ for HA. Works from on-premises, peering and Transit Gateway. Turn on Private DNS for no code changes.' },
          egress: { q: 'IP version?', opts: [{ l: 'IPv4', to: 'nat' }, { l: 'IPv6', to: 'eigw' }] },
          nat: { answer: 'NAT Gateway (one per AZ)', why: 'Managed, outbound-only. No security group (use NACLs and instance SGs). Use a NAT instance only if you need an SG on the NAT, port forwarding or a bastion.' },
          eigw: { answer: 'Egress-only internet gateway', why: 'IPv6 only, stateful, regionally resilient, route ::/0. A plain IGW would allow inbound IPv6.' },
          hybrid: { q: 'What matters most?', opts: [{ l: 'Needed this week / cheapest / encrypted by default', to: 'vpn' }, { l: 'Consistent latency or big steady bandwidth', to: 'dx' }, { l: 'Consistent latency AND encryption', to: 'dxenc' }] },
          vpn: { answer: 'Site-to-Site VPN', why: 'Up in under an hour, IPsec over the internet, two tunnels, ~1.25 Gbps per tunnel. Use BGP for failover and load sharing.' },
          dx: { answer: 'Direct Connect', why: 'Private circuit, consistent latency, weeks to provision. Not encrypted by default. Add a VPN as a cheap backup (DX routes are preferred).' },
          dxenc: { answer: 'DX + VPN over a Public VIF, or MACsec', why: 'Direct Connect is private, not encrypted. MACsec (layer 2, dedicated 10/100/400 Gbps) or an IPsec VPN over DX adds encryption.' },
          cvpn: { answer: 'Client VPN', why: 'Managed OpenVPN for individual devices. Needs a server certificate, a client CIDR, routes **and** authorization rules. Zero-trust per-request web access instead → Verified Access.' },
          multi: { q: 'How many VPCs, and do you need transitive routing?', opts: [{ l: 'A couple, cheapest, highest throughput', to: 'peer' }, { l: 'Many VPCs and/or on-prem, transitive, central inspection', to: 'tgw' }, { l: 'Expose one service to many consumers (overlapping CIDRs OK)', to: 'pl' }] },
          peer: { answer: 'VPC peering', why: 'No hourly fee, no extra hop. Not transitive, no overlapping CIDRs, routes on both sides.' },
          tgw: { answer: 'Transit Gateway', why: 'Hub-and-spoke with transitive routing, route-table segmentation, ECMP for VPN, appliance mode for inspection VPCs.' },
          pl: { answer: 'PrivateLink endpoint service (behind an NLB)', why: 'One-direction access to a single service. No peering needed, overlapping CIDRs are fine.' },
        },
      },
    ],

    topics: [
      /* ============ 1. VPC fabric ============ */
      {
        id: 'd3-vpc-basics', title: 'VPC, subnets, DHCP and the VPC router', difficulty: 1,
        summary: 'Regional VPC, zonal subnets, 5 reserved IPs, immutable DHCP option sets, and the router that follows your route tables.',
        tags: ['VPC', 'subnet', 'DHCP', 'router', 'CIDR'],
        blocks: [
          {
            t: 'overview',
            what: 'A **VPC (Virtual Private Cloud)** is your own isolated, private network inside one AWS Region, where private services like EC2 and RDS run. You carve its address range (a **CIDR block**, e.g. `10.16.0.0/16`) into **subnets**, each living in one Availability Zone. A built-in **VPC router** moves traffic between subnets by following **route tables**, and **DHCP** hands every instance its IP address, gateway and DNS server.',
            why: 'Nothing gets in or out of a VPC until you add a path, so you decide exactly what is reachable. It is the foundation that every other network control builds on.',
            how: [
              'Pick a CIDR block for the VPC (**/16 to /28**). The VPC spans every AZ in the Region.',
              'Split it into **subnets**, each inside exactly one AZ, and launch resources into them.',
              'Each subnet uses one **route table**. The router (the subnet\'s **+1 address**) follows it, and a built-in `local` route lets subnets talk to each other.',
              'At boot, **DHCP** gives the instance its private IP, default gateway and DNS server (from the VPC\'s DHCP option set).',
              'To reach anything outside the VPC, you add a route to a gateway (IGW, NAT, VPN, peering...). The next topics cover those.',
            ],
            recall: 'A VPC is regional and isolated by default, a subnet is zonal, the router just follows route tables, and leaving the VPC needs a gateway you add yourself.',
            terms: [
              ['CIDR block', 'an IP range written as address/prefix, e.g. 10.16.0.0/16 = 65,536 addresses'],
              ['Route table', 'a list of destination → target rules that the router follows'],
              ['DHCP', 'protocol that auto-assigns IP, gateway and DNS to a booting instance'],
              ['AZ', 'Availability Zone: one isolated data-centre group inside a Region'],
            ],
            related: [['d3-internet-paths', 'the gateways that connect a VPC outward'], ['d3-sg-nacl', 'the firewalls inside the VPC'], ['d3-dns', 'the DNS server at VPC +2']],
          },
          {
            t: 'diagram', title: 'Anatomy of a VPC', caption: 'Click nodes for the exam angle. Nothing leaves the VPC until you add a gateway, and public services (S3, DynamoDB) sit **outside** every VPC.',
            spec: {
              cols: 4, rows: 3,
              groups: [{ x: 0, y: 0, w: 3, h: 3, kind: 'vpc', label: 'VPC 10.16.0.0/16 · one Region, all AZs' }],
              nodes: [
                { id: 'ec2', x: 0, y: 0, label: 'EC2', sub: 'subnet A · AZ a · /20', icon: '🖥️', kind: 'service', note: 'A subnet lives in **exactly one AZ** and its range must sit inside the VPC CIDR. Subnet A is 10.16.16.0/20.' },
                { id: 'db', x: 0, y: 2, label: 'RDS', sub: 'subnet B · AZ b · /20', kind: 'store', shape: 'cyl', note: 'Another subnet, another AZ. Subnets in the same VPC talk to each other **by default** through the router.' },
                { id: 'rt', x: 1, y: 1, label: 'VPC router', sub: 'subnet +1 · route tables', kind: 'd3', note: 'AWS-managed, highly available in every AZ. It has an interface at the **+1 address of every subnet** (the default gateway). It just follows route tables: **most specific route wins**.' },
                { id: 'igw', x: 2, y: 1, label: 'Internet gateway', sub: '1 per VPC', kind: 'gate', note: 'The border to the AWS public zone and the internet. The router decides where traffic goes; the IGW is only one possible target.' },
                { id: 'pub', x: 3, y: 0, label: 'AWS public zone', sub: 'S3 · DynamoDB · SNS · SQS', icon: '☁️', kind: 'actor', note: 'Public services are **not inside a VPC**. EC2 reaches them via the IGW (stays on the AWS network) or a VPC endpoint.' },
                { id: 'net', x: 3, y: 2, label: 'Internet', icon: '🌐', kind: 'actor' },
              ],
              edges: [
                { from: 'ec2', to: 'rt', label: 'local', dir: '<->' },
                { from: 'db', to: 'rt', label: 'local', dir: '<->' },
                { from: 'rt', to: 'igw', label: '0/0→igw' },
                { from: 'igw', to: 'pub' }, { from: 'igw', to: 'net' },
              ],
            },
          },
          { t: 'callout', kind: 'memo', title: 'Two sizes of "where it lives"', md: '**VPC = regional** (spans every AZ). **Subnet = zonal** (one AZ, never two). Public services (S3, DynamoDB) live **outside** every VPC. An EC2 instance with a public IP is still a **private-zone** resource, reachable only because the IGW translates its address.' },
          { t: 'widget', id: 'd3-cidr-calc', title: '🎮 Try it: subnet CIDR and the 5 reserved addresses' },
          {
            t: 'facts', title: 'Must-knows', items: [
              'VPC CIDR **/16 (largest) to /28 (smallest)**. Out of addresses? Add a **secondary CIDR**, never rebuild.',
              'IPv6: optional **/56** per VPC, **/64** per subnet. AWS IPv6 addresses are **publicly routable** (no RFC 1918-style private range).',
              '**Router = +1, DNS = +2** (also the VPC base +2). The router and the **default gateway are the same thing**.',
              'Each subnet has **exactly one** route table (main by default). Associating a custom one replaces the main one for that subnet.',
              '`enableDnsSupport` (master switch, on) and `enableDnsHostnames` (off in a new VPC) are **VPC** settings. Public DNS names, interface-endpoint Private DNS and private hosted zones need **both**.',
              'Tenancy: **Default** or **Dedicated** (compliance, extra cost). A dedicated VPC puts every instance on dedicated hardware.',
            ],
          },
          {
            t: 'compare', title: 'DHCP option sets: what you can and cannot change', cols: ['Setting', 'Who controls it', 'Note'], rows: [
              ['IP address, mask, **default gateway**', 'AWS only', 'The gateway is subnet +1. Not an option-set setting.'],
              ['DNS servers, domain name, NTP, NetBIOS', '**You**, via a DHCP option set', 'Default: `AmazonProvidedDNS` (Route 53 Resolver at VPC +2).'],
              ['Editing an option set', '**Impossible**', 'Create a **new** set and associate it. Instances pick it up when their **lease renews**.'],
              ['Sets per VPC', 'One at a time', 'One set can serve **many** VPCs.'],
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['/16 to /28', 'VPC and subnet CIDR range'], ['5', 'reserved IPs per subnet'], ['251', 'usable IPs in a /24'], ['11', 'usable IPs in a /28'], ['/56 → /64', 'IPv6 block per VPC → per subnet']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['The VPC has run out of IP addresses', 'Add a **secondary CIDR** block (no rebuild)'],
              ['How many usable IPs in a /24 subnet?', '**251** (256 − 5 reserved)'],
              ['Instances resolve DNS but have no DNS hostnames', '`enableDnsHostnames` is **off** (separate from `enableDnsSupport`)'],
              ['Change the NTP or DNS server for the whole VPC', 'Create a **new DHCP option set** and associate it. Existing ones can\'t be edited'],
              ['New option set attached, instances still use the old DNS server', 'They haven\'t **renewed their DHCP lease** yet'],
              ['Custom DNS servers set in the DHCP option set: what is lost?', 'The **Route 53 Resolver**: no Resolver query logging, no DNS Firewall, no GuardDuty DNS visibility'],
              ['Does VPC A reach VPC B in the same account by default?', '**No.** VPCs are isolated by default (peering / TGW / PrivateLink needed)'],
              ['A subnet that spans two AZs', '**Impossible.** Create one subnet per AZ'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['A /8 or /30 VPC is possible', 'Only **/16 to /28**.'],
              ['"IPv6 in a VPC is private like RFC 1918"', 'AWS IPv6 addresses are **public**. Route tables and SGs decide reachability.'],
              ['Subnets in a VPC are isolated from each other', 'They talk by default through the router. Isolation is between **VPCs**.'],
              ['The router is something you create and size', 'AWS-managed, HA in every AZ. Not a single point of failure.'],
              ['The OS knows the instance public IP', 'No: the ENI only holds the private IP. The **IGW** maps it.'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md'], sections: ['Public and Private AWS Services', 'VPCs', 'VPC Subnets and Multi-Tier VPC Implementation', 'DHCP in VPC', 'VPC Router'] },
        ],
      },

      /* ============ 2. internet paths ============ */
      {
        id: 'd3-internet-paths', title: 'Internet paths: IGW, egress-only IGW and NAT', difficulty: 2,
        summary: 'Which gateway gives which direction, which IP version, and which resilience model. Plus the route-table logic that picks the path.',
        tags: ['IGW', 'NAT', 'egress-only', 'route table'],
        blocks: [
          {
            t: 'overview',
            what: 'Gateways that connect a VPC to the internet. An **internet gateway (IGW)** gives resources that have a public IP two-way internet access. A **NAT gateway** lets private IPv4 instances start outbound connections but blocks inbound-initiated ones, by sharing its own public IP (**source NAT**). An **egress-only internet gateway** does the same outbound-only job for IPv6. A **NAT instance** is the older, self-managed EC2 version of a NAT gateway.',
            why: 'Private instances still need to fetch patches or call APIs, but should never be reachable from the internet. These gateways give one-way or two-way access on purpose.',
            how: [
              'Attach an **IGW** and route `0.0.0.0/0 → igw`. An instance with a public IPv4 can then reach the internet, and the IGW swaps its private and public address.',
              'For private IPv4 subnets, put a **NAT gateway** in a public subnet and route `0.0.0.0/0 → nat` from the private subnets.',
              'The NAT gateway rewrites each packet\'s source to its own **Elastic IP**, remembers the connection, and sends replies back to the right instance.',
              'For IPv6 every address is public, so route `::/0 → egress-only IGW`. It allows outbound and denies inbound-initiated traffic.',
              'For AZ resilience, run **one NAT gateway per AZ**, each with its own route table.',
            ],
            recall: 'Internet access needs an IGW route AND a public IP on the instance (a "public subnet" is just the route). NAT Gateway = IPv4 outbound-only (per AZ, no SG). Egress-only IGW = IPv6 outbound-only.',
            terms: [
              ['NAT', 'network address translation: rewriting source or destination IPs in transit'],
              ['Source NAT', 'many private IPs share one public IP for outbound traffic'],
              ['Elastic IP', 'a static public IPv4 address that stays yours until you release it'],
            ],
            needs: [['d3-vpc-basics', 'subnets and route tables']],
            related: [['d3-endpoints', 'private path to S3 without NAT'], ['d3-sg-nacl', 'a NAT instance can have an SG; a NAT gateway cannot'], ['d3-multi-vpc', 'central egress VPC behind a TGW']],
          },
          {
            t: 'diagram', title: 'IGW: static 1:1 NAT (IPv4)', caption: 'Use **▶ Step**. The instance **never knows** its public IP; the IGW swaps addresses at the border.',
            spec: {
              cols: 4, rows: 3,
              nodes: [
                { id: 'ec2', x: 0, y: 1, label: 'EC2', sub: 'sees only 10.16.16.20', icon: '🖥️', kind: 'service', note: '`ifconfig` shows the **private** IP only. The public IPv4 exists only in the IGW mapping.' },
                { id: 'igw', x: 1.5, y: 1, label: 'Internet gateway', sub: 'private ⇔ public', kind: 'gate', note: 'Holds the **1:1 mapping** 10.16.16.20 ⇔ 43.250.192.20. Free; data transfer and public IPv4 are charged. **1 IGW per VPC**, regionally resilient.' },
                { id: 'net', x: 3, y: 1, label: 'Internet host', sub: '8.8.8.8', kind: 'actor', icon: '🌐' },
              ],
              edges: [
                { from: 'ec2', to: 'igw', n: 1, label: 'src 10.16.16.20', say: 'The instance sends to 8.8.8.8 with its **private** source address. The route `0.0.0.0/0 → igw` sends it to the IGW.' },
                { from: 'igw', to: 'net', n: 2, label: 'src 43.250.192.20', say: 'The IGW **rewrites the source** to the instance\'s public IPv4 and forwards it.' },
                { from: 'net.b', to: 'igw.b', n: 3, style: 'dash', label: 'dst 43.250.192.20', mid: 44, say: 'The reply comes back addressed to the **public** IP.' },
                { from: 'igw.t', to: 'ec2.t', n: 4, style: 'dash', label: 'dst 10.16.16.20', mid: -44, say: 'The IGW **rewrites the destination** back to the private IP and delivers it. Same mapping works for inbound-initiated connections.' },
              ],
            },
          },
          {
            t: 'diagram', title: 'Outbound-only: NAT Gateway (IPv4) vs egress-only IGW (IPv6)', caption: 'Both let instances **start** connections and block inbound-initiated ones. Different IP version, different resilience.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'p4', x: 0, y: 0, label: 'Private EC2', sub: 'IPv4 only', icon: '🖥️', kind: 'service' },
                { id: 'nat', x: 2, y: 0, label: 'NAT Gateway', sub: 'public subnet · Elastic IP', kind: 'gate', note: 'Many-to-one **source NAT**. **No security group.** Per-AZ resilient: **one per AZ + a route table per AZ** for region resilience. 5 → 100 Gbps. Billed hourly + per GB.' },
                { id: 'net', x: 4, y: 1, label: 'Internet', icon: '🌐', kind: 'actor' },
                { id: 'p6', x: 0, y: 2, label: 'EC2', sub: 'public IPv6 address', icon: '🖥️', kind: 'service', note: 'AWS IPv6 addresses are **all public**, so "private by omission" does not exist. The egress-only IGW restores it.' },
                { id: 'eigw', x: 2, y: 2, label: 'Egress-only IGW', sub: 'IPv6 only · no NAT', kind: 'gate', note: '**Stateful**, free, **regionally resilient** (one per VPC), route `::/0`. Not deployed in a subnet. Keeps the real IPv6 source.' },
                { id: 'atk', x: 4, y: 2, label: 'Inbound attempt', sub: 'from the internet', kind: 'danger', icon: '😈' },
              ],
              edges: [
                { from: 'p4', to: 'nat', label: '0/0 → nat' },
                { from: 'nat', to: 'net', label: 'src = EIP' },
                { from: 'p6', to: 'eigw', label: '::/0 → eigw' },
                { from: 'eigw', to: 'net', label: 'real src' },
                { from: 'atk', to: 'eigw', style: 'danger dash', label: 'denied' },
              ],
            },
          },
          {
            t: 'compare', title: 'Four ways out', cols: ['', 'IGW', 'NAT Gateway', 'NAT instance', 'Egress-only IGW'], rows: [
              ['IP version', 'IPv4 + IPv6', 'IPv4', 'IPv4', '**IPv6**'],
              ['Inbound-initiated', '**Allowed** (if public IP + SG/NACL)', 'Never', 'Never (unless port forwarding)', 'Denied'],
              ['Translation', '1:1 static (v4), none (v6)', 'Many:1 source NAT', 'Many:1 source NAT', 'None'],
              ['Security group', 'n/a', '**No**', '**Yes**', 'n/a'],
              ['Resilience', 'Regional, automatic', '**Per AZ**: one per AZ', 'Manual (scripts)', 'Regional, automatic'],
              ['Sits in', 'VPC border', 'Public subnet (a private NAT Gateway: private subnet)', 'Public subnet', 'VPC border (not a subnet)'],
              ['Cost', 'Free (data + public IPv4 charged)', 'Hourly + per GB', 'EC2 cost', 'Free (data charged)'],
              ['Special', '1 per VPC', 'Private NAT variant (overlapping CIDRs)', '**Disable source/dest check**; AMI is end-of-life', 'Route `::/0`'],
            ],
          },
          { t: 'widget', id: 'd3-route-tester', title: '🎮 Try it: where does this packet go?' },
          {
            t: 'flow', title: 'Make a subnet public: six steps (a "public subnet" is not a setting)', steps: [
              { label: 'Create the IGW', detail: 'One per VPC.' },
              { label: 'Attach it to the VPC', detail: 'Separate step. Detach fails while public IPs / EIPs are still in use.' },
              { label: 'Create a custom route table', detail: 'Leave the main one private.' },
              { label: 'Associate it with the subnet', detail: 'A subnet has exactly one route table.' },
              { label: 'Add default routes', detail: '`0.0.0.0/0 → igw` **and** `::/0 → igw` for IPv6.' },
              { label: 'Auto-assign public IPv4', detail: 'Or an Elastic IP. **Route + public IP are both required.**' },
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              '**Auto-assigned public IPv4** changes on stop/start. An **Elastic IP** persists. All public IPv4 addresses are charged hourly.',
              '**NAT Gateway:** primary EIP **can\'t be changed**. 55,000 concurrent connections per destination (each secondary IP adds 55,000). `ErrorPortAllocation` = port exhaustion. 350 s idle timeout (`IdleTimeoutCount`).',
              '**NAT instance:** disable **source/destination check** or packets are dropped; it must be in a public subnet; route target is the instance/ENI.',
              'A NAT Gateway **can\'t be shared** with peered VPCs or on-prem. Use a central egress VPC behind a Transit Gateway.',
              '**Private NAT Gateway:** no EIP, no internet. Translates to its own private IP to reach other VPCs / on-prem when **CIDRs overlap**.',
              'Gateway route tables (edge association on the IGW) steer **inbound** traffic through a firewall endpoint first.',
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['5 → 100 Gbps', 'NAT Gateway bandwidth (automatic)'], ['55,000', 'connections per destination (per IP)'], ['~900 /s', 'new connections to one destination'], ['350 s', 'NAT Gateway idle timeout'], ['1024–65535', 'ports NAT Gateway uses for translation'], ['1', 'IGW per VPC (hard limit)'], ['5', 'Elastic IPs per Region (default)']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Private instances need outbound IPv4 internet, no inbound', '**NAT Gateway** in a public subnet, route `0.0.0.0/0 → nat`'],
              ['Outbound-only internet for **IPv6** instances', '**Egress-only IGW**, route `::/0 → eigw`'],
              ['Survive the loss of an AZ and keep internet egress', '**One NAT Gateway per AZ** + a route table per AZ pointing at its own NAT'],
              ['Filter NAT traffic with a security group', '**NAT instance** (a NAT Gateway can\'t have an SG)'],
              ['Private instance can\'t get out through a NAT instance', '**Source/destination check** still enabled (then route table, SG, NACL)'],
              ['Huge S3 data-transfer bill through the NAT Gateway', '**Gateway endpoint** for S3 (free, off the NAT)'],
              ['Reach another network whose CIDR overlaps ours', '**Private NAT Gateway**'],
              ['Public IP must survive stop/start', '**Elastic IP**'],
              ['Inspect inbound internet traffic before it reaches the subnet', '**Gateway route table** on the IGW → firewall endpoint'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Attach a security group to the NAT Gateway', '**Impossible.** Use NACLs on its subnet and SGs on the instances.'],
              ['A route to the IGW makes the subnet public', 'The instance also needs a **public IPv4** (or EIP).'],
              ['One NAT Gateway is region-resilient', 'It is **AZ**-resilient only. AZ failure tolerance = one per AZ.'],
              ['Egress-only IGW handles IPv4', '**IPv6 only.** NAT Gateway is the IPv4 equivalent.'],
              ['A plain IGW satisfies "outbound-only IPv6"', 'A plain IGW allows **inbound** IPv6 too.'],
              ['A (public) NAT Gateway in a private subnet', 'Broken: it has **no path to the IGW**. Only a **private** NAT Gateway lives in a private subnet, and it has no internet access.'],
              ['Flow Logs show the NAT\'d public IP', 'For IGW-NAT\'d traffic they log the **private** IP.'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['Internet Gateway (IGW) Ipv4 and IPv6', 'Egress Only Internet gateway', 'NAT Instance - In-Depth', 'NAT Gateway', 'VPC Router (route tables)'] },
        ],
      },

      /* ============ 3. SG vs NACL ============ */
      {
        id: 'd3-sg-nacl', title: 'Security groups vs NACLs: where is it dropped?', difficulty: 3,
        summary: 'Stateful vs stateless, evaluation order, ephemeral return ports, and the one control that can deny.',
        tags: ['security group', 'NACL', 'stateful', 'ephemeral ports'],
        blocks: [
          {
            t: 'overview',
            what: 'Two VPC firewalls. A **security group (SG)** is a **stateful** firewall attached to an instance\'s network interface (**ENI**), with allow rules only. A **network ACL (NACL)** is a **stateless** firewall on a subnet boundary, with ordered allow **and deny** rules. Stateful means the firewall remembers a connection, so a reply to an allowed request gets back automatically. Stateless means every packet is judged alone.',
            why: 'Defence in depth: SGs give fine-grained, per-resource access, while the NACL is a coarse subnet-level backstop that can explicitly block a bad IP.',
            how: [
              'A client sends a request to the server\'s port (e.g. 443) from a random high **ephemeral** source port.',
              'Inbound, the subnet\'s **NACL** is checked first, then the ENI\'s **security group**.',
              'The SG records the allowed connection, so the reply is allowed back with **no outbound rule**.',
              'Outbound, the reply passes the SG, then the NACL. The NACL has no memory, so it needs its own rule for the client\'s ephemeral port.',
              'NACL rules run **lowest number first**; the first match wins, and anything unmatched is denied.',
            ],
            recall: 'SG = stateful, allow-only, on the ENI. NACL = stateless, allow + deny, on the subnet, and it needs an outbound rule for the return ephemeral ports (1024–65535).',
            terms: [
              ['ENI', 'Elastic Network Interface: the virtual network card that an instance\'s IPs and SGs attach to'],
              ['Ephemeral port', 'temporary high port a client picks as the source of a connection'],
              ['Stateful / stateless', 'remembers connections / treats each packet on its own'],
              ['Implicit deny', 'traffic that matches no allow rule is dropped'],
            ],
            needs: [['d3-vpc-basics', 'subnets and ENIs']],
            related: [['d1-flowlogs', 'shows ACCEPT / REJECT decisions'], ['d2-ec2', 'NACL deny cuts an attacker\'s connection'], ['d3-network-firewall', 'deeper traffic inspection']],
          },
          {
            t: 'diagram', title: 'A web request and its reply through NACL and SG', caption: 'Use **▶ Step**. **Inbound: NACL → SG. Outbound: SG → NACL.** The NACL needs a rule for the reply; the SG does not.',
            spec: {
              cols: 5, rows: 2,
              groups: [{ x: 2, y: 0, w: 3, h: 2, kind: 'subnet', label: 'Subnet (NACL boundary)' }],
              nodes: [
                { id: 'cl', x: 0, y: 0, label: 'Client', sub: '198.51.100.7 : 41000', kind: 'actor', icon: '💻', note: 'Picks a random **ephemeral source port** (here 41000). The reply will be addressed to that port.' },
                { id: 'igw', x: 1, y: 0, label: 'IGW', kind: 'gate' },
                { id: 'ni', x: 2, y: 0, label: 'NACL inbound', sub: 'allow tcp 443', kind: 'd3', note: 'Stateless. Matches source IP + **destination port**. Lowest rule number first, first match wins, then implicit `*` deny.' },
                { id: 'si', x: 3, y: 0, label: 'SG inbound', sub: 'allow tcp 443', kind: 'gate', note: 'Stateful and allow-only. The allowed request is **tracked**.' },
                { id: 'ec2', x: 4, y: 0, label: 'Web server', icon: '🖥️', kind: 'service' },
                { id: 'so', x: 4, y: 1, label: 'SG outbound', sub: 'reply tracked: no rule', kind: 'gate', note: 'The reply is allowed **automatically**. Even a SG with **no outbound rules** returns replies to allowed requests.' },
                { id: 'no', x: 3, y: 1, label: 'NACL outbound', sub: 'allow 1024–65535', kind: 'd3', note: 'Stateless: the reply is a **new** packet to **port 41000**. Without an ephemeral-port rule here, "requests arrive but replies never come back".' },
              ],
              edges: [
                { from: 'cl', to: 'igw', n: 1, label: ':443', say: 'The client sends to **port 443** from ephemeral port 41000.' },
                { from: 'igw', to: 'ni', n: 2, say: 'The packet reaches the subnet boundary. **NACL inbound** is checked first.' },
                { from: 'ni', to: 'si', n: 3, say: 'NACL allows tcp/443 → next the **security group** on the ENI.' },
                { from: 'si', to: 'ec2', n: 4, say: 'SG allows tcp/443 and records the connection. The server receives it.' },
                { from: 'ec2', to: 'so', n: 5, say: 'The server replies from 443 to **198.51.100.7:41000**. The SG recognises the connection: **no outbound rule needed**.' },
                { from: 'so', to: 'no', n: 6, label: 'dst :41000', say: 'The **NACL outbound** is stateless: it needs a rule allowing destination port **41000** (i.e. **1024–65535**).' },
                { from: 'no.l', to: 'cl.b', n: 7, style: 'ok', say: 'The reply leaves via the IGW to the client. A missing step-6 rule is the classic one-way failure.' },
              ],
            },
          },
          { t: 'callout', kind: 'memo', title: 'The three things that decide most questions', md: '**1.** SG = stateful, allow-only, on the **ENI**. NACL = stateless, allow **and deny**, on the **subnet**.\n**2.** Stateless means **two rules per flow** and the reply goes to an **ephemeral port (1024–65535)**.\n**3.** Order: **inbound NACL → SG**, **outbound SG → NACL**. Same-subnet traffic never crosses a NACL.' },
          { t: 'widget', id: 'd3-packet-tracer', title: '🎮 Try it: pick a NACL, an SG and a flow, and see where it is dropped' },
          {
            t: 'compare', title: 'Security group vs NACL', cols: ['', 'Security group', 'NACL'], hl: 1, rows: [
              ['Attaches to', '**ENI** (not the instance)', '**Subnet** (1 per subnet, 1 NACL → many subnets)'],
              ['State', '**Stateful**: 1 rule per flow', '**Stateless**: request rule + reply rule'],
              ['Deny rules', '**No** (implicit deny only)', '**Yes**'],
              ['Rule order', 'All evaluated, union applies', 'Lowest number first, **first match wins**'],
              ['Can reference', 'IPs, **other SGs**, itself', 'IP/CIDR only'],
              ['Default', 'New SG: **no inbound**, all outbound', 'Default NACL: **allow all**. Custom NACL: **deny all**'],
              ['Rule removed', 'Open connections **continue**', 'Applies **immediately**'],
              ['Quota', '60 in + 60 out, 5 SGs per ENI (max 16)', '20 in + 20 out (max 40)'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'SG source can be **another SG** ("anything with sg-web attached"): scales with auto scaling. **Self-reference** = cluster nodes, domain controllers.',
              'Multiple SGs on an ENI are **additive**. Adding an SG can never reduce access.',
              'The **default SG** allows all traffic from itself and all outbound. Config rule `vpc-default-security-group-closed` checks it is empty.',
              '**IPv4 and IPv6 need separate rules** in both (`0.0.0.0/0` does not cover `::/0`). No native NACL/SG logging: use **VPC Flow Logs** (REJECT).',
              'Number NACL rules in **increments of 100**. Ephemeral ranges: Linux 32768–60999, Windows 49152–65535, ELB/NAT GW 1024–65535, so allow **1024–65535**.',
              'SG references across a peering work **same-region only** (cross-account: `account-id/sg-id`). Cross-region needs CIDRs.',
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['60 + 60', 'SG rules inbound + outbound (adjustable)'], ['5 (max 16)', 'SGs per ENI'], ['2,500', 'SGs per Region (default)'], ['1,000', 'ceiling: rules × SGs per ENI'], ['20 (max 40)', 'NACL rules per direction'], ['1024–65535', 'safe ephemeral range for return traffic'], ['32768–60999', 'Linux ephemeral range'], ['49152–65535', 'Windows ephemeral range']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Block one IP address or range', '**NACL deny** (security groups can\'t deny)'],
              ['Cut an attacker\'s established connection right now', '**NACL deny**: applies immediately. Removing an SG rule leaves open connections running'],
              ['Requests reach the server but responses never come back', 'NACL missing the **ephemeral port (1024–65535)** outbound rule'],
              ['Only the load balancer may reach the app instances', 'App SG allows the **load balancer\'s SG** as source'],
              ['Cluster nodes with changing IPs must talk to each other', '**Self-referencing** security group'],
              ['Custom NACL created, now nothing works', 'A custom NACL **denies everything** until you add rules (both directions)'],
              ['Allow rule 110 for an IP, deny rule 120 for the same IP: result?', '**Allowed**: lowest number wins, rule 110 matches first'],
              ['Where is inbound traffic filtered first?', 'The **NACL**, then the SG. Outbound: SG then NACL'],
              ['Two instances in the same subnet, NACL blocks them?', '**No.** Same-subnet traffic never crosses a NACL; SGs still apply'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['A security group can deny a bad IP', '**No explicit deny.** Blocking = NACL.'],
              ['The reply needs a rule on port 443', 'The reply goes to the client\'s **ephemeral** port, not 443.'],
              ['Security groups attach to instances', 'They attach to **ENIs**; a multi-ENI instance can have different SGs per interface.'],
              ['Default NACL and custom NACL behave the same', '**Opposites**: default allows all, custom denies all.'],
              ['A broad allow at 100 and a specific deny at 110 blocks the IP', 'First match wins: the deny at 110 is **shadowed**.'],
              ['An IPv4 allow-all covers IPv6', 'IPv6 needs **its own rules**.'],
              ['NACLs can reference security groups', '**CIDR only.**'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['Stateful vs Stateless firewalls', 'Network Access Control Lists (NACL)', 'VPC Security Groups (SG)'] },
        ],
      },

      /* ============ 4. admin access ============ */
      {
        id: 'd3-admin-access', title: 'Admin access: bastion, port forwarding, Session Manager', difficulty: 2,
        summary: 'Reaching private instances. Session Manager is the default right answer; know when a bastion or EC2 Instance Connect wins.',
        tags: ['bastion', 'Session Manager', 'EC2 Instance Connect', 'port forwarding'],
        blocks: [
          {
            t: 'overview',
            what: 'How administrators log in to servers in private subnets. A **bastion host** is a hardened server in a public subnet that acts as the single controlled entry point into the private network. **Port forwarding** relays a port on one machine to a host and port inside a private network. **Session Manager** (part of Systems Manager) and **EC2 Instance Connect** are AWS-native ways in that use IAM instead of long-lived SSH keys. Session Manager (and the EIC Endpoint) need no inbound port from the internet at all.',
            why: 'Private servers have no public path in, yet admins must still reach them. These options give a safe door instead of exposing SSH or RDP on every server.',
            how: [
              '**Bastion:** the admin connects to the bastion\'s public address (port 22/3389, limited to admin IPs), authenticates, then hops to the private instance, whose SG allows only the bastion\'s SG.',
              '**Port forwarding:** a listening port on the bastion (or your laptop) is relayed to an internal host and port, e.g. a private database.',
              '**Session Manager:** the SSM Agent on the instance dials **out** over 443 to Systems Manager. IAM decides who may start a session, so no inbound port is needed.',
              '**EC2 Instance Connect:** IAM pushes a one-time SSH public key (valid about 60 seconds) to the instance.',
              'An **EIC Endpoint** reaches private instances with no public IP.',
            ],
            recall: 'Default answer: Session Manager (no inbound ports, no keys, IAM control, session logging). A bastion is a hardened jumpbox, and never stores private keys.',
            terms: [
              ['Jumpbox', 'any server used to hop between network zones (a bastion is a hardened one)'],
              ['SSM Agent', 'software on the instance that connects out to Systems Manager'],
              ['Port forwarding', 'relaying a listening port to another host and port'],
            ],
            needs: [['d3-vpc-basics', 'private subnets'], ['d3-sg-nacl', 'SG chaining from the bastion']],
            related: [['d3-endpoints', 'SSM interface endpoints when there is no NAT'], ['d3-client-vpn', 'network reach, not an instance shell'], ['d4-roles', 'instance role that SSM needs']],
          },
          {
            t: 'diagram', title: 'Two ways in: bastion (inbound) vs Session Manager (outbound)', caption: 'Use **▶ Step**. Note the **arrow direction** on the Session Manager path: the instance dials **out**.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'admin', x: 0, y: 1, label: 'Admin', sub: 'laptop', icon: '🧑‍💻', kind: 'actor' },
                { id: 'bast', x: 2, y: 0, label: 'Bastion host', sub: 'public subnet · hardened', icon: '🏰', kind: 'warn', note: 'Hardened jump host. Needs an **open inbound port** (22/3389) restricted to the admin CIDR, a public IP (or NLB), patching, and logs shipped off-box. **Never store private keys on it.**' },
                { id: 'p1', x: 4, y: 0, label: 'Private instance', sub: 'SG: 22 from bastion SG', kind: 'service', note: 'Allow the **bastion\'s SG ID**, not its IP: SG chaining survives bastion replacement.' },
                { id: 'ssm', x: 2, y: 2, label: 'Systems Manager', sub: 'Session Manager', kind: 'd3', note: 'IAM decides who may start a session. Native session logging to S3 / CloudWatch (keystrokes). **No inbound ports, no keys, no bastion.**' },
                { id: 'p2', x: 4, y: 2, label: 'Private instance', sub: 'SSM Agent + instance role', kind: 'service', note: 'Needs the **SSM Agent**, a role with `AmazonSSMManagedInstanceCore`, and **outbound 443** to SSM (or the `ssm`, `ssmmessages`, `ec2messages` **interface endpoints** in a no-NAT subnet).' },
              ],
              edges: [
                { from: 'admin', to: 'bast', n: 1, label: ':22 / :3389', say: 'The admin connects to the bastion\'s **public** address. This needs an **inbound** rule restricted to the admin CIDR.' },
                { from: 'bast', to: 'p1', n: 2, label: 'SG chain', say: 'The bastion hops to the private instance. That instance\'s SG allows port 22 **from the bastion\'s security group**.' },
                { from: 'admin', to: 'ssm', n: 3, label: 'IAM + HTTPS', say: 'With Session Manager the admin authenticates with **IAM** over HTTPS. Nothing is opened inbound.' },
                { from: 'p2', to: 'ssm', n: 4, style: 'ok', label: 'agent dials OUT', say: 'The **SSM Agent** on the instance keeps an **outbound** 443 connection to Systems Manager. The session rides that channel.' },
              ],
            },
          },
          {
            t: 'decision', title: 'Which access method?', start: 'start', nodes: {
              start: { q: 'What does the requirement stress?', opts: [{ l: 'No inbound ports, no keys, IAM control, session logging', to: 'ssm' }, { l: 'Reach a private database from my laptop, no inbound ports', to: 'pf' }, { l: 'Short-lived SSH keys pushed by IAM', to: 'eic' }, { l: 'Hardened jump host, perimeter defence, SSH / RDP', to: 'bast' }, { l: 'Zero-trust access to internal web apps (identity + device posture)', to: 'va' }, { l: 'Network-level access for remote staff', to: 'cvpn' }] },
              ssm: { answer: 'Session Manager', why: 'The default correct answer. Needs the agent, an instance role (`AmazonSSMManagedInstanceCore`) and **outbound** 443 or SSM interface endpoints. Native session recording.' },
              pf: { answer: 'Session Manager port forwarding to a remote host', why: '`AWS-StartPortForwardingSessionToRemoteHost` forwards through an instance to e.g. a private RDS. IAM controlled, CloudTrail records the session start.' },
              eic: { q: 'Is the instance in a private subnet with no public IP?', opts: [{ l: 'Yes', to: 'eice' }, { l: 'No, it has a public IP', to: 'eicl' }] },
              eice: { answer: 'EC2 Instance Connect Endpoint', why: 'No inbound port exposure, no public IP, IAM-controlled, goes over a VPC endpoint. CloudTrail records it.' },
              eicl: { answer: 'EC2 Instance Connect', why: 'IAM pushes a one-time key valid ~60 seconds. Still needs port 22 open from the EC2 Instance Connect service range and a public IP. CloudTrail logs the key push only.' },
              bast: { answer: 'Bastion host', why: 'Hardened (hardening is what separates it from a plain jumpbox). SG chaining, MFA or certificates, no stored keys, logs shipped off-box, run in an ASG across AZs.' },
              va: { answer: 'AWS Verified Access', why: 'Zero-trust per-request access to internal web apps with identity and device posture. Not Client VPN.' },
              cvpn: { answer: 'Client VPN', why: 'Network reach for remote workers. It is **not** a replacement for a bastion or Session Manager (no per-instance shell with session logging).' },
            },
          },
          {
            t: 'compare', title: 'The four options side by side', cols: ['', 'Bastion host', 'Session Manager', 'EC2 Instance Connect', 'EIC Endpoint'], hl: 2, rows: [
              ['Inbound port', 'Yes (22/3389)', '**None**', 'Yes (22, from the EIC service range)', '**None from the internet** (instance SG allows 22 from the endpoint\'s SG)'],
              ['Public IP needed', 'Yes (or via NLB)', '**No**', 'Yes', '**No**'],
              ['Auth', 'SSH keys / AD / certs', 'IAM + agent', 'IAM pushes a ~60 s one-time key', 'IAM'],
              ['Session logging', 'Manual (OS logs + CloudWatch agent)', '**Native** (S3 / CloudWatch, keystrokes)', 'CloudTrail logs the key push only', 'CloudTrail'],
              ['Needs', 'Hardening, patching, HA', 'Agent + role + outbound 443 / endpoints', 'Public subnet', 'VPC endpoint'],
            ],
          },
          {
            t: 'layers', title: 'Bastion authentication: worst → best', layers: [
              { label: 'Private keys stored on the bastion', detail: 'Worst. One compromise leaks every internal key.' },
              { label: 'SSH agent forwarding', detail: 'Keys stay on the admin machine, but a compromised bastion can hijack the live agent socket.' },
              { label: 'SSH certificates from an internal CA', detail: 'Short-lived. Expiry limits blast radius.' },
              { label: 'Corporate identity (AD / LDAP) + MFA', detail: 'Central revocation on offboarding. MFA expected for perimeter access.' },
              { label: 'Skip the bastion: Session Manager', detail: 'No keys, no inbound ports, IAM + native logging.' },
            ],
          },
          {
            t: 'table', title: 'Port forwarding: what each flavour is for', cols: ['Method', 'Example', 'Use'], rows: [
              ['**Local** `-L`', '`ssh -L 9000:10.0.1.10:443 bastion`', 'Reach a private DB / intranet from your laptop (the usual exam answer)'],
              ['**Remote** `-R`', '`ssh -R 8080:localhost:80 bastion`', 'Expose something on your machine to the far side'],
              ['**Dynamic** `-D`', '`ssh -D 1080 bastion`', 'SOCKS proxy to reach many private hosts'],
              ['**SSM** port forwarding', '`AWS-StartPortForwardingSession[ToRemoteHost]`', 'Same idea with **no inbound ports and no public IP**, controlled by IAM'],
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['~60 s', 'EC2 Instance Connect key lifetime'], ['22 / 3389', 'SSH / RDP: never open to 0.0.0.0/0'], ['443', 'outbound port Session Manager needs']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Shell access with no inbound ports, no SSH keys, IAM control and session logs', '**Session Manager**'],
              ['Private instance with no NAT, Session Manager can\'t connect', 'Add the **SSM interface endpoints** (`ssm`, `ssmmessages`, `ec2messages`). It needs **outbound**, not inbound'],
              ['Reach a private RDS from a laptop with no inbound ports or public IPs', 'Session Manager **port forwarding to a remote host**'],
              ['SSH keys must be short-lived and issued by IAM', '**EC2 Instance Connect** (~60 s key). Private instance: **EIC Endpoint**'],
              ['Private instance should accept SSH only from the bastion, surviving bastion replacement', 'Source = the **bastion\'s SG ID**'],
              ['Bastion hardening: audit trail an attacker can\'t erase', 'Ship OS logs to **CloudWatch in another account / log group**'],
              ['"Move SSH to port 2222 for security"', '**Not a control.** It only slows scanners'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['A bastion and a jumpbox are the same', 'A bastion is a **hardened** jumpbox. Hardening is the differentiator.'],
              ['Store keys on the bastion for the onward hop', 'Always wrong: use agent forwarding, certificates, or Session Manager.'],
              ['Session Manager needs inbound 22', 'It needs **outbound** 443 (or interface endpoints), never inbound.'],
              ['CloudTrail records what was typed on a bastion', 'Only **Session Manager** gives native session recording.'],
              ['Allow the bastion\'s IP in the app SG', 'Use the **SG ID**: an IP breaks on replacement.'],
              ['A load balancer is port forwarding', 'A load balancer scales traffic. Port forwarding is a one-to-one admin path.'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['Bastion Hosts & Authentication', 'Port Forwarding', 'Admin Access and Hybrid Connectivity (Quick Recap)'] },
        ],
      },

      /* ============ 5. Site-to-Site VPN ============ */
      {
        id: 'd3-vpn', title: 'IPsec and Site-to-Site VPN (VGW, BGP, "tunnel up but silent")', difficulty: 3,
        summary: 'Two tunnels, one CGW, route propagation, route preference, and the three layers that break a VPN.',
        tags: ['VPN', 'IPsec', 'VGW', 'BGP', 'CGW', 'troubleshooting'],
        blocks: [
          {
            t: 'overview',
            what: 'A **Site-to-Site VPN** is an encrypted **IPsec** tunnel over the public internet that joins an on-premises network to a VPC. On the AWS side it ends on a **virtual private gateway (VGW)** attached to one VPC. On-prem it ends on your own router, which AWS knows as a **customer gateway (CGW)**. Every VPN connection has two tunnels, and routes are exchanged either by hand (static) or with **BGP**.',
            why: 'It gives hybrid connectivity in under an hour, encrypted, with no physical circuit to install. That makes it the fast, cheap option and the usual backup for Direct Connect.',
            how: [
              'Create the **customer gateway** object (your router\'s public IP and ASN), then create a **VGW** and attach it to the VPC.',
              'Create the **VPN connection** and download the vendor config file for your router (it holds the pre-shared keys).',
              'When traffic matches the VPN rules, the routers run **IKE Phase 1** (authenticate, agree a secret) then **Phase 2** (build the IPsec keys that carry the data).',
              'Routes arrive by BGP or static entries. Turn on **route propagation** on the VPC route table so subnets learn the on-prem CIDR.',
              'On-prem also needs a **return route** to the VPC CIDR.',
            ],
            recall: 'VPN = IPsec over the internet, two tunnels, ready in under an hour. "Tunnel up but no traffic" is routing (propagation, return route) or SG/NACL, not IPsec.',
            terms: [
              ['IPsec', 'protocol suite that authenticates and encrypts traffic between two peers'],
              ['BGP / ASN', 'dynamic routing protocol / the number that identifies a network in it'],
              ['Route propagation', 'per-route-table switch that auto-adds routes learned from the VGW'],
              ['Pre-shared key', 'shared secret that proves each peer\'s identity'],
            ],
            needs: [['d3-vpc-basics', 'VPC route tables']],
            related: [['d3-direct-connect', 'private circuit; VPN is its backup'], ['d3-multi-vpc', 'Transit Gateway for many VPCs and ECMP'], ['d3-client-vpn', 'individual users, not whole sites']],
          },
          {
            t: 'diagram', title: 'Site-to-Site VPN anatomy', caption: 'Two tunnels land on **two AWS endpoints in different AZs**. One customer gateway device is still a **single point of failure**.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 2, h: 3, kind: 'onprem', label: 'On-premises' }, { x: 2, y: 0, w: 1, h: 3, kind: 'internet', label: 'Public internet' }, { x: 3, y: 0, w: 2, h: 3, kind: 'vpc', label: 'AWS' }],
              nodes: [
                { id: 'srv', x: 0, y: 1, label: 'Servers', sub: '192.168.0.0/16', icon: '🏢', kind: 'actor', note: 'The on-prem network needs a **return route** to the VPC CIDR via the VPN router. A missing return route looks exactly like a firewall drop.' },
                { id: 'cgw', x: 1, y: 1, label: 'Customer gateway', sub: 'router · public IP · ASN', kind: 'service', note: 'Two things: the **physical/virtual router** on-prem, and the **AWS object** describing it (public IP + ASN). Exam questions blur them. You download a **config file** for the device; it contains the **pre-shared keys in plaintext**: treat it as a secret.' },
                { id: 'cgw2', x: 1, y: 2, label: 'Second customer gateway', sub: 'for real HA', kind: 'ghost', note: 'Two tunnels alone are **not** full HA. A second CGW (separate router and ISP) gives **two connections × two tunnels = 4 tunnels**.' },
                { id: 'vgw', x: 3, y: 1, label: 'Virtual private gateway', sub: 'ONE VPC · ASN 64512', kind: 'gate', note: 'AWS-side termination. Attaches to **one VPC** (create and attach are separate steps). ASN defaults to **64512** and can\'t be changed later. No security group: filter with NACLs and instance SGs.' },
                { id: 'sub', x: 4, y: 1, label: 'Private subnet', sub: 'route propagation ON', kind: 'service', note: '**Route propagation** is a per-route-table switch that injects BGP-learned routes. Off = "tunnel is up but no traffic".' },
              ],
              edges: [
                { from: 'srv', to: 'cgw' },
                { from: 'cgw', to: 'vgw', style: 'key flow', label: 'IPsec tunnel 1' },
                { from: 'cgw.t', to: 'vgw.t', style: 'key', label: 'IPsec tunnel 2', mid: -50 },
                { from: 'cgw2.r', to: 'vgw.b', style: 'dash', label: '+ 2 more tunnels' },
                { from: 'vgw', to: 'sub' },
              ],
            },
          },
          {
            t: 'decision', title: 'Troubleshooting: "the VPN is up but…"', start: 'start', nodes: {
              start: { q: 'What does the tunnel status say?', opts: [{ l: 'Tunnel DOWN', to: 'down' }, { l: 'Tunnel UP, but hosts can\'t talk', to: 'up' }] },
              down: { q: 'Does Phase 1 establish?', opts: [{ l: 'No', to: 'p1' }, { l: 'Phase 1 yes, Phase 2 fails', to: 'p2' }] },
              p1: { answer: 'IPsec settings or identity', why: 'Wrong **pre-shared key**, mismatched Phase 1 parameters, or the **CGW public IP** configured wrong in AWS. Authentication problem.' },
              p2: { answer: 'Phase 2 parameters / traffic selectors', why: 'Local and remote **CIDRs (traffic selectors)** must match on both sides. Phase 1 works, so it is not authentication.' },
              up: { q: 'Are routes present on **both** sides?', opts: [{ l: 'AWS route table has no route to on-prem', to: 'prop' }, { l: 'On-prem has no route back to the VPC', to: 'ret' }, { l: 'Routes OK both sides', to: 'filt' }] },
              prop: { answer: 'Turn on route propagation (or add a static route)', why: 'Propagation is **per route table**. An attached VGW doesn\'t mean routes exist. Static VPNs need the on-prem CIDR as a static route.' },
              ret: { answer: 'Add the on-prem return route', why: 'On-prem must route the VPC CIDR to the VPN router. Looks identical to a firewall drop.' },
              filt: { answer: 'Security groups / NACLs / on-prem firewall', why: 'Instance SG must allow the **on-prem CIDR** inbound (stateful, so enough). NACLs need both directions. The VPC **default SG** only allows members of itself.' },
            },
          },
          {
            t: 'layers', title: 'Route preference when several routes cover a destination', layers: [
              { label: '1 · Longest prefix match', detail: 'The most specific route always wins first.' },
              { label: '2 · Static routes in the route table', detail: 'Beat propagated routes of the same prefix.' },
              { label: '3 · Propagated: Direct Connect BGP', detail: 'Preferred over any VPN route.' },
              { label: '4 · Propagated: static VPN routes', detail: 'Configured on the VPN connection.' },
              { label: '5 · Propagated: BGP VPN routes', detail: 'Shortest AS path wins between VPNs.' },
            ],
          },
          { t: 'widget', id: 'd3-route-tester', preset: 'hybrid', dest: '192.168.200.5', title: '🎮 Try it: static vs Direct Connect vs VPN routes (try the other destinations too)' },
          {
            t: 'flow', title: 'IPsec in two phases (why VPNs are slow to start and fast to rekey)', steps: [
              { label: '**Interesting traffic**', detail: 'Traffic matching the VPN rules triggers tunnel setup. Idle tunnels can drop. A regular ping keeps it up.' },
              { label: '**IKE Phase 1**: slow and heavy', detail: 'Peers authenticate (PSK or certificate), run **Diffie-Hellman** (each side computes the same secret; it is **never sent**), and build the **IKE SA**. Carries **no data**. UDP 500 (4500 with NAT traversal).' },
              { label: '**IKE Phase 2**: fast and agile', detail: 'Inside Phase 1, peers agree encryption/integrity and create the symmetric **IPsec key**, giving the **IPsec SA pair** (SAs are one-way). Data flows here. PFS = fresh DH in Phase 2.' },
              { label: '**Rekey**', detail: 'Phase 2 (3,600 s) rekeys often inside the longer Phase 1 (28,800 s) without repeating the slow work.' },
            ],
          },
          {
            t: 'compare', title: 'Static vs dynamic routing, and VGW vs Transit Gateway', cols: ['', 'Static', 'Dynamic (BGP)', 'VGW', 'Transit Gateway'], hl: 2, rows: [
              ['Remote networks', 'Entered by hand', 'Exchanged via ASNs', 'Attached to **1 VPC**', 'Thousands of VPCs'],
              ['VPC route tables', 'Add static routes', 'Automatic with **propagation**', 'Simple / CloudHub', 'Hub-and-spoke, segmentation'],
              ['Failover / load sharing', '**None**', '**Yes**', 'No VPN ECMP', '**ECMP** across tunnels'],
              ['Use when', 'Device has no BGP', 'Always for HA', 'Legacy / simple', 'Many VPCs or sites'],
            ],
          },
          {
            t: 'numbers', title: 'Limits to know', items: [['< 1 h', 'to provision a VPN (DX takes weeks)'], ['~1.25 Gbps', 'per tunnel ceiling → TGW + ECMP for more'], ['2', 'tunnels per connection, different AZs'], ['64512', 'default VGW private ASN (immutable)'], ['AES-256 · SHA-2', 'with DH group 14+: compliance baseline (AES-128, SHA-1, DH 2 are weak)'], ['UDP 500 / 4500', 'IKE / NAT traversal']],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'AWS VPN is **route-based**. Policy-based answers are wrong for AWS.',
              '**IKEv2** preferred. **DPD** (dead peer detection) removes stale tunnels so failover can happen. Tunnels start when **on-prem** sends traffic.',
              '**VPN CloudHub:** many dynamic VPNs on **one VGW**, each site with a **unique ASN and non-overlapping CIDR**, sites reach each other through AWS.',
              'Setup order: **CGW object → create VGW and attach it to the VPC → VPN connection → download config file**.',
              'Monitor with CloudWatch `TunnelState` (1 up, 0 down), `TunnelDataIn/Out`. VPN connection logs go to CloudWatch Logs.',
              'Authentication: AWS- or customer-supplied **pre-shared keys**, or certificates via **AWS Private CA**. Each tunnel has its **own** key.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Hybrid connectivity needed today / this week', '**Site-to-Site VPN** (under an hour). DX later'],
              ['Tunnel is up but no traffic flows', '**Route propagation** off, missing on-prem return route, or SG/NACL (not IPsec settings)'],
              ['VPN failover and load balancing between connections', '**Dynamic (BGP)**. Static gives neither'],
              ['Full HA for the VPN, not just two tunnels', '**Second customer gateway** (second connection, four tunnels)'],
              ['VPN needs more than 1.25 Gbps', '**Transit Gateway with ECMP** across tunnels (a VGW can\'t)'],
              ['Phase 1 works but Phase 2 fails', 'Mismatched **traffic selectors / Phase 2 settings**'],
              ['Direct Connect primary, VPN as cheap backup', 'Advertise the same prefixes. **DX BGP routes are preferred**, failover is automatic'],
              ['Branch offices to reach each other through AWS', '**VPN CloudHub**: unique ASNs, non-overlapping CIDRs'],
              ['Why is the VPN config file sensitive?', 'It holds both tunnels\' **pre-shared keys in plaintext**'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Two tunnels = full HA', 'One CGW is still a **single point of failure**.'],
              ['Policy-based VPN for AWS', 'AWS is **route-based**.'],
              ['The DH key is sent securely to the peer', 'It is **never sent**: both sides calculate it.'],
              ['The pre-shared key encrypts the data', 'It only proves identity. Data uses the symmetric IPsec key.'],
              ['One VGW serves many VPCs', 'A VGW attaches to **one VPC**. Many VPCs → TGW or DX Gateway.'],
              ['Propagation on one route table fixes all subnets', 'It is **per route table**.'],
              ['Static VPN with several tunnels load-balances', 'Static gives **no** failover or load balancing.'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['IPSec VPN', 'Virtual Private Gateway (VGW) Deep Dive', 'AWS Site-to-Site VPN', 'Site-to-Site VPN Troubleshooting'] },
        ],
      },

      /* ============ 6. Direct Connect ============ */
      {
        id: 'd3-direct-connect', title: 'Direct Connect: VIFs, DX Gateway, encryption, resilience', difficulty: 2,
        summary: 'Private, consistent, slow to provision, and not encrypted. Know the three VIF types and how to encrypt it.',
        tags: ['Direct Connect', 'VIF', 'MACsec', 'DX Gateway'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS Direct Connect (DX)** is a dedicated, private physical connection from your data centre or office to AWS, run through a **DX location** (a colocation facility) instead of the internet. It gives consistent latency and bandwidth, but it is private, **not encrypted** by default. VLANs split the one physical link into **virtual interfaces (VIFs)**: private, public or transit.',
            why: 'Internet VPNs have variable latency and capped bandwidth. Direct Connect gives predictable, high-throughput hybrid links for steady, heavy traffic.',
            how: [
              'Order a dedicated port (1/10/100/400 Gbps) or a hosted connection from a partner. A **cross-connect** is installed at the DX location (weeks to months).',
              'Create **VIFs** on the link: **private** (your VPCs, via a VGW or DX Gateway), **public** (AWS public endpoints such as S3) or **transit** (a Transit Gateway).',
              'Your router and AWS exchange routes with **BGP** over each VIF.',
              'To reach VPCs in several Regions or accounts, attach the VIF to a **Direct Connect Gateway**.',
              'Add encryption yourself (MACsec, or an IPsec VPN over DX) and resilience (a second location, or a VPN backup).',
            ],
            recall: 'Direct Connect = private, consistent, slow to provision, NOT encrypted. Public VIF for S3, private VIF for VPCs, transit VIF for a TGW. Encrypt with MACsec or a VPN over DX.',
            terms: [
              ['DX location', 'colocation facility where your link meets AWS'],
              ['VIF', 'virtual interface: a VLAN-based logical connection on the physical link'],
              ['Cross-connect', 'the physical cable joining your equipment to AWS\'s in the facility'],
              ['DX Gateway', 'global object linking DX to VGWs or TGWs in any Region'],
            ],
            needs: [['d3-vpc-basics', 'VPC route tables']],
            related: [['d3-vpn', 'backup path and encryption layer'], ['d3-multi-vpc', 'transit VIF lands on a TGW'], ['d3-endpoints', 'interface endpoint for private S3 from on-prem']],
          },
          {
            t: 'diagram', title: 'One physical connection, three kinds of virtual interface', caption: 'VLANs split one DX connection into **VIFs**; BGP exchanges routes. Click the VIFs for the exam angle.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 1, h: 3, kind: 'onprem', label: 'On-prem' }],
              nodes: [
                { id: 'rtr', x: 0, y: 1, label: 'Your router', icon: '🏢', kind: 'actor' },
                { id: 'dx', x: 1, y: 1, label: 'DX location', sub: 'cross-connect · BGP', kind: 'service', note: 'Colocation facility. **Dedicated** ports: 1/10/100/400 Gbps. **Hosted** (via a partner): 50 Mbps to 25 Gbps. A physical cable takes **weeks to months**.' },
                { id: 'pv', x: 2, y: 0, label: 'Private VIF', sub: 'private IPs', kind: 'd3', note: 'Terminates on a **VGW** (one VPC, **same Region**) or a **DX Gateway**.' },
                { id: 'pu', x: 2, y: 1, label: 'Public VIF', sub: 'AWS public endpoints', kind: 'd3', note: 'Reach **S3 / DynamoDB** over DX without the internet. Also the base for an **IPsec VPN over DX** (encryption).' },
                { id: 'tv', x: 2, y: 2, label: 'Transit VIF', sub: 'to a DX Gateway + TGW', kind: 'd3', note: 'Many VPCs through one connection via a **Transit Gateway**.' },
                { id: 'vgw', x: 3, y: 0, label: 'VGW / DX Gateway', kind: 'gate', note: 'A **DX Gateway** is global and links DX to VGWs or TGWs in **any Region**. It is **not** a transit router: VPCs on the same DX Gateway can\'t talk to each other.' },
                { id: 'vpc', x: 4, y: 0, label: 'VPC', icon: '🏗️', kind: 'service' },
                { id: 'svc', x: 3, y: 1, label: 'S3 / DynamoDB', sub: 'public endpoints', kind: 'actor', icon: '☁️' },
                { id: 'dxg', x: 3, y: 2, label: 'DX Gateway', kind: 'gate' },
                { id: 'tgw', x: 4, y: 2, label: 'Transit Gateway', kind: 'gate' },
              ],
              edges: [
                { from: 'rtr', to: 'dx', style: 'key flow' },
                { from: 'dx', to: 'pv' }, { from: 'dx', to: 'pu' }, { from: 'dx', to: 'tv' },
                { from: 'pv', to: 'vgw' }, { from: 'vgw', to: 'vpc' },
                { from: 'pu', to: 'svc' },
                { from: 'tv', to: 'dxg' }, { from: 'dxg', to: 'tgw' },
              ],
            },
          },
          {
            t: 'compare', title: 'Encrypting Direct Connect (it is private, not encrypted)', cols: ['Option', 'Layer', 'Notes'], rows: [
              ['**MACsec**', 'L2', 'Link between your router and the AWS router. **Dedicated 10/100/400 Gbps** at supported locations only.'],
              ['**Site-to-Site VPN over a Public VIF**', 'L3 (IPsec)', 'The standard answer. Keeps DX latency, adds encryption. ~1.25 Gbps per tunnel.'],
              ['**Private IP VPN over a Transit VIF**', 'L3 (IPsec)', 'IPsec with private IPs, ending on a **Transit Gateway**.'],
              ['**TLS** in the application', 'L7', 'Encrypts the data itself, whatever the network.'],
            ],
          },
          {
            t: 'layers', title: 'Resilience ladder', layers: [
              { label: 'One connection', detail: 'Single point of failure: one location, one device, one circuit.' },
              { label: 'High resiliency: two connections at two locations', detail: 'Survives a location failure.' },
              { label: 'Maximum resiliency: two connections at each of two locations', detail: 'Four connections in total.' },
              { label: 'Cheaper backup: Site-to-Site VPN', detail: 'DX BGP routes are **preferred over VPN** for the same prefix, so failover to the VPN is automatic.' },
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['1/10/100/400', 'Gbps: dedicated connection port speeds'], ['50 Mbps–25 Gbps', 'hosted connection speeds (via partner)'], ['10/100/400', 'Gbps: MACsec, dedicated connections only'], ['4', 'connections for maximum resiliency (2 × 2 sites)'], ['~1.25 Gbps', 'VPN-over-DX tunnel ceiling'], ['Weeks–months', 'to provision DX (VPN: under 1 hour)']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Consistent, predictable latency or high steady bandwidth to AWS', '**Direct Connect**'],
              ['Reach S3 over Direct Connect without the internet', '**Public VIF**'],
              ['One DX connection to VPCs in several Regions and accounts', '**Direct Connect Gateway**'],
              ['Many VPCs through one DX connection and a Transit Gateway', '**Transit VIF**'],
              ['Encrypt traffic over Direct Connect', '**MACsec** or **VPN over a Public VIF** ("enable DX encryption" isn\'t an option)'],
              ['Highly available DX', 'Connections at **two separate DX locations**, or DX + VPN backup'],
              ['VPCs on the same DX Gateway can\'t reach each other', 'Expected. Use **peering or a Transit Gateway** between them'],
              ['Private VIF to a VGW: which Regions?', '**Same Region only.** Cross-Region = DX Gateway'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Direct Connect is encrypted because it is private', '**Not encrypted by default.** Private ≠ encrypted.'],
              ['A DX Gateway routes between the attached VPCs', 'It is **not a transit router**.'],
              ['Private VIF reaches any Region', '**Same Region** when terminating on a VGW.'],
              ['DX is fast to set up', 'Weeks to months (cross-connect). VPN is under an hour.'],
              ['VPN as a DX backup needs failover scripting', 'Route preference does it: **DX > VPN** for the same prefix.'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['AWS Direct Connect (DX)', 'Virtual Private Gateway (VGW) Deep Dive'] },
        ],
      },

      /* ============ 7. Client VPN ============ */
      {
        id: 'd3-client-vpn', title: 'Client VPN: routes AND authorization rules', difficulty: 2,
        summary: 'Managed OpenVPN for individual users. Connected but reaching nothing? You forgot an authorization rule.',
        tags: ['Client VPN', 'split tunnel', 'authorization'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS Client VPN** is a managed **OpenVPN** service that lets individual devices, such as laptops, connect securely into a VPC and on to peered or on-prem networks. You create a **Client VPN endpoint**, associate it with subnets, and users connect with any OpenVPN client after authenticating with certificates, Active Directory or SAML.',
            why: 'Remote staff need private access to VPC resources without you running VPN servers, and per-group authorization rules control who can reach which network.',
            how: [
              'Create the endpoint with a **server certificate** (ACM), an authentication method and a **client CIDR**.',
              'Associate it with one or more subnets (use different AZs for HA). Each association places an **ENI** in that subnet.',
              'A connecting user authenticates and receives an address from the client CIDR.',
              'Traffic can reach a destination only if the endpoint\'s route table has a **route** to it **and** an **authorization rule** permits the user\'s group.',
              'Security groups on the endpoint ENIs and on the target instances still apply.',
            ],
            recall: 'Client VPN = managed OpenVPN for individual devices. Connected but reaching nothing means a missing authorization rule: a route and a rule are both needed.',
            terms: [
              ['OpenVPN', 'open-source, TLS-based VPN protocol'],
              ['Client CIDR', 'separate address range handed to connected clients (/22 to /12, immutable)'],
              ['Authorization rule', 'permits a user group to reach a destination CIDR; default is deny'],
              ['Split tunnel', 'only VPC-bound traffic uses the VPN; internet traffic goes direct'],
            ],
            needs: [['d3-vpc-basics', 'subnets and route tables']],
            related: [['d3-vpn', 'the site-to-site counterpart'], ['d3-admin-access', 'instance shell alternatives'], ['d4-fed-saml', 'SAML sign-in for users']],
          },
          {
            t: 'diagram', title: 'Client VPN: from laptop to subnet', caption: 'A **route** makes a destination reachable; an **authorization rule** makes it permitted. Default is deny.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'usr', x: 0, y: 1, label: 'Remote user', sub: 'client CIDR 10.18.0.0/16', icon: '💻', kind: 'actor', note: 'Each connected client takes one address from the **client CIDR**: /22 to /12, no overlap with the VPC or peered networks, **can\'t change after creation**.' },
                { id: 'ep', x: 1, y: 1, label: 'Client VPN endpoint', sub: 'OpenVPN (TLS)', kind: 'd3', note: 'Associated with **one VPC**. **Server certificate always required** (ACM), even with AD or SAML auth. Own route table, separate from VPC route tables.' },
                { id: 'az', x: 2, y: 1, label: 'Routes + authorization rules', sub: 'both needed', kind: 'gate', note: 'Route = reachable. Authorization rule = **permitted** (all users or one AD/SAML group). No rule → connects fine, reaches nothing.' },
                { id: 'ea', x: 3, y: 0, label: 'ENI · subnet A', sub: 'AZ a', kind: 'service', note: 'A **target network association** creates an ENI here. Security groups apply to this ENI. Associate subnets in **several AZs** for HA (billed per association-hour).' },
                { id: 'eb', x: 3, y: 2, label: 'ENI · subnet B', sub: 'AZ b', kind: 'service' },
                { id: 'res', x: 4, y: 0, label: 'VPC resources', sub: 'must allow the SG', kind: 'store', shape: 'cyl' },
                { id: 'nat', x: 4, y: 2, label: 'NAT Gateway', sub: 'only for full tunnel', kind: 'ghost', note: 'Internet for clients needs a `0.0.0.0/0` route to an associated subnet, which then goes out via a **NAT Gateway**.' },
              ],
              edges: [
                { from: 'usr', to: 'ep', label: 'OpenVPN' },
                { from: 'ep', to: 'az' },
                { from: 'az', to: 'ea' }, { from: 'az', to: 'eb' },
                { from: 'ea', to: 'res' }, { from: 'eb', to: 'nat', style: 'dash' },
              ],
            },
          },
          {
            t: 'flow', title: 'Checklist: what a working Client VPN needs', steps: [
              { label: 'Server certificate (ACM)', detail: 'Always. Mutual auth also needs a **client certificate** per user (revoke with a CRL).' },
              { label: 'Authentication method', detail: '**Mutual (certificates)**, **Active Directory** (Managed AD or AD Connector, MFA supported) or **SAML 2.0** (IAM Identity Center, Okta, Azure AD).' },
              { label: 'Client CIDR', detail: 'Own range, /22 to /12, no overlap, immutable.' },
              { label: 'Target network associations', detail: 'One or more subnets (different AZs for HA). The subnet\'s VPC route is added automatically.' },
              { label: 'Routes in the Client VPN route table', detail: 'Anything beyond that subnet\'s VPC (peered VPC, `0.0.0.0/0`) must be added, plus peering routes on both sides.' },
              { label: 'Authorization rules', detail: 'Destination CIDR → all users or a group. **Without one, clients reach nothing.**' },
              { label: 'Security groups', detail: 'Applied to the endpoint ENIs. Target instances must allow those SGs.' },
            ],
          },
          {
            t: 'compare', title: 'Split tunnel and Client VPN vs Site-to-Site VPN', cols: ['', 'Full tunnel (default)', 'Split tunnel (opt-in)'], hl: 1, rows: [
              ['Internet traffic', 'All through the VPN endpoint (and NAT Gateway)', 'Local connection, direct'],
              ['Cost / latency', 'More VPN + NAT bandwidth, more latency', 'Efficient'],
              ['Security', '**Central inspection and egress control** of everything', 'Internet traffic **bypasses** corporate inspection'],
              ['Choose when', 'Requirement: inspect **all** remote-worker traffic', 'Complaint: internet traffic or NAT costs through AWS'],
            ],
          },
          {
            t: 'compare', title: 'Client VPN vs Site-to-Site VPN', cols: ['', 'Client VPN', 'Site-to-Site VPN'], hl: 1, rows: [
              ['Connects', 'Individual devices', 'Whole networks'],
              ['Protocol', 'OpenVPN (TLS)', 'IPsec'],
              ['Identity', 'Per-user (cert, AD, SAML)', 'Per-device (PSK / cert on the router)'],
              ['Per-user authorization', '**Yes**, group-based', 'No'],
              ['Logging', 'Connection logs to **CloudWatch Logs**', 'VPN logs / `TunnelState` metric'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Users connect to Client VPN but reach nothing', 'Missing **authorization rule** (routes and rules are both needed)'],
              ['Contractors may reach one subnet, staff another', '**Authorization rules per AD / SAML group**'],
              ['All remote-worker internet traffic going through AWS (unexpected NAT cost)', '**Enable split tunnel** (off by default)'],
              ['Requirement: inspect all remote-worker traffic', 'Keep **split tunnel disabled**'],
              ['Revoke one laptop\'s access without touching others', 'Upload a client certificate **revocation list (CRL)**'],
              ['Who connected, when, from which IP?', '**Connection logs** in CloudWatch Logs'],
              ['Check device posture on connect', '**Client connect handler** (Lambda)'],
              ['Zero-trust access to internal web apps, per-request identity + posture', '**AWS Verified Access**, not Client VPN'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['SAML or AD auth means no server certificate', 'A **server certificate is always required**.'],
              ['A route is enough to give access', 'Also needs an **authorization rule**. Default deny.'],
              ['Change the client CIDR later', '**Immutable**; and it can\'t overlap the VPC or peered networks.'],
              ['One subnet association is fine for HA', 'One association = one AZ. Associate **several AZs** (costs more).'],
              ['Client VPN replaces a bastion or Session Manager', 'It gives **network reach**, not per-instance shell with session logging.'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md'], sections: ['AWS Client VPN'] },
        ],
      },

      /* ============ 8. endpoints ============ */
      {
        id: 'd3-endpoints', title: 'VPC endpoints: gateway vs interface (PrivateLink)', difficulty: 3,
        summary: 'Private paths to AWS services. Gateway = route entry for S3/DynamoDB. Interface = ENI with an SG, reachable from on-prem, peering and TGW.',
        tags: ['gateway endpoint', 'interface endpoint', 'PrivateLink', 'Private DNS'],
        blocks: [
          {
            t: 'overview',
            what: 'A **VPC endpoint** is a private path from your VPC to an AWS service, with no internet gateway, NAT or public IP. A **gateway endpoint** (S3 and DynamoDB only) works by adding a route to your route tables. An **interface endpoint**, powered by **AWS PrivateLink**, puts an ENI with a private IP in your subnet and works through DNS. PrivateLink can also publish your own service to other VPCs.',
            why: 'Services like S3 sit outside your VPC, so private instances would otherwise need an IGW or NAT to reach them. Endpoints keep that traffic on the AWS network, cut NAT cost and let you lock access down.',
            how: [
              '**Gateway:** create the endpoint and pick route tables. AWS adds a route from the service\'s **prefix list** to the endpoint, more specific than `0.0.0.0/0`, so it wins.',
              'Gateway traffic then reaches S3 or DynamoDB over the AWS network. DNS is unchanged.',
              '**Interface:** create the endpoint in a subnet per AZ and attach a security group that allows inbound **443**.',
              'With **Private DNS** on, the normal service name resolves to the ENI\'s private IP, so applications need no change.',
              'An interface endpoint has a private IP, so on-prem (VPN/DX), peered VPCs and TGW can reach it. A gateway endpoint cannot be reached from them.',
            ],
            recall: 'Gateway endpoint = free route entry for S3 and DynamoDB, usable only inside the VPC. Interface endpoint = ENI + SG + DNS, most AWS services, reachable from on-prem, peering and TGW, one ENI per AZ.',
            terms: [
              ['ENI', 'virtual network card holding a private IP'],
              ['Prefix list', 'AWS-managed list of a service\'s IP ranges, used as a route destination'],
              ['PrivateLink', 'AWS technology that carries traffic privately to a service through an interface endpoint'],
              ['Private DNS', 'makes the public service name resolve to the endpoint\'s private IP'],
            ],
            needs: [['d3-vpc-basics', 'route tables and DNS settings'], ['d3-sg-nacl', 'SG on interface endpoints']],
            related: [['d3-endpoint-policies', 'filter what the endpoint reaches'], ['d3-internet-paths', 'the NAT route it replaces'], ['d3-dns', 'on-prem DNS for endpoint names'], ['d4-s3-access', 'bucket policies that check the endpoint']],
          },
          {
            t: 'diagram', title: 'Two private paths to AWS', caption: 'Use **▶ Step**. Gateway endpoints change **routing**; interface endpoints change **DNS**.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 4, h: 1, kind: 'vpc', label: 'Gateway path' }, { x: 0, y: 2, w: 4, h: 1, kind: 'vpc', label: 'Interface path' }],
              nodes: [
                { id: 'ec2', x: 0, y: 0, label: 'Private EC2', sub: 'no IGW / NAT', icon: '🖥️', kind: 'service', note: 'Keeps calling `s3.us-east-1.amazonaws.com`. DNS is **unchanged**; it still resolves to public IPs.' },
                { id: 'rt', x: 1, y: 0, label: 'Route table', sub: 'pl-xxxx → vpce-gw', kind: 'gate', note: 'AWS adds a route to each route table you select. The **prefix list route is more specific than 0.0.0.0/0**, so it wins over any NAT/IGW default. A subnet whose route table isn\'t selected doesn\'t use the endpoint.' },
                { id: 'gw', x: 3, y: 0, label: 'Gateway endpoint', sub: 'no ENI · no SG · free', kind: 'd3', note: 'S3 and DynamoDB only. Automatically HA across AZs. **Same Region only.** Not reachable from on-prem, peered VPCs or TGW. 20 per VPC by default.' },
                { id: 's3', x: 4, y: 0, label: 'S3 / DynamoDB', icon: '☁️', kind: 'actor' },
                { id: 'cl', x: 0, y: 2, label: 'EC2 · on-prem · peered VPC', sub: 'any routable source', kind: 'service', note: 'Because the endpoint has a **private IP**, VPN, Direct Connect, peering and TGW can all reach it.' },
                { id: 'ep', x: 2, y: 2, label: 'Interface endpoint', sub: 'ENI + SG (allow 443)', kind: 'd3', note: 'ENI in **one subnet in one AZ**: not HA by default, **add one per AZ**. **Security group required** (inbound TCP 443). TCP only: no UDP, no ICMP. Hourly per ENI + per GB.' },
                { id: 'svc', x: 4, y: 2, label: 'AWS service', sub: 'PrivateLink', kind: 'actor', icon: '🔒' },
              ],
              edges: [
                { from: 'ec2', to: 'rt', n: 1, say: 'The instance sends to S3\'s **public IP**. The router finds the **prefix-list route** (more specific than `0.0.0.0/0`).' },
                { from: 'rt', to: 'gw', n: 2, label: 'pl-xxxx', say: 'The route target is the **gateway endpoint** (`vpce-…`).' },
                { from: 'gw', to: 's3', n: 3, say: 'Traffic reaches S3 over the **AWS network**, never the internet.' },
                { from: 'cl', to: 'ep', n: 4, label: 'Private DNS', say: 'With **Private DNS on**, the normal service name resolves to the endpoint ENI\'s **private IP**. No code change. (Needs both VPC DNS settings.)' },
                { from: 'ep', to: 'svc', n: 5, say: 'PrivateLink carries the call to the service. The **endpoint SG** and optional **endpoint policy** apply.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Gateway vs interface endpoint', cols: ['', 'Gateway endpoint', 'Interface endpoint'], hl: 2, rows: [
              ['Services', '**S3, DynamoDB** only', 'Most services + partner + your own (PrivateLink)'],
              ['How', 'Route table entry (prefix list)', 'ENI with a private IP in your subnet'],
              ['DNS', 'Unchanged', 'New endpoint names, or **Private DNS**'],
              ['Security group', '**No**', '**Required**'],
              ['Endpoint policy', 'Yes (always)', 'Yes (most services)'],
              ['High availability', '**Automatic**', '**Manual**: one subnet per AZ'],
              ['From on-prem / peering / TGW', '**No**', '**Yes**'],
              ['Cost', '**Free**', 'Hourly per ENI + per GB'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Interface endpoint DNS: **regional** name (all AZs), **zonal** name (one AZ, avoids cross-AZ charges), and the **default service name** that resolves privately only with **Private DNS**.',
              '**S3 caution:** Private DNS on an S3 interface endpoint sends **all** S3 traffic to it, even traffic that could use the free gateway endpoint. Use the "inbound endpoint only" option.',
              '**On-prem DNS** can\'t see the VPC\'s Private DNS: use the endpoint-specific name, or a **Route 53 Resolver inbound endpoint**.',
              '**Endpoint service (PrivateLink):** provider puts the service behind an **NLB / GWLB** and publishes it; consumers create an interface endpoint. One direction only, allow list + optional manual acceptance, **overlapping CIDRs are fine**.',
              'Audit: CloudTrail data events include `vpcEndpointId`. In Flow Logs a gateway endpoint\'s destination still shows S3\'s **public IP**.',
              'Recreating an endpoint changes its `vpce-` ID, which breaks policies pinned to `aws:SourceVpce`.',
            ],
          },
          {
            t: 'table', title: 'Interface endpoint troubleshooting', cols: ['Symptom', 'Likely cause'], rows: [
              ['Connection **times out**', 'Endpoint SG doesn\'t allow **inbound TCP 443** (the #1 cause)'],
              ['Name still resolves to a public IP', '**Private DNS** off, or `enableDnsSupport` / `enableDnsHostnames` off'],
              ['Works in one AZ, fails in another', 'No endpoint **ENI in that AZ**'],
              ['On-prem can\'t resolve the name', 'No **Resolver inbound endpoint** / conditional forwarder'],
              ['AccessDenied with correct IAM', '**Endpoint policy** or the service\'s resource policy is denying'],
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['20', 'gateway endpoints per VPC (default)'], ['TCP 443', 'inbound rule the interface endpoint SG needs'], ['TCP only', 'interface endpoints carry no UDP and no ICMP']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Free, private access to S3 or DynamoDB from a private subnet', '**Gateway endpoint**'],
              ['Private access to SSM, KMS, Secrets Manager, SQS, ECR…', '**Interface endpoint** (gateway only covers S3 and DynamoDB)'],
              ['On-premises (VPN / DX), a peered VPC or a TGW network needs private S3 access', '**Interface endpoint** (gateway endpoints can\'t be reached from there)'],
              ['Private AWS access with no application code changes', '**Private DNS** on the interface endpoint'],
              ['Interface endpoint created, instances still hit public IPs', '**Private DNS** off, or a VPC DNS setting is off'],
              ['Expose our service to many customer VPCs with overlapping CIDRs, one direction', '**PrivateLink endpoint service** behind an NLB'],
              ['S3 data in another Region', 'A gateway endpoint **won\'t help** (same Region only)'],
              ['Gateway endpoint "doesn\'t work"', 'Route table **not associated** with the endpoint (most common cause)'],
              ['Highly available interface endpoint', 'An ENI in **every AZ** you use'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Attach a security group to a gateway endpoint', 'It has **no ENI** and no SG.'],
              ['Enable Private DNS on a gateway endpoint', 'That setting exists only on **interface** endpoints.'],
              ['Gateway = manual HA, interface = automatic', 'Reversed: gateway **automatic**, interface **manual**.'],
              ['Ping the interface endpoint to test it', '**TCP only**: no ICMP, no UDP (e.g. syslog).'],
              ['The NAT Gateway is needed for AWS APIs from a private subnet', 'An endpoint gives a private path with no NAT or IGW.'],
              ['Interface endpoints are free like gateway endpoints', 'Hourly per ENI **and** per GB. Three AZs = three ENIs billed.'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['Gateway VPC Endpoint', 'Interface VPC Endpoints', 'Endpoints, DNS and Multi-VPC (Quick Recap)'] },
        ],
      },

      /* ============ 9. endpoint policies ============ */
      {
        id: 'd3-endpoint-policies', title: 'Endpoint policies and the two-direction lock', difficulty: 3,
        summary: 'Filters, never grants. Combine an endpoint policy (what the VPC may reach) with a bucket policy on aws:SourceVpce (what the bucket accepts).',
        tags: ['endpoint policy', 'aws:SourceVpce', 'data perimeter', 'S3'],
        blocks: [
          {
            t: 'overview',
            what: 'A **VPC endpoint policy** is a resource-style JSON policy attached to a VPC endpoint. It controls which actions and resources can be reached **through that endpoint**. It only **filters**: it narrows what IAM and resource policies already allow and never grants anything. Paired with a bucket policy that checks `aws:SourceVpce`, it forms the "two-direction lock" for private data.',
            why: 'By default an endpoint allows every action on every resource, including copying data to someone else\'s bucket. An endpoint policy turns the endpoint into a controlled exit, and the bucket policy makes it the only entrance.',
            how: [
              'Attach a policy to the endpoint naming the allowed actions and resources (e.g. only our bucket). The default allows everything.',
              'A request through the endpoint must pass **IAM, the endpoint policy, the resource policy and any SCP**. One explicit Deny anywhere blocks it.',
              '**Way out:** the endpoint policy stops instances reaching other accounts\' buckets.',
              '**Way in:** a bucket policy that denies requests whose `aws:SourceVpce` is not our endpoint stops valid credentials used from the internet.',
              'Traffic that leaves through a NAT or IGW instead is not covered by the endpoint policy.',
            ],
            recall: 'An endpoint policy filters, never grants: it controls what the VPC may reach (the way out). The bucket policy on aws:SourceVpce controls what the bucket accepts (the way in). You need both.',
            terms: [
              ['aws:SourceVpce', 'condition key holding the ID of the endpoint a request came through'],
              ['Principal: *', 'in an endpoint policy: no extra limit on who; IAM still applies'],
              ['Exfiltration', 'stolen or copied data leaving your environment'],
            ],
            needs: [['d3-endpoints', 'the endpoint it is attached to'], ['d4-policy-basics', 'how policy JSON works']],
            related: [['d4-s3-access', 'the bucket-policy half of the lock'], ['d4-eval-logic', 'every layer must allow'], ['d6-scp', 'another layer that must allow']],
          },
          {
            t: 'diagram', title: 'The two-direction lock for a fully private bucket', caption: 'Use **▶ Step**. Neither policy does both jobs alone.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 3, h: 3, kind: 'vpc', label: 'Your VPC' }],
              nodes: [
                { id: 'ec2', x: 0, y: 1, label: 'Private EC2', sub: 'no IGW / NAT', icon: '🖥️', kind: 'service', note: 'If the subnet has **no IGW or NAT**, the endpoint is the **only way out**, so its policy is a hard limit on what the subnet reaches in that service.' },
                { id: 'vpce', x: 2, y: 1, label: 'S3 gateway endpoint', sub: 'policy: only bucket-A', kind: 'gate', note: '**Out of the VPC.** The default policy allows everything (`Principal *`, `Action *`, `Resource *`); a custom one stops exfiltration to other buckets. It **filters, never grants**.' },
                { id: 'atk', x: 2, y: 0, label: 'Valid credentials', sub: 'from the internet', icon: '😈', kind: 'danger', note: 'Leaked keys used from outside the VPC.' },
                { id: 'ba', x: 4, y: 0, label: 'bucket-A', sub: 'Deny unless SourceVpce', kind: 'store', shape: 'cyl', note: '**Into the bucket.** A bucket policy **Deny** with `StringNotEquals aws:SourceVpce`. Careful: this also locks out console/CLI users **outside** the VPC, admins included. Add an exception.' },
                { id: 'bb', x: 4, y: 2, label: 'attacker-bucket', sub: 'another account', kind: 'danger', shape: 'cyl' },
              ],
              edges: [
                { from: 'ec2', to: 'vpce', n: 1, label: 's3 put', say: 'The instance writes to S3. The request goes through the endpoint.' },
                { from: 'vpce', to: 'ba', n: 2, style: 'ok', label: 'allowed', say: 'Endpoint policy allows bucket-A, and the bucket policy sees the **right `vpce-` ID**: allowed (IAM must also allow).' },
                { from: 'vpce', to: 'bb', n: 3, style: 'danger dash', label: 'endpoint policy', say: 'Copying data to **another bucket** is blocked by the **endpoint policy** (data exfiltration prevented).' },
                { from: 'atk', to: 'ba', n: 4, style: 'danger dash', label: 'bucket policy deny', say: 'Valid credentials from the internet don\'t arrive via the endpoint, so the **bucket policy deny** blocks them.' },
              ],
            },
          },
          {
            t: 'code', title: 'Endpoint policy: this VPC may reach only one bucket', lang: 'JSON', code: '{\n  "Statement": [{\n    "Effect": "Allow",\n    "Principal": "*",\n    "Action": ["s3:GetObject", "s3:PutObject"],\n    "Resource": ["arn:aws:s3:::example-app-data",\n                 "arn:aws:s3:::example-app-data/*"]\n  }]\n}', caption: '`Principal: *` here does **not** mean public: it means the endpoint adds no restriction on **who**. IAM still applies.',
          },
          {
            t: 'code', title: 'Bucket policy: only accept requests through our endpoint', lang: 'JSON', code: '{\n  "Statement": [{\n    "Effect": "Deny",\n    "Principal": "*",\n    "Action": "s3:*",\n    "Resource": ["arn:aws:s3:::example-private-bucket",\n                 "arn:aws:s3:::example-private-bucket/*"],\n    "Condition": {\n      "StringNotEquals": { "aws:SourceVpce": "vpce-0abc123def456789a" }\n    }\n  }]\n}', caption: 'Add an exception (e.g. `aws:PrincipalArn` for an admin role) or you lock out the console and CLI outside the VPC.',
          },
          {
            t: 'layers', title: 'Every layer must allow; one explicit Deny anywhere blocks', layers: [
              { label: 'IAM identity policy', detail: 'Is this principal allowed at all?' },
              { label: 'VPC endpoint policy', detail: 'Is this action on this resource allowed **through this endpoint**? Filters only.' },
              { label: 'Resource policy (e.g. bucket policy)', detail: 'Does the resource accept this principal from this source?' },
              { label: 'SCP / RCP', detail: 'Does the organisation allow it?' },
              { label: 'Security group (interface endpoints only)', detail: 'Can the packet reach the endpoint ENI?' },
            ],
          },
          {
            t: 'table', title: 'VPC-related condition keys', cols: ['Key', 'Matches', 'Note'], rows: [
              ['`aws:SourceVpce`', 'One endpoint ID', 'Tightest. Breaks if the endpoint is recreated.'],
              ['`aws:SourceVpc`', 'Any endpoint in one VPC', 'Survives endpoint recreation.'],
              ['`aws:VpcSourceIp`', 'The requester\'s **private** IP in the VPC', 'Use instead of `aws:SourceIp` for endpoint traffic.'],
              ['`aws:PrincipalOrgID`', 'Caller belongs to your org', 'Endpoint policy: stops outside identities using your endpoint.'],
              ['`aws:ResourceOrgID`', 'Resource belongs to your org', 'Endpoint policy: stops your VPC reaching outside resources.'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Stop instances uploading data to buckets outside our account', '**Endpoint policy** limited to our buckets, or `aws:ResourceOrgID`'],
              ['The bucket must be reachable only from our VPC', 'Bucket policy **Deny where `aws:SourceVpce` (or `aws:SourceVpc`) doesn\'t match**'],
              ['After adding the SourceVpce deny, admins are locked out', 'Add an **exception for an admin role** (`aws:PrincipalArn`)'],
              ['Bucket policy uses `aws:SourceIp` and endpoint traffic is denied', 'Use `aws:SourceVpce` or `aws:VpcSourceIp` (the source is a **private** IP)'],
              ['Endpoint policy allows it but access is still denied', 'IAM or the **bucket policy** doesn\'t allow it. Every layer must allow'],
              ['The endpoint policy seems to be bypassed', 'The subnet also has a **NAT/IGW path**. Force the endpoint path with the bucket policy'],
              ['A tight endpoint policy broke patching or the SSM agent', 'They need **AWS-owned buckets**: allow them explicitly'],
              ['AccessDenied vs timeout', 'AccessDenied = **policy** (IAM, endpoint, resource, SCP). Timeout = **network** (route, SG, DNS)'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['An endpoint policy can grant access IAM doesn\'t', 'It **filters only**.'],
              ['`Principal: *` in an endpoint policy makes it public', 'It means "no extra restriction on who". IAM still applies.'],
              ['The endpoint policy limits the instance everywhere', 'Only traffic **through that endpoint**. Via a NAT it isn\'t affected.'],
              ['Endpoint policy alone makes the bucket private-only', 'It controls the way **out**. The **bucket policy** controls the way **in**.'],
              ['All interface endpoints support policies', 'Only **some** services. Otherwise the endpoint SG is your control.'],
            ],
          },
          {
            t: 'handson', title: 'Hands-on: build a genuinely private S3 bucket', time: '~30 min',
            goal: 'See that an endpoint policy only limits what your VPC can reach, and that only a bucket policy with an `aws:SourceVpce` Deny makes a bucket private.',
            prereq: ['A VPC with a private subnet and an instance you can open a shell on (Session Manager: instance role with `AmazonSSMManagedInstanceCore`, plus the `ssm`, `ssmmessages` and `ec2messages` interface endpoints or a NAT; delete any endpoints you add when finished)', 'An instance role that allows S3 on all three buckets, including `s3:DeleteBucketPolicy` on A, so that only the endpoint and bucket policies can stop a request', 'Three S3 buckets in the **same Region** as the VPC (a gateway endpoint covers only its own Region): `<BUCKET_A>` (to be private), `<BUCKET_B>` (no bucket policy: stays open), `<BUCKET_C>` (not allowed through the endpoint)', 'A test object in each bucket, and your own admin credentials on a laptop (they play the "internet" client)'],
            steps: [
              'Create a **gateway endpoint** for S3 in the VPC and associate it with the **private subnet\'s route table** (it adds a prefix-list route). Keep the default **full access** policy for now.',
              'Edit the **endpoint policy** to allow only buckets A and B: object actions on `arn:aws:s3:::<BUCKET>/*`, `s3:ListBucket` on the **bare bucket ARN**, and `s3:ListAllMyBuckets` + `s3:GetBucketLocation` on `*`.',
              'From the instance, list and read buckets A and B (works) and bucket C (**AccessDenied**: not in the endpoint policy).',
              'From your laptop or the console (not through the VPC) open bucket C. It still works: the endpoint policy never touched internet access, so **C is blocked from the VPC but not private**.',
              'Add a **bucket policy on A**: `Deny` `s3:*` on the bucket ARN and `/*` with `StringNotEquals` `aws:SourceVpce` = your `vpce-` ID. This also blocks **you** from editing the policy outside the VPC, so keep the instance open: it is your way back (see cleanup).',
              'Test again: A works from the instance, but from your laptop/console it is **denied**. B stays reachable from both.',
            ],
            commands: [
              { label: 'From the instance: list and read a bucket (repeat for B and C)', lang: 'bash', code: 'aws s3 ls s3://<BUCKET_A>\naws s3 cp s3://<BUCKET_A>/<OBJECT_KEY> .' },
              { label: 'Remove the lock: run on the instance, after resetting the endpoint policy to Full access (see cleanup)', lang: 'bash', code: 'aws s3api delete-bucket-policy --bucket <BUCKET_A>' },
            ],
            verify: 'Bucket **A**: VPC allowed, internet denied (endpoint policy **and** bucket Deny). Bucket **B**: allowed from both. Bucket **C**: denied from the VPC, still reachable from your laptop (blocked is not private). A request must pass **identity policy → endpoint policy → bucket policy**. The lockout of your own console is the intended result, not a misconfiguration, and `aws:SourceVpce` works because the key is **absent** on internet requests, so `StringNotEquals` is true and the Deny fires.',
            cleanup: 'In this order: (1) edit the endpoint policy back to **Full access**: your restricted policy has no bucket-level actions, so it would also block `s3:DeleteBucketPolicy`. (2) On the instance run the delete-bucket-policy command (or delete the policy in the console as the account root user, the documented lockout recovery). (3) From your laptop empty and delete the three buckets. (4) Delete the gateway endpoint (free; its route goes with it), any SSM interface endpoints you added (they bill hourly) and the test instance.',
            source: '2.Labs Notes/3.1/Lab.md' },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['VPC Endpoint Policies', 'The Two-Direction Lock (fully private bucket)', 'VPC-Related Condition Keys'] },
        ],
      },

      /* ============ 10. DNS ============ */
      {
        id: 'd3-dns', title: 'VPC DNS: Resolver endpoints and DNS Firewall', difficulty: 2,
        summary: 'Hybrid DNS needs inbound and outbound Resolver endpoints. DNS Firewall blocks the lookup, Network Firewall inspects the connection.',
        tags: ['Route 53 Resolver', 'DNS Firewall', 'hybrid DNS'],
        blocks: [
          {
            t: 'overview',
            what: 'The **Route 53 Resolver** is the DNS service built into every VPC, at the VPC base +2 address. It answers for public names, private hosted zones and EC2 hostnames. **Resolver endpoints** (inbound and outbound) connect it to on-premises DNS. **Route 53 Resolver DNS Firewall** is a managed filter that blocks, allows or alerts on the domain names your VPCs look up.',
            why: 'AWS and on-prem DNS cannot see each other by default, so hybrid name lookups fail. Malware and data theft also often begin with a DNS lookup that you want to stop.',
            how: [
              'Instances ask the Resolver (VPC +2) for names. It answers from private hosted zones, or from public DNS.',
              '**On-prem → AWS:** an **inbound endpoint** (at least 2 IPs, ideally in 2 AZs) is the target of a conditional forwarder on the on-prem DNS.',
              '**AWS → on-prem:** an **outbound endpoint** plus a **forwarding rule** sends matching domains (e.g. `corp.example.com`) to the on-prem DNS servers.',
              '**DNS Firewall:** a rule group (domain list + action + priority) is associated with the VPC. Each query is matched in priority order and ALLOWed, BLOCKed or ALERTed.',
              'Queries and firewall actions can be logged with Resolver query logging.',
            ],
            recall: 'Inbound endpoint = on-prem asks AWS. Outbound endpoint + forward rule = AWS asks on-prem. DNS Firewall blocks the lookup, and only sees queries sent to the Resolver.',
            terms: [
              ['Private hosted zone', 'Route 53 zone that answers only inside the VPCs it is associated with'],
              ['Conditional forwarder', 'DNS rule: send queries for one domain to a specific server'],
              ['DNS exfiltration', 'hiding stolen data inside DNS queries'],
              ['Domain list', 'the set of domains a DNS Firewall rule matches'],
            ],
            needs: [['d3-vpc-basics', 'DNS settings and DHCP option set'], ['d3-vpn', 'hybrid link that carries the queries']],
            related: [['d3-network-firewall', 'inspects the connection, not the lookup'], ['d1-guardduty', 'DNS-based threat detection'], ['d3-endpoints', 'Private DNS names for endpoints']],
          },
          {
            t: 'diagram', title: 'Hybrid DNS with Resolver endpoints', caption: 'Use **▶ Step**. Inbound/outbound are named from **AWS\'s** point of view.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 1, h: 3, kind: 'onprem', label: 'On-prem' }, { x: 2, y: 0, w: 3, h: 3, kind: 'vpc', label: 'VPC' }],
              nodes: [
                { id: 'on', x: 0, y: 1, label: 'On-prem DNS', sub: 'corp.example.com', icon: '🏢', kind: 'actor', note: 'Can\'t reach the VPC +2 address. Needs a **conditional forwarder** to the inbound endpoint IPs.' },
                { id: 'in', x: 2, y: 0, label: 'Inbound endpoint', sub: 'ENIs · ≥ 2 AZs · SG: 53', kind: 'd3', note: '**On-prem → AWS.** Lets on-prem resolve private hosted zones and interface-endpoint Private DNS names. ≥ 2 IPs in different AZs; ~10,000 qps per IP.' },
                { id: 'out', x: 2, y: 2, label: 'Outbound endpoint', sub: 'ENIs · forwarding rules', kind: 'd3', note: '**AWS → on-prem.** Resolver **forward rules** send matching queries out. On-prem firewalls see the **endpoint IPs** as the source.' },
                { id: 'res', x: 3, y: 1, label: 'Route 53 Resolver', sub: 'VPC +2 · 169.254.169.253', kind: 'service', note: 'Only reachable from **inside** the VPC (not over VPN/DX/peering/TGW). Needs `enableDnsSupport`. Rules apply only in **VPCs they are associated with**; share with **RAM**.' },
                { id: 'ec2', x: 4, y: 1, label: 'EC2', sub: 'AmazonProvidedDNS', icon: '🖥️', kind: 'service' },
              ],
              edges: [
                { from: 'on', to: 'in', n: 1, label: 'cond. forward', say: 'On-prem DNS **conditionally forwards** AWS domains to the **inbound endpoint** (reachable over VPN / Direct Connect).' },
                { from: 'in', to: 'res', n: 2, say: 'The inbound endpoint hands the query to the Resolver, which answers from **private hosted zones** and VPC records.' },
                { from: 'ec2', to: 'res', n: 3, label: 'lookups', say: 'Meanwhile instances resolve names through the Resolver as usual.' },
                { from: 'res', to: 'out', n: 4, label: 'forward rule', say: 'A **forward rule** for `corp.example.com` sends the query out through the **outbound endpoint**.' },
                { from: 'out.l', to: 'on.b', n: 5, say: 'The outbound endpoint queries the on-prem DNS servers. (The legacy answer was an EC2 DNS forwarder + DHCP option set: valid but high-maintenance.)' },
              ],
            },
          },
          {
            t: 'compare', title: 'Resolver endpoint and rule types', cols: ['Item', 'Direction / effect', 'Remember'], rows: [
              ['**Inbound** endpoint', 'On-prem → AWS', 'On-prem conditionally forwards to its IPs. Fixes "on-prem can\'t resolve private hosted zone records".'],
              ['**Outbound** endpoint', 'AWS → on-prem', 'Needs a **forward rule**. Fixes "EC2 can\'t resolve on-prem names".'],
              ['**Forward** rule', 'Domain → target DNS IPs', 'Includes subdomains.'],
              ['**System** rule', 'Resolver answers itself', 'Overrides a forward rule for one subdomain. **Most specific domain wins**.'],
              ['**Recursive** rule', 'Built-in default', 'Everything else goes to public DNS.'],
            ],
          },
          {
            t: 'compare', title: 'DNS Firewall actions', cols: ['Action', 'Effect'], rows: [
              ['**ALLOW**', 'Let the query through and **stop** checking further rules'],
              ['**BLOCK**', 'Stop it and reply **NODATA**, **NXDOMAIN**, or **OVERRIDE** (custom answer, e.g. a CNAME to a warning page)'],
              ['**ALERT**', 'Let it through but **log** it: use to test rules before blocking'],
            ],
          },
          {
            t: 'layers', title: '"Walled garden" rule group (first match wins, by priority)', layers: [
              { label: 'Priority 1: ALLOW approved-domains list', detail: 'Matched queries stop here and pass.' },
              { label: 'Priority 2: BLOCK `*`', detail: 'Everything not allowed above is blocked.' },
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'DNS Firewall components: **domain list** (own or **AWS managed**: malware, botnet C2, aggregate threats) → **rule** (list + action + priority) → **rule group** (associated with VPCs, shared with RAM, deployed org-wide by **Firewall Manager**).',
              '**DNS Firewall Advanced** detects **DNS tunnelling** and **domain generation algorithms (DGAs)** without a domain list.',
              '**Fail closed (default)** blocks queries it can\'t check: favours security. **Fail open** allows them: favours availability.',
              'It only sees queries that go to the **Route 53 Resolver**. An instance using `8.8.8.8` **bypasses** it: block outbound 53 except to the Resolver (SG / NACL / Network Firewall).',
              'It filters **lookups**, not connections. Direct-to-IP skips DNS. To filter the connection use **Network Firewall** domain lists (SNI / Host header).',
              'Actions are logged in **Resolver Query Logs** (CloudWatch Logs, S3, Firehose). GuardDuty sees DNS only when instances use the Resolver. **DNSSEC validation** can be enabled on the Resolver per VPC.',
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['VPC +2', 'Resolver address (10.16.0.2 in 10.16.0.0/16); also 169.254.169.253'], ['2+', 'IPs per Resolver endpoint (ideally in different AZs)'], ['~10,000 /s', 'queries per second per endpoint IP'], ['53', 'TCP + UDP: SG rule on Resolver endpoint ENIs']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['On-prem can\'t resolve private hosted zone records', '**Inbound** Resolver endpoint + a conditional forwarder on-prem'],
              ['EC2 can\'t resolve on-prem domain names', '**Outbound** endpoint + a **forward rule**'],
              ['On-prem can\'t use an interface endpoint\'s Private DNS name', '**Inbound** Resolver endpoint'],
              ['Block lookups of known malicious domains', '**DNS Firewall** with AWS managed domain lists'],
              ['Only allow lookups of approved domains', 'ALLOW rule for the approved list, then **BLOCK `*`**'],
              ['Test new block rules without breaking anything', 'Start with **ALERT**'],
              ['Detect or stop data exfiltration over DNS / DNS tunnelling', '**DNS Firewall Advanced** + Resolver Query Logging + GuardDuty'],
              ['Instances bypass DNS Firewall', 'They use a custom DNS server: **block outbound 53** except to the Resolver'],
              ['Same DNS Firewall rules in every account of the organisation', '**Firewall Manager** (or share the rule group with RAM)'],
              ['Keep DNS working if DNS Firewall has a problem / never allow unchecked queries', '**Fail open** / **fail closed** (default)'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Inbound and outbound are from the on-prem point of view', 'Named from **AWS\'s** view: queries coming **into** AWS use the inbound endpoint.'],
              ['Shared Resolver rules work automatically', 'Nothing happens until they are **associated** with each VPC.'],
              ['DNS Firewall and Network Firewall are the same thing', 'DNS Firewall blocks the **lookup**; Network Firewall inspects the **connection**.'],
              ['HA for Resolver endpoints is automatic', 'Give each **≥ 2 IPs in 2 AZs**.'],
              ['Custom DNS in the DHCP option set keeps all Resolver features', 'It **bypasses** the Resolver (no query logs, DNS Firewall, GuardDuty DNS).'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['Advanced VPC DNS and DNS Endpoints', 'Route 53 Resolver DNS Firewall'] },
        ],
      },

      /* ============ 11. multi-VPC ============ */
      {
        id: 'd3-multi-vpc', title: 'VPC peering and Transit Gateway', difficulty: 3,
        summary: 'Peering is point-to-point and non-transitive. Transit Gateway is a routed hub with segmentation, central inspection and ECMP.',
        tags: ['peering', 'Transit Gateway', 'routing', 'lab'],
        blocks: [
          {
            t: 'overview',
            what: '**VPC peering** is a direct private connection between exactly two VPCs (a `pcx-` object). They talk over private IPs on the AWS backbone, and peering is **not transitive**. A **Transit Gateway (TGW)** is a regional hub: VPCs, VPNs and Direct Connect each attach to it once, and it routes between them using its own route tables, which allows transitive routing and segmentation.',
            why: 'VPCs are isolated by default, yet applications and shared services span many VPCs and on-prem sites. Peering suits a few pairs. A Transit Gateway scales to many without a mesh of links.',
            how: [
              '**Peering:** one VPC requests and the other accepts (within 7 days). CIDRs must not overlap.',
              'Add a route in **each** VPC\'s route table sending the other\'s CIDR to the `pcx`, then allow the traffic in SGs and NACLs.',
              '**Transit Gateway:** attach each VPC (one subnet per AZ), VPN or DX Gateway to the TGW.',
              'Each attachment is **associated** with one TGW route table (where it looks up routes) and **propagates** its own routes into zero or more tables.',
              'Separate TGW route tables isolate groups, e.g. dev and prod both reach shared services but not each other.',
            ],
            recall: 'Peering = point-to-point, non-transitive, cheapest, routes needed on both sides. Transit Gateway = hub-and-spoke, transitive, segmented by route tables, with hourly and per-GB cost.',
            terms: [
              ['Transitive routing', 'A→B and B→C also lets A reach C through B'],
              ['Attachment', 'a VPC, VPN or DX Gateway connected to the TGW'],
              ['Association / propagation', 'which TGW route table an attachment looks up / advertises its routes into'],
              ['ECMP', 'spreading traffic over several equal-cost paths, e.g. VPN tunnels'],
            ],
            needs: [['d3-vpc-basics', 'route tables and CIDRs']],
            related: [['d3-vpn', 'VPN attachments and ECMP'], ['d3-direct-connect', 'transit VIF into a TGW'], ['d6-ram', 'share a TGW across accounts'], ['d3-network-firewall', 'central inspection VPC']],
          },
          {
            t: 'diagram', title: 'Peering lab: three independent layers', caption: 'From your lab. **Accepted ≠ connected.** Routes on **both** sides, then SGs, then NACLs.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 2, h: 3, kind: 'vpc', label: 'VPC A 10.16.0.0/16' }, { x: 3, y: 0, w: 2, h: 3, kind: 'vpc', label: 'VPC B 10.17.0.0/16' }],
              nodes: [
                { id: 'a', x: 0, y: 1, label: 'EC2 A', sub: 'ping 10.17.x.x', icon: '🖥️', kind: 'service', note: 'Outbound SG is allow-all by default, and the SG is **stateful**: no rule needed for the echo reply.' },
                { id: 'rta', x: 1, y: 1, label: 'Route table A', sub: '10.17.0.0/16 → pcx', kind: 'gate', note: 'Without this route the packet never leaves A. Routes are **per route table**: only subnets using it can use the peering.' },
                { id: 'pcx', x: 2, y: 1, label: 'pcx-ab', sub: 'peering · active', kind: 'd3', note: 'Request/accept (expires after **7 days**). No gateway, no bandwidth bottleneck. Cross-Region traffic is encrypted. **Not transitive.**' },
                { id: 'rtb', x: 3, y: 1, label: 'Route table B', sub: '10.16.0.0/16 → pcx', kind: 'gate', note: 'The **return** route. Missing = request arrives, reply has nowhere to go, **looks identical to a block**.' },
                { id: 'b', x: 4, y: 1, label: 'EC2 B', sub: 'SG: ICMP from sg-a', icon: '🖥️', kind: 'service', note: 'Inbound rule with source = **VPC A\'s SG ID**. SG references across a peering work **same-Region** only (cross-account: `account-id/sg-id`; cross-Region needs CIDRs).' },
              ],
              edges: [
                { from: 'a', to: 'rta', n: 1, say: 'Step 1: peering request A → B **accepted**. Connection is `active` but **nothing flows** yet: no routes.' },
                { from: 'rta', to: 'pcx', n: 2, dir: '->', say: 'Step 2: add the route in A. A can now send to B, but **B has no return path**.' },
                { from: 'pcx', to: 'rtb', n: 3, dir: '<->', say: 'Step 3: add the route in B. Path is bidirectional, **ping still fails**.' },
                { from: 'rtb', to: 'b', n: 4, style: 'ok', say: 'Step 4: allow ICMP inbound on B\'s SG from A\'s SG. Ping works. **Default NACLs allow all**; custom NACLs would need both directions.' },
              ],
            },
          },
          {
            t: 'diagram', title: 'Transit Gateway segmentation with separate route tables', caption: 'Prod and Dev both reach Shared Services but **not each other**. Association = lookup table; propagation = who learns the routes.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'prod', x: 0, y: 0, label: 'Prod VPC', icon: '🏗️', kind: 'service', note: 'Attachment **associated** with the **Prod RT** (exactly one association) which learns routes from Shared Services and the VPN.' },
                { id: 'dev', x: 0, y: 2, label: 'Dev VPC', icon: '🏗️', kind: 'service', note: 'Associated with the **Dev RT**: learns Shared Services only. No route to Prod.' },
                { id: 'tgw', x: 2, y: 1, label: 'Transit Gateway', sub: 'Prod RT · Dev RT · Shared RT', kind: 'd3', note: 'Regional hub with **its own route tables** (VPC route tables still need a `tgw-…` route). **Default**: everything associates and propagates to one table, so **everything reaches everything**. Blackhole routes drop traffic on purpose.' },
                { id: 'sh', x: 4, y: 2, label: 'Shared Services VPC', sub: 'DNS · tools · egress', kind: 'service' },
                { id: 'vpn', x: 4, y: 0, label: 'On-prem', sub: 'VPN / DX attachment', icon: '🏢', kind: 'actor', note: 'VPN, Direct Connect Gateway (**Transit VIF**), TGW peering and Connect (SD-WAN) are all attachment types. **ECMP** across VPN tunnels beats the ~1.25 Gbps limit.' },
              ],
              edges: [
                { from: 'prod', to: 'tgw', dir: '<->' }, { from: 'dev', to: 'tgw', dir: '<->' },
                { from: 'tgw', to: 'sh', dir: '<->' }, { from: 'tgw', to: 'vpn', dir: '<->' },
                { from: 'prod', to: 'dev', style: 'danger dash', dir: '-', label: 'no route' },
              ],
            },
          },
          {
            t: 'compare', title: 'VPC peering vs Transit Gateway', cols: ['', 'VPC peering', 'Transit Gateway'], hl: 2, rows: [
              ['Topology', 'Point-to-point, full mesh needed (n(n−1)/2)', 'Hub-and-spoke'],
              ['Transitive routing', '**No**', '**Yes**'],
              ['On-prem via shared VPN/DX', '**No**', 'Yes'],
              ['Overlapping CIDRs', '**Not allowed** (even secondary)', 'Not routable between overlapping attachments'],
              ['Cost', 'Data transfer only (free in the same AZ)', 'Hourly per attachment + per GB'],
              ['Latency / bandwidth', 'No extra hop, lowest latency', 'Extra hop, per-attachment limits'],
              ['Best fit', 'A few VPCs, high-throughput or lowest-cost pairs', 'Many VPCs, central inspection / egress'],
            ],
          },
          {
            t: 'flow', title: 'Peering troubleshooting order', steps: [
              { label: 'Peering accepted and active?', detail: 'Request expires after 7 days.' },
              { label: 'Routes on BOTH route tables?', detail: 'Remote CIDR → `pcx`, in every route table that needs it.' },
              { label: 'Security groups on both sides', detail: 'Stateful: allow inbound at the destination (SG reference only same-Region).' },
              { label: 'NACLs in both directions', detail: 'Stateless: request port **and** ephemeral return ports.' },
              { label: 'VPC Flow Logs', detail: '`REJECT` = SG / NACL filtering. **No record at all** = usually a routing problem.' },
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Peering: same/cross-Region, same/cross-account, IPv4 + IPv6. **50 peerings per VPC** (up to 125). MTU 9001 same-Region, **8500** cross-Region (jumbo frames; AWS documents 8500 for inter-Region peering, older material says 1500).',
              '**No edge-to-edge routing:** a peer\'s IGW, NAT Gateway, VPN, Direct Connect and **gateway endpoints** are unusable over a peering. Interface endpoints **are** reachable.',
              'DNS: a peer\'s **public** hostname resolves to its public IP unless you enable **DNS resolution on the peering** (each side). Needs both VPC DNS settings.',
              'TGW attachment: a **subnet per AZ** (ENI in each). Use small dedicated subnets. Instances in an AZ with no attachment subnet can\'t reach the TGW.',
              '**Appliance mode** on an inspection VPC attachment keeps both directions of a flow in the **same AZ** so a stateful firewall sees the whole conversation.',
              '**Central egress:** one egress VPC with NAT Gateways behind the TGW. Share the TGW with **AWS RAM**. TGW Flow Logs capture traffic through it.',
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['50 (max 125)', 'active peerings per VPC'], ['7 days', 'peering request expiry'], ['9001', 'MTU for same-Region peering'], ['8500', 'MTU for cross-Region peering'], ['n(n−1)/2', 'peerings for a full mesh'], ['~1.25 Gbps', 'per VPN tunnel (TGW ECMP to exceed)']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['A↔B and B↔C are peered: can A reach C?', '**No.** Peering isn\'t transitive. Add A↔C or use a Transit Gateway'],
              ['Peering is active but instances can\'t communicate', 'Routes on **both** route tables first, then SGs, then NACLs'],
              ['Many VPCs and on-prem with transitive routing', '**Transit Gateway**'],
              ['Dev and Prod isolated, both reach shared services', '**Separate TGW route tables** (segmentation)'],
              ['Inspection-VPC traffic dropped or works one way', 'Turn on TGW **appliance mode** for that attachment'],
              ['Cheapest connection between two busy VPCs', '**VPC peering** (no hourly fee, free within the same AZ)'],
              ['VPN to AWS needs more than 1.25 Gbps', '**TGW with ECMP** across tunnels'],
              ['Share one TGW with every account in the org', '**AWS RAM**'],
              ['Block traffic to one CIDR at the hub', 'A **blackhole route**'],
              ['VPC peering request between overlapping CIDRs', '**Blocked**. Plan non-overlapping ranges up front'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Use the peer VPC\'s NAT Gateway, IGW or VPN', '**Never valid** over peering (no edge-to-edge routing).'],
              ['Gateway endpoints work across a peering', 'Only **interface** endpoints do.'],
              ['One-sided routes are enough', 'A missing return route is the classic **one-way** failure.'],
              ['SG-to-SG references work cross-Region', '**CIDR rules** needed cross-Region.'],
              ['Association and propagation are the same', 'Association = which table an attachment **looks up** (exactly one). Propagation = which tables **learn** its routes (zero or more).'],
              ['Ping failing proves the network is broken', 'ICMP is often just blocked by an SG.'],
            ],
          },
          {
            t: 'handson', title: 'Hands-on: peer two VPCs and prove all three layers', time: '~25 min',
            goal: 'Watch a ping fail until the peering, the routes on both sides and the security group are all in place, and see which layer each missing piece belongs to. (Default NACLs allow everything, so the NACL layer stays out of play here.)',
            prereq: ['Two VPCs in the **same Region** with non-overlapping CIDRs (e.g. `10.16.0.0/16` and `10.17.0.0/16`)', 'One EC2 instance in each VPC (A and B), default security groups and default NACLs', 'A way to open a shell on instance A: Session Manager is easiest (instance role with `AmazonSSMManagedInstanceCore`, plus a NAT / IGW or the SSM interface endpoints). The default SG allows no inbound SSH, so skip SSH-based options'],
            steps: [
              'In the VPC console create a **peering connection**: requester = VPC A, accepter = VPC B. Then **accept** the request in VPC B. Status becomes `active`.',
              'From A, `ping` B\'s **private IP**. It fails (no routes yet): **accepted ≠ connected**.',
              'In the **route table of A\'s subnet** add: destination = VPC B CIDR, target = the `pcx-` peering connection. Ping still fails: the packet reaches B but B has no return path.',
              'In the **route table of B\'s subnet** add: destination = VPC A CIDR, target = the same `pcx-`. The path is now bidirectional. Ping **still** fails.',
              'On **B\'s security group** add an inbound rule: type **All ICMP - IPv4**, source = **A\'s security group ID** (works because both VPCs are in the same Region). Ping now succeeds.',
              'Optional: turn on **VPC Flow Logs** on B\'s ENI (to CloudWatch Logs or S3). Remove the SG rule and ping: B logs `REJECT`. Re-add it, remove A\'s route and ping: B logs **nothing** (the packet never arrives).',
            ],
            commands: [
              { label: 'Add the route in each VPC (run once per route table, swapping the CIDR)', lang: 'bash', code: 'aws ec2 create-route --route-table-id <ROUTE_TABLE_ID> \\\n  --destination-cidr-block <PEER_VPC_CIDR> \\\n  --vpc-peering-connection-id <PCX_ID>' },
              { label: 'Test from instance A', lang: 'bash', code: 'ping <INSTANCE_B_PRIVATE_IP>' },
            ],
            verify: 'Ping works only after **peering active + route in A + route in B + SG allow on B**. Missing a route or an SG rule gives plain timeouts, never an error. Only the destination\'s **inbound** rule was needed: SGs are **stateful**, and A\'s outbound is allow-all by default. To see the missing-return-route failure in isolation, add the SG rule **before** B\'s route: ping then times out until B has its route. Default NACLs allow everything; a custom NACL would also need ICMP in **both** directions. With Flow Logs: `REJECT` = SG / NACL filtering, no record = routing problem.',
            cleanup: 'Delete the two routes first (they turn into blackholes once the peering is gone), then the peering connection, then the ICMP rule on B\'s SG (it goes stale) and the test instances. Delete the flow log and its log group if you created them. Peering itself has no hourly fee, but the instances and any public IPv4 addresses do.',
            source: '3.1 Lab - VPC Peering Demo.md' },
          { t: 'source', files: ['3. Infrastructure Security.md', '3.1 Lab - VPC Peering Demo.md'], sections: ['VPC Peering', 'AWS Transit Gateway (TGW)', 'VPC Peering Demo (lab)'] },
        ],
      },

      /* ============ 12. analysis tools ============ */
      {
        id: 'd3-network-analysis', title: 'Network analysis tools: which one answers which question', difficulty: 2,
        summary: 'Flow Logs, Reachability Analyzer, Network Access Analyzer, Traffic Mirroring, Inspector. Match the tool to the question.',
        tags: ['Reachability Analyzer', 'Network Access Analyzer', 'Traffic Mirroring', 'Flow Logs'],
        blocks: [
          {
            t: 'overview',
            what: 'Five tools that answer different network questions. **VPC Flow Logs** record metadata of real traffic (accepted or rejected). **Reachability Analyzer** checks whether one source can reach one destination by reading your configuration. **Network Access Analyzer** lists every path that breaks rules you define. **Traffic Mirroring** copies real packets to a monitoring tool. **Inspector** finds EC2 ports reachable from the internet.',
            why: 'Network problems and risks look alike but need different evidence: configuration, traffic history, packet contents or exposure. Picking the right tool saves hours.',
            how: [
              '**Reachability Analyzer:** choose source, destination, protocol and port. It walks route tables, SGs, NACLs and gateways and shows the path or the blocking component. No packets are sent.',
              '**Network Access Analyzer:** define a **Network Access Scope** (e.g. no path from an IGW to the DB subnets). It lists every path that matches.',
              '**Flow Logs:** enable on a VPC, subnet or ENI. Each record shows IPs, ports and ACCEPT or REJECT.',
              '**Traffic Mirroring:** a session copies an ENI\'s packets (wrapped in VXLAN, UDP 4789) to an NLB or ENI that runs an IDS.',
              '**Inspector** network reachability scans for ports open to the internet.',
            ],
            recall: 'One A→B problem = Reachability Analyzer. Every violating path = Network Access Analyzer. What happened = Flow Logs. What was inside the packets = Traffic Mirroring.',
            terms: [
              ['Network Access Scope', 'your rule describing network paths that must not exist'],
              ['VXLAN', 'tunnel format that wraps mirrored packets (UDP 4789)'],
              ['IDS', 'intrusion detection system: inspects traffic for attacks'],
            ],
            needs: [['d3-vpc-basics', 'route tables, SGs and NACLs it reads']],
            related: [['d1-flowlogs', 'full Flow Logs coverage'], ['d1-inspector-macie', 'the Inspector service'], ['d3-sg-nacl', 'the usual blocking components']],
          },
          {
            t: 'decision', title: 'Which tool?', start: 'start', nodes: {
              start: { q: 'What are you trying to find out?', opts: [{ l: 'Why can\'t instance A reach B? (a configuration problem)', to: 'ra' }, { l: 'Is there ANY path that shouldn\'t exist? Prove segmentation / compliance', to: 'naa' }, { l: 'See the actual packets / feed an IDS', to: 'tm' }, { l: 'Which connections were accepted or rejected?', to: 'fl' }, { l: 'Which EC2 ports are reachable from the internet?', to: 'insp' }] },
              ra: { answer: 'VPC Reachability Analyzer', why: 'Source + destination + protocol/port. Reads configuration (route tables, SGs, NACLs, gateways) and shows the hop-by-hop path or **the exact component that blocks it**. **Sends no packets**: safe in production.' },
              naa: { answer: 'Network Access Analyzer', why: 'You define **Network Access Scopes** ("nothing in the DB subnets reachable from an IGW"). It lists **every path that breaks a scope**. Reads configuration only.' },
              tm: { answer: 'Traffic Mirroring', why: 'Copies **whole packets** (payload included) from an ENI to another ENI, an NLB or a GWLB endpoint. For IDS, threat hunting, DPI, forensics. VXLAN **UDP 4789**; Nitro instances.' },
              fl: { answer: 'VPC Flow Logs', why: 'Metadata only (IPs, ports, ACCEPT/REJECT) of **real** traffic. No payload.' },
              insp: { answer: 'Inspector network reachability (or Network Access Analyzer)', why: 'Finds EC2 ports reachable from the internet.' },
            },
          },
          {
            t: 'compare', title: 'Side by side', cols: ['Tool', 'Question it answers', 'Sees packet contents?'], rows: [
              ['**VPC Flow Logs**', 'What traffic was accepted / rejected?', 'No (metadata)'],
              ['**Reachability Analyzer**', 'Can **A reach B**, and what blocks it?', 'No (configuration only, no packets sent)'],
              ['**Network Access Analyzer**', 'Is there **any path that violates** my rules?', 'No (configuration only)'],
              ['**Traffic Mirroring**', 'What is **in** the packets?', '**Yes**'],
              ['**Inspector** network reachability', 'Which EC2 ports are open to the internet?', 'No'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Instance A can\'t connect to instance B and nobody knows why', '**Reachability Analyzer**'],
              ['Prove the database subnets are never reachable from the internet', '**Network Access Analyzer** (scope + findings)'],
              ['Find unintended network paths across all VPCs', '**Network Access Analyzer**'],
              ['Send traffic to an IDS / inspect packet payloads', '**Traffic Mirroring**'],
              ['Which connections were rejected?', '**VPC Flow Logs** (REJECT records)'],
              ['Which EC2 ports are open to the internet?', '**Inspector** network reachability'],
              ['Peering lab: `REJECT` vs no record at all', 'REJECT = **SG/NACL**. No record = **routing**'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Flow Logs show packet payloads', '**Metadata only.** Payload = Traffic Mirroring.'],
              ['Reachability Analyzer sends test packets', 'It **analyses configuration**: nothing is sent.'],
              ['Reachability Analyzer finds every bad path', 'It answers **one** source-destination question. All violating paths = Network Access Analyzer.'],
              ['Traffic Mirroring works on any instance', '**Nitro**-based instances; the target SG must allow VXLAN UDP 4789.'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md'], sections: ['VPC Network Analysis Tools'] },
        ],
      },
    ],

    /* ---------- practice content owned by this half ---------- */
    quiz: [
      { q: 'Private subnets in **two Availability Zones** need outbound IPv4 internet access. The workload must **keep internet access if one AZ fails**, with the least operational overhead. Which design meets this?', opts: ['One NAT Gateway in AZ a, with a single shared private route table', 'A NAT Gateway in a public subnet in **each AZ**, and a private route table per AZ pointing to its own NAT Gateway', 'A NAT instance in an Auto Scaling group behind a Network Load Balancer', 'An egress-only internet gateway attached to the VPC'], ans: [1], explain: 'A NAT Gateway is resilient **within** one AZ only. Region-level resilience = one per AZ with a **route table per AZ**. A single shared NAT is an AZ single point of failure (and adds cross-AZ charges). A route-table entry targets exactly one NAT instance, so you can\'t load-balance across NAT instances. The egress-only IGW is **IPv6 only**.', topic: 'd3-internet-paths' },
      { q: 'A web server in a subnet with a **custom NACL** is unreachable. The NACL allows inbound tcp/443 from 0.0.0.0/0 and outbound tcp/443 to 0.0.0.0/0. The security group allows inbound 443. VPC Flow Logs show the **inbound requests as ACCEPT**, but clients time out. What should be done?', opts: ['Add an outbound allow rule for tcp/443 to the security group', 'Add an inbound rule for ports 1024–65535 to the security group', 'Add an outbound allow rule for **tcp 1024–65535** to the NACL', 'Replace the NACL with a security group on the subnet'], ans: [2], explain: 'NACLs are stateless. The reply goes from port 443 to the client\'s **ephemeral port**, so the NACL needs an outbound rule for 1024–65535. Security groups are stateful and need no rule for replies. Security groups attach to ENIs, not subnets.', topic: 'd3-sg-nacl' },
      { q: 'A security team sees an attacker at 203.0.113.9 with **established connections** to an instance. The connections must be cut **immediately**. Which action works?', opts: ['Remove the inbound rule for that IP from the instance\'s security group', 'Add a security group **deny** rule for 203.0.113.9', 'Create an outbound-only route to the internet gateway', 'Add a NACL **deny** rule for 203.0.113.9 with a **lower rule number** than the existing allow rules'], ans: [3], explain: 'NACL changes apply immediately to all traffic (stateless, no tracking) and the lowest-numbered matching rule wins, so the deny must come before any allow. Removing an SG rule doesn\'t drop already-tracked connections, and SGs have no deny rules.', topic: 'd3-sg-nacl' },
      { q: 'A company wants an S3 bucket reachable **only from its VPC**, and also wants instances in the VPC **unable to copy data to buckets in other accounts**. The subnets use an S3 gateway endpoint. Which **TWO** configurations are required?', opts: ['A bucket policy that **denies** requests unless `aws:SourceVpce` equals the endpoint ID', 'An **endpoint policy** that allows only the company\'s buckets', 'A security group on the gateway endpoint allowing outbound 443 to the bucket', 'Private DNS enabled on the gateway endpoint', 'A NACL deny rule for all S3 public IP ranges'], ans: [0, 1], explain: 'The bucket policy controls the way **in** (only via our endpoint). The endpoint policy controls the way **out** (which buckets the VPC may reach). Gateway endpoints have **no security group** and **no Private DNS** (interface-endpoint features). Blocking S3 IPs with a NACL would break the endpoint path too.', topic: 'd3-endpoint-policies' },
      { q: 'Servers on-premises connect to AWS over a **Direct Connect private VIF** and must call Amazon S3 **privately, without the internet and without a public VIF**. Which solution works?', opts: ['A gateway endpoint for S3 in the VPC', 'A NAT Gateway in the VPC', 'VPC peering with the S3 service VPC', 'An **interface endpoint** for S3 in the VPC'], ans: [3], explain: 'Gateway endpoints work through route tables and can\'t be reached from on-premises, peered VPCs or TGW. An interface endpoint has a **private IP** that Direct Connect and VPN can route to (on-prem DNS must resolve the endpoint name, e.g. via a Resolver inbound endpoint). A NAT Gateway doesn\'t accept on-prem traffic. S3 isn\'t reached by peering.', topic: 'd3-endpoints' },
      { q: 'A Site-to-Site VPN tunnel shows **UP**, but on-premises hosts cannot reach instances in the VPC. Which **TWO** causes are most likely?', opts: ['**Route propagation** is not enabled on the subnet\'s route table', 'The pre-shared key is wrong on the customer gateway', 'The Phase 1 Diffie-Hellman group does not match', 'The on-premises network has **no return route** for the VPC CIDR via the VPN device', 'The VGW\'s ASN is 64512'], ans: [0, 3], explain: 'An UP tunnel proves IPsec works (so PSK and Phase 1 settings are fine). The remaining layers are **routing** (propagation off, missing on-prem return route) and **filtering** (SG/NACL). The default ASN of 64512 is normal.', topic: 'd3-vpn' },
      { q: 'A company needs **consistent latency** to AWS **and encryption in transit** for all traffic, and has a Direct Connect connection. Which option satisfies both?', opts: ['Enable the Direct Connect encryption setting on the connection', 'Use a Private VIF, because Direct Connect traffic is private and therefore encrypted', 'Run a **Site-to-Site VPN over a public VIF** (or use MACsec on a supported dedicated connection)', 'Use Client VPN to the VPC'], ans: [2], explain: 'Direct Connect is private but **not encrypted by default** and has no on/off encryption setting. IPsec VPN over DX (or MACsec at layer 2 on dedicated 10/100/400 Gbps ports) adds encryption. Client VPN is for individual users.', topic: 'd3-direct-connect' },
      { q: 'Remote employees connect through **Client VPN** with Active Directory authentication. They connect successfully but **cannot reach any instance**, although the subnet association and security groups look correct. What is missing?', opts: ['A client certificate for each user', 'An **authorization rule** granting the AD group access to the destination CIDR', 'Split tunnel enabled on the endpoint', 'A NAT Gateway in the associated subnet'], ans: [1], explain: 'A route makes a destination reachable; an **authorization rule** makes it permitted, and the default is deny: clients connect but reach nothing. AD auth doesn\'t need client certificates (only the server certificate is always required). Split tunnel and NAT affect internet traffic, not VPC access.', topic: 'd3-client-vpn' },
      { q: 'A company has **12 VPCs** across accounts and an on-premises site connected by VPN. It needs **transitive routing** between VPCs and the VPN, **dev and prod** isolated from each other, shared services reachable by both, and minimal management. Which solution is best?', opts: ['A **Transit Gateway** with separate route tables for dev, prod and shared services', 'A full mesh of VPC peering connections', 'One VGW attached to every VPC', 'PrivateLink endpoint services between all VPCs'], ans: [0], explain: 'TGW gives hub-and-spoke, **transitive** routing and segmentation via association/propagation to separate route tables. A mesh of 12 VPCs needs 66 peerings, with no transitivity or shared VPN. A VGW attaches to **one** VPC. PrivateLink exposes single services, not any-to-any networking.', topic: 'd3-multi-vpc' },
      { q: 'EC2 instances in a VPC must resolve `corp.example.com`, hosted on **on-premises DNS servers** reachable over Direct Connect. The company wants the **least operational overhead**. What should the architect do?', opts: ['Run BIND on EC2 as a DNS forwarder and point the DHCP option set at it', 'Create a Route 53 Resolver **inbound** endpoint and update the instances\' resolv.conf', 'Create a Route 53 Resolver **outbound endpoint** and a **forwarding rule** for corp.example.com associated with the VPC', 'Create a public hosted zone for corp.example.com'], ans: [2], explain: 'AWS → on-prem queries use an **outbound** endpoint with a **forward rule** (managed, HA across AZs). The EC2 forwarder works but needs patching, scaling and HA. Inbound endpoints are for on-prem → AWS. A public hosted zone doesn\'t reach the on-prem servers.', topic: 'd3-dns' },
      { q: 'A security engineer must ensure instances can resolve **only an approved list of domains**, and that instances **cannot sidestep** the control. Which **TWO** actions achieve this?', opts: ['A Route 53 Resolver DNS Firewall rule group with an ALLOW rule for the approved list followed by a BLOCK rule for `*`', 'Enable GuardDuty DNS log analysis', 'Block outbound DNS (port 53) from the instances to anything other than the Route 53 Resolver', 'Enable DNSSEC validation on the Resolver', 'Set the DNS Firewall to fail open'], ans: [0, 2], explain: 'The ALLOW-list then BLOCK `*` rule group implements a walled garden. Instances using their own DNS server (e.g. 8.8.8.8) bypass DNS Firewall, so outbound 53 must be restricted to the Resolver (SG/NACL/Network Firewall). GuardDuty only detects. DNSSEC validation is about spoofed answers. Fail open **reduces** control.', topic: 'd3-dns' },
      { q: 'Administrators need shell access to EC2 instances in **private subnets that have no NAT or internet route**. The company prohibits inbound ports and SSH keys and wants session logs in S3. Which **TWO** items are needed?', opts: ['An instance profile with `AmazonSSMManagedInstanceCore` (and the SSM Agent running)', 'An inbound rule on port 22 from the corporate CIDR', 'Interface endpoints for `ssm`, `ssmmessages` and `ec2messages` in the VPC', 'An Elastic IP on each instance', 'A bastion host in a public subnet'], ans: [0, 2], explain: 'Session Manager needs the agent, an instance role, and a path to the SSM endpoints. With no NAT that path is the three **interface endpoints**. No inbound ports are needed: the agent connects **outbound**. Session logs go to S3/CloudWatch from Session Manager preferences (the agent writes them, so in a no-NAT subnet the role needs S3 permissions and an S3 gateway endpoint too).', topic: 'd3-admin-access' },
      { q: 'A team created a tier in subnet `10.0.5.0/28` and needs **14 instances**, but launches fail after the eleventh. What explains this and what is the fix?', opts: ['The VPC route table has a quota of 11 targets; request an increase', 'The subnet NACL allows only 11 sources', 'AWS reserves **5 addresses per subnet**, so a /28 has 11 usable. Use a larger subnet such as a /27', 'The default security group limits the subnet to 11 ENIs'], ans: [2], explain: 'A /28 has 16 addresses; AWS reserves the network address, router (+1), DNS (+2), future use (+3) and broadcast (last), leaving **11 usable**. Re-create the tier in a larger subnet (a /27 gives 27 usable).', topic: 'd3-vpc-basics' },
      { q: 'A Transit Gateway routes traffic through an **inspection VPC** with a stateful firewall deployed in two AZs. Some flows fail or work only in one direction. What should be enabled?', opts: ['ECMP on the VPC attachment', '**Appliance mode** on the inspection VPC attachment', 'DNS support on the Transit Gateway', 'A blackhole route in the default route table'], ans: [1], explain: 'Without appliance mode the return traffic may be sent through a different AZ\'s appliance, so a stateful firewall sees only half the conversation and drops it. Appliance mode keeps both directions of a flow in the same AZ. ECMP is for VPN bandwidth.', topic: 'd3-multi-vpc' },
      { q: 'A compliance team must **prove** that no network path exists from the internet to any database subnet across 40 VPCs, and wants a list of any violating paths. Which service should they use?', opts: ['VPC Reachability Analyzer for every source and destination pair', 'VPC Flow Logs queried with Athena', '**Network Access Analyzer** with a Network Access Scope', 'Traffic Mirroring to an IDS'], ans: [2], explain: 'Network Access Analyzer evaluates your rules (scopes) against configuration and lists **every violating path**. Reachability Analyzer answers one source→destination question. Flow Logs only show traffic that actually happened. Traffic Mirroring inspects live packets.', topic: 'd3-network-analysis' },
    ],

    ordering: [
      { title: 'Make a subnet public', prompt: 'Turn a private subnet into one that can host an internet-facing instance (IPv4).', steps: ['Create the internet gateway', 'Attach the IGW to the VPC', 'Create a custom route table', 'Associate the route table with the subnet', 'Add the default route 0.0.0.0/0 → IGW', 'Enable auto-assign public IPv4 (or attach an Elastic IP)'], why: 'A "public subnet" isn\'t a setting: it is a **route to an IGW plus a public IP**. Both are required.' },
      { title: 'Inbound request and reply through NACL and SG', prompt: 'A client connects to a web server in a subnet. Put the checks in the order they happen.', steps: ['NACL inbound (destination port 443)', 'Security group inbound (allow tcp 443)', 'Server receives the request', 'Security group outbound (reply auto-allowed, stateful)', 'NACL outbound (needs ephemeral port 1024–65535)', 'Reply leaves via the internet gateway'], why: '**Inbound: NACL → SG. Outbound: SG → NACL.** Only the NACL needs a rule for the reply.' },
      { title: 'VPC peering lab build-up', prompt: 'Make an instance in VPC A ping an instance in VPC B (same Region).', steps: ['Request peering from A and accept it in B', 'Add a route in VPC A: B\'s CIDR → pcx', 'Add a route in VPC B: A\'s CIDR → pcx', 'Allow ICMP inbound on B\'s SG from A\'s SG', 'Ping succeeds'], why: 'An accepted peering carries nothing until **both** route tables point at it; then the destination SG must allow the traffic.' },
      { title: 'Stand up a Site-to-Site VPN', prompt: 'Connect an on-premises router to a VPC with a dynamic (BGP) VPN.', steps: ['Create the customer gateway object (public IP + ASN)', 'Create the virtual private gateway and attach it to the VPC', 'Create the VPN connection linking VGW and CGW', 'Download the configuration file and apply it to the on-prem device', 'Enable route propagation and add the on-prem return route', 'Allow the on-prem CIDR in security groups / NACLs'], why: 'Tunnel UP only proves IPsec. **Routes both ways and filters** make traffic flow.' },
    ],

    matching: [
      { title: 'Requirement → connection type', pairs: [['Hybrid connectivity needed this week', 'Site-to-Site VPN'], ['Consistent latency, steady high bandwidth', 'Direct Connect'], ['Remote employees on laptops', 'Client VPN'], ['Many VPCs + on-prem, transitive routing', 'Transit Gateway'], ['Cheapest link between two busy VPCs', 'VPC peering'], ['Free private S3 from a private subnet', 'Gateway endpoint'], ['One-way service exposure, overlapping CIDRs', 'PrivateLink endpoint service']] },
      { title: 'Symptom → likely cause', pairs: [['Requests arrive, replies never return', 'NACL missing the ephemeral-port rule'], ['VPN tunnel up, no traffic', 'Route propagation off / no return route'], ['Interface endpoint connection times out', 'Endpoint SG doesn\'t allow inbound 443'], ['Service name still resolves to a public IP', 'Private DNS is off'], ['Client VPN connects but reaches nothing', 'Missing authorization rule'], ['Private instance can\'t get out via NAT instance', 'Source/destination check still on'], ['Endpoint policy allows it, still AccessDenied', 'IAM or bucket policy doesn\'t allow it']] },
      { title: 'Gateway → defining fact', pairs: [['Internet gateway', 'Static 1:1 NAT for IPv4, one per VPC'], ['NAT Gateway', 'Many:1 NAT, no security group, one per AZ'], ['NAT instance', 'Can have an SG and do port forwarding'], ['Egress-only IGW', 'IPv6 outbound-only, regionally resilient'], ['Virtual private gateway', 'Attaches to exactly one VPC, ASN 64512'], ['Direct Connect Gateway', 'Global, not a transit router']] },
    ],

    flashcards: [
      { q: 'Ephemeral port range to allow on a NACL for return traffic?', a: '**1024–65535** (Linux 32768–60999, Windows 49152–65535, ELB / NAT GW 1024–65535).', topic: 'd3-sg-nacl' },
      { q: 'NACL and SG rule quotas?', a: 'NACL: **20 in + 20 out** (up to 40 each). SG: **60 in + 60 out**, **5 SGs per ENI** (max 16).', topic: 'd3-sg-nacl' },
      { q: 'Where do the 5 reserved subnet addresses go?', a: 'Network (.0), **router (+1)**, **DNS (+2)**, future use (+3), **broadcast** (last).', topic: 'd3-vpc-basics' },
      { q: 'VPC and subnet CIDR size limits? IPv6 sizes?', a: 'IPv4 **/16 to /28**. IPv6: VPC **/56**, subnet **/64** (always).', topic: 'd3-vpc-basics' },
      { q: 'NAT Gateway bandwidth and connection limits?', a: '**5 Gbps** baseline, auto-scales to **100 Gbps**. **55,000** simultaneous connections per unique destination. 350 s idle timeout.', topic: 'd3-internet-paths' },
      { q: 'What does the IGW do for IPv4 vs IPv6?', a: 'IPv4: **1:1 static NAT** (the OS never sees the public IP). IPv6: **routes only**, no NAT. 1 IGW per VPC.', topic: 'd3-internet-paths' },
      { q: 'IKE Phase 1 vs Phase 2: lifetime and purpose?', a: 'Phase 1 (**28,800 s**): authenticate + DH, builds the IKE SA, **no data**. Phase 2 (**3,600 s**): builds the IPsec SA pair that carries data. UDP 500 / 4500.', topic: 'd3-vpn' },
      { q: 'Default VGW ASN and can it change?', a: '**64512**, set at creation, **immutable**.', topic: 'd3-vpn' },
      { q: 'Route preference order for propagated routes?', a: 'Longest prefix → static → **DX BGP** → VPN static → VPN BGP.', topic: 'd3-vpn' },
      { q: 'Direct Connect port sizes and which can use MACsec?', a: 'Dedicated **1/10/100/400 Gbps**; hosted 50 Mbps–25 Gbps. MACsec: dedicated **10/100/400 Gbps** only.', topic: 'd3-direct-connect' },
      { q: 'Client VPN client CIDR rules?', a: '**/22 to /12**, must not overlap the VPC or peered networks, **cannot be changed** after creation.', topic: 'd3-client-vpn' },
      { q: 'How long is an EC2 Instance Connect key valid?', a: '**~60 seconds** (one-time key pushed by IAM). Port 22 must be open on the instance SG: from the EIC service range, or (EIC Endpoint, private instance, no public IP) from the endpoint\'s SG.', topic: 'd3-admin-access' },
      { q: 'Why doesn\'t `aws:SourceIp` work for traffic through a VPC endpoint?', a: 'The source is a **private** IP. Use `aws:SourceVpce`, `aws:SourceVpc` or `aws:VpcSourceIp`.', topic: 'd3-endpoint-policies' },
      { q: 'Gateway endpoint quota and cost?', a: '**Free**, 20 per VPC by default. No ENI, no SG, automatic HA, same Region only.', topic: 'd3-endpoints' },
      { q: 'Resolver endpoint sizing?', a: '**≥ 2 IPs** per endpoint in different AZs; ~**10,000 queries/s per IP**. SG must allow TCP and UDP 53.', topic: 'd3-dns' },
      { q: 'DNS Firewall default when it cannot check a query?', a: '**Fail closed** (blocks the query). Fail open favours availability.', topic: 'd3-dns' },
      { q: 'VPC peering limits to remember?', a: '**50** peerings per VPC (max 125). Request expires after **7 days**. MTU **9001** same-Region, **8500** cross-Region.', topic: 'd3-multi-vpc' },
      { q: 'Traffic Mirroring encapsulation and target?', a: '**VXLAN, UDP 4789**. Target: ENI, NLB or Gateway Load Balancer endpoint. Nitro instances.', topic: 'd3-network-analysis' },
    ],
  });
})();
