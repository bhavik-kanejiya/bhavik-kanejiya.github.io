/* ============================================================
   D3 (part B): Edge, DDoS, firewalls, DNSSEC and compute hardening
   Source: 3. Infrastructure Security.md (EBS ... DNSSEC), 3.2 Lab - EBS Volume Encryption.md,
           7.1 Exam Quick Recap.md (Edge / DDoS and firewalls / Compute and EBS)
   Second file of domain d3: extendDomain only.
   ============================================================ */
(function () {
  'use strict';

  /* ---------- widget 1: EBS key-state simulator ---------- */
  SCS.registerWidget('d3-ebs-key-sim', function (box) {
    const { h } = SCS;
    let key, inst, dek, log;
    const reset = () => { key = 'enabled'; inst = 'running'; dek = true; log = 'Encrypted root volume, **customer managed key**. The instance is running, so its Nitro host already holds the **plaintext data key** in memory.'; draw(); };
    const A = {
      disable: () => { if (key === 'deleted') { log = 'The key is already gone.'; return; } if (key === 'pending') { log = 'A key pending deletion cannot be disabled or enabled. **Cancel deletion** first (it returns to Disabled).'; return; } key = 'disabled'; log = '🔒 Key **disabled**. The running instance is **unaffected**: the plaintext data key is already in host memory. Anything that needs KMS now fails: stop/start, attach, snapshot copy.'; },
      enable: () => { if (key === 'deleted') { log = '☠️ A deleted key **cannot** be recovered.'; return; } if (key === 'pending') { log = 'Cancel the scheduled deletion first. The key comes back as **Disabled**, then enable it.'; return; } key = 'enabled'; log = '🔓 Key **enabled** again. Stop/start and attach work.'; },
      sched: () => { if (key === 'deleted') return; key = 'pending'; log = '⏳ Key **scheduled for deletion** (7 to 30 day waiting period). Same effect as disabled for now: the running instance carries on. This is **crypto-shredding** in progress.'; },
      cancel: () => { if (key === 'pending') { key = 'disabled'; log = '↩️ Deletion cancelled. The key is **Disabled**; enable it to use it.'; } },
      wait: () => { if (key === 'pending') { key = 'deleted'; log = '☠️ Waiting period over: the key is **deleted**. Every volume **and snapshot** encrypted under it is **permanently unrecoverable**.'; } else log = 'Nothing is pending deletion.'; },
      stop: () => { if (inst === 'stopped') return; inst = 'stopped'; dek = false; log = '⏹️ Instance stopped. The plaintext data key is **gone from host memory**. Only the **encrypted** data key remains with the volume.'; },
      start: () => {
        if (inst === 'running') return;
        if (key === 'enabled') { inst = 'running'; dek = true; log = '▶️ Start: EBS creates a grant, the host calls KMS **Decrypt** on the encrypted data key and caches the plaintext. Works.'; }
        else if (key === 'deleted') log = '☠️ Start **fails** and always will: KMS cannot decrypt the data key. The data is gone.';
        else log = '❌ Start **fails**: KMS refuses to decrypt the data key while the key is ' + (key === 'pending' ? 'pending deletion' : 'disabled') + '. ' + (key === 'pending' ? '**Cancel the deletion**, then **enable** the key, and it works again.' : 'Re-enable the key and it works again.');
      },
    };
    const btn = (k, label, cls) => h('button', { class: 'btn sm ' + (cls || ''), onclick: () => { A[k](); draw(); } }, label);
    function draw() {
      const kt = { enabled: '✓ Enabled', disabled: '⛔ Disabled', pending: '⏳ Pending deletion', deleted: '☠️ Deleted' }[key];
      const io = inst === 'running' && dek;
      const snap = key === 'enabled' ? '✓ restorable' : key === 'deleted' ? '✗ lost forever' : '✗ not restorable until the key is enabled';
      const row = (a, b, ok) => h('tr', null, h('td', null, a), h('td', { class: ok === true ? 'sim-ok' : ok === false ? 'sim-no' : '' }, b));
      SCS.clear(box).append(
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, btn('disable', 'Disable key'), btn('enable', 'Enable key', 'good'), btn('sched', 'Schedule deletion'), btn('cancel', 'Cancel deletion'), btn('wait', 'Wait out the waiting period'), btn('stop', 'Stop instance', 'primary'), btn('start', 'Start instance', 'primary'), h('button', { class: 'btn sm ghost', onclick: reset }, '↺ Reset')),
        h('table', { class: 'sim-t' }, h('tbody', null,
          row('KMS key', kt, key === 'enabled'), row('Instance', inst === 'running' ? '▶ running' : '⏹ stopped', null),
          row('Plaintext data key in host memory', dek ? 'yes' : 'no', null),
          row('Volume I/O', io ? '✓ working' : inst === 'running' ? '✗ broken' : '— instance stopped', io),
          row('Snapshots of the volume', snap, key === 'enabled'))),
        h('div', { class: 'sim-log', html: SCS.mdi(log) }));
    }
    reset();
  });

  /* ---------- widget 2: CloudFront access-control chooser ---------- */
  SCS.registerWidget('d3-cf-chooser', function (box) {
    const { h } = SCS;
    const MECH = [
      ['oac', 'OAC (S3 origin)', 'Makes the **S3 bucket accept only your distribution** (SigV4, `AWS:SourceArn`). **S3 REST endpoint only.**'],
      ['hdr', 'Secret header / VPC origin', 'Makes an **ALB / EC2 / on-prem** origin accept only CloudFront. OAC does not apply to custom origins.'],
      ['url', 'Signed URL', '**One object** per URL. Custom policy adds **IP range** and **start time**. Any origin. Needs a private behaviour + key group.'],
      ['ck', 'Signed cookie', '**Many objects**, application URLs unchanged. Client must support cookies.'],
      ['geo', 'CloudFront geo restriction', '**Country** allow/block list for the **whole distribution**. Blocked viewers get 403.'],
      ['waf', 'AWS WAF', '**Per-rule, per-path**: geo match (also regions), rate limits, SQLi/XSS, bot control.'],
    ];
    const SC = [
      { l: 'S3 URL bypass', q: 'Users download straight from the **S3 URL** and skip CloudFront.', best: ['oac'], why: '**OAC** + bucket policy `AWS:SourceArn` = your distribution + Block Public Access. Signed URLs or WAF only protect the viewer → CloudFront hop.' },
      { l: 'Block countries', q: 'Block **three countries** from the **whole site**, least effort.', best: ['geo'], why: 'Built-in **geo restriction**: no compute, no code. Country-level, whole distribution.' },
      { l: 'Country on /admin', q: 'Block a country **only on `/admin/*`**.', best: ['waf'], why: 'Built-in geo restriction cannot do paths. A **WAF geo match** rule scoped to the URI path can.' },
      { l: '400 video segments', q: 'Premium streaming: **hundreds of segment files**, URLs must **stay unchanged**.', best: ['ck'], also: ['oac'], why: '**Signed cookies** cover many objects without rewriting URLs. Add **OAC** so S3 is not reachable directly.' },
      { l: 'One-off link by IP', q: 'A download link valid **from 9 am** and only from **203.0.113.0/24**.', best: ['url'], why: '**Signed URL with a custom policy** (start time + IP range). A canned policy only has an expiry.' },
      { l: 'No cookie support', q: 'The client app **cannot use cookies**; one file per grant.', best: ['url'], why: '**Signed URL**: the signature travels in the URL.' },
      { l: 'SQLi + floods', q: 'Stop **SQL injection** and rate-limit an **HTTP flood** at the edge.', best: ['waf'], why: '**WAF** web ACL with managed rules and **rate-based** rules on the distribution.' },
      { l: 'ALB must hide', q: 'The **ALB origin** must only accept requests that came through **your** distribution.', best: ['hdr'], why: '**Secret custom header** (over HTTPS) plus the CloudFront **origin-facing prefix list**, or a **VPC origin** in a private subnet. OAC is S3 only.' },
      { l: 'Subscribers only', q: 'Content depends on **subscription tier or state**, decided by your app.', best: ['ck', 'url'], why: 'Third-party geolocation pattern: the **app server** checks the user, then issues **signed URLs/cookies** for a **private** distribution.' },
    ];
    let sel = -1;
    const draw = () => {
      const s = SC[sel];
      SCS.clear(box).append(
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, SC.map((x, i) => h('button', { class: 'chip' + (i === sel ? ' on' : ''), onclick: () => { sel = i; draw(); } }, x.l))),
        s ? h('div', { class: 'sim-log', style: { margin: '10px 0' }, html: SCS.mdi('**Requirement:** ' + s.q) }) : h('div', { class: 'sim-log', style: { margin: '10px 0' }, html: 'Pick a requirement above. The table shows which control is the answer, and what each other control would actually do.' }),
        h('table', { class: 'sim-t' }, h('thead', null, h('tr', null, h('th', null, 'Control'), h('th', null, 'Verdict'), h('th', null, 'What it does'))),
          h('tbody', null, MECH.map((m) => {
            const best = s && s.best.includes(m[0]); const also = s && s.also && s.also.includes(m[0]);
            return h('tr', null, h('td', null, h('strong', null, m[1])), h('td', { class: best || also ? 'sim-ok' : (s ? 'sim-no' : '') }, !s ? '·' : best ? '✓ the answer' : also ? '＋ add it too' : '✗ not this'), h('td', { html: SCS.mdi(m[2]) }));
          }))),
        s ? h('div', { class: 'sim-log', html: SCS.mdi('**Why:** ' + s.why) }) : null);
    };
    draw();
  });

  /* ---------- widget 3: Network Firewall rule-engine stepper ---------- */
  SCS.registerWidget('d3-nfw-engine', function (box) {
    const { h } = SCS;
    const PK = [
      { id: 0, name: 'TCP 443 → allowed.example', port: 443, want: true },
      { id: 1, name: 'TCP 443 → evil.example', port: 443, want: false },
      { id: 2, name: 'TCP 22 from the internet', port: 22, want: false },
    ];
    let sl, def, strict, sel;
    const reset = () => { sl = 'pass'; def = 'forward'; strict = false; sel = 1; draw(); };
    function run(p) {
      const t = []; let act;
      if (p.port === 443) { act = sl; t.push('**Stateless** engine: matches rule *TCP → :443* → action **' + sl + '**.'); }
      else { act = def; t.push('**Stateless** engine: no rule matches → policy **default action: ' + def + '**.'); }
      if (act === 'drop') { t.push('⛔ Dropped by the stateless engine.'); return { t, out: false }; }
      if (act === 'pass') { t.push('➡️ **Pass** leaves the firewall now. The **stateful engine is skipped** completely.'); return { t, out: true }; }
      t.push('**Forward** → the **stateful** engine inspects the flow.');
      if (p.id === 0) { t.push('Stateful: a **pass** rule on the TLS SNI `allowed.example` matches → pass.'); return { t, out: true }; }
      if (strict) { t.push('Stateful: no rule matches → **strict order** default you chose: **drop all**.'); return { t, out: false }; }
      t.push('Stateful: no rule matches → **action order** default: **pass**.'); return { t, out: true };
    }
    const seg = (label, cur, opts, set) => h('div', { style: { margin: '6px 0' } }, h('span', { class: 'muted', style: { display: 'inline-block', minWidth: '240px' }, html: SCS.mdi(label) }), opts.map((o) => h('button', { class: 'chip' + (cur === o[0] ? ' on' : ''), style: { marginRight: '6px' }, onclick: () => { set(o[0]); draw(); } }, o[1])));
    function draw() {
      const r = PK.map(run); const good = PK.every((p, i) => r[i].out === p.want);
      SCS.clear(box).append(
        seg('Stateless rule **TCP :443** action', sl, [['pass', 'pass'], ['drop', 'drop'], ['forward', 'forward to stateful']], (v) => { sl = v; }),
        seg('Stateless **default action** (no match)', def, [['pass', 'pass'], ['drop', 'drop'], ['forward', 'forward to stateful']], (v) => { def = v; }),
        seg('Stateful **rule order**', strict ? 's' : 'a', [['a', 'action order (unmatched = pass)'], ['s', 'strict + drop all']], (v) => { strict = v === 's'; }),
        h('div', { class: 'muted', style: { margin: '4px 0 6px' }, html: SCS.mdi('Goal: only `allowed.example` over 443 gets through (one stateful **pass** rule on its TLS SNI, no other stateful rules). Click a packet to see its path. *(A real domain allow-list rule group also drops other HTTP/TLS domains by itself; this model uses a plain pass rule so the engine defaults matter.)*') }),
        h('table', { class: 'sim-t' }, h('thead', null, h('tr', null, ['Packet', 'Result', 'Goal met?'].map((x) => h('th', null, x)))),
          h('tbody', null, PK.map((p, i) => h('tr', { style: { cursor: 'pointer', background: i === sel ? 'var(--panel2)' : '' }, onclick: () => { sel = i; draw(); } },
            h('td', null, p.name), h('td', { class: r[i].out ? 'sim-ok' : 'sim-no' }, r[i].out ? '✓ delivered' : '✗ dropped'), h('td', { class: r[i].out === p.want ? 'sim-ok' : 'sim-no' }, r[i].out === p.want ? 'yes' : 'NO: ' + (p.want ? 'legit traffic blocked' : 'bad traffic got in')))))),
        h('div', { class: 'sim-log', html: SCS.mdi('**' + PK[sel].name + '**\n\n' + r[sel].t.map((x, i) => (i + 1) + '. ' + x).join('\n')) }),
        h('div', { class: 'btnrow wrap' }, h('span', { class: 'pill ' + (good ? 'good' : 'bad') }, good ? 'Goal met' : 'Goal NOT met'), h('button', { class: 'btn sm ghost', onclick: reset }, '↺ Reset to the broken config')));
    }
    reset();
  });

  /* ---------- widget 4: DNSSEC chain-of-trust validator ---------- */
  SCS.registerWidget('d3-dnssec-sim', function (box) {
    const { h } = SCS;
    const P = {
      healthy: { signing: true, ds: true, ttl: true, key: true, forged: false },
      early: { signing: true, ds: true, ttl: false, key: true, forged: false },
      nods: { signing: true, ds: false, ttl: true, key: true, forged: false },
      off: { signing: false, ds: true, ttl: true, key: true, forged: false },
      kms: { signing: true, ds: true, ttl: true, key: false, forged: false },
      forge: { signing: true, ds: true, ttl: true, key: true, forged: true },
    };
    let S = Object.assign({}, P.healthy);
    function verdict(s) {
      if (!s.signing) return s.ds ? ['bogus', 'The parent still publishes a **DS record**, so resolvers **expect signatures**, find none, and return **SERVFAIL**. This is the "disabled in the wrong order" outage.'] : ['insecure', 'Zone unsigned and no DS at the parent: there is provably **no chain**. The answer is returned **with no protection**.'];
      if (!s.ds) return ['insecure', 'The zone is signed but there is **no DS record at the parent**, so no chain of trust links it to the root. Resolvers treat it as **Insecure** (still resolves, no protection).'];
      if (!s.ttl) return ['bogus', 'The DS record appeared **before old unsigned data expired from resolver caches**. Resolvers see a DS but no matching key and mark the zone **Bogus**.'];
      if (!s.key) return ['bogus', 'The KMS key was disabled/deleted, so Route 53 **cannot re-sign**. Existing signatures work until their **expiry**, then the zone turns **Bogus** and the whole domain stops resolving.'];
      if (s.forged) return ['bogus', 'The forged A record has **no valid RRSIG**: the attacker lacks the **ZSK private key** (kept by Route 53). Resolver discards it → **SERVFAIL**, the spoof fails.'];
      return ['secure', 'Every link checks out from the root trust anchor down to the A record. The resolver returns the answer with the **AD flag** (authenticated data).'];
    }
    const tog = (k, label, on, off) => h('button', { class: 'chip' + (S[k] ? ' on' : ''), style: { marginRight: '6px' }, onclick: () => { S[k] = !S[k]; draw(); } }, label + ': ' + (S[k] ? on : off));
    function draw() {
      const v = verdict(S);
      const link = (name, state, txt) => h('tr', null, h('td', null, name), h('td', { class: state === 'ok' ? 'sim-ok' : state === 'bad' ? 'sim-no' : 'muted' }, state === 'ok' ? '✓ ' + txt : state === 'bad' ? '✗ ' + txt : '– ' + txt));
      const chainOk = S.signing && S.ds && S.ttl;
      SCS.clear(box).append(
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, tog('signing', 'Zone signing', 'ON', 'OFF'), tog('ds', 'DS at parent', 'present', 'missing'), tog('ttl', 'Waited for TTLs', 'yes', 'no'), tog('key', 'KMS key', 'healthy', 'deleted + sigs expired'), tog('forged', 'Attacker forges answer', 'yes', 'no')),
        h('div', { class: 'btnrow wrap', style: { marginTop: 4 } }, h('span', { class: 'muted' }, 'Exam stories:'), [['healthy', 'Enabled correctly'], ['early', 'DS added too early'], ['nods', 'No DS at parent'], ['off', 'Disabled in the wrong order'], ['kms', 'KMS key deleted'], ['forge', 'Spoofed record']].map((p) => h('button', { class: 'btn sm ghost', onclick: () => { S = Object.assign({}, P[p[0]]); draw(); } }, p[1]))),
        h('table', { class: 'sim-t' }, h('thead', null, h('tr', null, h('th', null, 'Link in the chain'), h('th', null, 'Status'))),
          h('tbody', null,
            link('Root KSK (trust anchor) → DS for .org', 'ok', 'built into the resolver'),
            link('.org → DS for example.org', S.ds ? 'ok' : (S.signing ? 'bad' : 'off'), S.ds ? 'DS present, signed by .org' : 'no DS at the parent'),
            link('Your KSK (in KMS) → signs the DNSKEY set', S.signing ? (chainOk ? 'ok' : 'bad') : 'off', S.signing ? (chainOk ? 'KSK hash matches the DS' : 'cannot be matched to the DS yet / chain broken') : 'zone not signed'),
            link('Your ZSK → signs the A record (RRSIG)', S.signing ? (chainOk && S.key && !S.forged ? 'ok' : 'bad') : 'off', S.signing ? (!S.key ? 'signatures expired' : S.forged ? 'forged record: bad RRSIG' : chainOk ? 'valid RRSIG' : 'not trusted') : 'zone not signed'))),
        h('div', { class: 'btnrow wrap' }, h('span', { class: 'pill ' + (v[0] === 'secure' ? 'good' : v[0] === 'insecure' ? 'warn' : 'bad') }, v[0] === 'secure' ? 'SECURE' : v[0] === 'insecure' ? 'INSECURE' : 'BOGUS → SERVFAIL')),
        h('div', { class: 'sim-log', html: SCS.mdi(v[1]) }));
    }
    draw();
  });

  SCS.extendDomain({
    id: 'd3',

    topics: [
      /* ============ 1. EBS ============ */
      {
        id: 'd3-ebs-encryption', title: 'EBS encryption, sanitisation and volume basics', difficulty: 2,
        summary: 'Transparent AES-256 via KMS: when you cannot share, convert or recover, plus how AWS wipes disks and the lab basics.',
        tags: ['EBS', 'KMS', 'snapshots', 'lab'],
        blocks: [
          {
            t: 'overview',
            what: '**EBS** (Elastic Block Store) volumes are the virtual hard disks of EC2 instances. **EBS encryption** scrambles a volume, its snapshots and the data moving to it with **AES-256**, using keys from **AWS KMS**. It runs on the host server, so the instance OS just sees a normal disk. **Sanitisation** is how AWS makes sure deleted data is never visible to another customer.',
            why: 'Stolen disks, leaked snapshots and recycled storage blocks must never expose your data, without agents or slowdowns on the instance.',
            how: [
              'Create an encrypted volume: EBS asks **KMS** for a unique **data key** for that volume and stores only its **encrypted** copy.',
              'Attach it: the host has KMS decrypt the data key and holds the plaintext key **in memory only**, never on disk.',
              'The instance reads and writes plaintext; the host encrypts each block, so the disk holds only **ciphertext**.',
              'Snapshots, and volumes made from them, stay encrypted under the same KMS key.',
              'On delete, AWS sanitises the blocks before any other customer gets them; encrypted leftovers are unreadable anyway.',
            ],
            recall: 'EBS encryption is transparent AES-256 via KMS: no in-place toggle (snapshot, encrypted copy, new volume), `aws/ebs` cannot be shared cross-account, and a disabled key only bites at the next stop/start.',
            terms: [
              ['Volume', 'virtual disk, usually attached to one EC2 instance at a time, living in one AZ'],
              ['Snapshot', 'point-in-time backup of a volume'],
              ['Data key (DEK)', 'per-volume key that encrypts the data; stored with the volume only in encrypted form'],
              ['Instance store', 'local disk wiped on stop; not EBS'],
            ],
            needs: [
              ['d5-kms-core', 'KMS supplies the keys'],
              ['d5-envelope', 'data key wrapped by KMS key'],
            ],
            related: [
              ['d5-key-types', 'aws/ebs vs customer managed'],
              ['d5-key-policy', 'CreateGrant permission lives here'],
              ['d5-grants-context', 'attach uses a KMS grant'],
            ],
          },
          {
            t: 'diagram', title: 'How EBS encryption works', caption: 'Use **▶ Step**. Encryption happens on the host, so the OS and the instance CPU never notice.',
            spec: {
              cols: 5, rows: 2,
              nodes: [
                { id: 'inst', x: 0, y: 1, label: 'EC2 instance', sub: 'OS sees plaintext', kind: 'service', icon: '🖥️', note: 'No agent, no CPU cost, no config inside the OS. Anyone with access to the **running instance** (SSH, SSM) still reads plaintext: EBS encryption protects the storage layer only.' },
                { id: 'host', x: 1, y: 1, label: 'Nitro host', sub: 'plaintext DEK in RAM', kind: 'gate', note: 'Encrypts/decrypts every block between instance and volume. The plaintext data key lives **only in host memory**, never on disk.' },
                { id: 'vol', x: 2, y: 1, label: 'EBS volume', sub: 'ciphertext + encrypted DEK', kind: 'store', shape: 'cyl', note: '**One unique DEK per volume**. Two volumes under the same KMS key still have different DEKs.' },
                { id: 'snap', x: 3, y: 1, label: 'Snapshot', sub: 'always encrypted', kind: 'store', shape: 'cyl', note: 'Snapshots of encrypted volumes are **always encrypted**, reuse the volume DEK, and so do volumes created from them (same KMS key). **Cannot be made public.**' },
                { id: 'acct', x: 4, y: 1, label: 'Other account', sub: 'needs a CMK', kind: 'actor', note: '`aws/ebs` snapshots/AMIs **cannot be shared**. Re-encrypt with a **customer managed key**, add the account to the key policy.' },
                { id: 'kms', x: 1, y: 0, label: 'KMS key', sub: 'aws/ebs or customer CMK', kind: 'key', icon: '🔑', note: 'Key policy must allow **`kms:CreateGrant`** (often with `kms:GrantIsForAWSResource`) or attach fails. KMS calls show in **CloudTrail**.' },
              ],
              edges: [
                { from: 'vol.t', to: 'kms.r', n: 1, label: 'encrypted DEK', say: 'Create: EBS calls KMS **GenerateDataKeyWithoutPlaintext**. Only the **encrypted DEK** comes back and is stored with the volume.' },
                { from: 'host.t', to: 'kms.b', n: 2, label: 'grant + Decrypt', say: 'Attach: EBS creates a **KMS grant**; the host calls **Decrypt** on the encrypted DEK and keeps the plaintext key in memory.' },
                { from: 'inst', to: 'host', n: 3, dir: '<->', label: 'plaintext', say: 'The instance reads and writes **plaintext**.' },
                { from: 'host', to: 'vol', n: 4, label: 'ciphertext', say: 'The host encrypts/decrypts each block: the volume stores **only ciphertext**.' },
                { from: 'vol', to: 'snap', n: 5, label: 'same DEK', say: 'Snapshots (and volumes made from them) reuse the DEK as long as the **same KMS key** is used. A different key means a **new DEK**.' },
                { from: 'snap', to: 'acct', n: 6, style: 'dash', label: 'CMK only', say: 'Sharing across accounts works **only** with a customer managed key plus key-policy permissions.' },
              ],
            },
          },
          { t: 'callout', kind: 'memo', title: 'The three rules that decide EBS questions', md: '1. **No in-place toggle.** Unencrypted → encrypted = snapshot → **encrypted copy** → new volume → swap.\n2. **`aws/ebs` can never be shared** cross-account. Re-encrypt with a **customer managed key** and add the account to the key policy.\n3. **Disabling or scheduling deletion of the key does not break a running instance** (the data key is in host memory). It breaks at the **next stop/start or attach**.' },
          {
            t: 'compare', title: 'KMS key options for EBS', cols: ['', '`aws/ebs` (AWS managed)', 'Customer managed key'], hl: 2, rows: [
              ['Key policy', 'Fixed, no control', 'Full control'], ['Rotation', 'Automatic yearly, cannot change', 'Optional, configurable'],
              ['Cross-account snapshots / AMIs', '**Not possible**', '**Possible** via key policy'], ['Disable / delete', 'No', 'Yes (crypto-shredding)'], ['Best for', 'Default protection, single account', 'Compliance, cross-account, separation of duties'],
            ],
          },
          { t: 'widget', id: 'd3-ebs-key-sim', title: '🎮 Try it: what breaks when the KMS key goes away?' },
          {
            t: 'table', title: 'Converting encryption state', cols: ['Goal', 'Path'], rows: [
              ['Unencrypted → encrypted', 'Snapshot → **copy snapshot with encryption on** (or create volume from the snapshot with encryption) → new volume → swap'],
              ['Encrypted → unencrypted', '**Not possible** via snapshots. Attach a new unencrypted volume and copy data at the OS level'],
              ['Change the KMS key', 'Copy the snapshot specifying the **new key** → create volume'],
              ['Unencrypted AMI → encrypted root', 'Set encryption in the launch **block device mapping**'],
            ],
          },
          {
            t: 'facts', title: 'Encryption by default and the volume lifecycle', items: [
              '**Encryption by default** = account-level **and per Region**. It affects only **new** volumes and snapshot copies. Enforce it with an **SCP** (deny `ec2:CreateVolume`/`RunInstances` when `ec2:Encrypted` is false) or the Config rule `encrypted-volumes`.',
              '**Sanitisation:** AWS hands you every volume logically empty (zeroed or random). **Deleting does not wipe**: blocks return to the pool and are sanitised **before reuse**. Retired hardware: **NIST 800-88** and **DoD 5220.22-M**.',
              'A required **DoD/NIST wipe** is **your** job: overwrite with OS tools **before deleting**. Deleting a volume does **not** delete its **snapshots**.',
              '**Crypto-shredding:** schedule KMS key deletion (**7 to 30 days**) to make everything under it unrecoverable fast, volumes **and** snapshots.',
              '**Lab basics:** a volume lives in **one AZ**. Other AZ = snapshot → new volume. Other Region = snapshot → **copy** → volume. Re-attached volume already formatted: **never run `mkfs` again**. Stop/start keeps EBS but changes an auto-assigned **public IPv4** (an Elastic IP stays); **instance store** is wiped.',
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['AES-256', 'EBS encryption algorithm (keys from KMS)'], ['7-30 days', 'KMS key deletion waiting period (default 30; crypto-shredding)'], ['Yearly', 'automatic rotation of `aws/ebs` (cannot change)']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Encrypt an **existing** unencrypted volume', 'Snapshot → **encrypted copy** → new volume (no in-place toggle)'],
              ['Sharing an encrypted AMI/snapshot with another account fails', 'It used **`aws/ebs`**. Re-encrypt with a **CMK** and update the key policy'],
              ['Volume attach fails with a customer managed key', 'Key policy lacks **`kms:CreateGrant`**'],
              ['KMS key disabled but the instance is still running', 'Fails at the **next stop/start or attach**'],
              ['Next customer must not read our deleted data', 'AWS already sanitises before reuse. **No action needed**'],
              ['Compliance requires a DoD/NIST wipe', '**You** overwrite the volume with OS tools **before deleting**'],
              ['Data must be unreadable the instant it is deleted', '**Encrypt the volume**: leftover blocks are ciphertext'],
              ['Make a huge amount of data unrecoverable quickly', '**Crypto-shredding**: schedule KMS key deletion'],
              ['Auditors want proof of physical disk destruction', '**AWS Artifact** compliance reports (SOC 2…)'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Encryption by default is **account-wide**', 'It is **per Region**, and **not retroactive**.'],
              ['EBS encryption stops someone who SSHes into the instance', 'The OS sees plaintext. Use OS-level encryption (LUKS/BitLocker) for that, or to keep keys out of AWS.'],
              ['Deleting a volume also removes its snapshots', 'Snapshots (and their data) remain. Delete them and check **Recycle Bin** retention.'],
              ['EBS encryption settings apply to instance store', '**Instance store is not EBS.** (Nitro instance store is hardware-encrypted separately.)'],
              ['Encryption costs performance', 'Negligible impact: it happens on the host/Nitro hardware.'],
            ],
          },
          {
            t: 'handson', title: 'Hands-on: EBS volumes, snapshots and encryption', time: '~45 min',
            goal: 'Format, mount and move a volume between instances and AZs, then use its snapshot to rebuild the data as an encrypted volume (there is no in-place toggle).',
            prereq: ['3 EC2 instances: 2 in AZ-A, 1 in AZ-B (any small Linux type)', 'One KMS key to choose: `aws/ebs` or a customer managed key you control'],
            steps: [
              'Create a **new volume in AZ-A** and attach it to instance 1. Note the device name.',
              'On instance 1 run `lsblk`, then `sudo file -s` on the device: plain `data` means **no filesystem yet**.',
              'Create the filesystem (**first use only**) with `mkfs`, mount it, and write a test file.',
              'Make the mount survive reboots: add the volume\'s **UUID** (not `/dev/xvdf`) to `/etc/fstab` with `nofail`, then test with `sudo mount -a`.',
              'Detach and attach it to **instance 2 (same AZ)**. `file -s` now shows an XFS filesystem: **mount it, never `mkfs` again**.',
              'Try to attach it to the AZ-B instance: it is **not offered**. Take a **snapshot** and create a new volume from it in AZ-B (a different Region needs a snapshot **copy** first).',
              'Convert to encrypted: **copy that snapshot with encryption on** (wait until it shows completed), pick the KMS key, and create a volume from the copy in AZ-A. Unmount and detach the original volume first, then attach the new one (a new device name) and mount it: both volumes share one XFS UUID, so mounting both at once needs `-o nouuid`. The test file is still there.',
              'Stop and start instance 2: the volume stays attached with data intact (remount it unless you added the `fstab` line there too), an auto-assigned **public IPv4 changes**, and anything on **instance store** would be gone.',
            ],
            commands: [
              { label: 'Check the device, then format (new volume only) and mount', lang: 'bash', code: 'lsblk\nsudo file -s /dev/xvdf\nsudo mkfs -t xfs /dev/xvdf\nsudo mkdir /ebstest\nsudo mount /dev/xvdf /ebstest\ndf -k' },
              { label: 'Persistent mount: copy the UUID, add a line to fstab, test it', lang: 'bash', code: 'sudo blkid\nsudo nano /etc/fstab\n# UUID=<UUID> /ebstest xfs defaults,nofail 0 2\nsudo mount -a' },
              { label: 'Snapshot, encrypted copy, new volume (CLI equivalent of the console steps)', lang: 'bash', code: 'aws ec2 create-snapshot --volume-id <VOLUME_ID>\naws ec2 copy-snapshot --source-region <REGION> --source-snapshot-id <SNAPSHOT_ID> \\\n  --encrypted --kms-key-id <KMS_KEY_ID>\naws ec2 create-volume --snapshot-id <ENCRYPTED_SNAPSHOT_ID> \\\n  --availability-zone <AZ>' },
            ],
            verify: 'The first volume shows `data` (no filesystem) until `mkfs`; after re-attach it shows **XFS** and your file survives, so **formatting is once only**. The AZ-B instance is not offered at attach time (**a volume is tied to its AZ**). Encrypting existing data always goes through a snapshot (an encrypted copy, or a new volume created from the snapshot with encryption on): **there is no in-place toggle**, and the new volume and its snapshots show the KMS key you chose.',
            cleanup: 'Unmount, then detach and **delete every test volume**. Deleting a volume does **not** delete its **snapshots**: delete the unencrypted and encrypted snapshots too (check the Recycle Bin retention). Terminate the 3 instances. If you created a customer managed key just for this, delete the volumes and snapshots **first**, then schedule the key deletion (**7 to 30 day** waiting period); anything still encrypted under a deleted key is **permanently unrecoverable**.',
            source: '3.2 Lab - EBS Volume Encryption.md',
          },
          { t: 'source', files: ['3. Infrastructure Security.md', '3.2 Lab - EBS Volume Encryption.md', '7.1 Exam Quick Recap.md'], sections: ['EBS Encryption', 'EBS Data Sanitisation', 'EBS Volumes (Lab)', 'Compute and EBS'] },
        ],
      },

      /* ============ 2. EC2 hardening and patching ============ */
      {
        id: 'd3-ec2-patching', title: 'EC2 hardening and patching with Systems Manager', difficulty: 1,
        summary: 'You patch the OS. SSM Patch Manager, Run Command, golden AMIs, and the three things a "missing managed node" needs.',
        tags: ['SSM', 'Patch Manager', 'Image Builder'],
        blocks: [
          {
            t: 'overview',
            what: 'On EC2 the **guest operating system** is yours to patch and harden (shared responsibility). **AWS Systems Manager (SSM)** is the toolbox for doing it at scale without SSH: **Patch Manager** installs approved patches, **Run Command** runs scripts on many instances, and a **golden AMI** is a pre-hardened image that new instances launch from.',
            why: 'AWS secures the hardware and hypervisor, not your OS. Unpatched instances are the easiest way in, and logging in to hundreds of servers by SSH does not scale.',
            how: [
              'Install the **SSM Agent** and give the instance a role with `AmazonSSMManagedInstanceCore`, so it registers as a **managed node**.',
              'The agent calls out over HTTPS (443) to SSM, through NAT or interface endpoints: no inbound port, no SSH.',
              'A **patch baseline** says which patches are approved; a patch policy or maintenance window picks targets and times.',
              '`AWS-RunPatchBaseline` runs in **Scan** (report) or **Install** mode and results land in Compliance.',
              'To start new instances hardened, bake patches into a golden AMI with EC2 Image Builder.',
            ],
            recall: 'You patch the guest OS: Patch Manager and Run Command need only the agent, the instance role and a path to SSM on 443 (no SSH); golden AMIs make every new instance start hardened.',
            terms: [
              ['Managed node', 'instance that Systems Manager can reach and control'],
              ['Patch baseline', 'rules defining which patches are approved'],
              ['AMI', 'Amazon Machine Image: the template an instance launches from'],
            ],
            needs: [
              ['d3-endpoints', 'private path to SSM endpoints'],
              ['d4-roles', 'instance role grants SSM access'],
            ],
            related: [
              ['d3-admin-access', 'Session Manager vs bastion'],
              ['d1-inspector-macie', 'Inspector finds vulnerable packages'],
              ['d6-config', 'Config rules enforce approved AMIs'],
            ],
          },
          {
            t: 'diagram', title: 'Patching a private instance with no internet route', caption: 'Use **▶ Step**. The ghost path is the NAT alternative.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 3, h: 3, kind: 'vpc', label: 'VPC (no route to the internet)' }],
              nodes: [
                { id: 'inst', x: 0, y: 1, label: 'Private instance', sub: 'SSM Agent + instance role', kind: 'service', icon: '🖥️', note: 'Managed node needs **three things**: **SSM Agent** running, an instance role with **`AmazonSSMManagedInstanceCore`**, and a **network path** to SSM.' },
                { id: 'ep', x: 2, y: 0, label: 'SSM interface endpoints', sub: '3 endpoints, port 443', kind: 'gate', note: '`ssm`, `ssmmessages` and `ec2messages` interface endpoints. They need an SG allowing 443 from the instances.' },
                { id: 'nat', x: 2, y: 1, label: 'NAT Gateway', sub: 'alternative path', kind: 'ghost', note: 'Outbound HTTPS (443) through a NAT Gateway also works.' },
                { id: 's3ep', x: 2, y: 2, label: 'S3 gateway endpoint', sub: 'for OS patch repos', kind: 'gate', note: 'The Amazon Linux repositories live in S3, so a **gateway endpoint** gives a private path to the patches.' },
                { id: 'ssm', x: 4, y: 0, label: 'Systems Manager', sub: 'Patch Manager · Run Cmd', kind: 'd3', note: 'Patch Manager, Run Command, Session Manager, State Manager, Inventory.' },
                { id: 'net', x: 4, y: 1, label: 'Internet', kind: 'ghost' },
                { id: 'repo', x: 4, y: 2, label: 'Patch repository', sub: 'Amazon Linux repos in S3', kind: 'store', shape: 'cyl' },
              ],
              edges: [
                { from: 'inst', to: 'ep', n: 1, label: 'HTTPS 443', say: 'The agent connects **outbound** to the SSM interface endpoints (no inbound ports, no SSH).' },
                { from: 'ep', to: 'ssm', n: 2, label: 'commands', say: 'Systems Manager sends the **`AWS-RunPatchBaseline`** command (Scan or Install) per the patch baseline.' },
                { from: 'inst', to: 's3ep', n: 3, label: 'download patches', say: 'The instance downloads approved patches through the **S3 gateway endpoint**.' },
                { from: 's3ep', to: 'repo', n: 4, say: 'Repository reached privately. Results flow to **Compliance**, then Security Hub / Config.' },
                { from: 'inst', to: 'nat', style: 'dash', dir: '-' }, { from: 'nat', to: 'net', style: 'dash' },
              ],
            },
          },
          {
            t: 'flow', title: 'Patch Manager in five moves', steps: [
              { label: '**Patch baseline**', detail: 'Approval rules (e.g. critical security patches, 7 days after release) plus explicit approve/reject lists. AWS ships a default per OS.' },
              { label: '**Target and schedule**', detail: 'A **patch policy** (Quick Setup) or **patch groups** with a **maintenance window**.' },
              { label: '**Run `AWS-RunPatchBaseline`**', detail: '**Scan** only reports missing patches. **Install** installs them.' },
              { label: '**Compliance**', detail: 'Results in Systems Manager Compliance, forwarded to **Security Hub** and **Config** for multi-account views.' },
              { label: '**Bake it in**', detail: 'Golden AMI built by **EC2 Image Builder** (patch, test e.g. CIS, share on a schedule). Enforce with Config `approved-amis-by-id/-by-tag` or IAM/SCP conditions on `ec2:ImageId`.' },
            ],
          },
          { t: 'callout', kind: 'memo', title: 'Instance missing from Systems Manager?', md: 'Check the **three** in order: **SSM Agent** installed and running → instance role has **`AmazonSSMManagedInstanceCore`** → **network path** (443 to the SSM endpoints via NAT or the `ssm`/`ssmmessages`/`ec2messages` interface endpoints).' },
          {
            t: 'table', title: 'Systems Manager features the exam mixes up', cols: ['Feature', 'Use it to…'], rows: [
              ['**Patch Manager**', 'Scan for and install OS/app patches'], ['**Run Command**', 'Run a script on many instances **without SSH**. Logged in CloudTrail, output to S3/CloudWatch Logs'],
              ['**Session Manager**', 'Shell with **no open ports**, IAM-controlled, session-logged'], ['**State Manager**', 'Keep instances in a **defined state** (agent installed, setting applied), re-applied on a schedule'],
              ['**Inventory**', 'Collect installed software and configuration'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Patch **private instances** with no internet access', '**Patch Manager** + SSM **interface endpoints** + a path to the repos (e.g. **S3 gateway endpoint**)'],
              ['Instance does not appear in Systems Manager', 'Check the **agent**, the **instance role**, the **network path**'],
              ['Run a script on 500 instances without opening SSH', '**Run Command**'],
              ['Every new instance must start hardened', '**Golden AMI** from **EC2 Image Builder**, enforced with Config rules / IAM conditions'],
              ['Only report missing patches, install nothing', '`AWS-RunPatchBaseline` with **Scan**'],
              ['Report patch compliance across all accounts', 'Patch Manager compliance collected in **Security Hub**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['AWS patches the guest OS', 'Shared responsibility: **you** patch and harden the OS on EC2.'], ['Need SSH or a bastion to patch at scale', 'Run Command / Patch Manager need **no inbound ports**.'], ['Scan = install', '**Scan** reports only. **Install** changes the instance.']] },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['EC2 Hardening & Patching', 'Compute and EBS'] },
        ],
      },

      /* ============ 3. S3 access points ============ */
      {
        id: 'd3-s3-access-points', title: 'S3 Access Points', difficulty: 2,
        summary: 'One bucket, many small policies. Delegation in the bucket policy, VPC-origin access points, and what cannot change.',
        tags: ['S3', 'access points', 'bucket policy'],
        blocks: [
          {
            t: 'overview',
            what: 'An **S3 access point** is a named endpoint attached to one bucket, with its own DNS name, its own policy and its own network controls (Internet, or one VPC). Instead of one giant bucket policy for every team, each team or app gets its own access point and a small policy of its own.',
            why: 'Bucket policies are capped at **20 KB** and become error-prone when many teams share one bucket. Access points split that into small, separately managed policies.',
            how: [
              'Create an access point on the bucket and choose its **network origin**: Internet or a specific VPC (fixed at creation).',
              'Write an **access point policy** for that consumer, for example one role limited to `reports/*`.',
              'Add one **delegation** statement to the bucket policy so it accepts requests arriving through your account\'s access points.',
              'The consumer uses the access point\'s name or alias wherever it would use the bucket name.',
              'Every layer must allow the request: access point policy, bucket policy, identity policy (and endpoint policy for a VPC origin).',
            ],
            recall: 'One bucket, many access points: each has its own small policy and network origin (fixed at creation), but the bucket policy must still allow it, usually by delegating with `s3:DataAccessPointAccount`.',
            terms: [
              ['Network origin', 'where requests may come from: Internet or one VPC'],
              ['Delegation', 'bucket policy lets the account\'s access points decide access'],
              ['Alias', 'access point name usable wherever a bucket name is accepted'],
            ],
            needs: [
              ['d4-s3-access', 'bucket policies and Block Public Access'],
            ],
            related: [
              ['d3-endpoints', 'VPC-origin access points use S3 endpoints'],
              ['d3-endpoint-policies', 'endpoint policy must allow the AP ARN'],
              ['d4-s3-crossacct', 'cross-account bucket access'],
            ],
          },
          {
            t: 'diagram', title: 'One bucket, one access point per consumer', caption: 'Use **▶ Step** for the private (VPC-origin) path.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 1, w: 2, h: 1, kind: 'vpc', label: 'VPC' }],
              nodes: [
                { id: 'adm', x: 0, y: 0, label: 'Admins', kind: 'actor', icon: '🧑‍💻' },
                { id: 'ana', x: 0, y: 1, label: 'Analytics app', sub: 'inside the VPC', kind: 'actor', icon: '🖥️' },
                { id: 'par', x: 0, y: 2, label: 'Partner app', sub: 'internet', kind: 'actor', icon: '🌐' },
                { id: 'vpce', x: 1, y: 1, label: 'S3 VPC endpoint', sub: 'policy allows the AP ARN', kind: 'gate', note: 'Gateway or interface endpoint. Its **endpoint policy** is an extra layer: it must allow the **access point ARN**.' },
                { id: 'ap1', x: 2, y: 0, label: 'admin-ap', sub: 'Internet origin', kind: 'd3', note: 'Own DNS name, own policy, own Block Public Access settings.' },
                { id: 'ap2', x: 2, y: 1, label: 'analytics-ap', sub: 'VPC origin · reports/*', kind: 'd3', note: '**VPC origin** accepts requests **only from that VPC**. Network origin is chosen at creation and **cannot be changed**: create a new access point.' },
                { id: 'ap3', x: 2, y: 2, label: 'partner-ap', sub: 'Internet · partner/*', kind: 'd3' },
                { id: 'bkt', x: 4, y: 1, label: 'Shared bucket', sub: 'delegates to access points', kind: 'store', shape: 'cyl', note: 'The **bucket policy must also allow** the request: either repeat every grant (matching) or **delegate** with `s3:DataAccessPointAccount`. Policy size limit **20 KB** is the usual reason to use access points.' },
              ],
              edges: [
                { from: 'ana', to: 'vpce', n: 1, label: 'private path', say: 'The analytics app can only reach its access point **from inside the VPC**, through an S3 VPC endpoint.' },
                { from: 'vpce', to: 'ap2', n: 2, label: 'allow AP ARN', say: 'The **endpoint policy** must allow the access point ARN (and can block every other bucket).' },
                { from: 'ap2', to: 'bkt', n: 3, say: 'The **access point policy** (prefix `reports/*`) and the **bucket policy delegation** both have to allow it, plus the identity policy.' },
                { from: 'adm', to: 'ap1' }, { from: 'par', to: 'ap3' }, { from: 'ap1', to: 'bkt' }, { from: 'ap3', to: 'bkt' },
              ],
            },
          },
          {
            t: 'code', title: 'Delegation statement in the bucket policy', lang: 'JSON', code: '{\n  "Effect": "Allow",\n  "Principal": { "AWS": "*" },\n  "Action": "*",\n  "Resource": ["arn:aws:s3:::shared-data", "arn:aws:s3:::shared-data/*"],\n  "Condition": {\n    "StringEquals": { "s3:DataAccessPointAccount": "111122223333" }\n  }\n}',
            caption: 'Not a public grant: it only matches requests that arrive **through an access point owned by that account**. The access point policies then do the real work.',
          },
          { t: 'callout', kind: 'memo', title: 'Every layer must allow', md: 'A request through an access point needs **VPC endpoint policy** (VPC origin) **+ access point policy + bucket policy + identity policy**, and nothing blocked by **Block Public Access** (account, bucket, access point; most restrictive wins). Access point policies use the **access point ARN** (`…:accesspoint/name/object/prefix/*`), **not** the bucket ARN.' },
          {
            t: 'compare', title: 'Lookalikes', cols: ['Feature', 'What it is', 'Exam cue'], rows: [
              ['**Access Point**', 'Named endpoint per consumer, own policy and network origin', 'Bucket policy too large / many teams / VPC-only for one app'],
              ['**Multi-Region Access Point**', 'One **global** endpoint routing to the nearest replicated bucket', 'Routing and resilience, **not** permissions'],
              ['**Object Lambda access point**', 'Lambda transforms objects on GET', '"Redact PII before returning objects". Closed to new customers'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Bucket policy is too large or too complex to manage', '**S3 Access Points** (one small policy each)'],
              ['Access point policy allows it but access is still denied', 'The **bucket policy** does not allow it: add **delegation** (`s3:DataAccessPointAccount`)'],
              ['One app must reach the dataset **only from its VPC**', '**VPC-origin access point** + S3 VPC endpoint'],
              ['An Internet-origin access point must become VPC-only', 'Cannot change it: **create a new access point**'],
              ['Access point policy written with the bucket ARN does not work', 'Use the **access point ARN** format'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['The access point policy alone grants access', 'The **bucket policy** and identity policy must allow too.'], ['Multi-Region Access Points split up permissions', 'They are about **routing** to replicated buckets, not permissions.'], ['Network origin can be edited later', '**Fixed at creation.**']] },
          { t: 'source', files: ['3. Infrastructure Security.md'], sections: ['S3 Access Point'] },
        ],
      },

      /* ============ 4. CloudFront essentials, ACM, TLS ============ */
      {
        id: 'd3-cf-delivery-tls', title: 'CloudFront essentials, ACM and TLS/SNI', difficulty: 2,
        summary: 'The request path (edge, regional cache, behaviours, origins) and the certificate rules: us-east-1, regional ACM, SNI vs dedicated IP.',
        tags: ['CloudFront', 'ACM', 'TLS', 'SNI'],
        blocks: [
          {
            t: 'overview',
            what: '**CloudFront** is AWS\'s **content delivery network (CDN)**: it keeps cached copies of your content in hundreds of **edge locations** near users, so they get faster downloads than if every request travelled to one distant Region. The content\'s home is the **origin** (an S3 bucket or any HTTP server), configured in a **distribution**. HTTPS on your own domain uses a certificate from **AWS Certificate Manager (ACM)**.',
            why: 'A single-Region site is slow for faraway users and takes all the load itself. CloudFront serves repeat requests from a nearby cache, cutting latency and origin load.',
            how: [
              'A viewer requests a file and is routed to the nearest **edge location**.',
              'Cache hit: served at once. Miss: the edge asks the **regional edge cache**, a larger second layer.',
              'Still a miss: a **behaviour** (path pattern) picks the origin and CloudFront fetches the object.',
              'The object is cached at both layers and returned; later requests are served from cache until the **TTL** expires.',
              'The viewer\'s TLS ends at the edge (custom domains need an ACM certificate in **us-east-1**); a second TLS connection goes to the origin.',
            ],
            recall: 'CloudFront caches reads at the edge; its ACM certificate must be in us-east-1 (an ALB needs one in its own Region), and SNI lets many certificates share one IP, with a dedicated IP only for very old clients.',
            terms: [
              ['Edge location', 'small cache site close to users'],
              ['Origin', 'where the original content lives'],
              ['Distribution', 'CloudFront config: origins, behaviours, certificate'],
              ['TTL', 'how long a cached copy stays valid'],
              ['SNI', 'hostname sent in the TLS handshake, so one IP can serve many certificates'],
            ],
            related: [
              ['d3-cf-origin-protection', 'keep the origin private'],
              ['d1-waf', 'web ACL attaches to the distribution'],
              ['d3-shield-ddos', 'the edge absorbs DDoS'],
              ['d5-elb-tls', 'TLS termination at load balancers'],
            ],
          },
          {
            t: 'diagram', title: 'CloudFront request path with WAF, Shield and OAC', caption: 'Use **▶ Step**. WAF and Shield sit at the edge, in front of the cache.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'user', x: 0, y: 1, label: 'Viewer', kind: 'actor', icon: '🌐' },
                { id: 'waf', x: 1, y: 0, label: 'AWS WAF', sub: 'web ACL on the distribution', kind: 'gate', note: 'Rate-based rules and managed rule groups stop **L7** floods and injection at the edge. **Shield Standard does not cover L7.**' },
                { id: 'edge', x: 1, y: 1, label: 'Edge location', sub: 'cache + TLS (SNI)', kind: 'd3', note: 'Hundreds worldwide. TLS ends here. **Uploads are not cached**; CloudFront caches reads.' },
                { id: 'shield', x: 1, y: 2, label: 'Shield Standard', sub: 'free, L3/L4, automatic', kind: 'gate' },
                { id: 'acm', x: 2, y: 0, label: 'ACM certificate', sub: 'us-east-1 only', kind: 'key', icon: '🔐', note: 'A custom domain (alternate domain name) needs a certificate that **matches the name**, created or imported in **us-east-1**.' },
                { id: 'rec', x: 2, y: 1, label: 'Regional edge cache', sub: 'second cache layer', kind: 'd3', note: 'Keeps content longer, so fewer requests reach the origin.' },
                { id: 'beh', x: 3, y: 1, label: 'Behaviour', sub: 'path pattern → origin', kind: 'gate', note: 'Evaluated in **precedence order**, not by specificity. The default `*` behaviour is last. Per behaviour: origin, TTL, viewer protocol policy, **restrict viewer access**.' },
                { id: 's3', x: 4, y: 0, label: 'S3 bucket', sub: 'private, via OAC', kind: 'store', shape: 'cyl' },
                { id: 'alb', x: 4, y: 2, label: 'ALB / EC2', sub: 'custom origin', kind: 'service', note: 'Anything with a public HTTP endpoint (or a **VPC origin**). An **S3 static website endpoint** counts as a custom origin too.' },
              ],
              edges: [
                { from: 'user', to: 'edge', n: 1, label: 'HTTPS + SNI', say: 'The viewer reaches the nearest **edge location** over HTTPS. The TLS handshake carries the hostname (**SNI**), so one IP serves many certificates.' },
                { from: 'waf', to: 'edge', style: 'dash' }, { from: 'shield', to: 'edge', style: 'dash' }, { from: 'acm', to: 'edge', style: 'dash key', label: 'certificate' },
                { from: 'edge', to: 'rec', n: 2, label: 'cache miss', say: 'WAF/Shield inspect first. On a miss at the edge, CloudFront asks the **regional edge cache**.' },
                { from: 'rec', to: 'beh', n: 3, label: 'miss', say: 'Still a miss: CloudFront matches the **behaviour** by path pattern to pick the origin.' },
                { from: 'beh', to: 's3', n: 4, label: 'OAC (SigV4)', say: 'S3 origin: CloudFront signs the request with **OAC**; the bucket policy allows only your distribution.' },
                { from: 'beh', to: 'alb', n: 5, label: 'secret header', say: 'Custom origin: a **secret header** or a **VPC origin** keeps the origin private. The response is cached at the regional and edge cache until the **TTL** expires.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Which Region must the ACM certificate be in?', cols: ['Service', 'Certificate must be in'], hl: 1, rows: [
              ['CloudFront', '**us-east-1**'], ['API Gateway, edge-optimised', '**us-east-1** (runs on CloudFront)'], ['API Gateway, Regional', 'The **same Region** as the API'], ['ALB / NLB / CLB', 'The **same Region** as the load balancer'], ['EC2 directly', 'Standard ACM certificates cannot be installed. Put an **ALB/CloudFront** in front, or use an external CA (newer paid *exportable* public certs exist, but the exam still expects ALB/CloudFront)'],
            ],
          },
          {
            t: 'compare', title: 'Two separate TLS connections', cols: ['', 'Viewer → CloudFront', 'CloudFront → origin'], rows: [
              ['Controlled by', 'Viewer protocol policy (per behaviour)', 'Origin protocol policy (custom origins)'],
              ['Options', 'HTTP and HTTPS / redirect to HTTPS / HTTPS only', 'HTTP only / HTTPS only / match viewer'],
              ['Certificate', 'Public, matches the viewer domain, from ACM **us-east-1**', 'Public, matches the origin name, **full chain**, **no self-signed**'],
              ['Minimum TLS version', 'Distribution **security policy** (e.g. `TLSv1.2_2021`)', 'Origin SSL protocols setting'],
            ],
          },
          {
            t: 'numbers', title: 'Numbers to know', items: [['us-east-1', 'Region for CloudFront ACM certificates'], ['~$600/mo', 'Dedicated IP custom SSL, per certificate (SNI is free)'], ['24 h', 'Default cache TTL: update via invalidation or versioned names'], ['198 / 395 days', 'ACM public / private certificate validity']],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              '**ACM** issues, imports, deploys and renews certificates. **Generated** certs auto-renew (prefer **DNS validation**); **imported** certs do **not**: watch with EventBridge expiry events or Config `acm-certificate-expiration-check`.',
              '**Public** certs: Amazon Trust Services, trusted by browsers. **Private** certs: **AWS Private CA**, clients must trust your root (internal/mTLS).',
              '**SNI** puts the hostname in the first TLS message (ClientHello) because the HTTP Host header only arrives **after** encryption. Very old clients without SNI need the **dedicated IP** option.',
              'HTTPS only → HTTP gets **403**. Redirect → HTTP gets **301**. Origin certificates: S3 REST is native; **S3 website endpoints are HTTP only**.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['ACM certificate does not show in **CloudFront**', 'It must be in **us-east-1**'],
              ['ACM certificate does not show on the **ALB**', 'It must be in the **ALB\'s Region**'],
              ['Site went down: certificate expired', '**Imported** certs do not auto-renew → EventBridge expiry events / Config rule'],
              ['TLS for internal services without a public CA', '**AWS Private CA** (clients trust its root)'],
              ['A few users on very old devices cannot connect over HTTPS', 'No SNI support → **dedicated IP** (~$600/month)'],
              ['CloudFront returns **502 Bad Gateway**', 'Origin TLS problem: self-signed, expired, missing chain, or name mismatch'],
              ['Enforce a minimum viewer TLS version', 'Distribution **security policy**'],
              ['End-to-end encryption viewer → origin', 'Viewer policy redirect/HTTPS-only **and** origin policy HTTPS-only (not possible with S3 website endpoint)'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Content updated at the origin but viewers see the old version', 'Cached until **TTL** (default 24 h). **Invalidate** or use versioned file names.'],
              ['Request hit the wrong behaviour', 'Behaviours match in **precedence order**; the order is yours to set.'],
              ['Speed up **uploads** to S3 from around the world with CloudFront caching', 'That is **S3 Transfer Acceleration**. CloudFront caches reads only.'],
              ['A certificate is needed only for HTTPS custom domains', 'An **alternate domain name** needs a matching certificate even for HTTP: it proves you own the domain.'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['CloudFront', 'AWS Certificate Manager (ACM)', 'CloudFront - SSL/TLS & SNI', 'Edge: CloudFront and ACM'] },
        ],
      },

      /* ============ 5. CloudFront origin protection ============ */
      {
        id: 'd3-cf-origin-protection', title: 'Protecting origins: OAC, OAI and custom origins', difficulty: 3,
        summary: 'Every viewer-side control is useless if the origin can be reached directly. OAC for S3, secret headers / VPC origins for the rest.',
        tags: ['OAC', 'OAI', 'VPC origin', 'bypass'],
        blocks: [
          {
            t: 'overview',
            what: 'An **origin** is where CloudFront fetches content from. **Origin protection** means making that origin accept requests **only from your own CloudFront distribution**. For S3 this is **OAC** (Origin Access Control, replacing the legacy **OAI**); for ALB, EC2 or on-premises origins you use a **secret header**, CloudFront\'s IP list, or a **VPC origin** in a private subnet.',
            why: 'WAF, geo restriction and signed URLs only guard the viewer to CloudFront hop. Anyone who learns the S3 URL or the ALB address can walk straight around every control.',
            how: [
              'A viewer reaches CloudFront and passes its controls (WAF, signing, geo).',
              '**S3 origin:** CloudFront signs each origin request (SigV4) as `cloudfront.amazonaws.com`; the bucket policy allows only requests whose `AWS:SourceArn` is your distribution.',
              '**Custom origin:** CloudFront adds a secret header (sent over HTTPS) and the origin or ALB rule rejects requests without it.',
              'Better still, put the origin in a private subnet as a **VPC origin** that only CloudFront can reach.',
              'Any direct request to the origin is refused.',
            ],
            recall: 'Viewer-side controls are useless if the origin is reachable directly: OAC with `AWS:SourceArn` for the S3 REST endpoint, secret header or VPC origin for ALB/EC2, and OAC (not OAI) for SSE-KMS objects.',
            terms: [
              ['OAC', 'Origin Access Control: CloudFront signs requests so S3 trusts only your distribution'],
              ['OAI', 'older S3-only mechanism; cannot read SSE-KMS objects'],
              ['VPC origin', 'private-subnet origin reachable only through CloudFront'],
              ['Confused deputy', 'another account tricking a trusted service; `AWS:SourceArn` blocks it'],
            ],
            needs: [
              ['d3-cf-delivery-tls', 'distribution, origins and behaviours'],
            ],
            related: [
              ['d4-s3-access', 'bucket policy and Block Public Access'],
              ['d5-key-policy', 'SSE-KMS needs a key policy allowing CloudFront'],
              ['d4-external-id', 'same confused-deputy idea'],
              ['d3-cf-viewer-access', 'the viewer-side controls it backs up'],
            ],
          },
          {
            t: 'diagram', title: 'Why the origin must refuse everyone except CloudFront', caption: 'Use **▶ Step**. The red path skips WAF, geo restriction and signed URLs entirely.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'v', x: 0, y: 1, label: 'Viewer', kind: 'actor', icon: '🌐' },
                { id: 'cf', x: 1, y: 1, label: 'CloudFront', sub: 'WAF · signed URLs · geo', kind: 'd3', note: 'All your viewer-side controls live here.' },
                { id: 'atk', x: 2, y: 1, label: 'Direct request', sub: 'skips every control', kind: 'danger', icon: '😈', note: 'Anyone who learns the S3 URL or the ALB DNS name can bypass **WAF, geo restriction and signing** unless the origin refuses non-CloudFront traffic.' },
                { id: 's3', x: 3, y: 0, label: 'S3 bucket (REST)', sub: 'policy: CloudFront only', kind: 'store', shape: 'cyl', note: 'Bucket policy principal `cloudfront.amazonaws.com` with **`AWS:SourceArn`** = your distribution ARN (confused-deputy protection). Turn on **Block Public Access**.' },
                { id: 'alb', x: 3, y: 2, label: 'ALB / EC2 / on-prem', sub: 'custom origin', kind: 'service', note: 'OAI/OAC do **not** apply. Use a secret header and/or IP restriction, or a VPC origin.' },
                { id: 'kms', x: 4, y: 0, label: 'KMS key policy', sub: 'allow CloudFront decrypt', kind: 'key', note: 'SSE-KMS objects need **OAC** and a key policy allowing `kms:Decrypt` for CloudFront with an `AWS:SourceArn` condition. **OAI cannot decrypt SSE-KMS.**' },
                { id: 'vo', x: 4, y: 2, label: 'VPC origin', sub: 'private subnet', kind: 'ok', note: 'ALB/NLB/EC2 in a **private subnet**, reached through a CloudFront-managed ENI. CloudFront is the **only** way in.' },
              ],
              edges: [
                { from: 'v', to: 'cf', n: 1, say: 'Legitimate viewers go through **CloudFront** and all its controls.' },
                { from: 'cf', to: 's3', n: 2, label: 'OAC (SigV4)', style: 'ok', say: 'CloudFront **signs** the origin request (SigV4, `cloudfront.amazonaws.com`). The bucket policy trusts only your distribution.' },
                { from: 'cf', to: 'alb', n: 3, label: 'X-Origin-Verify', style: 'ok', say: 'For custom origins CloudFront adds a **secret header**; the ALB listener rule / WAF rejects requests without it (use **HTTPS** to the origin).' },
                { from: 'atk', to: 's3', style: 'danger dash', label: '✗ 403' }, { from: 'atk', to: 'alb', style: 'danger dash', label: '✗ refused' },
                { from: 'kms', to: 's3', style: 'dash key', label: 'kms:Decrypt' }, { from: 'vo', to: 'alb', style: 'ok dash', label: 'private path' },
              ],
            },
          },
          {
            t: 'compare', title: 'OAI vs OAC (S3 origins)', cols: ['', 'OAI (legacy)', 'OAC (recommended)'], hl: 2, rows: [
              ['Bucket policy principal', 'The OAI special CloudFront user ARN', '`cloudfront.amazonaws.com` **+ `AWS:SourceArn`** = distribution ARN'],
              ['SSE-KMS objects', '**Not supported**', 'Supported (KMS key policy must allow CloudFront)'],
              ['PUT / DELETE to S3', 'Not supported', 'Supported'], ['Opt-in Regions', 'Not supported', 'All Regions'],
              ['Origin types', 'S3 only', 'S3, Lambda function URLs, MediaStore'],
            ],
          },
          { t: 'callout', kind: 'warn', title: 'Both only work with the S3 REST endpoint', md: 'An **S3 static website endpoint** is a **custom origin**: OAI/OAC cannot be used. Either switch to the REST endpoint + OAC, or use the weaker workaround of a secret **`Referer`** header checked with `aws:Referer` in the bucket policy.' },
          {
            t: 'table', title: 'Securing custom origins (use both together)', cols: ['Method', 'How', 'Weak if used alone'], rows: [
              ['**Secret custom header**', 'CloudFront adds e.g. `X-Origin-Verify: <secret>`; origin / ALB rule / WAF rejects requests without it', 'Readable on the wire if the origin protocol is HTTP. Rotate the secret'],
              ['**IP restriction**', 'Allow only the managed prefix list `com.amazonaws.global.cloudfront.origin-facing`', 'CloudFront IPs are **shared by every customer**: someone else\'s distribution can still reach you'],
              ['**VPC origin**', 'Origin in a **private subnet**; CloudFront reaches it via a managed ENI', 'The modern answer: no public exposure at all'],
            ],
          },
          {
            t: 'code', title: 'OAC bucket policy', lang: 'JSON', code: '{\n  "Effect": "Allow",\n  "Principal": { "Service": "cloudfront.amazonaws.com" },\n  "Action": "s3:GetObject",\n  "Resource": "arn:aws:s3:::my-bucket/*",\n  "Condition": { "StringEquals": {\n    "AWS:SourceArn": "arn:aws:cloudfront::111122223333:distribution/EDFDVBD6EXAMPLE"\n  } }\n}',
            caption: 'Without the `AWS:SourceArn` condition **any distribution in any account** could read the bucket.',
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Users bypass CloudFront with the S3 URL', '**OAC** + bucket policy with `AWS:SourceArn` + **Block Public Access**'],
              ['SSE-KMS objects return **403** through CloudFront', 'Switch **OAI → OAC** and allow CloudFront in the **KMS key policy**'],
              ['Origin is an S3 **static website endpoint**', '**Custom origin**: no OAC/OAI. Use the REST endpoint + OAC instead'],
              ['SG allows only CloudFront IPs, origin still reachable via other distributions', 'Add a **secret custom header**, or a **VPC origin**'],
              ['Keep the load balancer out of the public internet but serve it via CloudFront', '**VPC origins**'],
              ['OAC policy has no `AWS:SourceArn`', 'Any distribution can read the bucket. **Always scope it** to yours'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Signed URLs / WAF / geo already protect the content', 'Only the **viewer → CloudFront** hop. Without OAC or a private origin they can be bypassed.'], ['OAC works for ALB origins', 'OAC is **S3** (also Lambda function URLs, MediaStore). Custom origins use headers, prefix list or VPC origins.'], ['The CloudFront IP allow-list is enough', 'IPs are **shared by all customers**. Combine with a secret header.']] },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['CloudFront Security - OAI/OAC & Custom Origins', 'Edge: CloudFront and ACM'] },
        ],
      },

      /* ============ 6. Viewer access ============ */
      {
        id: 'd3-cf-viewer-access', title: 'Viewer access: geo, signed URLs/cookies, field-level encryption', difficulty: 3,
        summary: 'Which control answers which requirement: built-in geo vs WAF geo vs signed URL vs signed cookie vs FLE.',
        tags: ['signed URL', 'signed cookie', 'geo', 'FLE'],
        blocks: [
          {
            t: 'overview',
            what: 'These controls decide **who may fetch content through CloudFront**. **Geo restriction** allows or blocks by country. **Signed URLs** and **signed cookies** are time-limited proofs, signed with your private key, that a private behaviour demands. **Field-level encryption** encrypts chosen form fields at the edge, so even your own web servers cannot read them.',
            why: 'Content is often licensed by country, paid for, or too sensitive for every layer to see. These controls let the edge enforce access instead of your origin.',
            how: [
              'Built-in geo restriction: the edge maps the viewer\'s IP to a country and allows or blocks it (403).',
              'Private behaviour: turn on **Restrict viewer access** and trust a **key group** (public keys you uploaded).',
              'Your app authenticates the user, then signs a URL (one object) or cookies (many objects) with the **private key**.',
              'The edge verifies the signature and policy (expiry; a custom policy can add a start time and IP range); no valid signature gives a 403.',
              'Field-level encryption: the edge encrypts up to 10 POST fields with your RSA public key; only the private-key holder can decrypt.',
            ],
            recall: 'Whole-site country block: built-in geo; one path: WAF geo match; one file: signed URL; many files with clean URLs: signed cookies; hide a field even from web servers: field-level encryption (your RSA key, not KMS).',
            terms: [
              ['Signed URL', 'URL carrying a signature that grants access to one object'],
              ['Signed cookie', 'cookies carrying a signature that grant access to many objects'],
              ['Key group', 'set of uploaded public keys CloudFront trusts to verify signatures'],
              ['Private behaviour', 'a behaviour with Restrict viewer access turned on'],
            ],
            needs: [
              ['d3-cf-delivery-tls', 'behaviours and distributions'],
            ],
            related: [
              ['d4-s3-presigned', 'S3 pre-signed URLs are S3-only'],
              ['d1-waf', 'geo match rules per path'],
              ['d3-cf-origin-protection', 'stops bypassing the signature'],
              ['d5-asymmetric', 'private and public key signing'],
            ],
          },
          {
            t: 'diagram', title: 'Private behaviour with signed cookies (and third-party geolocation)', caption: 'Use **▶ Step**. The app decides who is allowed, CloudFront only checks the signature.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'user', x: 0, y: 1, label: 'Viewer', kind: 'actor', icon: '🌐' },
                { id: 'atk', x: 0, y: 2, label: 'No cookie', sub: 'unsigned request', kind: 'danger', icon: '😈' },
                { id: 'api', x: 1, y: 0, label: 'API Gateway + Lambda', sub: 'login, geo, subscription', kind: 'service', note: 'The **default (`*`) behaviour** is public, forwards **all cookies** (the app needs login cookies), and points here.' },
                { id: 'pk', x: 2, y: 0, label: 'Private key', sub: 'Secrets Manager', kind: 'key', icon: '🔑', note: 'You generate the **RSA key pair**. The **public key** goes to CloudFront (key group); the **private key** stays with your signer.' },
                { id: 'edge', x: 2, y: 1, label: 'CloudFront edge', sub: 'images/* = private', kind: 'd3', note: 'Private behaviour = **Restrict viewer access** on. It does **not forward cookies** to the origin: the edge checks them itself, and forwarding would fragment the cache.' },
                { id: 'kg', x: 3, y: 0, label: 'Trusted key group', sub: 'public key(s)', kind: 'gate', note: '**Key groups** are the recommended trusted signers: managed by IAM-controlled CloudFront permissions. The old **CloudFront key pairs** need the **root user**.' },
                { id: 's3', x: 4, y: 1, label: 'Private S3 bucket', sub: 'OAC only', kind: 'store', shape: 'cyl', note: 'Add **OAC** or users can fetch straight from S3 and skip the signature check.' },
              ],
              edges: [
                { from: 'user', to: 'api', n: 1, label: 'log in', say: 'The viewer authenticates against the **app** (public behaviour). The app also checks country, subscription, etc.' },
                { from: 'api', to: 'pk', n: 2, label: 'sign', say: 'The Lambda uses the **private key** to generate **signed cookies** (policy + signature + key pair id).' },
                { from: 'api.l', to: 'user.t', n: 3, label: 'Set-Cookie', say: 'The app returns the **signed cookies** to the viewer. Application URLs stay unchanged.' },
                { from: 'user', to: 'edge', n: 4, label: 'request + cookie', say: 'Requests for `images/*` carry the cookies to the edge.' },
                { from: 'edge', to: 'kg', n: 5, label: 'verify', say: 'The edge verifies the signature against the **trusted key group** and the policy (expiry, and for custom policies IP/start time).' },
                { from: 'edge', to: 's3', n: 6, label: 'OAC fetch', say: 'Valid: CloudFront fetches the object from the **private bucket via OAC**. No valid signature → **403**.' },
                { from: 'atk', to: 'edge', style: 'danger dash', label: '✗ 403' },
              ],
            },
          },
          { t: 'widget', id: 'd3-cf-chooser', title: '🎮 Which control answers the requirement?' },
          {
            t: 'compare', title: 'Signed URL vs signed cookie vs S3 pre-signed URL', cols: ['', 'CloudFront signed URL', 'CloudFront signed cookie', 'S3 pre-signed URL'], rows: [
              ['Grants', '**One object**', '**Many objects** (a path, a file type)', 'One object'],
              ['URLs', 'Change (signature added)', '**Unchanged**', 'Change'],
              ['Signed with', 'Private key (key group)', 'Private key (key group)', '**IAM credentials** of the signer'],
              ['Origins', '**Any** (S3, ALB, EC2, on-prem)', 'Any', '**S3 only**'],
              ['Extra limits', 'Custom policy: **IP range, start time**', 'Same', 'Expiry only (up to **7 days**, less with temporary creds)'],
              ['Cached at the edge', 'Yes', 'Yes', 'No, straight to S3'],
              ['Use when', 'Client has no cookies; one-off download', 'Many files, clean URLs, video segments', 'Direct S3 access (also **uploads**)'],
            ],
          },
          {
            t: 'compare', title: 'Geo restriction options', cols: ['', 'CloudFront geo restriction', 'Third-party geolocation', 'AWS WAF geo match'], rows: [
              ['Restrict by', '**Country** only', 'Anything: licensing, login, tier, state, city', 'Country (and region/state via labels)'],
              ['Scope', '**Whole distribution**', 'Whatever the app decides', 'Per rule: can target a **URI path**'],
              ['Needs compute', 'No', '**Yes**: app server + signed URLs/cookies on a private distribution', 'No'],
              ['Blocked response', '403 (custom error page possible)', '403 (no valid signature)', '403 or custom response'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              '**Private behaviour** = **Restrict viewer access** on, with a **trusted key group**. Each behaviour is public or private on its own, so one distribution can mix both.',
              '**Canned policy:** expiry only. **Custom policy:** also **start time**, **IP range (CIDR)**, **wildcards**, but longer URLs.',
              'If a request carries **both** a signed URL and signed cookies, CloudFront uses the **signed URL**.',
              'Built-in geo: **>99.8%** accurate GeoIP, blocked viewers get **403**, **unknown location is allowed through**, VPN/proxy users appear in the proxy\'s country.',
              '**Field-level encryption:** encrypts up to **10 fields** of a **POST** at the edge with **your RSA public key** (not KMS). Only the holder of the **private key** can decrypt, so web servers, logs and the DB never see plaintext. TLS alone ends at the web server.',
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['10', 'fields max for field-level encryption per request'], ['POST only', 'field-level encryption applies to POST form data'], ['7 days', 'S3 pre-signed URL max expiry with IAM user credentials (CloudFront signed URLs: whatever you set)'], ['>99.8%', 'accuracy of the GeoIP database behind built-in geo restriction'], ['403', 'response to blocked viewers or a missing/invalid signature']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Block a country **only on `/admin`**', '**WAF geo match** scoped to the path (built-in geo is whole-distribution)'],
              ['Simplest way to block a list of countries for the whole site', '**Built-in CloudFront geo restriction**, no code'],
              ['Access to **many files**, URLs must not change', '**Signed cookies**'],
              ['One file, or the client does not support cookies', '**Signed URL**'],
              ['Link valid only from a future time, or only from one IP range', '**Signed URL with a custom policy**'],
              ['Signed URLs in place but users still download straight from S3', 'Add **OAC** so S3 only accepts CloudFront'],
              ['Expiring links to content on an **ALB/EC2** origin', '**CloudFront signed URLs** (S3 pre-signed URLs are S3-only)'],
              ['Restrict by subscription, licensing or login state', '**Third-party geolocation**: app issues signed URLs/cookies for a private distribution'],
              ['Card number hidden even from web servers and logs', '**Field-level encryption** (private key held only by the payment service)'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Signing requires the **root user**', 'That is the **legacy key pair** method. Use **trusted key groups**.'],
              ['FLE can encrypt the whole request body', 'Up to **10 individual fields**, **POST** only.'],
              ['Use KMS to encrypt CloudFront form fields', 'FLE uses **your own RSA key pair**. You upload only the public key.'],
              ['FLE and signed URLs are the same feature', 'Both upload a public key, but FLE **encrypts incoming data**; signed URLs **verify viewer access**.'],
              ['Geo restriction stops VPN users', 'It is **IP-based**: it sees the proxy\'s location.'],
              ['A pre-signed S3 URL died before its expiry', 'It was signed with **temporary credentials** that expired, or the signer lost permissions.'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['CloudFront Geo Restriction', 'CloudFront Private Behaviours, Signed URLs & Cookies', 'CloudFront - Field Level Encryption', 'Edge: CloudFront and ACM'] },
        ],
      },

      /* ============ 7. Lambda@Edge ============ */
      {
        id: 'd3-cf-lambda-edge', title: 'Lambda@Edge and CloudFront Functions', difficulty: 2,
        summary: 'Four trigger points, what runs on cache hits, and the restrictions (us-east-1, numbered version, no VPC, no env vars).',
        tags: ['Lambda@Edge', 'CloudFront Functions'],
        blocks: [
          {
            t: 'overview',
            what: '**Lambda@Edge** runs your **AWS Lambda** function inside CloudFront, close to viewers, at one of four points in a request\'s life, so you can inspect or rewrite requests and responses (redirects, authentication, A/B tests, headers). **CloudFront Functions** is a lighter, cheaper JavaScript option for simple viewer-side changes.',
            why: 'CloudFront alone only caches and forwards. Edge code adds custom logic without sending every request back to your origin.',
            how: [
              '**Viewer request:** runs on every request, before the cache check.',
              '**Origin request:** only on a cache miss, before CloudFront goes to the origin.',
              '**Origin response:** only on a miss, when the origin answers; the result is cached.',
              '**Viewer response:** runs on every response just before it reaches the viewer.',
              'Write the function in **us-east-1**, publish a numbered version and attach it to a behaviour; CloudFront replicates it.',
            ],
            recall: 'Lambda@Edge has four triggers (viewer ones run on every request, origin ones only on misses), lives in us-east-1 as a numbered version, with no VPC and no environment variables; simple header or URL work goes to CloudFront Functions.',
            terms: [
              ['Trigger', 'the point in the request path where the function runs'],
              ['Cache miss', 'object not in cache, so CloudFront must ask the origin'],
              ['Numbered version', 'published, fixed Lambda version (not `$LATEST` or an alias)'],
            ],
            needs: [
              ['d3-cf-delivery-tls', 'CloudFront request path and behaviours'],
            ],
            related: [
              ['d3-cf-viewer-access', 'signed URLs and cookies for access control'],
              ['d1-waf', 'managed rules vs custom code at the edge'],
            ],
          },
          {
            t: 'diagram', title: 'The four trigger points', caption: 'Use **▶ Step** to follow a **cache miss**. Viewer triggers run on every request; origin triggers only on misses.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'v', x: 0, y: 1, label: 'Viewer', kind: 'actor', icon: '🌐' },
                { id: 'vreq', x: 1, y: 0, label: 'Viewer request', sub: 'every request', kind: 'd3', note: 'Runs **before the cache is checked**. A/B testing (rewrite the URI), authentication/JWT checks. **128 MB, 5 s, 1 MB.**' },
                { id: 'c', x: 2, y: 1, label: 'CloudFront cache', kind: 'gate', note: 'Hit: the response is served from here (viewer response still runs).' },
                { id: 'oreq', x: 3, y: 0, label: 'Origin request', sub: 'cache misses only', kind: 'd3', note: 'Choose or switch the origin, device/country-specific objects (`CloudFront-Is-Mobile-Viewer`, `CloudFront-Viewer-Country`). **30 s, 50 MB.**' },
                { id: 'o', x: 4, y: 1, label: 'Origin', kind: 'service' },
                { id: 'oresp', x: 3, y: 2, label: 'Origin response', sub: 'misses only, cached', kind: 'd3', note: 'The result is **cached**, so add security headers (HSTS, CSP) here once. A **response headers policy** can now do it without code.' },
                { id: 'vresp', x: 1, y: 2, label: 'Viewer response', sub: 'every response', kind: 'd3', note: '**128 MB, 5 s, 1 MB.** Cannot change the HTTP status code. Not invoked when the origin returned a 4xx/5xx error.' },
              ],
              edges: [
                { from: 'v', to: 'vreq', n: 1, label: 'request', say: '**Viewer request** runs on **every** request, even cache hits.' },
                { from: 'vreq', to: 'c', n: 2, label: 'check cache', say: 'Then CloudFront checks its cache.' },
                { from: 'c', to: 'oreq', n: 3, label: 'miss', say: '**Cache miss** → **origin request** function (cache misses only).' },
                { from: 'oreq', to: 'o', n: 4, say: 'The (possibly rewritten) request goes to the origin.' },
                { from: 'o', to: 'oresp', n: 5, label: 'response', say: '**Origin response** function runs on misses only.' },
                { from: 'oresp', to: 'c', n: 6, label: 'cache it', say: 'The result is **stored in the cache**.' },
                { from: 'c', to: 'vresp', n: 7, say: '**Viewer response** function runs on **every** response.' },
                { from: 'vresp', to: 'v', n: 8, say: 'Response delivered to the viewer.' },
              ],
            },
          },
          {
            t: 'decision', title: 'Which edge compute?', start: 'q1', nodes: {
              q1: { q: 'Does the logic need a **network call**, the **request body**, more than ~1 ms, or an **origin-side trigger**?', opts: [{ l: 'Yes', to: 'le' }, { l: 'No: simple header / URL / redirect / cache-key work', to: 'cff' }] },
              le: { answer: '**Lambda@Edge**', why: 'Node.js/Python, all four triggers, up to 5 s (viewer) / 30 s (origin), network calls and body access. Runs at **regional edge caches**.' },
              cff: { answer: '**CloudFront Functions**', why: 'JavaScript only, viewer request/response only, **sub-millisecond**, 2 MB memory / 10 KB package, **cheapest at huge scale**. Runs at the edge locations.' },
            },
          },
          {
            t: 'compare', title: 'CloudFront Functions vs Lambda@Edge', cols: ['', 'CloudFront Functions', 'Lambda@Edge'], hl: 2, rows: [
              ['Runtime', 'JavaScript only', 'Node.js and Python'], ['Triggers', 'Viewer request / response', 'All four'], ['Runs at', 'Edge locations', 'Regional edge caches'],
              ['Duration', 'Sub-millisecond', '5 s (viewer) / 30 s (origin)'], ['Memory / package', '2 MB / 10 KB', '128 MB up to Lambda max / 1–50 MB'], ['Network, request body', 'No', 'Yes'],
            ],
          },
          {
            t: 'facts', title: 'Lambda@Edge restrictions', items: [
              'Create the function in **us-east-1** and attach a **numbered version** (not `$LATEST`, not an alias). CloudFront replicates it.',
              'Execution role trust policy must allow **both** `lambda.amazonaws.com` **and** `edgelambda.amazonaws.com`.',
              '**Not in a VPC**: public AWS endpoints only. **No** layers, environment variables, DLQs, X-Ray, provisioned concurrency, container images, arm64.',
              'Logs go to CloudWatch Logs in the **Region nearest to where it ran**, not just us-east-1.',
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['5 s', 'timeout, viewer request/response triggers'], ['30 s', 'timeout, origin request/response triggers'], ['128 MB', 'memory, viewer triggers'], ['1 MB', 'deployment package, viewer triggers'], ['50 MB', 'deployment package, origin triggers'], ['2 MB', 'CloudFront Functions memory'], ['10 KB', 'CloudFront Functions package size'], ['< 1 ms', 'CloudFront Functions execution time']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Lambda@Edge must query a database in a private subnet', '**Impossible**: no VPC access'],
              ['Function cannot be attached to the distribution', 'Not in **us-east-1**, or used `$LATEST`/an alias instead of a **numbered version**'],
              ['Deployment fails on permissions', 'Role trust policy is missing **`edgelambda.amazonaws.com`**'],
              ['Check every request, cached or not', '**Viewer request** trigger'],
              ['Run logic only when fetching from the origin', '**Origin request** / **origin response**'],
              ['Cheapest simple header or URL changes at very high volume', '**CloudFront Functions**'],
              ['Function needs configuration values', 'No environment variables: hardcode or fetch at runtime (e.g. **SSM Parameter Store**)'],
              ['Function logs are not in us-east-1', 'Look in the Regions **near your viewers**'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['Lambda Edge', 'Edge: CloudFront and ACM'] },
        ],
      },

      /* ============ 8. DDoS and Shield ============ */
      {
        id: 'd3-shield-ddos', title: 'DDoS 101 and AWS Shield', difficulty: 2,
        summary: 'Which attack hits which layer, and which AWS control stops it. Shield Standard vs Advanced.',
        tags: ['DDoS', 'Shield', 'WAF'],
        blocks: [
          {
            t: 'overview',
            what: 'A **DDoS (Distributed Denial of Service)** attack floods a site from many sources at once, usually a **botnet** of hijacked devices, so real users cannot get through. **AWS Shield** is AWS\'s managed DDoS protection: **Standard** is free and automatic for common network and transport attacks; **Advanced** is paid and adds application-layer protection, an expert response team and cost protection.',
            why: 'Attack traffic is spread over thousands of (often spoofed) addresses, so you cannot block it by IP, and it fills the link before your own firewalls see it. It must be absorbed upstream at the AWS edge.',
            how: [
              'A botnet sends a flood: volumetric (fills bandwidth), SYN flood (exhausts connection state) or HTTP flood (exhausts application CPU).',
              'Traffic entering through Route 53, CloudFront or Global Accelerator is absorbed at the AWS edge by **Shield Standard**.',
              'CloudFront and ELB complete TCP handshakes themselves, so half-open floods never reach your servers.',
              '**L7** floods that look like normal requests need **WAF rate-based rules** or Shield Advanced.',
              'With Advanced you protect each resource explicitly and gain the response team, cost protection and attack metrics.',
            ],
            recall: 'Shield Standard (free, automatic) covers L3/L4 floods; L7 HTTP floods need WAF rate-based rules or Shield Advanced ($3,000/month, protect each resource); NACLs cannot stop a distributed, spoofed flood.',
            terms: [
              ['Botnet', 'network of compromised devices run by an attacker'],
              ['L3/L4 vs L7', 'network and transport level vs application (HTTP) level'],
              ['SRT', 'Shield Response Team: AWS DDoS experts'],
              ['Spoofed IP', 'forged source address, so blocking it is pointless'],
            ],
            related: [
              ['d1-waf', 'rate-based rules stop L7 floods'],
              ['d3-firewall-manager', 'org-wide Shield Advanced policy'],
              ['d3-cf-delivery-tls', 'CloudFront absorbs traffic at the edge'],
              ['d3-sg-nacl', 'why NACLs cannot absorb floods'],
            ],
          },
          {
            t: 'diagram', title: 'Attack type → defence', caption: 'Distributed and often spoofed sources: blocking IPs with NACLs does not work. Absorb at the AWS edge.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'bot', x: 0, y: 1, label: 'Botnet', sub: 'spoofed sources', kind: 'danger', icon: '😈', note: 'Thousands of compromised devices behind a control server, often with **spoofed source IPs**.' },
                { id: 'a3', x: 1, y: 0, label: 'Volumetric (L3/4)', sub: 'DNS amplification', kind: 'danger', note: 'Small queries to public DNS servers with the **victim\'s IP spoofed**: big responses flood the **bandwidth**.' },
                { id: 'a4', x: 1, y: 1, label: 'SYN flood (L4)', sub: 'half-open connections', kind: 'danger', note: 'Fake-source SYNs; the server waits for ACKs that never come and **runs out of connection state**.' },
                { id: 'a7', x: 1, y: 2, label: 'HTTP flood (L7)', sub: 'looks legitimate', kind: 'danger', note: 'Cheap to send, **expensive to serve**: search, login, dynamic reports.' },
                { id: 'ss', x: 3, y: 0, label: 'Shield Standard', sub: 'free · automatic · L3/L4', kind: 'ok', note: 'Handles SYN floods and UDP reflection **without configuration**. CloudFront accepts only HTTP/HTTPS, so reflection traffic never reaches the origin.' },
                { id: 'adv', x: 3, y: 1, label: 'Shield Advanced', sub: 'paid · L3/4 + L7 · SRT', kind: 'warn', note: '**$3,000/month** per organisation, 1-year commitment. Protect **each resource** explicitly.' },
                { id: 'waf', x: 3, y: 2, label: 'WAF rate-based rules', sub: 'plus managed rule groups', kind: 'gate', note: 'The answer for **L7** floods without Shield Advanced. CloudFront caching also absorbs repeated requests.' },
                { id: 'app', x: 4, y: 1, label: 'Your app', sub: 'CloudFront · ALB · Route 53', kind: 'service', note: 'Reduce the attack surface: origins behind CloudFront (OAC/private subnets), Auto Scaling for spikes.' },
              ],
              edges: [
                { from: 'bot', to: 'a3', style: 'danger dash' }, { from: 'bot', to: 'a4', style: 'danger dash' }, { from: 'bot', to: 'a7', style: 'danger dash' },
                { from: 'a3', to: 'ss', n: 1, style: 'ok', say: 'Volumetric and protocol attacks are absorbed by **Shield Standard** at the AWS edge (Route 53, CloudFront, Global Accelerator).' },
                { from: 'a4', to: 'ss', n: 2, style: 'ok', say: 'CloudFront and ELB **complete TCP handshakes themselves** and forward only complete, valid connections.' },
                { from: 'a7', to: 'waf', n: 3, style: 'ok', say: 'Layer 7 floods: **WAF rate-based rules** (or Shield Advanced automatic L7 mitigation).' },
                { from: 'adv', to: 'waf', style: 'dash', label: 'L7 via WAF' }, { from: 'ss', to: 'app' }, { from: 'adv', to: 'app' }, { from: 'waf', to: 'app' },
              ],
            },
          },
          {
            t: 'compare', title: 'Shield Standard vs Shield Advanced', cols: ['', 'Standard', 'Advanced'], hl: 2, rows: [
              ['Cost', '**Free**', '**$3,000/month** per org, 1-year commitment, + data transfer out'],
              ['Turned on', 'Automatic for everyone', '**Not automatic**: protect each resource (or Firewall Manager policy)'],
              ['Layers', 'Common L3/L4', 'L3/L4 **+ L7** (through WAF)'],
              ['Protects', 'Perimeter; best with Route 53, CloudFront, Global Accelerator', 'CloudFront, Route 53 zones, Global Accelerator, **Elastic IPs**, ALB, CLB'],
              ['Extras', '—', '**SRT**, **cost protection**, real-time visibility (`DDoSDetected`), protection groups, basic WAF fees included'],
            ],
          },
          {
            t: 'table', title: 'Attack layers', cols: ['Layer', 'Attack', 'What runs out', 'AWS answer'], rows: [
              ['**L3** network', 'Volumetric / amplification', 'Bandwidth', 'Shield Standard + AWS edge'], ['**L4** transport', 'SYN flood', 'Connection state', 'Shield Standard; CloudFront / ELB handshakes'], ['**L7** application', 'HTTP flood', 'CPU, app resources', 'WAF rate-based; Shield Advanced'],
            ],
          },
          {
            t: 'facts', title: 'Shield Advanced details', items: [
              '**SRT** (24/7 DDoS experts) needs **Business or Enterprise Support** and an IAM role with **`AWSShieldDRTAccessPolicy`**.',
              '**Proactive engagement:** SRT contacts **you** when a protected resource\'s **Route 53 health check** goes unhealthy during an attack (needs health checks + emergency contacts).',
              '**Health-based detection** + **protection groups** = faster, more accurate detection, fewer false positives.',
              '**Cost protection:** credits for scaling charges (EC2 Auto Scaling, CloudFront, ELB, Route 53, Global Accelerator) caused by an attack.',
              'Org-wide: a **Firewall Manager Shield Advanced policy** protects every account and covers new resources.',
            ],
          },
          { t: 'callout', kind: 'tip', title: 'Newer than the course', md: '**Anti-DDoS managed rule group** (`AWSManagedRulesAntiDDoSRuleSet`, June 2025): L7 DDoS protection for **any WAF customer** without Shield Advanced. The notes also say Shield Advanced\'s original automatic L7 mitigation is being retired on **1 January 2027** and replaced by this rule group (from the notes\' update section; not verified against AWS documentation, so check before relying on the date).' },
          { t: 'numbers', title: 'Limits to know', items: [['$0', 'Shield Standard: free, automatic'], ['$3,000/mo', 'Shield Advanced per organisation, plus data transfer out fees'], ['1 year', 'Shield Advanced commitment'], ['24/7', 'Shield Response Team (needs Business or Enterprise Support)']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['SYN flood or UDP reflection', '**Shield Standard**, automatic, no configuration'],
              ['L7 HTTP flood with legitimate-looking requests', '**WAF rate-based rules** (or Shield Advanced / Anti-DDoS rule group)'],
              ['Block the attacking IPs with NACLs', '**Does not work**: distributed and spoofed sources'],
              ['Subscribed to Shield Advanced, resource not protected', '**Add protection per resource** (or a Firewall Manager policy)'],
              ['Protect an EC2 instance with Shield Advanced', 'Attach an **Elastic IP** and protect the EIP'],
              ['AWS DDoS experts during an attack', '**SRT**: Business/Enterprise Support + IAM role'],
              ['Refund for Auto Scaling charges caused by an attack', 'Shield Advanced **cost protection**'],
              ['Alert when an attack starts', 'CloudWatch alarm on **`DDoSDetected`** (Advanced only)'],
              ['Protect against L7 floods without paying $3,000/month', '**WAF rate-based rules** or the **Anti-DDoS managed rule group**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Shield Standard stops HTTP floods', '**L3/L4 only.** L7 needs WAF rules or Shield Advanced.'], ['Security groups and NACLs absorb a bandwidth flood', 'The link is saturated **before** traffic reaches them. Absorb upstream at the AWS edge.'], ['Auto Scaling solves it', 'It absorbs load but **costs money**. Cost protection covers that.'], ['Subscribing protects everything', 'You must **explicitly protect** each resource.']] },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['DDOS 101', 'AWS Shield', 'DDoS and Firewalls'] },
        ],
      },

      /* ============ 9. Network Firewall ============ */
      {
        id: 'd3-network-firewall', title: 'AWS Network Firewall', difficulty: 3,
        summary: 'Route tables put it in the path; stateless engine first, then stateful (Suricata). Pass skips stateful, capacity and order are fixed at creation.',
        tags: ['Network Firewall', 'Suricata', 'routing'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS Network Firewall** is a managed, **stateful** network firewall and **intrusion prevention system (IPS)** for VPCs. It inspects traffic that passes through **firewall endpoints** you place in your VPC and can filter from Layer 3 to 7: IPs and ports, domain names, and **Suricata** (open-source IPS) signatures.',
            why: 'Security groups and NACLs only understand IPs, ports and protocols. Network Firewall adds domain allow-lists, deep signature checks and central control over traffic entering, leaving or crossing VPCs.',
            how: [
              'Create a firewall subnet in each AZ with a **firewall endpoint** in it.',
              'Edit the **route tables** so traffic to and from the protected subnet goes through the endpoint in the same AZ, in both directions.',
              'Packets meet the **stateless engine** first: pass, drop, or forward to the stateful engine.',
              'Forwarded traffic reaches the **stateful engine** (Suricata) for flow-aware, domain and signature rules.',
              'Allowed traffic carries on; alert and flow logs go to S3, CloudWatch Logs or Firehose.',
            ],
            recall: 'Network Firewall only inspects what route tables send to its endpoint; stateless engine first (a pass skips stateful, so use forward), stateful Suricata second; rule group capacity and order are fixed at creation.',
            terms: [
              ['Firewall endpoint', 'in-VPC entry point that traffic must be routed through'],
              ['Stateless', 'looks at each packet alone, so both directions need rules'],
              ['Stateful', 'tracks whole connections, so replies are allowed automatically'],
              ['Suricata', 'open-source rules engine used for IPS signatures'],
            ],
            needs: [
              ['d3-vpc-basics', 'route tables steer traffic to it'],
              ['d3-internet-paths', 'IGW routing it sits on'],
            ],
            related: [
              ['d3-sg-nacl', 'stateful vs stateless idea'],
              ['d3-dns', 'DNS Firewall is the DNS-level cousin'],
              ['d3-firewall-manager', 'deploys it org-wide'],
              ['d3-multi-vpc', 'central inspection via Transit Gateway'],
            ],
          },
          {
            t: 'diagram', title: 'Routing traffic through the firewall endpoint', caption: 'Use **▶ Step**. Traffic is inspected **only** if route tables send it to the endpoint, in the same AZ, both ways.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 1, y: 0, w: 3, h: 3, kind: 'vpc', label: 'VPC' }],
              nodes: [
                { id: 'inet', x: 0, y: 1, label: 'Internet', kind: 'actor', icon: '🌐' },
                { id: 'igw', x: 1, y: 1, label: 'Internet gateway', sub: 'edge association', kind: 'service', note: 'The **IGW ingress route table** is associated with the IGW itself (edge association).' },
                { id: 'fw', x: 2, y: 1, label: 'Firewall endpoint', sub: 'firewall subnet, same AZ', kind: 'gate', icon: '🧱', note: 'One firewall subnet and endpoint **per AZ**. Each AZ routes through **its own** endpoint, both directions.' },
                { id: 'inst', x: 3, y: 1, label: 'Workload', sub: 'protected subnet', kind: 'service', icon: '🖥️' },
                { id: 'rt1', x: 1, y: 0, label: 'IGW ingress RT', sub: 'subnet CIDR → endpoint', kind: 'key', note: '**Edge-associated** gateway route table: protected subnet CIDR → firewall endpoint in the same AZ.' },
                { id: 'rt3', x: 2, y: 0, label: 'Firewall subnet RT', sub: '0.0.0.0/0 → IGW', kind: 'key', note: 'After inspection, outbound/returning traffic goes on to the IGW.' },
                { id: 'rt2', x: 3, y: 0, label: 'Protected subnet RT', sub: '0.0.0.0/0 → endpoint', kind: 'key', note: 'Replies go back to the **same** endpoint so the return path is inspected too.' },
              ],
              edges: [
                { from: 'inet', to: 'igw', n: 1, dir: '<->', label: 'traffic', say: 'Inbound traffic arrives at the **internet gateway**.' },
                { from: 'igw', to: 'fw', n: 2, dir: '<->', label: 'ingress', say: 'The **IGW ingress route table** sends traffic for the protected subnet to the **firewall endpoint** in the same AZ.' },
                { from: 'fw', to: 'inst', n: 3, dir: '<->', label: 'allowed', say: 'The stateless then stateful engines inspect. Allowed traffic reaches the instance; its **reply** (`0.0.0.0/0 → endpoint`) goes back through the endpoint, then the firewall subnet route table sends it to the IGW.' },
                { from: 'rt1', to: 'igw', style: 'dash key' }, { from: 'rt3', to: 'fw', style: 'dash key' }, { from: 'rt2', to: 'inst', style: 'dash key' },
              ],
            },
          },
          { t: 'widget', id: 'd3-nfw-engine', title: '🎮 Stateless pass vs forward: fix the broken policy' },
          {
            t: 'compare', title: 'Stateless vs stateful engine', cols: ['', 'Stateless', 'Stateful'], rows: [
              ['Looks at', 'Each packet alone', 'Whole flows with context'], ['Return traffic', 'Unrelated: rules needed for **both directions** (like a NACL)', 'Allowed automatically (like an SG)'],
              ['Rule order', 'Priority, **stops at first match**', '**Action order** (pass→drop→reject→alert) or **strict order**'],
              ['Actions', 'Pass, drop, **forward to stateful**, custom', 'Pass, drop, reject (TCP reset), alert'], ['Unmatched', 'Policy **default action**: pass/drop/forward (AWS recommends **forward**)', 'Action order: **pass**. Strict: you choose (drop all / drop established / alert)'],
              ['Engine', 'AWS', '**Suricata**'],
            ],
          },
          {
            t: 'compare', title: 'Stateful rule formats', cols: ['Format', 'What it does', 'Like'], rows: [
              ['**Standard**', '5-tuple rules with connection state', 'A security group'], ['**Domain list**', 'Allow/deny domains incl. wildcards; checks **HTTP Host header** or **TLS SNI**', 'Outbound filtering proxy'], ['**Suricata IPS rules**', 'Full signatures incl. payload inspection', 'An IPS'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              '**Firewall** → exactly **one firewall policy** (one policy can serve **many** firewalls) → **rule groups** → rules.',
              'Rule group **type** (stateless/stateful) and **capacity** are fixed at creation. Full group: **create a new one** with more capacity.',
              'Rule **order** (strict recommended) can only be chosen **at creation** of the policy/rule group.',
              'Logs: alert, flow and TLS logs → **S3, CloudWatch Logs or Firehose**. **TLS inspection** decrypts/re-encrypts with certificates in ACM. **Transit Gateway** native attachment (2025) or an inspection VPC with **appliance mode**.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Instances may only reach a short list of internet domains', 'Stateful **domain list** rule group (SGs/NACLs only know IPs). At the **DNS** level: Route 53 Resolver **DNS Firewall**'],
              ['Signature-based IPS for traffic inside a VPC', '**Network Firewall** with **Suricata** rules (WAF is HTTP only)'],
              ['Traffic is not being inspected', '**Route tables**: IGW ingress table missing/not edge-associated, or subnet route not pointing at the endpoint'],
              ['Connections break or cross AZs', 'Each AZ must use **its own** endpoint, **both directions**'],
              ['A stateless **pass** matched but stateful rules never ran', '**Pass skips stateful.** Use **forward to stateful**'],
              ['Stateless rule allows the request but replies are dropped', 'Stateless rules need entries for **both directions**'],
              ['The rule group is full', '**Capacity cannot be raised**: create a new rule group'],
              ['Inspect traffic between many VPCs and on-prem centrally', '**Transit Gateway** + Network Firewall (native attachment, or inspection VPC with **appliance mode**)'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Network Firewall sees traffic automatically once deployed', 'Only if **route tables** send it there.'], ['A stateless pass is a safe default', 'It **bypasses the stateful engine**. AWS recommends **forward**.'], ['Switch an existing policy to strict order', '**Creation time only.**']] },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['AWS Network Firewall', 'DDoS and Firewalls'] },
        ],
      },

      /* ============ 10. Firewall Manager ============ */
      {
        id: 'd3-firewall-manager', title: 'AWS Firewall Manager', difficulty: 1,
        summary: 'Central policies across an Organization. It deploys and audits, it never inspects traffic. Needs Organizations + Config.',
        tags: ['Firewall Manager', 'Organizations', 'WAF'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS Firewall Manager** is a central control plane that **sets up and enforces firewall rules across every account** in an AWS Organization. You define a policy once (WAF web ACLs, Shield Advanced, security groups, Network Firewall, DNS Firewall, NACLs) and it applies to existing accounts and resources and **automatically to new ones**. It does not inspect traffic itself.',
            why: 'Setting up firewalls account by account leaves gaps and drift, especially as new accounts appear. Firewall Manager makes the baseline automatic and auditable.',
            how: [
              'Prerequisites: **Organizations** (all features), a Firewall Manager **administrator account**, and **AWS Config** on in every in-scope account and Region.',
              'The administrator creates a **policy** and scopes it by accounts or OUs, resource type and tags.',
              'Firewall Manager uses Config to find matching resources, then deploys the protection (web ACLs, Shield, firewall endpoints and so on).',
              'New accounts and resources in scope are covered automatically.',
              '**Auto-remediation** on fixes non-compliant resources; off only reports them in the compliance view.',
            ],
            recall: 'Firewall Manager is org-wide policy deployment and audit, not traffic filtering: it needs Organizations (all features), an administrator account and AWS Config everywhere, and it covers new accounts automatically.',
            terms: [
              ['Policy', 'Firewall Manager rule saying which protection applies to which resources'],
              ['Administrator account', 'delegated account that creates and manages the policies'],
              ['Auto-remediation', 'fixes non-compliant resources instead of only reporting them'],
            ],
            needs: [
              ['d6-org-structure', 'Organizations and delegated admin'],
              ['d6-config', 'finds resources, checks compliance'],
            ],
            related: [
              ['d1-waf', 'WAF policy type'],
              ['d3-shield-ddos', 'Shield Advanced policy type'],
              ['d3-network-firewall', 'Network Firewall policy type'],
            ],
          },
          {
            t: 'diagram', title: 'One policy, every account, including new ones', caption: 'Use **▶ Step**. The admin account defines the policy; Firewall Manager applies and audits it.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 2, y: 0, w: 2, h: 3, kind: 'account', label: 'AWS Organization' }],
              nodes: [
                { id: 'adm', x: 0, y: 1, label: 'FM administrator', sub: 'delegated security account', kind: 'key', icon: '🛡️', note: 'Usually a **delegated** security account, not the management account. Organizations with **all features** is required.' },
                { id: 'pol', x: 1, y: 1, label: 'Policy', sub: 'scope · remediation', kind: 'd3', note: 'Scope by accounts/OUs, resource types, **tags**. **Auto-remediation** on = fix non-compliant resources; off = report only.' },
                { id: 'a', x: 2, y: 0, label: 'Account A', kind: 'actor' }, { id: 'b', x: 2, y: 1, label: 'Account B', kind: 'actor' }, { id: 'n', x: 2, y: 2, label: 'New account', sub: 'created later', kind: 'actor' },
                { id: 'ra', x: 3, y: 0, label: 'Web ACL on ALBs', kind: 'gate', note: '**WAF policy**: same web ACL on CloudFront/ALB/API Gateway everywhere.' },
                { id: 'rb', x: 3, y: 1, label: 'Network Firewall', sub: 'endpoints in VPCs', kind: 'gate', note: '**Network Firewall policy** deploys firewalls and policies into VPCs.' },
                { id: 'rn', x: 3, y: 2, label: 'Shield Advanced', sub: 'protected resources', kind: 'gate', note: '**Shield Advanced policy** protects resources across accounts and new ones automatically.' },
                { id: 'cfg', x: 4, y: 1, label: 'AWS Config', sub: 'ON in every account/Region', kind: 'service', note: 'Firewall Manager uses **Config** to find resources and check compliance. Config off = policy does not apply there.' },
              ],
              edges: [
                { from: 'adm', to: 'pol', n: 1, say: 'The administrator account creates a **policy** (WAF, Shield Advanced, SG, Network Firewall, DNS Firewall, NACL, third-party).' },
                { from: 'pol', to: 'a', n: 2, say: 'The policy is applied to **existing accounts and resources** in scope…' }, { from: 'pol', to: 'b', n: 2 },
                { from: 'pol', to: 'n', n: 3, style: 'dash', label: 'automatic', say: '…and **automatically to new accounts/resources** as they appear.' },
                { from: 'a', to: 'ra' }, { from: 'b', to: 'rb' }, { from: 'n', to: 'rn' },
                { from: 'ra', to: 'cfg', n: 4, style: 'dash', say: '**AWS Config** discovers the resources and reports compliance back.' }, { from: 'rb', to: 'cfg', style: 'dash' }, { from: 'rn', to: 'cfg', style: 'dash' },
              ],
            },
          },
          {
            t: 'compare', title: 'Policy types', cols: ['Policy', 'What it manages'], rows: [
              ['**AWS WAF**', 'Web ACLs on CloudFront, ALB, API Gateway'], ['**Shield Advanced**', 'Protection for resources across accounts'],
              ['**Security groups**', '**Common** SGs, **content audit** (e.g. 0.0.0.0/0 on port 22), **usage audit** (unused/duplicate SGs)'], ['**Network Firewall**', 'Firewalls and policies in VPCs'],
              ['**DNS Firewall**', 'Rule group associations with VPCs'], ['**Network ACLs**', 'NACL rules on subnets'], ['**Third-party**', 'Palo Alto Cloud NGFW, Fortigate'],
            ],
          },
          { t: 'callout', kind: 'memo', title: 'Three prerequisites, one limit', md: '**Organizations (all features)** + a **Firewall Manager administrator account** + **AWS Config on** in every account and Region in scope.\nFirewall Manager **does not inspect traffic**: it only deploys and manages WAF, Shield, Network Firewall, DNS Firewall and SG/NACL rules.' },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Same WAF rules on every ALB in every account, including future accounts', 'Firewall Manager **WAF policy**'],
              ['Turn on Shield Advanced across the whole organisation', 'Firewall Manager **Shield Advanced policy**'],
              ['Find security groups that allow SSH from anywhere in every account', 'Firewall Manager SG **content audit** policy (or Config)'],
              ['Firewall Manager policy is not applying in some accounts', '**Config is off** there, or the account is out of scope / not in the org'],
              ['Deploy Network Firewall policies across every account', '**Firewall Manager**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Firewall Manager filters the traffic', 'It is the **control plane** only. The enforcement is WAF, Shield, NFW etc.'], ['It works without Config', 'Config is required to discover and audit resources.'], ['It runs from the management account only', 'A **delegated administrator** account is the normal setup.']] },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['AWS Firewall Manager', 'DDoS and Firewalls'] },
        ],
      },

      /* ============ 11. DNSSEC ============ */
      {
        id: 'd3-dnssec', title: 'DNSSEC with Route 53', difficulty: 3,
        summary: 'Signing your zone vs validating on the Resolver, KSK vs ZSK, the DS record at the parent, and why enable/disable order matters.',
        tags: ['DNSSEC', 'Route 53', 'KMS'],
        blocks: [
          {
            t: 'overview',
            what: '**DNS** turns names like `example.org` into IP addresses, and plain DNS trusts the first answer that looks right. **DNSSEC** adds **digital signatures** to DNS records so a resolver can prove an answer came from the zone owner and was not altered. Trust is chained from the DNS **root** down through each parent\'s **DS record**. It authenticates answers; it does not encrypt them.',
            why: 'Without it an attacker can forge a reply or poison a resolver\'s cache, sending every user of that resolver to a fake site even though they typed the right domain.',
            how: [
              'The zone owner signs each record set; the signature is an **RRSIG** and the public keys are published as **DNSKEY** records.',
              'A **KSK** signs the key set and a **ZSK** signs the records, so the busy key can change without involving the parent.',
              'The parent zone stores a hash of the KSK as a **DS record**, and its own parent vouches for that, up to the **root trust anchor**.',
              'A validating resolver checks every link from the root down: all good is Secure, no DS is Insecure, broken or expired is Bogus (SERVFAIL).',
              'In Route 53 you enable signing on the zone (KSK in a us-east-1 KMS key) and add the DS at the registrar; validation for your VPC is a separate switch.',
            ],
            recall: 'DNSSEC proves DNS answers are authentic (it does not encrypt): sign the hosted zone with a us-east-1 ECC_NIST_P256 KMS key as KSK, add the DS at the parent last, and remove the DS first when disabling.',
            terms: [
              ['Resolver', 'server that looks up DNS answers for clients and caches them'],
              ['Zone', 'part of DNS owned by one entity (a Route 53 hosted zone)'],
              ['KSK / ZSK', 'key-signing key (vouched by the parent) / zone-signing key (signs records)'],
              ['DS record', 'hash of the child zone\'s KSK, stored in the parent zone'],
              ['Chain of trust', 'each level vouches for the next, starting at the root'],
            ],
            needs: [
              ['d5-asymmetric', 'signing with private and public keys'],
              ['d5-kms-core', 'KMS holds the KSK'],
            ],
            related: [
              ['d3-dns', 'Resolver endpoints and DNS Firewall'],
            ],
          },
          {
            t: 'diagram', title: 'Chain of trust: root → TLD → your zone → records', caption: 'Use **▶ Step**. Each level vouches for the next through a DS record; the resolver ships with the root key.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'res', x: 0, y: 1, label: 'Validating resolver', sub: 'trust anchor built in', kind: 'actor', note: 'Validation usually happens **at the resolver**. The Route 53 Resolver at the VPC +2 address can validate for your instances.' },
                { id: 'root', x: 1, y: 0, label: 'Root zone', sub: 'root KSK = trust anchor', kind: 'key' },
                { id: 'org', x: 2, y: 0, label: '.org TLD', sub: 'holds DS for example.org', kind: 'd3' },
                { id: 'zone', x: 3, y: 0, label: 'example.org zone', sub: 'Route 53 hosted zone', kind: 'd3', note: 'Publishes **DNSKEY** (KSK + ZSK) and **RRSIG** records. Signs each **RRset** as one unit.' },
                { id: 'rec', x: 4, y: 0, label: 'A record + RRSIG', sub: 'signed by the ZSK', kind: 'ok' },
                { id: 'kms', x: 3, y: 1, label: 'KMS key = KSK', sub: 'ECC_NIST_P256 · us-east-1', kind: 'key', icon: '🔑', note: 'Asymmetric, **us-east-1**, key policy allows **`dnssec-route53.amazonaws.com`**. The private key never leaves KMS. **KSK rotation is manual** (update the DS at the parent). **Route 53 manages and rotates the ZSK.**' },
                { id: 'atk', x: 1, y: 2, label: 'Forged answer', sub: 'no valid signature', kind: 'danger', icon: '😈', note: 'To forge an A record the attacker needs the **ZSK private key**, which never leaves Route 53. To swap the KSK they would have to change the **DS at the parent**: the **registrar account** is the weak point (MFA + transfer lock).' },
              ],
              edges: [
                { from: 'res', to: 'root', n: 1, label: 'trust anchor', say: 'The resolver checks the **root DNSKEY** against its built-in **trust anchor** and gets the **DS for .org**, signed by the root.' },
                { from: 'root', to: 'org', n: 2, label: 'DS .org', say: 'The hash of the **.org KSK** must match that DS. .org then supplies the DS for **example.org**.' },
                { from: 'org', to: 'zone', n: 3, label: 'DS yours', say: 'The hash of **your KSK** must match the DS held at the parent. If there is **no DS**, the zone is **Insecure**.' },
                { from: 'kms', to: 'zone', n: 4, label: 'KSK signs DNSKEY', say: 'Your **KSK** signs the DNSKEY set, which makes the **ZSK** trusted.' },
                { from: 'zone', to: 'rec', n: 5, label: 'RRSIG', say: 'The **ZSK** signs each RRset. If every check passes → **Secure**; any failure → **Bogus / SERVFAIL**.' },
                { from: 'atk', to: 'res', style: 'danger dash', label: '✗ no RRSIG' },
              ],
            },
          },
          { t: 'widget', id: 'd3-dnssec-sim', title: '🎮 Secure, Insecure or Bogus? Break the chain' },
          {
            t: 'compare', title: 'KSK vs ZSK in Route 53', cols: ['', 'Zone Signing Key (ZSK)', 'Key Signing Key (KSK)'], rows: [
              ['Signs', 'Every RRset in the zone', 'Only the DNSKEY RRset (vouches for the ZSK)'], ['Parent knows it?', 'No', '**Yes**: hash stored as the **DS** record at the parent'],
              ['Managed by', '**Route 53**, automatic rotation', '**You**, backed by your **customer managed KMS key**'], ['Rotation', 'Automatic', '**Manual**: new KSK, update the DS at the parent'],
            ],
          },
          {
            t: 'flow', title: 'Enabling DNSSEC signing (order matters)', steps: [
              { label: '**Lower the TTLs**', detail: 'Record TTLs and the SOA minimum, so waiting periods are short.' },
              { label: '**Create the KMS key**', detail: 'Asymmetric `ECC_NIST_P256`, **us-east-1**, key policy for `dnssec-route53.amazonaws.com`.' },
              { label: '**Enable signing** on the hosted zone', detail: 'Create the KSK. Route 53 publishes DNSKEY records and signs every RRset.' },
              { label: '**Wait** at least the longest TTL', detail: 'If the DS appears before old unsigned data expires from caches, resolvers see a DS with no matching key: **Bogus**, domain down.' },
              { label: '**Add the DS record at the parent**', detail: 'Registered in Route 53: add the public key (algorithm 13) under Registered domains → DNSSEC keys. Elsewhere: give the registrar the DS shown in Route 53.' },
              { label: '**Monitor**', detail: 'CloudWatch alarms on `DNSSECInternalFailure` and `DNSSECKeySigningKeysNeedingAction`.' },
            ],
          },
          { t: 'callout', kind: 'warn', title: 'Disabling is the reverse, DS first', md: '**1)** Remove the **DS record at the parent** → **2)** wait for the DS TTL → **3)** turn off signing → **4)** disable/delete the KMS key.\nTurn signing off while the DS still exists and every validating resolver returns **SERVFAIL**.' },
          {
            t: 'compare', title: 'Validation results and signing vs validation', cols: ['Result / feature', 'Meaning'], rows: [
              ['**Secure**', 'Full chain from the root verified; answer returned with the **AD flag**'], ['**Insecure**', 'Zone unsigned or **no DS at the parent**: no chain, answer returned **unprotected**'],
              ['**Bogus**', 'Signatures missing, invalid or **expired** where the chain says they should exist: **SERVFAIL**'],
              ['**Signing** (hosted zone)', 'Protects **your domain** for everyone on the internet'], ['**Validation** (Resolver, per VPC)', 'Protects **your workloads** looking up **other** domains. Bad signed answers → SERVFAIL; unsigned zones resolve normally'],
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['13', 'DNSSEC algorithm: ECDSA P-256 with SHA-256'], ['ECC_NIST_P256', 'KSK KMS key spec (asymmetric, sign/verify)'], ['us-east-1', 'Region for the KSK KMS key'], ['VPC +2', 'Resolver address that validates DNSSEC per VPC']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Stop attackers spoofing DNS answers for **our domain**', 'DNSSEC **signing** on the hosted zone **and** the **DS record at the parent**'],
              ['Protect **our EC2 instances** from spoofed answers', 'DNSSEC **validation** on the Route 53 Resolver for the VPC'],
              ['Encrypt DNS queries', 'Not DNSSEC: **DoH / DoT**'],
              ['KMS key cannot be selected for DNSSEC', 'Not in **us-east-1**, not asymmetric **`ECC_NIST_P256`**, or the key policy lacks `dnssec-route53.amazonaws.com`'],
              ['Domain stopped resolving after the KMS key was deleted', 'Route 53 could not re-sign, signatures **expired**, zone became **Bogus**'],
              ['Domain broke right after DNSSEC was enabled', 'The **DS was added before TTLs expired**'],
              ['Domain broke after DNSSEC was disabled', 'Signing was turned off while the **DS record** was still at the parent'],
              ['Zone is signed but has no DS at the parent', '**Insecure**: no chain of trust, no protection'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['DNSSEC encrypts DNS traffic', 'It gives **origin authentication, integrity and authenticated denial**, not confidentiality.'],
              ['DNSSEC protects against a hijacked registrar account', 'It does not: the attacker can replace the **DS and NS records**. Protect it with MFA and a transfer lock.'],
              ['Rotate both keys automatically', '**ZSK** automatic; **KSK** manual with a DS update.'],
              ['Create the KMS key in the hosted zone\'s Region', '**us-east-1**, because Route 53 is global.'],
              ['Validation on the VPC has no downside', 'If an external domain you depend on breaks its DNSSEC, your instances cannot resolve it.'],
            ],
          },
          { t: 'source', files: ['3. Infrastructure Security.md', '7.1 Exam Quick Recap.md'], sections: ['Implementing DNSSEC using Route53', 'Endpoints, DNS and Multi-VPC'] },
        ],
      },
    ],

    /* ---------- practice content ---------- */
    quiz: [
      { q: 'A company copies an encrypted EBS snapshot to share its AMI with a partner account, but the partner cannot use it. The snapshot was encrypted with the default **`aws/ebs`** key. What should the company do?', opts: ['Make the snapshot public for the partner to copy', 'Add the partner account to the `aws/ebs` key policy', 'Copy the snapshot re-encrypting it with a **customer managed key**, allow the partner in that key policy, and share the copy', 'Share the snapshot through AWS RAM and let the partner use `aws/ebs` in their account'], ans: [2], explain: '`aws/ebs` has a fixed key policy and **cannot** be shared cross-account. Re-encrypt with a customer managed key, grant the partner account the needed KMS permissions, then share. Encrypted snapshots **cannot be made public**; the AWS managed key policy cannot be edited; RAM does not share encrypted snapshots with an AWS managed key.', topic: 'd3-ebs-encryption' },
      { q: 'A security team must ensure **all new EBS volumes** in the organisation are encrypted. Which **TWO** actions together best meet the requirement?', opts: ['Turn on **EBS encryption by default** in every Region that is used', 'Turn it on once in us-east-1, which applies to all Regions', 'Apply an **SCP** that denies `ec2:CreateVolume` and `ec2:RunInstances` when `ec2:Encrypted` is false', 'Run a script that toggles encryption on existing volumes in place', 'Add a security group rule that blocks unencrypted volumes'], ans: [0, 2], explain: 'The default is a **per-Region, per-account** setting, and an SCP stops anyone creating unencrypted volumes. There is no global toggle, encryption of existing volumes cannot be toggled in place (snapshot → encrypted copy), and security groups do not govern EBS.', topic: 'd3-ebs-encryption' },
      { q: 'A customer managed KMS key that encrypts the root volume of a **running** EC2 instance is **disabled** by mistake. What happens?', opts: ['The instance keeps running, but fails to start again or attach the volume until the key is re-enabled', 'The instance immediately loses access to the volume', 'The instance is terminated by EC2', 'Nothing changes, even after a stop and start'], ans: [0], explain: 'The plaintext data key is already in the Nitro host memory, so the running instance is unaffected. After a **stop/start** or a re-attach, KMS must decrypt the data key again and fails while the key is disabled.', topic: 'd3-ebs-encryption' },
      { q: 'Users reach objects in a private S3 bucket both through CloudFront and **directly through the S3 URL**. The objects use **SSE-KMS**. Which **TWO** steps fix this?', opts: ['Create an Origin Access Identity and grant it `s3:GetObject`', 'Configure **OAC** and a bucket policy allowing `cloudfront.amazonaws.com` with `AWS:SourceArn` set to the distribution', 'Enable CloudFront geo restriction', 'Allow CloudFront in the **KMS key policy** (`kms:Decrypt` with the distribution as source)', 'Enable signed URLs on the default behaviour'], ans: [1, 3], explain: 'OAC makes S3 accept only the distribution and supports SSE-KMS when the key policy allows CloudFront. OAI cannot decrypt SSE-KMS objects. Geo restriction and signed URLs only secure the viewer → CloudFront hop; the S3 URL stays reachable.', topic: 'd3-cf-origin-protection' },
      { q: 'An application serves `www.example.com` through **CloudFront** and an **ALB in eu-west-1**, with HTTPS end to end. Where must the **ACM certificates** be?', opts: ['Both in us-east-1', 'Both in eu-west-1', 'One certificate in us-east-1 that ACM shares with the ALB', 'CloudFront certificate in **us-east-1**, ALB certificate in **eu-west-1**'], ans: [3], explain: 'CloudFront only uses ACM certificates from **us-east-1**. The ALB needs one in **its own Region**, because ACM is regional and certificates cannot be moved.', topic: 'd3-cf-delivery-tls' },
      { q: 'A streaming service serves hundreds of video segment files per session from a private S3 bucket behind CloudFront. Only logged-in subscribers may watch, and the **segment URLs must not change**. What should be used?', opts: ['A signed URL for every segment', 'CloudFront geo restriction', '**Signed cookies** on a private behaviour with a trusted key group, plus OAC on the bucket', 'S3 pre-signed URLs valid for 7 days'], ans: [2], explain: 'Signed cookies grant access to **many objects** without changing URLs. Add OAC so S3 cannot be reached directly. Signed URLs change every URL, geo restriction is not per-user, and S3 pre-signed URLs bypass CloudFront caching.', topic: 'd3-cf-viewer-access' },
      { q: 'A company wants to **block one country only for the `/admin/*` path** of its CloudFront distribution. Which solution works?', opts: ['CloudFront geo restriction with that country in the block list', 'An **AWS WAF** web ACL with a geo match rule scoped to the `/admin/*` URI path', 'A network ACL on the origin subnet', 'Signed URLs for the whole distribution'], ans: [1], explain: 'Built-in geo restriction applies to the **whole distribution**. A WAF geo match rule combined with a URI path condition scopes it to `/admin`. NACLs at the origin cannot see the viewer country through CloudFront.', topic: 'd3-cf-viewer-access' },
      { q: 'A Lambda@Edge function must **inspect every request**, including those served from the CloudFront cache. How should it be deployed?', opts: ['Create it in the closest Region and associate it with the origin-request event', 'Create it in us-east-1, publish a **numbered version**, and associate it with the **viewer-request** event', 'Create it in us-east-1 and associate `$LATEST` with the viewer-response event', 'Use an alias in any Region on the origin-response event'], ans: [1], explain: 'Viewer request runs on **every** request before the cache is checked. The function must be in **us-east-1** and a **numbered version** (not `$LATEST` or an alias) is attached. Origin triggers run on cache misses only.', topic: 'd3-cf-lambda-edge' },
      { q: 'An online store is hit by an **HTTP flood** on its `/search` endpoint with requests that look legitimate. The company wants to mitigate it **without** buying Shield Advanced. What is the best solution?', opts: ['Add NACL deny rules for the attacking IP addresses', 'Rely on Shield Standard', 'Add **AWS WAF rate-based rules** (and cache what can be cached) on CloudFront or the ALB', 'Move the workload to a larger instance type'], ans: [2], explain: 'Layer 7 floods need WAF **rate-based rules** or the Anti-DDoS managed rule group. Shield Standard covers L3/L4 only, and attacker IPs are distributed and spoofed, so NACLs do not help.', topic: 'd3-shield-ddos' },
      { q: 'A company wants **AWS DDoS experts to help during an attack** on Shield Advanced protected resources. Which **TWO** items are required?', opts: ['Developer Support plan', 'Business or Enterprise Support plan', 'An IAM role with **`AWSShieldDRTAccessPolicy`** that the SRT can assume', 'Shield Standard enabled in every Region', 'Route 53 health checks on every resource'], ans: [1, 2], explain: 'The SRT requires Business or Enterprise Support and an IAM role the SRT can use. Shield Standard is automatic, and health checks only enable proactive engagement and faster detection.', topic: 'd3-shield-ddos' },
      { q: 'A Network Firewall policy has a stateless rule that **passes** TCP 443. A stateful domain-deny rule for `evil.example` never blocks anything. What should change?', opts: ['Raise the stateful rule group capacity', 'Change the stateless action to **forward to stateful engines**', 'Add a matching NACL on the firewall subnet', 'Switch the policy to action order'], ans: [1], explain: 'A stateless **pass** leaves the firewall immediately and skips the stateful engine. **Forward** sends the packet to the stateful engine. Capacity and rule order are unrelated to why the rule never runs.', topic: 'd3-network-firewall' },
      { q: 'Network Firewall is deployed, but traffic from the internet reaches the instances **without being inspected**. What is the most likely cause?', opts: ['The firewall policy has no stateful rule group', 'The **IGW ingress route table** (edge association) or the subnet routes do not point to the firewall endpoint', 'The rule group capacity is too low', 'AWS Config is not enabled'], ans: [1], explain: 'Network Firewall only sees traffic that route tables send to the firewall endpoint: an edge-associated gateway route table for inbound and `0.0.0.0/0 → endpoint` in the protected subnet, with one endpoint per AZ.', topic: 'd3-network-firewall' },
      { q: 'A Firewall Manager WAF policy applies in most member accounts but **not in one**. What is the most likely reason?', opts: ['The account has no ALBs', 'AWS Config is **not enabled** in that account (or it is outside the policy scope)', 'The account uses Shield Standard', 'Firewall Manager only supports the management account'], ans: [1], explain: 'Firewall Manager relies on **AWS Config** in every account and Region in scope, and on the account being in the Organization and policy scope.', topic: 'd3-firewall-manager' },
      { q: 'Which **TWO** settings must be true for the KMS key used as the Route 53 **DNSSEC KSK**?', opts: ['Created in **us-east-1**', 'Symmetric AES-256', 'Asymmetric key spec **ECC_NIST_P256**', 'Created in the same Region as the hosted zone', 'AWS managed key'], ans: [0, 2], explain: 'Route 53 is global, so the key must be in **us-east-1**. It must be an asymmetric customer managed key with spec `ECC_NIST_P256`, and its key policy must allow `dnssec-route53.amazonaws.com`.', topic: 'd3-dnssec' },
      { q: 'Immediately after the DNSSEC signing was turned **off** on the hosted zone, the domain stopped resolving for validating resolvers. What was missed?', opts: ['The KMS key was not disabled first', 'The **DS record at the parent** was not removed (and its TTL waited out) before disabling signing', 'The ZSK was not rotated', 'DNSSEC validation was not enabled on the VPC'], ans: [1], explain: 'With a DS record still at the parent, resolvers expect signatures. Removing signing first makes the zone **Bogus** (SERVFAIL). The correct order is remove DS → wait TTL → disable signing → disable the key.', topic: 'd3-dnssec' },
      { q: 'Private EC2 instances with **no internet access** must be patched with Systems Manager Patch Manager. Which design works?', opts: ['Open inbound SSH from a bastion and run `yum update` manually', 'Create `ssm`, `ssmmessages` and `ec2messages` **interface endpoints** and an **S3 gateway endpoint** for the OS repositories', 'Assign public IPs to the instances', 'Use a NAT instance without a route table entry'], ans: [1], explain: 'Managed nodes need the agent, the `AmazonSSMManagedInstanceCore` role and a network path: SSM interface endpoints (or NAT), plus a path to the patch repositories such as an S3 gateway endpoint. No SSH or public IPs are needed.', topic: 'd3-ec2-patching' },
      { q: 'An S3 access point policy allows a role to `GetObject`, but requests through the access point are still **denied**. The bucket has a restrictive bucket policy. What is the best fix?', opts: ['Duplicate the access point policy in the bucket policy for every consumer', 'Add a bucket policy statement that **delegates** to access points owned by the account using `s3:DataAccessPointAccount`', 'Change the access point network origin to Internet', 'Use the bucket ARN in the access point policy'], ans: [1], explain: 'The bucket policy must also allow the request. Delegation lets the access point policies do the work without recreating a huge bucket policy. The network origin cannot be changed after creation, and access point policies use the access point ARN.', topic: 'd3-s3-access-points' },
    ],

    ordering: [
      { title: 'Enable DNSSEC signing for a Route 53 zone', prompt: 'Put the steps in a safe order.', steps: ['Lower the zone TTLs (record TTLs and the SOA minimum)', 'Create the asymmetric ECC_NIST_P256 KMS key in us-east-1 with a key policy for Route 53', 'Enable DNSSEC signing on the hosted zone and create the KSK', 'Wait at least the zone\'s longest TTL', 'Add the DS record / public key at the parent (registrar)', 'Once the chain is in place, monitor with CloudWatch alarms for DNSSEC failures'], why: 'The DS record must come **last**, after caches hold signed data, or resolvers mark the zone **Bogus**.' },
      { title: 'Disable DNSSEC safely', prompt: 'Remove DNSSEC without taking the domain down.', steps: ['Remove the DS record from the parent', 'Wait for the DS record TTL to expire', 'Turn off signing on the hosted zone', 'Disable or delete the KMS key'], why: 'Break the chain **first** (DS removal), signing off second, key last.' },
      { title: 'Encrypt an existing unencrypted EBS volume', prompt: 'There is no in-place toggle. Order the migration.', steps: ['Create a snapshot of the unencrypted volume', 'Copy the snapshot with encryption enabled (choose the KMS key)', 'Create a new volume from the encrypted snapshot in the instance\'s AZ', 'Swap the volumes: detach the old one (stop the instance first if it is the root volume) and attach the new one'], why: 'Snapshot → **encrypted copy** → new volume → swap. The new volume already holds the data, so never run `mkfs` on it.' },
      { title: 'Share an `aws/ebs`-encrypted snapshot with another account', prompt: 'Order the steps that make cross-account sharing possible.', steps: ['Create a customer managed key whose key policy allows the target account (Decrypt, CreateGrant, DescribeKey, ReEncrypt*, GenerateDataKeyWithoutPlaintext)', 'Copy the snapshot, re-encrypting it with that customer managed key', 'Share the new snapshot with the target account', 'Target account copies the snapshot, re-encrypting with its own key', 'Target account creates a volume or AMI from its own copy'], why: '`aws/ebs` can never be shared. A CMK can, and a final copy removes the dependency on the source account\'s key.' },
      { title: 'Lambda@Edge events on a cache miss', prompt: 'Order the events a request triggers when the object is not cached.', steps: ['Viewer request', 'CloudFront checks its cache (miss)', 'Origin request', 'Origin response (result cached)', 'Viewer response'], why: 'Viewer triggers run on **every** request/response; origin triggers only on **misses**.' },
    ],

    matching: [
      { title: 'Symptom → likely cause', pairs: [['CloudFront returns 502', 'Origin TLS problem: self-signed, expired, no chain or name mismatch'], ['SSE-KMS objects give 403 via CloudFront', 'OAI in use: switch to OAC and update the KMS key policy'], ['Domain broke right after enabling DNSSEC', 'DS added before the TTLs expired'], ['ACM certificate missing from the CloudFront list', 'Not created in us-east-1'], ['Stateless pass, stateful rules never run', 'Pass skips the stateful engine: use forward'], ['Shield Advanced subscribed, resource unprotected', 'Protection must be added per resource (or via Firewall Manager)']] },
      { title: 'Requirement → CloudFront control', pairs: [['S3 must accept only your distribution', 'OAC'], ['Many files, URLs must not change', 'Signed cookie'], ['Link valid from a future time and from one IP range', 'Signed URL with a custom policy'], ['Country block for the whole distribution', 'CloudFront geo restriction'], ['Country block for /admin only', 'WAF geo match rule'], ['Hide a card number from web servers and logs', 'Field-level encryption'], ['Keep an ALB origin private', 'VPC origin / secret header']] },
      { title: 'Service → job', pairs: [['Shield Standard', 'Free, automatic L3/L4 protection'], ['Shield Advanced', 'SRT, cost protection, L7 through WAF'], ['WAF rate-based rule', 'Throttle an HTTP flood'], ['Network Firewall', 'Suricata IPS and domain lists inside the VPC'], ['Firewall Manager', 'Org-wide policies, needs Config'], ['Route 53 Resolver DNSSEC validation', 'Protect instances from spoofed DNS answers']] },
      { title: 'EBS and compute facts', pairs: [['`aws/ebs` key', 'Snapshots and AMIs cannot be shared cross-account'], ['Encryption by default', 'Per Region, new volumes only'], ['Crypto-shredding', 'Schedule KMS key deletion (7 to 30 days)'], ['Instance store', 'Not EBS: EBS encryption settings do not apply'], ['Golden AMI', 'Built with EC2 Image Builder, enforced by Config or IAM conditions'], ['AWS-RunPatchBaseline Scan', 'Report missing patches without installing']] },
    ],

    flashcards: [
      { q: 'Which Region must an ACM certificate for CloudFront be in? And one for an ALB?', a: 'CloudFront: **us-east-1**. ALB/NLB: the **same Region** as the load balancer. ACM is regional.', topic: 'd3-cf-delivery-tls' },
      { q: 'What does CloudFront dedicated-IP custom SSL cost, and when is it needed?', a: '**~$600/month** per custom SSL certificate (prorated hourly). Only for **very old clients without SNI**. SNI is free.', topic: 'd3-cf-delivery-tls' },
      { q: 'Field-level encryption: what are the limits and which key is used?', a: 'Up to **10 fields**, **POST** only, your own **RSA** key pair (public key in CloudFront), **not KMS**.', topic: 'd3-cf-viewer-access' },
      { q: 'If a request has both a signed URL and signed cookies, which wins?', a: 'The **signed URL**.', topic: 'd3-cf-viewer-access' },
      { q: 'Signed URL vs S3 pre-signed URL: which origins and which key?', a: 'CloudFront signed URL: **any origin**, signed with the **key group private key**. S3 pre-signed URL: **S3 only**, signed with the **signer\'s IAM credentials**, up to 7 days.', topic: 'd3-cf-viewer-access' },
      { q: 'Lambda@Edge limits for viewer vs origin triggers?', a: 'Viewer: **128 MB, 5 s, 1 MB**. Origin: **30 s, 50 MB**. Viewer triggers run on every request.', topic: 'd3-cf-lambda-edge' },
      { q: 'CloudFront Functions limits?', a: '**JavaScript only**, viewer request/response only, **sub-millisecond**, 2 MB memory, 10 KB package. Cheapest for simple header/URL logic.', topic: 'd3-cf-lambda-edge' },
      { q: 'Name the managed prefix list for CloudFront origin IPs.', a: '`com.amazonaws.global.cloudfront.origin-facing`. Its IPs are shared by all customers, so add a **secret header**.', topic: 'd3-cf-origin-protection' },
      { q: 'What does Shield Advanced cost and commit to?', a: '**$3,000/month** per organisation, **1-year** commitment, plus data transfer out.', topic: 'd3-shield-ddos' },
      { q: 'Network Firewall: when can rule order and rule group capacity be changed?', a: '**Never after creation.** Strict order is recommended; for a full group create a new one.', topic: 'd3-network-firewall' },
      { q: 'What does a Network Firewall domain-list rule inspect?', a: 'The **HTTP Host header** (HTTP) or the **TLS SNI** (HTTPS).', topic: 'd3-network-firewall' },
      { q: 'Which DNSSEC key does Route 53 manage, and which do you?', a: 'Route 53 manages and rotates the **ZSK**. You own the **KSK** (customer managed KMS key, us-east-1, ECC_NIST_P256) and rotate it manually.', topic: 'd3-dnssec' },
      { q: 'Which CloudWatch metrics should alarm for DNSSEC?', a: '`DNSSECInternalFailure` and `DNSSECKeySigningKeysNeedingAction`. Usual cause: KMS key disabled/deleted or key policy changed.', topic: 'd3-dnssec' },
      { q: 'Why does an S3 access point use `s3:DataAccessPointAccount` in the bucket policy?', a: '**Delegation**: the bucket policy allows requests arriving through the account\'s access points, so access point policies control access instead of one huge bucket policy (**20 KB limit**).', topic: 'd3-s3-access-points' },
      { q: 'What does EBS call in KMS when creating and attaching an encrypted volume?', a: 'Create: **GenerateDataKeyWithoutPlaintext** (encrypted DEK only). Attach: **CreateGrant** then **Decrypt**; plaintext DEK held in host memory.', topic: 'd3-ebs-encryption' },
      { q: 'Systems Manager managed node prerequisites?', a: '**SSM Agent**, instance role with **`AmazonSSMManagedInstanceCore`**, outbound **443** to SSM (NAT or `ssm`/`ssmmessages`/`ec2messages` endpoints).', topic: 'd3-ec2-patching' },
      { q: 'What does Firewall Manager need before policies apply?', a: '**Organizations (all features)**, an FM **administrator account**, and **AWS Config** on in every account and Region in scope.', topic: 'd3-firewall-manager' },
    ],
  });
})();
