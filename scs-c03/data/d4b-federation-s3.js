/* ============================================================
   D4 (second half) — Directory Service, federation, Cognito, SAML,
   IAM Identity Center, S3 presigned URLs / security / Object Lock /
   versioning / cross-account, and instance metadata (IMDS).
   Source: 4. Identity and Access Management.md (≈1103-end),
           4.2 Lab - Implementing Web Identity Federation.md,
           4.3 Cross Account Access to S3.md,
           7.1 Exam Quick Recap.md (Roles/STS/Federation, S3 Access Control)
   Extends the domain registered by d4-iam.js (extendDomain only).
   ============================================================ */
(function () {
  'use strict';
  const h = SCS.h;

  /* ---------- small UI helper shared by the widgets ---------- */
  function chipRow(label, opts, cur, onpick) {
    return h('div', { class: 'btnrow wrap', style: { marginTop: '6px', alignItems: 'center' } },
      h('span', { class: 'muted', style: { minWidth: '215px', fontSize: '13px' } }, label),
      opts.map(([v, t]) => h('button', { class: 'chip' + (cur === v ? ' on' : ''), onclick: () => onpick(v) }, t)));
  }

  /* ============================================================
     WIDGET 1: S3 access decision simulator
     ============================================================ */
  SCS.registerWidget('d4-s3-access-sim', function (box) {
    const S = {};
    const presets = [
      ['Public read still 403', { caller: 'anon', id: false, bp: true, deny: false, bpa: true, kms: 'none' }],
      ['Cross-account, one side only', { caller: 'cross', id: false, bp: true, deny: false, bpa: true, kms: 'none' }],
      ['Same account, bucket policy only', { caller: 'same', id: false, bp: true, deny: false, bpa: true, kms: 'none' }],
      ['Cross-account + aws/s3 key', { caller: 'cross', id: true, bp: true, deny: false, bpa: true, kms: 'aws' }],
      ['Allowed everywhere, one deny', { caller: 'same', id: true, bp: true, deny: true, bpa: false, kms: 'none' }],
    ];
    const set = (o) => { Object.assign(S, o); draw(); };
    set0();
    function set0() { Object.assign(S, presets[1][1]); }

    function evaluate() {
      const t = []; const add = (good, msg) => t.push({ good, msg });
      if (S.deny) { add(false, '**Explicit deny** matches (bucket policy, identity policy, SCP, endpoint policy…). A deny beats every allow, so the request is **denied**.'); return { t, ok: false }; }
      add(true, 'No explicit deny anywhere.');
      let allowed;
      if (S.caller === 'same') {
        allowed = S.id || S.bp;
        add(allowed, allowed ? 'Same account: **identity policy OR bucket policy** is enough, and one of them allows.' : 'Same account: neither the identity policy nor the bucket policy allows, so it is an **implicit deny**.');
      } else if (S.caller === 'cross') {
        allowed = S.id && S.bp;
        add(allowed, allowed ? 'Cross-account: the bucket policy (resource account) **and** the identity policy (caller account) both allow.' : 'Cross-account needs an allow on **both** sides. ' + (S.bp ? 'The bucket policy allows, but the **caller\'s own identity policy is silent**.' : S.id ? 'The identity policy allows, but the **bucket policy does not name the caller**.' : 'Neither side allows.'));
      } else {
        allowed = S.bp;
        add(allowed, allowed ? 'Anonymous: there is no identity, so only the **bucket policy** can allow, and it does (`Principal: "*"`).' : 'Anonymous: no identity policy can exist, and the bucket policy does not grant public access.');
      }
      if (!allowed) return { t, ok: false };
      if (S.caller === 'anon') {
        if (S.bpa) { add(false, '**Block Public Access** is on: it ignores the public grant, so the allow never takes effect. This is the classic "policy allows it but it still fails".'); return { t, ok: false }; }
        add(true, 'Block Public Access is off, so the public grant takes effect.');
      } else add(true, 'Block Public Access only targets **public** grants, so a grant to a specific principal or account is untouched.');
      if (S.kms !== 'none') {
        if (S.caller === 'anon') { add(false, 'The object is SSE-KMS: an anonymous caller **cannot use KMS**, so it cannot read the object.'); return { t, ok: false }; }
        if (S.kms === 'aws' && S.caller === 'cross') { add(false, 'The `aws/s3` **AWS managed key** cannot be shared cross-account. Re-encrypt with a **customer managed key** and let the other account use it.'); return { t, ok: false }; }
        if (S.kms === 'no') { add(false, 'SSE-KMS: the **key policy does not allow** the caller (cross-account also needs the caller\'s identity policy to allow `kms:Decrypt`). The KMS check fails: the third door.'); return { t, ok: false }; }
        add(true, 'SSE-KMS: the key policy allows the caller, so decryption works.');
      }
      return { t, ok: true };
    }

    function draw() {
      const r = evaluate();
      SCS.clear(box).append(
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, h('span', { class: 'muted', style: { fontSize: '13px' } }, 'Presets:'), presets.map(([l, o]) => h('button', { class: 'btn sm ghost', onclick: () => set(o) }, l))),
        chipRow('Who is calling?', [['same', 'Same account'], ['cross', 'Other account'], ['anon', 'Anonymous']], S.caller, (v) => set({ caller: v })),
        chipRow('Caller\'s identity policy allows?', [[true, 'Yes'], [false, 'No / silent']], S.id, (v) => set({ id: v })),
        chipRow('Bucket policy allows the caller?', [[true, 'Yes'], [false, 'No / silent']], S.bp, (v) => set({ bp: v })),
        chipRow('Explicit deny anywhere?', [[false, 'No'], [true, 'Yes']], S.deny, (v) => set({ deny: v })),
        chipRow('Block Public Access?', [[true, 'On'], [false, 'Off']], S.bpa, (v) => set({ bpa: v })),
        chipRow('Object encryption', [['none', 'SSE-S3'], ['ok', 'SSE-KMS CMK (key policy allows)'], ['no', 'SSE-KMS CMK (key policy silent)'], ['aws', 'SSE-KMS aws/s3 key']], S.kms, (v) => set({ kms: v })),
        h('table', { class: 'sim-t' }, h('tbody', null, r.t.map((x) => h('tr', null, h('td', { class: x.good ? 'sim-ok' : 'sim-no', style: { width: '28px' } }, x.good ? '✓' : '✗'), h('td', { html: SCS.mdi(x.msg) }))))),
        h('div', { class: 'sim-log', html: r.ok ? '<span class="sim-ok">✓ ALLOWED</span>: every check passed.' : '<span class="sim-no">✗ DENIED</span>: stopped at the first failing check above.' }));
    }
    draw();
  });

  /* ============================================================
     WIDGET 2: presigned URL lifetime calculator
     ============================================================ */
  SCS.registerWidget('d4-presign-calc', function (box) {
    const S = { signer: 'role', req: 168, left: 1, perm: true };
    const fmt = (hr) => (hr < 24 ? hr + ' h' : (hr / 24) + ' d');
    const set = (o) => { Object.assign(S, o); draw(); };
    function draw() {
      const credLimit = S.signer === 'role' ? S.left : 168;
      const cap = 168;
      const asked = Math.min(S.req, cap);
      const eff = S.req > cap ? 0 : Math.min(asked, credLimit);
      let why;
      if (!S.perm) why = 'The signer **lost access** to the object. Permissions are evaluated **live on every use**, so the URL is dead immediately, whatever its expiry.';
      else if (S.req > cap) why = 'S3 rejects an expiry above **7 days (604,800 s)**, whoever signed it. The URL never works. Ask for 7 days or less (and only **long-term IAM user** credentials can reach 7 days).';
      else if (S.signer === 'role' && S.left < asked) why = 'Signed with **role / temporary credentials**: the URL dies when the **session expires** (' + fmt(S.left) + ' left), far sooner than the ' + fmt(asked) + ' requested. This is the credential trap.';
      else why = 'Nothing cuts it short: the **requested expiry** is the limit' + (S.signer === 'user' ? ' (IAM user long-term credentials allow up to 7 days).' : '.');
      const bar = (label, hrs, cls) => h('div', { style: { margin: '6px 0' } },
        h('div', { class: 'muted', style: { fontSize: '12.5px' } }, label + ': ' + (hrs === 0 ? 'dead now' : fmt(hrs))),
        h('div', { style: { height: '14px', borderRadius: '7px', background: 'var(--panel2)', overflow: 'hidden' } }, h('div', { style: { height: '100%', width: Math.max(hrs === 0 ? 0 : 2, (hrs / 168) * 100) + '%', background: cls === 'bad' ? 'var(--bad)' : 'var(--good)' } })));
      SCS.clear(box).append(
        chipRow('Signed with', [['user', 'IAM user (long-term keys)'], ['role', 'Role / temporary credentials']], S.signer, (v) => set({ signer: v })),
        S.signer === 'role' ? chipRow('Session time left when signed', [[1, '1 h (default)'], [6, '6 h'], [12, '12 h (max)']], S.left, (v) => set({ left: v })) : null,
        chipRow('Expiry you ask for', [[1, '1 h'], [24, '1 d'], [72, '3 d'], [168, '7 d'], [240, '10 d']], S.req, (v) => set({ req: v })),
        chipRow('Signer still has s3:GetObject?', [[true, 'Yes'], [false, 'No: policy changed / role revoked']], S.perm, (v) => set({ perm: v })),
        bar('You asked for', S.req, 'ok'),
        bar('Actually works for', S.perm ? eff : 0, S.perm && eff >= S.req ? 'ok' : 'bad'),
        h('div', { class: 'sim-log', html: SCS.mdi(why) }));
    }
    draw();
  });

  /* ============================================================
     WIDGET 3: pick the identity solution (drill)
     ============================================================ */
  SCS.registerWidget('d4-identity-drill', function (box) {
    const SOL = [['mad', 'Managed Microsoft AD'], ['adc', 'AD Connector'], ['idc', 'IAM Identity Center'], ['saml', 'SAML federation (IAM IdP)'], ['cup', 'Cognito user pool'], ['cip', 'Cognito identity pool']];
    const ITEMS = [
      ['A web app needs a **sign-up / sign-in page, MFA** and **JWTs** that API Gateway can validate.', 'cup', 'User pool = directory + sign-in + JWT. It proves who the user is, nothing more.'],
      ['A mobile app signs users in with **Google** and then needs **temporary AWS credentials** for DynamoDB.', 'cip', 'Identity pool exchanges the IdP token for temporary credentials via a mapped IAM role.'],
      ['**Guests who have not signed in** must still upload to an S3 prefix.', 'cip', 'Only identity pools have an **unauthenticated role**. User pools need a sign-in.'],
      ['**60 accounts** in AWS Organizations, staff in **Entra ID**, users must be **created and removed automatically**.', 'idc', 'Identity Center + external IdP + **SCIM**. Permission sets become roles in each account.'],
      ['**One standalone account** (no Organizations). Staff use **ADFS** and must not get IAM users.', 'saml', 'Per-account SAML federation: IAM SAML provider + role + `AssumeRoleWithSAML`. Identity Center needs Organizations.'],
      ['Small **proof of concept**: reuse on-premises AD, and **no identity data may be stored in AWS**.', 'adc', 'AD Connector is a pure proxy. Stores nothing, but fails if the VPN / Direct Connect link drops.'],
      ['**10,000 users**, mission-critical, must **keep authenticating if the VPN fails**, trust with on-premises AD.', 'mad', 'Managed Microsoft AD runs a real directory in AWS, so it survives link failure and supports trusts.'],
      ['An application requires **AD schema extensions** running in AWS.', 'mad', 'Only Managed Microsoft AD (real AD). Not Simple AD, not AD Connector.'],
      ['Millions of customers sign in with **social and SAML IdPs**; the backend wants **one token format**.', 'cup', 'User pool normalises every sign-in method into one JWT.'],
      ['Employees reach the **console** through the **corporate ADFS portal**, one account, legacy per-account design.', 'saml', 'The SAML assertion is POSTed to the **AWS sign-in endpoint**, which calls STS and redirects to the console.'],
    ];
    let order, i, score, picked;
    const shuffle = (a) => { const r = a.slice(); for (let k = r.length - 1; k > 0; k--) { const j = Math.floor(Math.random() * (k + 1)); [r[k], r[j]] = [r[j], r[k]]; } return r; };
    const reset = () => { order = shuffle(ITEMS); i = 0; score = 0; picked = null; draw(); };
    function draw() {
      if (i >= order.length) {
        SCS.clear(box).append(h('div', { class: 'sim-log', html: SCS.mdi('Finished: **' + score + ' / ' + order.length + '**. ' + (score === order.length ? 'Clean sweep.' : 'Replay and aim to pick on the **discriminating keyword**, not the first plausible service.')) }), h('div', { class: 'btnrow', style: { marginTop: '10px' } }, h('button', { class: 'btn primary', onclick: reset }, '↺ Play again')));
        return;
      }
      const it = order[i];
      SCS.clear(box).append(
        h('div', { class: 'muted', style: { fontSize: '12.5px' } }, 'Question ' + (i + 1) + ' / ' + order.length + '  ·  score ' + score),
        h('div', { style: { margin: '8px 0 12px', fontSize: '15px' }, html: SCS.mdi(it[0]) }),
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, SOL.map(([k, l]) => h('button', { class: 'btn sm ' + (picked ? (k === it[1] ? 'good' : k === picked ? 'bad' : 'ghost') : ''), disabled: !!picked, onclick: () => { picked = k; if (k === it[1]) score++; draw(); } }, l))),
        picked ? h('div', { class: 'sim-log', style: { marginTop: '10px' }, html: SCS.mdi((picked === it[1] ? '✓ **Correct.** ' : '✗ **Not quite.** The answer is **' + SOL.find((x) => x[0] === it[1])[1] + '**. ') + it[2]) }) : null,
        picked ? h('div', { class: 'btnrow', style: { marginTop: '10px' } }, h('button', { class: 'btn primary', onclick: () => { i++; picked = null; draw(); } }, i + 1 >= order.length ? 'Finish' : 'Next →')) : null);
    }
    reset();
  });

  SCS.extendDomain({
    id: 'd4',

    topics: [
      /* ============ 1. directory service ============ */
      {
        id: 'd4-dir-options', title: 'Directory Service: Managed AD vs AD Connector', difficulty: 2,
        summary: 'A real directory in AWS vs a proxy to yours. The exam trap is what happens when the link to on-premises goes down.',
        tags: ['Directory Service', 'AD', 'resilience'],
        blocks: [
          {
            t: 'overview',
            what: 'AWS **Directory Service** gives AWS workloads a **Microsoft Active Directory (AD)**: the Windows system that stores users, groups and computers and signs them in. Two options reuse your existing on-premises AD. **AWS Managed Microsoft AD** is a real AD run by AWS inside your VPC. **AD Connector** is only a proxy that forwards sign-in requests back to your on-premises domain controllers and stores nothing in AWS.',
            why: 'Companies already keep their people in AD; these options let AWS apps, WorkSpaces and Identity Center use those identities without rebuilding them.',
            how: [
              'Managed AD: AWS runs at least 2 domain controllers in 2 AZs in your VPC and handles patching, monitoring and replication.',
              'Optionally add a one- or two-way trust so on-premises users are recognised without being recreated.',
              'AD Connector: two endpoints (ENIs) in 2 subnets forward each sign-in over VPN or Direct Connect to your on-premises domain controllers.',
              'Directory-aware AWS services such as WorkSpaces and Identity Center use it for sign-in.',
              'If the link to on-premises fails, Managed AD keeps working; AD Connector cannot authenticate anyone.',
            ],
            recall: 'Managed Microsoft AD is a real directory in AWS (trusts, schema extensions, survives link failure); AD Connector is a proxy that stores nothing and fails when the link drops.',
            terms: [
              ['Active Directory (AD)', 'Microsoft directory of users, groups and computers, used for Windows sign-in and Group Policy'],
              ['Domain controller', 'A server holding a copy of the directory that answers sign-in requests'],
              ['Trust', 'A link between two directories so one recognises the other\'s users'],
              ['Schema extension', 'Adding custom attributes or object types to the directory definition'],
            ],
            needs: [['d3-vpn', 'AD Connector depends on this link'], ['d3-direct-connect', 'or on this link']],
            related: [['d4-fed-idc', 'uses AD as identity source'], ['d4-fed-choose', 'compare all identity options']],
          },
          {
            t: 'diagram', title: 'Two ways to use your on-premises AD from AWS', caption: 'Click nodes for the exam angle. Top path = **AD Connector** (proxy). Bottom path = **Managed Microsoft AD** (real directory in AWS).',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 1, h: 3, kind: 'onprem', label: 'On-premises' }, { x: 2, y: 0, w: 3, h: 3, kind: 'vpc', label: 'Your VPC' }],
              nodes: [
                { id: 'dc', x: 0, y: 1, label: 'Domain\ncontrollers', sub: 'existing AD', kind: 'actor', icon: '🏢', note: 'The source of truth for existing identities.' },
                { id: 'vpn', x: 1, y: 0, label: 'VPN / Direct\nConnect', kind: 'd3', shape: 'pill', note: 'AD Connector **depends on this link**. If it goes down, authentication fails completely.' },
                { id: 'conn', x: 2, y: 0, label: 'AD Connector', sub: '2 ENIs, 2 AZs', kind: 'warn', note: 'A **directory proxy**. Forwards authentication to on-premises DCs. **Stores no identity data in AWS.** Small / Large = compute size, not a user limit.' },
                { id: 'mad', x: 2, y: 2, label: 'Managed Microsoft AD', sub: '2 DCs in 2 AZs', kind: 'ok', icon: '🗄️', note: 'A **real Microsoft AD** run by AWS. Standard ≈ 30,000 objects, Enterprise ≈ 500,000. Supports **schema extensions**, Group Policy, RADIUS MFA.' },
                { id: 'app', x: 4, y: 1, label: 'WorkSpaces\nIdentity Center', sub: 'AD-aware services', kind: 'service', note: 'Both options can sign in directory-aware services such as WorkSpaces and Identity Center. **Managed AD** hosts the domain in AWS, so it is the one used for EC2 domain join with Group Policy, **RDS** (SQL Server, Oracle, PostgreSQL) and FSx for Windows. (AD Connector can also seamlessly join EC2, but it only proxies to your on-premises AD and stores nothing in AWS.)' },
              ],
              edges: [
                { from: 'dc.t', to: 'vpn.l', label: 'auth requests', style: 'dash' },
                { from: 'vpn', to: 'conn', label: 'forwarded', style: 'danger dash' },
                { from: 'dc.b', to: 'mad.l', label: 'trust (1 or 2-way)', style: 'key', dir: '<->' },
                { from: 'conn.r', to: 'app.t' },
                { from: 'mad.r', to: 'app.b', label: 'stored in AWS' },
              ],
            },
          },
          {
            t: 'compare', title: 'AD Connector vs Managed Microsoft AD', cols: ['', 'AD Connector', 'Managed Microsoft AD'], hl: 2, rows: [
              ['Identity data in AWS', 'None, pure redirect', 'Full directory (real AD)'],
              ['If the VPN / DX link fails', '**Authentication breaks entirely**', '**Keeps working**'],
              ['Schema extensions', 'No', '**Yes**'],
              ['Trust with on-premises AD', 'Not needed (proxy)', '**One-way or two-way** external and forest trusts'],
              ['Best for', 'PoC, small scale, no identity data in AWS', '> 5,000 users, production, trusts'],
              ['Sizing', 'Small / Large = **compute**', 'Standard / Enterprise = **object limits**'],
            ],
          },
          { t: 'callout', kind: 'memo', title: 'Spot it in the question', md: '"Mission-critical", "cannot tolerate downtime", "thousands of users" or "must keep working if the on-premises link fails" → **Managed Microsoft AD**, even when the stem also says "reuse on-premises identities" (which *sounds* like AD Connector).' },
          { t: 'numbers', title: 'Limits to know', items: [['≈ 30,000', 'Managed AD **Standard** objects'], ['≈ 500,000', 'Managed AD **Enterprise** objects'], ['2 in 2 AZs', 'Managed AD: minimum domain controllers (AD Connector also uses 2 endpoints in 2 AZs)'], ['5,000', 'IAM users per account (default quota): why federation exists']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Need AD **schema extensions** for an app running in AWS', '**AWS Managed Microsoft AD**', 'Not Simple AD (Samba), not AD Connector.'],
              ['Proof of concept, reuse on-premises identities, **no identity data stored in AWS**', '**AD Connector**'],
              ['Must keep authenticating when the **Direct Connect / VPN fails**', '**Managed Microsoft AD** (directory lives in AWS)'],
              ['Existing on-premises users must sign in to AWS apps **without recreating them**, > 5,000 users', 'Managed AD with a **trust** to on-premises AD'],
              ['Join EC2 Windows / Linux instances to a domain and use Group Policy', '**Managed Microsoft AD**'],
              ['MFA for the directory', '**RADIUS** server with Managed AD'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['AD Connector keeps working during an outage because it caches users', 'It stores **nothing**. Link down = **authentication fails**.'], ['Small / Large AD Connector sets a user limit', 'It sets **compute capacity**. Use several connectors to spread load.'], ['Managed AD is only for AWS-native users', 'It supports **one- and two-way trusts** with on-premises AD.']] },
          { t: 'source', files: ['4. Identity and Access Management.md', '7.1 Exam Quick Recap.md'], sections: ['Directory Service Deep Dive (Microsoft AD)', 'Directory Service Deep Dive (AD Connector)'] },
        ],
      },

      /* ============ 2. federation basics + chooser ============ */
      {
        id: 'd4-fed-choose', title: 'Identity federation and picking the right solution', difficulty: 2,
        summary: 'IdP vs service provider, why federate (the 5,000-user limit), and a drill that picks between six lookalike identity services.',
        tags: ['federation', 'IdP', 'decision'],
        blocks: [
          {
            t: 'overview',
            what: '**Identity federation** means a service keeps no user accounts of its own: it trusts an outside **Identity Provider (IdP)** to log the person in and hand back a signed **token**. The **Service Provider (SP)** is the app the person wants to use. With AWS the token is exchanged through STS for **temporary credentials**, so nobody needs an IAM user.',
            why: 'IAM users are capped at 5,000 by default and a separate login per app is painful. Federation scales, and passwords stay with the IdP.',
            how: [
              'The customer opens the service they want (the SP).',
              'The service shows a login that uses the configured IdP instead of its own user database.',
              'The customer logs in at the IdP, which generates a token on success.',
              'The token is delivered back to the service.',
              'The SP trusts the IdP, so the token replaces a native login. For AWS, STS swaps it for temporary credentials.',
            ],
            recall: 'The IdP authenticates and issues the token; the service provider only trusts it. AWS federation ends in temporary credentials, never new IAM users, and beats the 5,000-user limit.',
            terms: [
              ['Identity Provider (IdP)', 'The system that authenticates the user and issues the token (SAML IdP, Google, Cognito)'],
              ['Service Provider (SP)', 'The app or service the user wants; it trusts the IdP\'s token'],
              ['Token', 'Signed proof from the IdP that the user logged in'],
              ['Web identity', 'Federation with internet IdPs such as Google or Facebook'],
            ],
            needs: [['d4-sts', 'federation ends in STS credentials'], ['d4-roles', 'federated users assume roles']],
            related: [['d4-fed-saml', 'workforce SAML'], ['d4-fed-cognito', 'app users and web identity'], ['d4-fed-idc', 'multi-account workforce SSO'], ['d4-dir-options', 'directory options']],
          },
          {
            t: 'diagram', title: 'The generic federation flow', caption: 'Use **▶ Step**. Every AWS federation option is a variation of this.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'user', x: 0, y: 1, label: 'Customer / employee', kind: 'actor', icon: '🧑', note: 'Never hands credentials to the service. Authenticates at the IdP.' },
                { id: 'sp', x: 2, y: 0, label: 'Service Provider', sub: 'the app / AWS', kind: 'service', note: 'Does **not** authenticate the user. **Trusts tokens** from the IdP.' },
                { id: 'idp', x: 2, y: 2, label: 'Identity Provider', sub: 'SAML IdP · Google · Cognito', kind: 'd4', note: 'Authenticates the user and issues a token. SAML = workforce. Web identity (Google, Facebook, Cognito) = internet scale.' },
                { id: 'ok', x: 4, y: 0, label: 'Access granted', sub: 'no local login', kind: 'ok' },
              ],
              edges: [
                { from: 'user.t', to: 'sp.l', n: 1, label: 'open service', say: 'The customer opens the **service** they want.' },
                { from: 'user.b', to: 'idp.l', n: 2, label: 'log in at IdP', say: 'The service shows a login that uses the **configured IdP**, not its own user database. The user logs in there.' },
                { from: 'idp.t', to: 'sp.b', n: 3, label: 'signed token', style: 'key', say: 'On success the IdP **generates a token** and it is delivered to the service.' },
                { from: 'sp', to: 'ok', n: 4, style: 'ok', say: 'The SP **trusts the IdP**, so the token replaces a native login. The service never handled the password.' },
              ],
            },
          },
          {
            t: 'facts', title: 'Why federate', items: [
              'IAM has a **5,000-user default quota**. Customer-facing or large workforces need **federation**.',
              'The **IdP** authenticates and issues the token. The **Service Provider** trusts it (for AWS federation, AWS is the SP).',
              'Credentials are managed **externally**, fewer logins, less admin, one source of truth.',
              'AWS federation always ends in **temporary credentials** through STS, never new IAM users.',
            ],
          },
          {
            t: 'numbers', title: 'Limits to know', items: [
              ['5,000', 'IAM users per account (default quota): the reason to federate'],
              ['> 5,000', 'users: **Managed Microsoft AD** over AD Connector'],
              ['15 min–12 h', 'session length of the STS temporary credentials federation ends in'],
              ['1 h', 'default assumed-role session length'],
            ],
          },
          { t: 'widget', id: 'd4-identity-drill', title: '🎮 Drill: pick the identity solution' },
          {
            t: 'compare', title: 'The six lookalikes', cols: ['Service', 'Think', 'Gives you', 'Keyword in the stem'], rows: [
              ['**Managed Microsoft AD**', 'Directory in AWS', 'Real AD, trusts, schema ext.', '"schema extension", "survive link failure", > 5,000'],
              ['**AD Connector**', 'Proxy', 'Forwarding to on-premises AD', '"no data in AWS", PoC'],
              ['**IAM Identity Center**', 'Workforce SSO, many accounts', 'Portal + permission sets → roles', '"Organizations", "many accounts", SCIM'],
              ['**SAML federation**', 'Per-account workforce SSO', '`AssumeRoleWithSAML` credentials', '"ADFS", "single account", "SAML 2.0"'],
              ['**Cognito user pool**', 'Who is this person?', 'Directory + sign-in UI + **JWT**', '"sign-up", "MFA", "API Gateway authorizer"'],
              ['**Cognito identity pool**', 'What AWS can they reach?', '**Temporary AWS credentials**', '"mobile", "guest", "temporary credentials"'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['More than **5,000 users** need AWS access', '**Federation** (IAM users cap at 5,000)'],
              ['Workforce on ADFS / Okta, **SAML 2.0**', '**`AssumeRoleWithSAML`**'],
              ['Social login users (Google, Facebook)', '**`AssumeRoleWithWebIdentity`**, best via a **Cognito identity pool**'],
              ['Many accounts + existing corporate directory', '**IAM Identity Center** (needs Organizations)'],
              ['Which side authenticates the user in federation?', 'The **IdP**. The service provider only trusts its token.'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['SAML and web identity federation are the same thing', 'SAML = **workforce** (`AssumeRoleWithSAML`). Web identity = **internet-scale users** (`AssumeRoleWithWebIdentity`).'], ['Create IAM users for 20,000 partner staff', 'Impossible past **5,000**. Federate.'], ['Federation needs the app to store the user\'s password', 'The whole point: the **IdP** holds it.']] },
          { t: 'source', files: ['4. Identity and Access Management.md', '7.1 Exam Quick Recap.md'], sections: ['What is ID Federation?', 'SAML Federation (exam traps)'] },
        ],
      },

      /* ============ 3. Cognito + web identity lab ============ */
      {
        id: 'd4-fed-cognito', title: 'Cognito: user pools vs identity pools', difficulty: 3,
        summary: 'User pool = who you are (JWT). Identity pool = temporary AWS credentials. Includes your Google web identity lab.',
        tags: ['Cognito', 'web identity', 'lab', 'JWT'],
        blocks: [
          {
            t: 'overview',
            what: '**Amazon Cognito** handles sign-in for web and mobile apps and has two separate parts. A **user pool** is a user directory (sign-up, sign-in, MFA, profiles) that returns a **JWT** proving who the user is. An **identity pool** swaps a sign-in token (from a user pool, Google, Facebook, SAML…) for **temporary AWS credentials** tied to an IAM role, and can give guests a limited role.',
            why: 'Apps need to know who users are and also let them reach AWS (S3, DynamoDB) without embedding long-lived keys.',
            how: [
              'The user signs in to a user pool, or to Google, Facebook or a SAML/OIDC provider.',
              'The sign-in returns a token (a user pool returns a JWT).',
              'The app passes that token to the identity pool.',
              'The identity pool maps the user to the authenticated role, or to the unauthenticated role for guests.',
              'Cognito assumes the role through STS; the app uses the temporary credentials on AWS services directly.',
            ],
            recall: 'User pool = who you are (directory, JWT). Identity pool = what AWS you can touch (temporary credentials, and guests). A JWT alone gives no AWS access.',
            terms: [
              ['JWT', 'JSON Web Token: signed proof of identity your app or API can validate'],
              ['Authenticated role', 'IAM role mapped to users who signed in'],
              ['Unauthenticated role', 'IAM role for guests who never signed in'],
              ['OIDC', 'OpenID Connect, a sign-in standard used by Google and others'],
            ],
            needs: [['d4-fed-choose', 'the federation idea'], ['d4-sts', 'credentials come from STS'], ['d4-roles', 'mapped roles hold permissions']],
            related: [['d4-fed-saml', 'workforce alternative'], ['d4-s3-presigned', 'lab app loads images this way']],
          },
          {
            t: 'diagram', title: 'Web identity federation with Cognito', caption: 'Use **▶ Step**. The identity pool is the part that talks to IAM.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'user', x: 0, y: 1, label: 'App user', sub: 'mobile / browser', kind: 'actor', icon: '📱', note: 'No AWS credentials embedded in the app.' },
                { id: 'idp', x: 1, y: 0, label: 'Google / Facebook\nSAML / OIDC', kind: 'actor', note: 'A third-party IdP. Returns **its own token** (not AWS credentials).' },
                { id: 'up', x: 1, y: 2, label: 'Cognito user pool', sub: 'directory + JWT', kind: 'd4', note: 'Sign-up / sign-in, MFA, profiles. Can front social logins and return **one JWT format**. A JWT proves identity only. **No AWS access by itself.**' },
                { id: 'ip', x: 2, y: 1, label: 'Cognito identity pool', sub: 'federated identities', kind: 'd4', note: 'Exchanges an IdP / user-pool token for **temporary AWS credentials**. Maps the user to the authenticated or the unauthenticated role.' },
                { id: 'auth', x: 3, y: 0, label: 'Authenticated role', sub: 'signed-in users', kind: 'ok', note: 'Trust: `cognito-identity.amazonaws.com`, with `aud` = your pool ID and `amr` = `authenticated`.' },
                { id: 'guest', x: 3, y: 2, label: 'Unauthenticated role', sub: 'guests', kind: 'warn', note: 'Guest access to AWS. A use case **user pools alone cannot provide**.' },
                { id: 'svc', x: 4, y: 1, label: 'S3 · DynamoDB · SQS', sub: 'direct access', kind: 'store', note: 'The app uses the temporary credentials **directly**: no self-managed compute.' },
              ],
              edges: [
                { from: 'user', to: 'idp', n: 1, label: 'sign in', say: 'The user signs in with a third-party IdP (Google in your lab).' },
                { from: 'idp', to: 'ip', n: 2, label: 'IdP token', say: 'The IdP token is passed to the **Cognito identity pool**.' },
                { from: 'user', to: 'up', style: 'dash', label: 'or sign in here' },
                { from: 'up', to: 'ip', style: 'dash key', label: 'JWT' },
                { from: 'ip', to: 'auth', n: 3, style: 'ok', label: 'assume role', say: 'Signed-in users map to the **authenticated role**. Cognito assumes it for them via STS.' },
                { from: 'ip', to: 'guest', style: 'warn dash', label: 'guest' },
                { from: 'auth', to: 'svc', n: 4, style: 'ok', label: 'temp creds', say: 'The app receives **temporary, limited-privilege credentials** and calls AWS services directly.' },
              ],
            },
          },
          {
            t: 'compare', title: 'User pool vs identity pool', cols: ['', 'User pool', 'Identity pool'], rows: [
              ['Question it answers', '**Who** is this person?', '**What AWS resources** can they use?'],
              ['Returns', '**JWT** (standard token)', '**Temporary IAM credentials**'],
              ['Features', 'Sign-up / sign-in UI, MFA, profiles, social + SAML sign-in', 'Role mapping, **guest (unauthenticated) identities**'],
              ['Needs the other?', 'No', 'No (can federate straight to Google / SAML)'],
              ['Use with API Gateway', '**Cognito authorizer** validates the JWT', 'Not the JWT path: it yields AWS credentials (only usable for IAM / SigV4 auth)'],
            ],
          },
          { t: 'callout', kind: 'memo', title: 'The chain to remember', md: '**User pool token → identity pool → temporary AWS credentials.** Chaining gives one consistent token model for every sign-in method, and no long-lived credentials in the app.' },
          {
            t: 'code', title: 'Authenticated role trust policy (from the lab)', lang: 'JSON', code: '{\n  "Effect": "Allow",\n  "Principal": { "Federated": "cognito-identity.amazonaws.com" },\n  "Action": "sts:AssumeRoleWithWebIdentity",\n  "Condition": {\n    "StringEquals": { "cognito-identity.amazonaws.com:aud": "<identity-pool-id>" },\n    "ForAnyValue:StringLike": { "cognito-identity.amazonaws.com:amr": "authenticated" }\n  }\n}', caption: 'Assumable only by Cognito, only for **your pool**, only for **authenticated** identities. The guest role uses `unauthenticated`. What the credentials can do comes from the **permissions** policy (the lab attached `PrivatePatchesPermissions`).',
          },
          {
            t: 'flow', title: 'Lab: what happens when you click Sign In', steps: [
              { label: 'Authenticate with Google', detail: 'The browser JavaScript signs the user in with the Google IdP.' },
              { label: 'Google access token returned', detail: 'Google hands back its own token. It is not an AWS credential.' },
              { label: 'Token sent to Cognito', detail: 'The token is part of the API call to the **identity pool**.' },
              { label: 'Cognito exchanges it for temporary credentials', detail: 'The identity pool assumes the **authenticated role** on the user\'s behalf.' },
              { label: 'List the private bucket', detail: 'The temporary credentials list objects in the **private** S3 bucket.' },
              { label: 'Presigned URLs load the images', detail: 'The JavaScript generates **presigned URLs** for each object and the browser loads them. **No self-managed compute.**' },
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Mobile app with social login needs **temporary AWS credentials**', 'Cognito **identity pool**'],
              ['Sign-up / sign-in UI, MFA, **JWT for API Gateway**', 'Cognito **user pool**'],
              ['**Guest** (unauthenticated) access to AWS resources', 'Identity pool **unauthenticated role**'],
              ['Standardise Google, Facebook and SAML logins onto one token', '**User pool** with social sign-in, then feed an identity pool'],
              ['A user pool JWT alone, can it read S3?', '**No.** JWT = identity. Credentials need the **identity pool**.'],
              ['Lab app worked until the CloudFront cache served old `index.html`', '**Invalidate** `/index.html` and `/scripts.js`'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['The user pool issues AWS credentials', 'It issues a **JWT**. The **identity pool** issues credentials.'], ['An identity pool requires a user pool', 'It can federate **directly** with Google, Facebook, SAML, OIDC.'], ['Guests can be supported with a user pool', 'User pools need a real sign-in. Guests = identity pool.']] },
          {
            t: 'handson', title: 'Hands-on: web identity federation with Google and Cognito', time: '~60 min',
            goal: 'Watch a Google sign-in token be swapped by a Cognito **identity pool** for temporary AWS credentials that read a private S3 bucket, with no servers of your own.',
            prereq: ['An AWS account and an admin user', 'A Google account (to create an OAuth client)', 'The lab\'s front-end app: `index.html` + `scripts.js` in a bucket behind CloudFront, plus a private images bucket and a managed policy `PrivatePatchesPermissions` (launched from the lab\'s CloudFormation stack)', 'A browser with developer tools'],
            steps: [
              'Deploy the lab stack. Check the front-end bucket holds `index.html` and `scripts.js`, and that the **private images bucket has no bucket policy** (fully private). Note the CloudFront domain as `https://<DISTRIBUTION_DOMAIN>`.',
              'In the Google API console create a project and an **External** consent screen, then create an **OAuth client ID** (type **Web application**) with `https://<DISTRIBUTION_DOMAIN>` as an authorised JavaScript origin. Note the `<GOOGLE_CLIENT_ID>`.',
              'In Cognito create a **federated identity pool**, add **Google** as an authentication provider with that client ID, and let it create the two IAM roles (**authenticated** and **unauthenticated**). Note the `<IDENTITY_POOL_ID>`.',
              'In IAM open the authenticated role and read its **trust policy**: principal `cognito-identity.amazonaws.com` with two conditions, `aud` = your pool ID and `amr` = `authenticated`.',
              'On the same role attach the managed policy `PrivatePatchesPermissions`. This policy, not the trust policy, decides what the credentials can do.',
              'Download `index.html` and `scripts.js`. Replace `REPLACE_ME_GOOGLE_APP_CLIENT_ID`, `REPLACE_ME_COGNITO_IDENTITY_POOL_ID` and `REPLACE_ME_NAME_OF_PATCHES_PRIVATE_BUCKET` with `<GOOGLE_CLIENT_ID>`, `<IDENTITY_POOL_ID>` and `<PRIVATE_BUCKET_NAME>`, then upload both files back to the front-end bucket.',
              'Open `https://<DISTRIBUTION_DOMAIN>` with the browser console open, click **Sign In** and log in with Google. Read the console log as the exchange happens.',
              'Click an image and look at its URL. If sign-in fails, confirm the files were uploaded with your values and the distribution finished deploying, then **invalidate `/index.html` and `/scripts.js`** in CloudFront.',
            ],
            verify: 'Three images load from the **private** bucket. The console shows: Google authentication, a Google token, the token sent to Cognito, **temporary AWS credentials** returned, objects listed, then a **presigned URL** per image generated in the browser. Exam lessons: an IdP token alone gives no AWS access (the **identity pool** swaps it for role credentials), the role\'s **trust policy** says who may assume it while its **permissions policy** says what they can do, and URLs signed with those temporary credentials cannot outlive the session.',
            cleanup: 'Delete the Google project and its credentials, delete the identity pool, delete both `Cognito_…` roles, then delete the CloudFormation stack (empty the buckets first if it fails on a non-empty bucket). The leftover OAuth client and roles are access paths you no longer want.',
            source: '4.2 Lab - Implementing Web Identity Federation.md' },
          { t: 'source', files: ['4. Identity and Access Management.md', '4.2 Lab - Implementing Web Identity Federation.md'], sections: ['AWS Cognito - User and Identity Pools', 'Stage 3 (identity pool and roles)', 'Stage 4C (test the app)'] },
        ],
      },

      /* ============ 4. SAML ============ */
      {
        id: 'd4-fed-saml', title: 'SAML federation (API and console)', difficulty: 3,
        summary: 'Two sign-in sequences you must be able to replay: programmatic (AssumeRoleWithSAML) and console (browser POST to the AWS sign-in endpoint).',
        tags: ['SAML', 'STS', 'ADFS', 'sequence'],
        blocks: [
          {
            t: 'overview',
            what: '**SAML 2.0** is an open standard where a company\'s **Identity Provider** (ADFS, Okta, Entra ID…) tells a **Service Provider** who a user is, using a signed document called an **assertion**. In **SAML federation** AWS is the service provider: employees reach the console or API with their corporate login and STS issues **temporary credentials**, so no IAM users are created. It is the older per-account approach; IAM Identity Center is the modern replacement.',
            why: 'Staff keep one corporate login and one source of truth, and AWS never stores their passwords.',
            how: [
              'One-time trust on both sides: register AWS in the IdP, and create an IAM SAML provider (holding the IdP metadata) plus a role that trusts it.',
              'The user signs in at the IdP, which checks the corporate directory.',
              'The IdP returns a signed SAML assertion that names the roles the user may choose.',
              'API: the app calls sts:AssumeRoleWithSAML. Console: the browser POSTs the assertion to the AWS sign-in endpoint, which calls STS.',
              'STS checks the signature and the role trust policy, then returns temporary credentials (15 minutes to 12 hours).',
            ],
            recall: 'The signed SAML assertion is the proof of identity: STS swaps it for temporary credentials with AssumeRoleWithSAML, and the IAM role, not the IdP, holds the permissions.',
            terms: [
              ['SAML assertion', 'Signed statement from the IdP saying who the user is and which roles they may pick'],
              ['SAML provider (IAM)', 'IAM object storing the IdP\'s metadata and signing certificate'],
              ['ADFS', 'Active Directory Federation Services, Microsoft\'s on-premises IdP'],
              ['Relying party', 'The IdP\'s name for a trusted service provider, here AWS'],
            ],
            needs: [['d4-fed-choose', 'the federation idea'], ['d4-sts', 'AssumeRoleWithSAML is an STS call'], ['d4-roles', 'the role holds permissions']],
            related: [['d4-fed-idc', 'modern multi-account replacement'], ['d4-fed-cognito', 'web identity alternative']],
          },
          {
            t: 'diagram', title: 'Programmatic / API access', caption: 'Use **▶ Step**. The signed assertion **is** the proof of identity: no AWS credentials needed first.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 1, h: 3, kind: 'onprem', label: 'Corporate' }, { x: 2, y: 2, w: 2, h: 1, kind: 'aws', label: 'AWS' }],
              nodes: [
                { id: 'app', x: 0, y: 1, label: 'Application', sub: 'or CLI user', kind: 'actor', icon: '💻' },
                { id: 'idp', x: 2, y: 0, label: 'Corporate IdP', sub: 'ADFS · Okta · Entra', kind: 'd4', note: 'The SAML **IdP**. AWS is the **service provider** (registered in the IdP as a trusted relying party).' },
                { id: 'dir', x: 3, y: 0, label: 'Directory', sub: 'AD', kind: 'actor', note: 'The user\'s directory **group membership** decides which roles they may choose. **Permissions** come from the IAM role.' },
                { id: 'sts', x: 2, y: 2, label: 'AWS STS', kind: 'key', note: 'Checks the **assertion signature** and the role\'s **trust policy**, then issues temporary credentials.' },
                { id: 'iam', x: 3, y: 2, label: 'IAM SAML provider\n+ role', sub: 'holds IdP metadata', kind: 'd4', note: 'The SAML provider stores the IdP **metadata** (issuer, endpoints, signing cert). The role trusts it and allows `sts:AssumeRoleWithSAML`.' },
                { id: 'svc', x: 4, y: 1, label: 'S3 · DynamoDB', kind: 'store' },
              ],
              edges: [
                { from: 'app.t', to: 'idp.l', n: 1, dir: '<->', label: 'authenticate', say: 'The app asks the **IdP**. The IdP authenticates against the corporate directory, works out the allowed roles and returns a **signed SAML assertion**.' },
                { from: 'idp', to: 'dir', style: 'dash', label: 'lookup' },
                { from: 'app.b', to: 'sts.l', n: 2, dir: '<->', label: 'AssumeRoleWithSAML', say: 'The app calls **`sts:AssumeRoleWithSAML`** with the assertion, the role ARN and the SAML provider ARN. STS validates signature + trust and returns **temporary credentials**.' },
                { from: 'sts', to: 'iam', style: 'dash key', label: 'trusts' },
                { from: 'app', to: 'svc', n: 3, style: 'ok', label: 'call AWS directly', say: 'The app uses the temporary credentials to call AWS services.' },
              ],
            },
          },
          {
            t: 'diagram', title: 'Console access', caption: 'The browser carries the assertion. The **AWS sign-in endpoint** (not you) calls STS.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'br', x: 0, y: 1, label: 'Employee', sub: 'browser', kind: 'actor', icon: '🧑‍💻' },
                { id: 'idp', x: 2, y: 0, label: 'IdP portal', sub: 'e.g. ADFS sign-in page', kind: 'd4', note: 'The user starts **here**, not at the AWS console.' },
                { id: 'si', x: 2, y: 2, label: 'AWS sign-in endpoint', sub: 'signin.aws.amazon.com/saml', kind: 'gate', note: 'Receives the POSTed assertion. **A SAML assertion cannot open the console on its own**: this endpoint calls STS for you and builds the console URL.' },
                { id: 'sts', x: 4, y: 2, label: 'STS', kind: 'key', note: 'Issues the temporary credentials used for the console session.' },
                { id: 'con', x: 4, y: 1, label: 'AWS console', sub: 'already signed in', kind: 'ok' },
              ],
              edges: [
                { from: 'br', to: 'idp', n: 1, dir: '<->', label: 'login → assertion', say: 'The user opens the **IdP portal** and signs in. The IdP authenticates them and sends a **SAML assertion** back to the browser.' },
                { from: 'br', to: 'si', n: 2, label: 'POST assertion', say: 'The browser **POSTs the assertion** to the AWS SAML sign-in endpoint.' },
                { from: 'si', to: 'sts', n: 3, label: 'calls STS', say: 'The endpoint calls **STS** for the user and builds a **console sign-in URL** with the temporary credentials.' },
                { from: 'si.t', to: 'con.l', n: 4, style: 'ok', label: 'redirect', say: 'The browser is **redirected to the AWS console**, already signed in.' },
              ],
            },
          },
          {
            t: 'facts', title: 'Setup and limits', items: [
              'Trust is configured on **both sides**: register AWS as a service provider **in the IdP**, and create a **SAML provider in IAM** with the IdP metadata.',
              'The IAM **role** trusts the SAML provider and allows **`sts:AssumeRoleWithSAML`**. Permissions come from the role, never the IdP.',
              'Sessions last **15 minutes to 12 hours**, capped by the role\'s **`MaxSessionDuration`**. The IdP can ask for a length via the `SessionDuration` attribute.',
              'No IAM users are created. This is the **older, per-account** approach: **IAM Identity Center** is the modern replacement.',
            ],
          },
          {
            t: 'numbers', title: 'Limits to know', items: [
              ['15 min–12 h', 'SAML session length, capped by the role\'s `MaxSessionDuration`'],
              ['1 h', 'default assumed-role session length'],
              ['5,000', 'IAM users per account (default quota): "> 5,000 users" points to federation'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Staff authenticate with **ADFS / Okta**, no IAM users, one account', '**SAML federation**: `AssumeRoleWithSAML`'],
              ['Which API takes a SAML assertion for credentials?', '**`sts:AssumeRoleWithSAML`**', 'Needs no existing AWS credentials: the signed assertion is the proof.'],
              ['Users reach the console via the corporate portal', 'IdP → browser **POSTs assertion to the AWS sign-in endpoint** → STS → console redirect'],
              ['Federation set up only in IAM, users still can\'t sign in', 'Trust must also be configured **in the IdP** (both directions)'],
              ['Where do the user\'s permissions come from?', 'The **IAM role**. Directory groups only decide **which roles** they can pick.'],
              ['Many accounts + existing directory, modern answer', '**IAM Identity Center**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Use `AssumeRoleWithWebIdentity` for ADFS', 'ADFS / Okta / AD = **SAML** (`AssumeRoleWithSAML`). Web identity = Google, Facebook, Cognito.'], ['The IdP grants the permissions', 'The **IAM role\'s permissions policy** does. The IdP only asserts identity and role choice.'], ['The console flow calls STS from the browser', 'The **AWS sign-in endpoint** calls STS and issues the console URL.']] },
          { t: 'source', files: ['4. Identity and Access Management.md', '7.1 Exam Quick Recap.md'], sections: ['SAML Federation', 'Flow: Programmatic / API access', 'Flow: Console access'] },
        ],
      },

      /* ============ 5. Identity Center ============ */
      {
        id: 'd4-fed-idc', title: 'IAM Identity Center (AWS SSO)', difficulty: 2,
        summary: 'The recommended way to give a workforce access to many accounts: identity source + permission sets that become IAM roles.',
        tags: ['Identity Center', 'SSO', 'SCIM', 'permission sets'],
        blocks: [
          {
            t: 'overview',
            what: '**IAM Identity Center** (formerly **AWS SSO**) is AWS\'s recommended way to give your **workforce** one sign-in to **all accounts in an AWS Organization**, plus SAML business apps. You pick one **identity source** (its own directory, Active Directory or an external IdP), then assign **permission sets** to users or groups for chosen accounts. Identity Center creates a matching IAM role in each.',
            why: 'It replaces IAM users for people and per-account SAML setups with one portal and central permission management.',
            how: [
              'Enable it from the management account of AWS Organizations.',
              'Choose one identity source; an external IdP syncs users and groups with SCIM.',
              'Create permission sets (bundles of policies) and assign them, with a user or group, to specific accounts.',
              'Identity Center creates a matching IAM role in each assigned account.',
              'Users sign in at the AWS access portal, pick an account and permission set, and assume that role with temporary credentials.',
            ],
            recall: 'Many accounts plus a corporate directory means Identity Center: permission sets become IAM roles in each account (so SCPs still apply); it needs Organizations and CLI v2.',
            terms: [
              ['Permission set', 'A reusable bundle of policies that becomes an IAM role in each assigned account'],
              ['Identity source', 'Where the users and groups come from; only one is active'],
              ['SCIM', 'Standard that auto-syncs users and groups from an external IdP'],
              ['AWS access portal', 'The web page where users pick an account and role'],
            ],
            needs: [['d6-org-structure', 'requires AWS Organizations'], ['d4-roles', 'permission sets become roles']],
            related: [['d4-fed-saml', 'older per-account approach'], ['d4-dir-options', 'AD as identity source'], ['d6-scp', 'SCPs still apply']],
          },
          {
            t: 'diagram', title: 'How access reaches a user', caption: 'Use **▶ Step**. Only **one** identity source can be active at a time.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 4, y: 0, w: 1, h: 1, kind: 'account', label: 'Dev account' }, { x: 4, y: 2, w: 1, h: 1, kind: 'account', label: 'Prod account' }],
              nodes: [
                { id: 'ext', x: 0, y: 0, label: 'External IdP', sub: 'Okta · Entra ID · Ping', kind: 'actor', note: 'SAML 2.0. Users and groups synced automatically with **SCIM**.' },
                { id: 'ad', x: 0, y: 1, label: 'Active Directory', sub: 'Managed AD / AD Connector', kind: 'actor', note: 'Managed AD, or on-premises AD via a **two-way trust** or **AD Connector** (a proxy that syncs nothing).' },
                { id: 'bi', x: 0, y: 2, label: 'Identity Center\ndirectory', sub: 'built-in', kind: 'actor', note: 'Create users and groups in Identity Center itself. For orgs without a directory.' },
                { id: 'ic', x: 2, y: 1, label: 'IAM Identity Center', sub: 'management account', kind: 'd4', note: 'Needs **AWS Organizations**. Enabled from the management account, admin can be **delegated**. Formerly AWS SSO. **CLI v2 only.**' },
                { id: 'ps', x: 2, y: 0, label: 'Permission set', sub: 'managed + inline policies', kind: 'key', note: 'Managed / customer managed policies, optional inline, boundary and session length. Edit it once and **every assigned account\'s role updates**.' },
                { id: 'user', x: 2, y: 2, label: 'Employee', sub: 'AWS access portal', kind: 'actor', icon: '🧑‍💻' },
                { id: 'r1', x: 4, y: 0, label: 'IAM role', sub: 'created by IC', kind: 'service', note: 'A role created **in the member account**. **SCPs still apply** on top.' },
                { id: 'r2', x: 4, y: 2, label: 'IAM role', sub: 'created by IC', kind: 'service' },
              ],
              edges: [
                { from: 'ext', to: 'ic', style: 'dash', label: 'SCIM' }, { from: 'ad', to: 'ic', style: 'dash' }, { from: 'bi', to: 'ic', style: 'dash' },
                { from: 'ps', to: 'ic', n: 1, label: 'assign to group', say: 'An admin creates a **permission set** and assigns it to a **user or group for specific accounts**.' },
                { from: 'ic', to: 'r1', n: 2, label: 'creates role', style: 'key', say: 'Identity Center **creates a matching IAM role** in each assigned account.' },
                { from: 'ic', to: 'r2', n: 3, style: 'key' },
                { from: 'user', to: 'ic', n: 4, label: 'sign in (portal)', say: 'The user signs in at the **AWS access portal** (one login, console and CLI v2).' },
                { from: 'user', to: 'r2', n: 5, style: 'ok', label: 'assume role', say: 'The user picks an **account + permission set** and assumes that role with **temporary credentials**.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Identity sources', cols: ['Source', 'Notes'], rows: [
              ['**Identity Center directory**', 'Built-in. Create users and groups here.'],
              ['**Active Directory**', '**Managed Microsoft AD**, or on-premises AD through a **two-way trust** or **AD Connector**'],
              ['**External IdP (SAML 2.0)**', 'Okta, Entra ID, Ping. **SCIM** keeps users and groups in sync'],
            ],
          },
          { t: 'callout', kind: 'warn', title: 'Switching sources', md: 'Only **one identity source** is active. Changing it can **delete existing users and assignments**.' },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Many accounts + existing corporate directory + central access', '**IAM Identity Center**'],
              ['Standalone account, no Organizations', 'Traditional **SAML federation** (multi-account Identity Center access needs Organizations)'],
              ['Okta / Entra ID users created and removed automatically', '**SCIM** provisioning'],
              ['Change one permission set, all accounts must update', '**Permission set** (it rewrites the role in every assigned account)'],
              ['Users still hit an SCP deny after Identity Center grants access', 'Permission sets are **IAM roles**, so **SCPs apply**'],
              ['Which AWS CLI version?', '**CLI v2** only'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['AD Connector syncs users into Identity Center', 'AD Connector is a **proxy**. It stores and syncs nothing.'], ['Identity Center bypasses SCPs', 'The roles live in member accounts, so **SCPs still apply**.'], ['Use several identity sources side by side', 'Exactly **one** at a time.']] },
          {
            t: 'handson', title: 'Hands-on: give a group access to a member account', time: '~20 min',
            goal: 'Create a user, group and **permission set** in IAM Identity Center, assign them to an account, and see the matching **IAM role** appear there.',
            prereq: ['AWS Organizations with a management account and at least one member account', 'Admin access in the management account', 'Optional: AWS CLI **v2** (v1 is not supported)'],
            steps: [
              'In the **management account**, enable IAM Identity Center.',
              'Open **Settings** and choose the identity source (the built-in Identity Center directory is simplest). Only one source is active, and **switching later can delete users and assignments**. Optionally customise the access portal URL.',
              'Create a **user** and a **group**, and add the user to the group.',
              'Create a **permission set**: a predefined one such as `ReadOnlyAccess`, or a custom one.',
              'Under **AWS accounts**, assign the group plus the permission set to a member account.',
              'Sign in at the access portal URL as the user, pick the account and role, and open the console.',
              'In the member account\'s IAM console, look at the roles list for the one Identity Center created.',
            ],
            commands: [
              { label: 'Optional: use the same access from the CLI (v2 only)', lang: 'bash', code: 'aws configure sso\naws sts get-caller-identity --profile <PROFILE_NAME>' },
            ],
            verify: 'The user reaches the member account through one portal login with temporary credentials, and an **IAM role** created by Identity Center exists in that account. Exam lessons: permission sets become **IAM roles in member accounts** (so **SCPs still apply**), editing the permission set updates every assigned account, and the service needs **AWS Organizations**.',
            cleanup: 'Remove the account assignment, then delete the test user, group and permission set. Do not change the identity source in an account that already has real users.',
            source: '4. Identity and Access Management.md, Setting It Up (Lab)' },
          { t: 'source', files: ['4. Identity and Access Management.md', '7.1 Exam Quick Recap.md'], sections: ['AWS SSO / AWS IAM Identity Center', 'Permission Sets', 'Setting It Up (Lab)'] },
        ],
      },

      /* ============ 6. presigned URLs ============ */
      {
        id: 'd4-s3-presigned', title: 'S3 presigned URLs and the credential trap', difficulty: 3,
        summary: 'A bearer token in a link, evaluated live as the signer. Why a 7-day URL can die after an hour.',
        tags: ['presigned', 'S3', 'credentials'],
        blocks: [
          {
            t: 'overview',
            what: 'An **S3 presigned URL** is an ordinary S3 object link with a **signature and expiry** added to its query string. Whoever holds it gets **time-limited access to one object**, to download (GET) or upload (PUT), with no AWS identity of their own. An IAM user or role creates it locally with its own credentials, and S3 later treats every request as coming from that **signer**.',
            why: 'Lets you share or accept a private file without making the bucket public or creating IAM users for customers.',
            how: [
              'A backend or the CLI signs the URL locally with its credentials; no call to S3 and no permission check happens.',
              'The URL, a bearer token, is handed to a customer or browser.',
              'The holder sends a GET or PUT to S3 using that URL.',
              'S3 checks the expiry, whether the signing credentials are still valid, and whether the signer still has permission, live.',
              'If all pass the object is returned or accepted; otherwise S3 answers 403.',
            ],
            recall: 'A presigned URL works until the earliest of its expiry, the signing credentials\' expiry, or the signer losing permission. The holder needs no AWS identity.',
            terms: [
              ['Bearer token', 'Anyone holding it can use it; no further proof is asked'],
              ['Signer', 'The IAM identity whose credentials created the URL; S3 evaluates requests as this identity'],
              ['Temporary credentials', 'Short-lived keys from a role session; when they expire, the URL dies with them'],
            ],
            needs: [['d4-sts', 'role sessions cap URL life']],
            related: [['d4-s3-access', 'bucket policies still apply'], ['d3-cf-viewer-access', 'CloudFront signed URLs'], ['d5-key-policy', 'signer needs kms:Decrypt']],
          },
          {
            t: 'diagram', title: 'Presigned URL lifecycle', caption: 'Use **▶ Step**. Nothing is checked at **signing** time. Everything is checked at **use** time.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'sig', x: 0, y: 1, label: 'Signer', sub: 'IAM user or role', kind: 'd4', note: 'Signs **locally** with its credentials (SDK / `aws s3 presign`). **No S3 call is made**, so you can sign a URL for an object you cannot access.' },
                { id: 'url', x: 1, y: 1, label: 'Presigned URL', sub: 'query-string auth', kind: 'key', shape: 'pill', note: 'A bearer token in a link: credential scope, timestamp, **expiry**, signed headers, signature. Works for **GET and PUT**.' },
                { id: 'who', x: 2, y: 1, label: 'Anyone with link', sub: 'no AWS account needed', kind: 'actor', icon: '👤', note: 'Needs no AWS identity, no IAM permission and **no KMS permission**.' },
                { id: 's3', x: 3, y: 1, label: 'Amazon S3', kind: 'store', note: 'Evaluates the request **as the signing identity, at the moment of use**. Bucket policy, SCP and VPC endpoint policy denies still apply.' },
                { id: 'gate', x: 4, y: 1, label: 'Still valid?', sub: 'expiry · creds · permission', shape: 'diamond', kind: 'gate', note: 'Dies at the **earliest** of: stated expiry, **signing credentials expiring**, or the **signer losing permission** (live check).' },
                { id: 'ok', x: 4, y: 0, label: '200 + object', kind: 'ok' },
                { id: 'no', x: 4, y: 2, label: '403 AccessDenied', kind: 'danger' },
                { id: 'kms', x: 3, y: 2, label: 'KMS key', sub: 'SSE-KMS objects', kind: 'key', note: 'It is the **signer** that needs `kms:Decrypt`, not the person clicking the link.' },
              ],
              edges: [
                { from: 'sig', to: 'url', n: 1, label: 'sign', say: 'The SDK / CLI **signs locally** using the identity\'s credentials. No API call, no permission check.' },
                { from: 'url', to: 'who', n: 2, label: 'share', say: 'The URL is handed to a customer, partner or browser. It is a **bearer token**: anyone with it can use it.' },
                { from: 'who', to: 's3', n: 3, label: 'use', say: 'The holder sends the request. S3 treats it as **the signer\'s** request.' },
                { from: 's3', to: 'gate', n: 4, label: 'check', say: 'S3 checks expiry, whether the **signing credentials** are still valid and whether the **signer still has access** (plus `kms:Decrypt` for SSE-KMS).' },
                { from: 'gate', to: 'ok', n: 5, style: 'ok', label: 'yes', say: 'All good: the object is returned (or the upload accepted).' },
                { from: 'gate', to: 'no', style: 'danger', label: 'no' },
                { from: 's3', to: 'kms', style: 'dash key' },
              ],
            },
          },
          { t: 'widget', id: 'd4-presign-calc', title: '🎮 How long does my URL actually live?' },
          {
            t: 'numbers', title: 'Limits to know', items: [['7 days', 'Max expiry (604,800 s), **IAM user** long-term credentials only'], ['1 h', 'Default assumed-role session, caps the URL'], ['12 h', 'Max role session duration, caps the URL']],
          },
          { t: 'callout', kind: 'memo', title: 'Earliest of three', md: 'A presigned URL works until the **earliest** of: **(1)** its stated expiry, **(2)** the expiry of the **credentials that signed it**, **(3)** the signer **losing permission** to the object. The consumer needs **no** AWS identity.' },
          {
            t: 'compare', title: 'S3 presigned URL vs CloudFront signed URL / cookies', cols: ['', 'S3 presigned URL', 'CloudFront signed URL / cookies'], rows: [
              ['Serves from', 'S3 directly', 'CloudFront edge'],
              ['Covers', '**One object**', 'One object (URL) or **many paths** (cookies)'],
              ['Upload', '**Yes (PUT)**: the exam answer for direct uploads', 'Built for **download** (serving content), not the exam answer for uploads'],
              ['Caching', 'None', 'Edge cached'],
              ['Extra controls', 'Expiry only', 'Expiry, **IP range**, start time, custom policy'],
              ['Keeps bucket private via', 'Signer\'s permissions', '**OAC**'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Temporary upload / download for someone with **no AWS account**', '**Presigned URL** (the exam answer for direct **PUT** uploads; CloudFront signed URLs are for downloads)'],
              ['URL stopped after ~1 h despite a **7-day** expiry', 'Signed with **role / temporary credentials** (session expired)'],
              ['URL worked yesterday, now **AccessDenied**', 'Expired, or the **signer lost permission**'],
              ['Generated a URL for an object you cannot read', '**No error at creation**: it only fails on use'],
              ['Browser uploads straight to S3 with no keys in the page', 'Backend authenticates, returns a **presigned PUT URL**'],
              ['Whole private site, or IP restrictions, or global caching', '**CloudFront signed cookies / URLs** with OAC'],
              ['Object is SSE-KMS: who needs `kms:Decrypt`?', 'The **signing identity**, not the URL holder'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Make the bucket public to give temporary access', 'Always wrong. Use a presigned URL and keep **Block Public Access** on.'], ['Revoke the URL itself', 'Revoke the **signer\'s access**: every outstanding URL dies at once.'], ['Sign from a Lambda / EC2 role for a long life', 'Capped by the **role session**. Use **IAM user** long-term keys for up to 7 days.'], ['CloudTrail shows who clicked the link', 'It shows the **signing identity**. Attribution is the signer, not the holder.']] },
          { t: 'code', title: 'CLI', lang: 'bash', code: 'aws s3 presign s3://sample-bucket/Object.ext --expires-in 180000', caption: '`--expires-in` is in **seconds**. 180,000 s = 50 hours.' },
          { t: 'source', files: ['4. Identity and Access Management.md', '4.2 Lab - Implementing Web Identity Federation.md'], sections: ['AWS S3 PreSigned URLs', 'Expiry and the credential trap'] },
        ],
      },

      /* ============ 7. S3 access control ============ */
      {
        id: 'd4-s3-access', title: 'S3 access control: policies, ACLs and Block Public Access', difficulty: 3,
        summary: 'Identity vs bucket policy vs ACL, same vs cross-account evaluation, Block Public Access, and the conditions the exam loves.',
        tags: ['S3', 'bucket policy', 'BPA', 'ACL'],
        blocks: [
          {
            t: 'overview',
            what: 'S3 is **private by default**: a new bucket is open only to its owning account. Access is granted by **identity policies** (on users, groups, roles), **bucket policies** (a resource policy on the bucket that names a `Principal`) and legacy **ACLs**, all evaluated together, where an explicit deny always wins. **Block Public Access** is a separate failsafe that stops public grants from taking effect.',
            why: 'Most S3 leaks come from over-open buckets, so S3 starts closed and layers several controls over who may read or write.',
            how: [
              'A request arrives; any explicit deny, in any policy, ends it.',
              'Same account: an allow in the identity policy or the bucket policy is enough.',
              'Other account: the bucket policy and the caller\'s own identity policy must both allow.',
              'Anonymous caller: only a bucket policy (or legacy ACL) can allow, and Block Public Access can veto it.',
              'If the object is SSE-KMS encrypted, the KMS key policy must also allow the caller.',
            ],
            recall: 'S3 is private by default; explicit deny wins; cross-account needs both sides to allow; anonymous access comes only from a bucket policy, and Block Public Access overrides public grants.',
            terms: [
              ['Bucket policy', 'JSON resource policy attached to the bucket; has a Principal field'],
              ['ACL', 'Legacy fixed-permission grant list on buckets and objects; cannot deny'],
              ['Block Public Access', 'Account/bucket failsafe that ignores public grants'],
              ['Principal', 'Who a policy applies to: an account, user, role or everyone (*)'],
            ],
            needs: [['d4-eval-logic', 'same deny/allow evaluation'], ['d4-eval-cross-account', 'same-account vs cross-account rule']],
            related: [['d5-key-policy', 'third door for SSE-KMS'], ['d3-s3-access-points', 'simplify huge bucket policies'], ['d4-s3-crossacct', 'cross-account uploads']],
          },
          {
            t: 'diagram', title: 'How S3 decides', caption: 'Explicit deny → allow rules differ by caller → Block Public Access → KMS. Try the simulator below.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'req', x: 0, y: 1, label: 'Request', sub: 'S3 is private by default', kind: 'actor', note: 'A new bucket is accessible only to the **owning account**.' },
                { id: 'deny', x: 1, y: 1, label: 'Explicit deny?', shape: 'diamond', kind: 'gate', note: 'Any deny, in **any** policy type, is final.' },
                { id: 'dn', x: 1, y: 2, label: 'DENIED', kind: 'danger' },
                { id: 'who', x: 2, y: 1, label: 'Who is calling?', shape: 'diamond', kind: 'gate' },
                { id: 'same', x: 3, y: 0, label: 'Same account', sub: 'identity OR bucket policy', kind: 'ok', note: 'Union: one allow is enough.' },
                { id: 'cross', x: 3, y: 1, label: 'Other account', sub: 'identity AND bucket policy', kind: 'warn', note: 'An allow is required **on both sides**: bucket policy in the resource account **and** identity policy in the caller\'s account.' },
                { id: 'anon', x: 3, y: 2, label: 'Anonymous', sub: 'bucket policy only', kind: 'danger', note: 'No identity, so **only** a bucket policy (or legacy ACL) can allow. **Block Public Access** can veto it.' },
                { id: 'kms', x: 4, y: 1, label: 'SSE-KMS?', sub: 'key policy must also allow', kind: 'key', note: 'The KMS **key policy** is a third door. Anonymous callers cannot use KMS at all.' },
              ],
              edges: [
                { from: 'req', to: 'deny' },
                { from: 'deny', to: 'dn', style: 'danger', label: 'yes' },
                { from: 'deny', to: 'who', label: 'no' },
                { from: 'who', to: 'same' }, { from: 'who', to: 'cross' }, { from: 'who', to: 'anon' },
                { from: 'same.r', to: 'kms.t' }, { from: 'cross', to: 'kms' }, { from: 'anon.r', to: 'kms.b' },
              ],
            },
          },
          { t: 'widget', id: 'd4-s3-access-sim', title: '🎮 S3 access decision simulator' },
          {
            t: 'compare', title: 'Which tool when?', cols: ['', 'Identity policy', 'Bucket policy', 'ACL (legacy)'], hl: 2, rows: [
              ['Attached to', 'User, group, role', 'The bucket', 'Bucket / object sub-resource'],
              ['Answers', 'What can **this identity** do?', 'Who can access **this bucket**?', 'Fixed 5 permissions on fixed grantees'],
              ['`Principal` field', 'No', '**Yes**', 'Grantee (canonical ID)'],
              ['Anonymous access', '**Impossible**', '**Yes**', 'Can grant public read'],
              ['Deny / conditions', 'Yes', 'Yes', '**No deny, no conditions**'],
              ['Best for', 'Many services, same account', 'Only S3, **anonymous or cross-account**', '**Never**, unless forced'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Bucket policy: **one per bucket**, **20 KB** limit, can allow **or deny**.',
              '`arn:aws:s3:::bucket` = bucket actions (`s3:ListBucket`). `arn:aws:s3:::bucket/*` = object actions (`s3:GetObject`).',
              '**Block Public Access**: 4 settings (new ACLs, any ACL, new public policies, any public policy incl. cross-account). Account-level **overrides** bucket-level. **On by default** for new buckets. It only affects **public** grants.',
              '**Object Ownership: Bucket owner enforced** = ACLs disabled. Default for new buckets.',
              '`aws:SourceIp` does **not** work over a **gateway VPC endpoint**: use `aws:SourceVpce` or `aws:VpcSourceIp`.',
            ],
          },
          {
            t: 'code', title: 'The MFA-on-a-prefix pattern', lang: 'JSON', code: '{\n  "Effect": "Deny",\n  "Principal": "*",\n  "Action": "s3:*",\n  "Resource": "arn:aws:s3:::example-bucket/sensitive/*",\n  "Condition": { "Null": { "aws:MultiFactorAuthAge": true } }\n}', caption: '`aws:MultiFactorAuthAge` exists **only if MFA was used**. `Null: true` = key absent = **no MFA**, so the deny fires. The exam flips the boolean to `false`. Broad allow + narrow conditional deny is the standard shape.',
          },
          {
            t: 'table', title: 'Conditions worth recognising', cols: ['Need', 'Condition'], rows: [
              ['Enforce HTTPS', 'Deny when **`aws:SecureTransport` = false**'],
              ['Enforce encryption on upload', 'Deny `PutObject` without **`s3:x-amz-server-side-encryption`**'],
              ['Only our organisation', '**`aws:PrincipalOrgID`**'],
              ['Only from a VPC endpoint', '**`aws:SourceVpce`**'],
              ['MFA required', '`Null` on **`aws:MultiFactorAuthAge`**'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Bucket policy allows public read, access still denied', '**Block Public Access** (check the **account** level too)'],
              ['Allow or deny **anonymous** access', '**Bucket policy** (`Principal: "*"`)'],
              ['Cross-account: bucket policy allows, still denied', 'Caller\'s **identity policy** missing (or the **KMS key policy**)'],
              ['Same account: bucket policy allows, identity policy silent', '**Allowed** (union)', 'Holds when the bucket policy names the user / role itself. A grant to the account root still needs an identity policy.'],
              ['Deny everyone except one IP, overriding all allows', 'Bucket policy **Deny** + `NotIpAddress` on `aws:SourceIp`'],
              ['A policy needs **conditions or explicit deny**', 'Rules out **ACLs** immediately'],
              ['Bucket policy too big or too complex', '**S3 Access Points**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['An identity policy can grant public access', 'No identity exists for an anonymous request. Only **bucket policy** (or ACL).'], ['Block Public Access blocks a cross-account role', 'It targets **public** grants. A grant to a named account or principal is untouched.'], ['`s3:GetObject` on `arn:aws:s3:::bucket`', 'Needs the **`/*`** object ARN. `ListBucket` needs the **bucket** ARN.'], ['An Allow-only IP policy is as strong as a Deny', 'Only an **explicit deny** overrides grants made elsewhere.']] },
          { t: 'source', files: ['4. Identity and Access Management.md', '7.1 Exam Quick Recap.md'], sections: ['AWS S3 Security', 'Same-account vs cross-account evaluation', 'Block Public Access', 'Bucket policy examples 1-3'] },
        ],
      },

      /* ============ 8. cross-account S3 ============ */
      {
        id: 'd4-s3-crossacct', title: 'Cross-account access to S3 and object ownership', difficulty: 3,
        summary: 'Everything hinges on whose credentials made the PutObject: own badge (policy / ACL) or your uniform (role).',
        tags: ['S3', 'cross-account', 'ownership', 'KMS', 'lab'],
        blocks: [
          {
            t: 'overview',
            what: 'Cross-account S3 access lets an identity in **one AWS account** use a bucket owned by **another**. There are three ways: an **ACL** or **bucket policy** (the caller keeps its own credentials) or an **IAM role** in the bucket owner\'s account that the caller assumes with `sts:AssumeRole`. All end in the same `PutObject`; what differs is how many yeses are needed and **who owns the uploaded object**.',
            why: 'Partners and other accounts need to share data, but ownership and permission checks differ by method, and the wrong one locks the bucket owner out of their own objects.',
            how: [
              'ACL / bucket policy: the caller uses its own identity, so its identity policy and the bucket policy or ACL must both allow.',
              'With ACLs enabled, the object is then owned by the uploading account, not the bucket owner.',
              'Role method: the caller assumes a role in the bucket owner\'s account (its trust policy names the caller).',
              'The call is now same-account: one yes is enough and the bucket owner owns the object, but the caller\'s own permissions are not carried over.',
              'Modern fix for ownership: Bucket owner enforced (ACLs disabled), the default for new buckets. SSE-KMS adds the key policy as a third door.',
            ],
            recall: 'Ask whose credentials made the PutObject: own badge (ACL or bucket policy) means two yeses and the uploader owns it; a role is your uniform, so one yes and the bucket owner owns it.',
            terms: [
              ['Object ownership', 'Which account owns an object, and so can control its ACL'],
              ['Canonical user ID', 'Long account-specific ID that ACLs use to name a grantee'],
              ['bucket-owner-full-control', 'Canned ACL an uploader sets to give the bucket owner full control'],
              ['Trust policy', 'Role policy saying who may assume the role'],
            ],
            needs: [['d4-s3-access', 'S3 policy basics'], ['d4-roles', 'role method uses trust policy'], ['d4-sts', 'AssumeRole is an STS call']],
            related: [['d4-eval-cross-account', 'the general both-sides rule'], ['d5-key-policy', 'KMS key policy cross-account']],
          },
          {
            t: 'diagram', title: 'Own badge vs your uniform', caption: 'Same `PutObject` hits S3. What differs is **who owns the object** and **how many yeses** you need.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 1, h: 3, kind: 'account', label: 'Account A (caller)' }, { x: 2, y: 0, w: 3, h: 3, kind: 'account', label: 'Account B (bucket owner)' }],
              nodes: [
                { id: 'ua', x: 0, y: 1, label: 'IAM user / role', sub: 'in Account A', kind: 'd4', note: 'Needs its **own** identity-policy allow for S3 in the policy / ACL method, and `sts:AssumeRole` in the role method.' },
                { id: 'kms', x: 4, y: 0, label: 'KMS key policy', sub: 'if SSE-KMS', kind: 'key', note: 'A **third door**. Must allow Account A. The AWS managed `aws/s3` key **cannot be shared**: use a customer managed key.' },
                { id: 'b', x: 4, y: 1, label: 'S3 bucket', sub: 'Account B', kind: 'store', note: 'Bucket policy / ACL must name Account A (ACL grantee = **canonical user ID**).' },
                { id: 'role', x: 2, y: 2, label: 'Role in Account B', sub: 'trust: Account A', kind: 'ok', note: 'Trust policy names the Account A principal. Call is now **same-account**: one yes is enough, and the object is **owned by the bucket owner**.' },
              ],
              edges: [
                { from: 'ua', to: 'b', label: 'both sides allow', style: 'warn', say: '' },
                { from: 'ua.b', to: 'role.l', n: 1, label: 'AssumeRole', say: 'The caller **puts on your uniform**: its identity policy allows `sts:AssumeRole` and the role trust policy names it. Its original permissions are left at the door.' },
                { from: 'role.r', to: 'b.b', n: 2, style: 'ok', label: 'acts as B', say: 'Calls S3 **as the role**: the bucket owner\'s account owns the new objects automatically.' },
                { from: 'kms', to: 'b', style: 'dash key' },
              ],
            },
          },
          {
            t: 'compare', title: 'ACL / bucket policy vs IAM role', cols: ['', 'ACL / bucket policy', 'IAM role'], hl: 2, rows: [
              ['Whose credentials', 'Caller\'s **own** account', 'Bucket owner\'s account (temporary)'],
              ['Permission check on the S3 action', '**Both** sides must allow', '**One** side is enough'],
              ['Object owner (ACLs enabled)', '**Uploading account**', '**Bucket owner**'],
              ['Caller keeps original permissions', 'Yes', 'No'],
              ['Best fit', 'Need own permissions at the same time (bucket-to-bucket copy)', 'Temporary, scoped, auditable access, no ownership issues'],
            ],
          },
          {
            t: 'compare', title: 'S3 Object Ownership setting', cols: ['Setting', 'ACLs', 'Owner of objects uploaded by another account'], hl: 2, rows: [
              ['**Object writer** (legacy)', 'Enabled', 'The **uploading account**, always'],
              ['**Bucket owner preferred**', 'Enabled', 'Bucket owner **only if** the upload sets `bucket-owner-full-control`, else the uploader'],
              ['**Bucket owner enforced** (default for new buckets since Apr 2023)', '**Disabled**', 'The **bucket owner**, always'],
            ],
          },
          { t: 'callout', kind: 'memo', title: 'The ownership problem', md: 'With ACLs enabled, an object written by another account is **owned by that account**, so the bucket owner can be locked out of objects in their own bucket. Fix: uploader sets **`bucket-owner-full-control`**, or set **Bucket owner enforced**. Roles avoid the problem entirely.' },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Bucket owner cannot read objects a partner uploaded', 'Object Ownership **Bucket owner enforced** (or require `bucket-owner-full-control`)'],
              ['Bucket policy allows Account A, still **Access Denied**', 'Account A\'s **own identity policy** is missing the action'],
              ['Cross-account read of an SSE-KMS object fails', '**KMS key policy** must allow the account. `aws/s3` key cannot be shared: use a **customer managed key**.'],
              ['"Temporary credentials" or "avoid ownership issues"', '**IAM role** (`sts:AssumeRole`)'],
              ['Grantee identified by **canonical user ID**', '**ACL**'],
              ['Copy from your bucket into another account\'s bucket in one step', '**Bucket policy**, because a role drops your original permissions'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Bucket owner always owns every object in the bucket', 'Not with ACLs enabled: the **uploader** owns it unless ownership is enforced.'], ['"Bucket owner preferred" fixes ownership automatically', '**Conditional**: needs `bucket-owner-full-control`. Pair it with a bucket policy that **denies** uploads without it.'], ['Assuming a role keeps my own account\'s permissions', 'Role credentials carry **only the role\'s** permissions.'], ['Bucket-policy cross-account access works with one allow', 'Needs an allow on **both** accounts.']] },
          {
            t: 'handson', title: 'Hands-on: cross-account S3 by ACL, bucket policy and role', time: '~45 min',
            goal: 'Let an IAM user in **Account A** reach buckets in **Account B** three ways, and see how many allows each needs and **who owns** what gets uploaded.',
            prereq: ['Two AWS accounts: **A** (caller, with an IAM user; the lab user is an admin, so its own identity policy already allows S3) and **B** (owns the buckets)', 'Three private buckets in B, one per method: `<BUCKET_ACL>`, `<BUCKET_POLICY>`, `<BUCKET_ROLE>`', 'Account A\'s canonical user ID (S3 console or API)', 'Optional: AWS CLI profile for the Account A user'],
            steps: [
              '**Case 1, ACL.** In B, set the bucket\'s Object Ownership to **Object writer** (**ACLs enabled**; new buckets default to Bucket owner enforced, which disables ACLs), then add a grant for **Account A\'s canonical user ID** (list and write) in the bucket ACL.',
              'As the Account A user, list and upload to `<BUCKET_ACL>` (this needs the ACL grant **and** A\'s own identity policy). Then, as an Account B user, try to open the object A uploaded.',
              '**Case 2, bucket policy.** In B, also set `<BUCKET_POLICY>` to **Object writer** (ACLs enabled), so you can see the ownership problem. Put a policy on it that allows A\'s user `s3:GetObject`, `s3:PutObject`, `s3:PutObjectAcl` and `s3:ListBucket` (see the JSON below; note the `/*` object ARN and the bare bucket ARN).',
              'As the A user, upload to `<BUCKET_POLICY>`. A user with no S3 permissions of its own is denied even though the bucket policy allows it: add the same S3 actions to the **A user\'s identity policy**, then retry.',
              '**Case 3, role.** In B, create a role that trusts the A user and grants S3 access to `<BUCKET_ROLE>` (include `s3:PutObject`, `s3:ListBucket` and `s3:GetObjectAcl`). In A, allow that user `sts:AssumeRole` on the role\'s ARN.',
              'Assume the role (console **Switch role**, or the CLI command below with its three returned values exported as environment variables) and upload to `<BUCKET_ROLE>` using the role session.',
              'Compare the **owner** of each uploaded object, and note which cases needed an allow on both sides.',
            ],
            commands: [
              { label: 'Bucket policy for case 2 (placeholders only)', lang: 'JSON', code: '{ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow",\n  "Principal": { "AWS": "arn:aws:iam::<ACCOUNT_A_ID>:user/<USER_NAME>" },\n  "Action": ["s3:GetObject", "s3:PutObject", "s3:PutObjectAcl", "s3:ListBucket"],\n  "Resource": ["arn:aws:s3:::<BUCKET_POLICY>/*", "arn:aws:s3:::<BUCKET_POLICY>"] }] }' },
              { label: 'Case 3: assume the role in Account B, upload with it, then check the owner', lang: 'bash', code: 'aws sts assume-role --role-arn arn:aws:iam::<ACCOUNT_B_ID>:role/<ROLE_NAME> \\\n  --role-session-name s3demo\n# export AccessKeyId, SecretAccessKey and SessionToken from the output as\n# AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN, then:\naws s3 cp ./test.txt s3://<BUCKET_ROLE>/test.txt\naws s3api get-object-acl --bucket <BUCKET_ROLE> --key test.txt' },
            ],
            verify: 'Cases 1 and 2 (ACLs enabled): the upload is owned by the **uploading account**, so Account B\'s own users cannot read it, and the bucket policy or ACL alone is **not enough**: A\'s own identity policy must allow too. Case 3: the object is owned by **Account B** automatically, because the call is same-account once you hold the role\'s credentials (and you keep none of your original permissions). Exam lesson: ask **whose credentials made the PutObject**.',
            cleanup: 'Delete the test objects and buckets, the bucket policy and ACL grant, the role, and any identity policy you added to the A user. No ongoing cost, but leave no cross-account grants behind.',
            source: '4.3 Cross Account Access to S3.md' },
          { t: 'source', files: ['4. Identity and Access Management.md', '4.3 Cross Account Access to S3.md', '7.1 Exam Quick Recap.md'], sections: ['Cross-Account Access to S3 - Simplified', 'Fixing Ownership: S3 Object Ownership Setting', '4.3 lab: ACL, bucket policy and role cases'] },
        ],
      },

      /* ============ 9. Object Lock, versioning, MFA Delete ============ */
      {
        id: 'd4-s3-lock', title: 'Object Lock, versioning and MFA Delete', difficulty: 3,
        summary: 'WORM protection that even root cannot override, and what a delete marker really does.',
        tags: ['Object Lock', 'versioning', 'MFA Delete', 'WORM'],
        blocks: [
          {
            t: 'overview',
            what: '**S3 Versioning** keeps every version of an object under one key: an overwrite adds a new version and a plain delete only adds a **delete marker** that hides it. **S3 Object Lock** builds on versioning to make versions **WORM** (write once, read many): a locked version cannot be deleted or overwritten during its **retention period** or while a **legal hold** is on. **MFA Delete** is a separate extra that demands an MFA code to permanently delete a version or change the versioning state.',
            why: 'Protects data from accidental deletion, ransomware and insiders, and meets rules that records must be immutable.',
            how: [
              'Turn on versioning: every PUT creates a new version with its own version ID.',
              'A DELETE with no version ID only adds a delete marker; delete the marker to undelete.',
              'A DELETE naming a version ID is permanent, and this is what Object Lock and MFA Delete guard.',
              'Object Lock: set a retention period (governance or compliance mode) and/or a legal hold on a version.',
              'While locked, deleting that version is refused. Governance can be bypassed with a permission, compliance by no one.',
            ],
            recall: 'Compliance mode: nobody, not even root, can remove a locked version before retention ends. Governance has a bypass permission, legal hold has no expiry, and a plain delete only adds a marker.',
            terms: [
              ['WORM', 'Write once, read many: data cannot be changed or deleted once written'],
              ['Delete marker', 'Placeholder version that hides a key while older versions remain'],
              ['Retention period', 'Fixed time (days or years) a version stays locked'],
              ['Legal hold', 'ON/OFF lock with no expiry, removed manually'],
            ],
            related: [['d1-trail-integrity', 'protects log files from tampering'], ['d4-s3-access', 'normal S3 access policies']],
          },
          {
            t: 'diagram', title: 'What a DELETE really does in a versioned bucket', caption: 'Use **▶ Step**. Locks guard the **version delete**. MFA Delete guards it too (and changing the versioning state).',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'v1', x: 0, y: 0, label: 'PUT report.csv', sub: 'version v1', kind: 'store', shape: 'cyl' },
                { id: 'v2', x: 1, y: 0, label: 'PUT again', sub: 'version v2 (latest)', kind: 'store', shape: 'cyl', note: 'A PUT to an existing key **creates a new version**. Objects from before versioning have version ID `null`.' },
                { id: 'dm', x: 2, y: 0, label: 'DELETE', sub: 'no version ID', kind: 'warn', note: 'Inserts a **delete marker**. Object Lock does **not** block this.' },
                { id: 'hid', x: 3, y: 0, label: 'Delete marker', sub: 'looks deleted', kind: 'warn', shape: 'pill', note: 'Hides the key from normal listing. **v1 and v2 are still stored** (and still billed). Remove the marker to **undelete**.' },
                { id: 'und', x: 4, y: 0, label: 'Delete the marker', sub: 'object is back', kind: 'ok' },
                { id: 'vd', x: 2, y: 2, label: 'DELETE + versionId', sub: 'destructive', kind: 'danger', note: 'A **version delete** is permanent. This is the operation **Object Lock** and **MFA Delete** protect.' },
                { id: 'gate', x: 3, y: 2, label: 'Lock or MFA Delete?', shape: 'diamond', kind: 'gate' },
                { id: 'blk', x: 4, y: 2, label: 'Blocked', kind: 'ok' },
                { id: 'gone', x: 3, y: 1, label: 'Permanently gone', kind: 'danger' },
              ],
              edges: [
                { from: 'v1', to: 'v2', label: 'overwrite' },
                { from: 'v2', to: 'dm', n: 1, label: 'delete', say: 'A normal DELETE (no version ID) just adds a **delete marker** as the newest version.' },
                { from: 'dm', to: 'hid', n: 2, say: 'The key looks deleted, but **every version remains**.' },
                { from: 'hid', to: 'und', n: 3, style: 'ok', label: 'undelete', say: 'Deleting the **marker** (by its version ID) brings the previous version back as current.' },
                { from: 'vd', to: 'gate', n: 4, style: 'danger', say: 'A **version delete** is permanent unless something stops it.' },
                { from: 'gate', to: 'blk', n: 5, style: 'ok', label: 'yes', say: 'An active **Object Lock** (retention or legal hold) **blocks** it. **MFA Delete** blocks it unless the request carries a valid MFA code.' },
                { from: 'gate.t', to: 'gone.b', style: 'danger', label: 'no' },
              ],
            },
          },
          {
            t: 'decision', title: 'Which protection?', start: 'q1', nodes: {
              q1: { q: 'Do you need protection that **nobody**, not even root, can remove before the date?', opts: [{ l: 'Yes, regulatory WORM', to: 'comp' }, { l: 'No, an admin override is acceptable', to: 'q2' }] },
              q2: { q: 'Is there a **known end date**?', opts: [{ l: 'Yes, a fixed period', to: 'gov' }, { l: 'No, unknown / litigation', to: 'hold' }, { l: 'I only want deletes to need MFA', to: 'mfa' }] },
              comp: { answer: 'Object Lock **compliance** mode', why: 'No one can delete or alter it, **root included**. Retention can be **extended, never shortened**, and the mode cannot go back to governance. Only closing the account removes it.' },
              gov: { answer: 'Object Lock **governance** mode', why: 'Override needs **`s3:BypassGovernanceRetention`** **and** the header **`x-amz-bypass-governance-retention: true`**. Protects against accidents, keeps an escape hatch.' },
              hold: { answer: '**Legal hold**', why: 'ON/OFF flag with **no expiry**. Needs `s3:PutObjectLegalHold`. Independent of retention: either one active blocks deletion.' },
              mfa: { answer: '**MFA Delete** (with versioning)', why: 'Needs MFA to change versioning state or permanently delete a version. Enabled only by the **bucket owner\'s root** credentials via **CLI/API**, never the console.' },
            },
          },
          {
            t: 'compare', title: 'Governance vs compliance', cols: ['', 'Governance', 'Compliance'], hl: 2, rows: [
              ['Who can override', 'Identities with **`s3:BypassGovernanceRetention`** + bypass header', '**Nobody**, root included'],
              ['Shorten retention', 'Allowed with bypass', '**Never** (extend only)'],
              ['Switch mode', 'Governance → Compliance allowed', '**Compliance → Governance impossible**'],
              ['Use for', 'Protect against mistakes', 'SEC 17a-4(f), FINRA, ransomware-proof backups'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Object Lock **requires versioning**, can be enabled on **new or existing** buckets, and **cannot be turned off**. It locks **versions**, not keys.',
              'Retention (days / years) and **legal hold** are independent: **either** being active blocks deletion.',
              '**Bucket default retention** applies to **new uploads only**, never retroactively, and never sets legal hold. A per-object setting at upload overrides it.',
              '**Lifecycle rules cannot delete locked versions**, so storage cost continues for the retention period.',
              'Versioning: Disabled → Enabled → **Suspended**. It can **never** return to Disabled. Suspending keeps (and bills) old versions.',
              'Still allowed under a lock: a **new version** of the key, and a DELETE without a version ID (**delete marker**).',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['WORM that **nobody, not even root**, can override', 'Object Lock **compliance** mode'],
              ['WORM with a special-permission override', '**Governance** mode (`s3:BypassGovernanceRetention` + header)'],
              ['Hold with **no known end date** (litigation)', '**Legal hold**'],
              ['Protect versions from **permanent deletion** with MFA', '**MFA Delete** (root, CLI/API, versioning on)'],
              ['User "deleted" a file in a versioned bucket, restore it', 'Delete the **delete marker**'],
              ['Wrote compliance data with a 10-year retention by mistake', 'Cannot be removed. Only **closing the AWS account** does.'],
              ['Turn versioning "off"', 'Only **Suspend**. It cannot return to Disabled.'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Root can override compliance mode', '**No one can.** An option saying root can is wrong.'], ['`s3:BypassGovernanceRetention` alone bypasses governance', 'The **`x-amz-bypass-governance-retention: true`** header is also required (console sets it).'], ['A lifecycle rule will clean up locked data', 'Expiration **fails silently** on locked versions.'], ['"Deleted" means destroyed', 'It may be only a **delete marker**.'], ['Enable MFA Delete in the console as an admin', '**Root credentials, CLI/API only.**']] },
          { t: 'source', files: ['4. Identity and Access Management.md', '7.1 Exam Quick Recap.md'], sections: ['S3 Object Lock', 'S3 Versioning and MFA'] },
        ],
      },

      /* ============ 10. IMDS ============ */
      {
        id: 'd4-imds', title: 'Instance metadata: IMDSv1 vs IMDSv2 and SSRF', difficulty: 2,
        summary: 'An unauthenticated link-local endpoint hands out role credentials. SSRF steals them from IMDSv1; IMDSv2 breaks that.',
        tags: ['IMDS', 'SSRF', 'EC2', 'credentials'],
        blocks: [
          {
            t: 'overview',
            what: 'The **Instance Metadata Service (IMDS)** is a small HTTP service every EC2 instance can ask about itself at the link-local address **169.254.169.254**, reachable only from inside the instance. It returns instance details (AMI, IPs, security groups), the launch-time **user data** and the **temporary credentials** of the instance\'s IAM role. It has no authentication, which makes it a prime **SSRF** target.',
            why: 'Apps on the instance need their role credentials without stored keys, but anything that can make a request from the instance can read them, so access must be hardened.',
            how: [
              'An app on the instance requests http://169.254.169.254/latest/meta-data/…',
              'IMDSv1: a plain GET returns the answer, including iam/security-credentials/<role>.',
              'IMDSv2: first a PUT to get a session token (with a TTL), then the token header on every GET.',
              'An SSRF bug can usually only trigger a simple GET, so IMDSv2 stops the theft.',
              'Enforce with HttpTokens = required, an SCP on ec2:MetadataHttpTokens, or turn IMDS off; the hop limit keeps containers out.',
            ],
            recall: 'IMDS hands role credentials to anything running on the instance; SSRF steals them via IMDSv1, so require IMDSv2 (a token handshake) rather than only patching the app.',
            terms: [
              ['Link-local address', 'IP that works only on the local link (here, from the instance itself) and is never routed over the internet'],
              ['SSRF', 'Server-side request forgery: tricking a server into making a request the attacker chooses'],
              ['Instance role', 'IAM role attached to the instance; its credentials appear in IMDS'],
              ['User data', 'Your launch-time bootstrap script, readable here and not secret'],
              ['Hop limit', 'How many network hops the IMDSv2 token response may travel'],
            ],
            needs: [['d4-roles', 'instance role credentials come from it']],
            related: [['d2-revoke', 'revoking stolen credentials'], ['d2-ec2', 'compromised EC2 response'], ['d1-guardduty', 'flags credential exfiltration'], ['d6-scp', 'enforce IMDSv2 org-wide']],
          },
          {
            t: 'diagram', title: 'SSRF against the metadata service', caption: 'Use **▶ Step**. IMDSv1 needs one GET. IMDSv2 needs a PUT first, which an SSRF bug usually cannot send.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 1, y: 0, w: 2, h: 3, kind: 'aws', label: 'EC2 instance' }],
              nodes: [
                { id: 'atk', x: 0, y: 1, label: 'Attacker', sub: 'no OS login', kind: 'danger', icon: '😈' },
                { id: 'app', x: 1, y: 1, label: 'Web app', sub: 'SSRF bug', kind: 'warn', note: 'Fetches a URL the attacker supplies. The attacker points it at `169.254.169.254`.' },
                { id: 'imds', x: 2, y: 1, label: 'IMDS', sub: '169.254.169.254', kind: 'key', note: '**Link-local**: only reachable from the instance. **No authentication, no encryption.** Holds AMI, networking and the role credentials at `iam/security-credentials/<role>`.' },
                { id: 'v1', x: 4, y: 0, label: 'IMDSv1', sub: 'one GET → creds leak', kind: 'danger', note: 'A plain GET is enough, so a simple SSRF succeeds.' },
                { id: 'v2', x: 4, y: 2, label: 'IMDSv2', sub: 'PUT + token → blocked', kind: 'ok', note: 'Requires a **PUT** for a session token, then the token header on every GET. SSRF usually cannot do either.' },
              ],
              edges: [
                { from: 'atk', to: 'app', n: 1, label: 'SSRF', style: 'danger', say: 'The attacker tricks the web app into requesting an internal URL.' },
                { from: 'app', to: 'imds', n: 2, label: 'GET', say: 'The app, running **on** the instance, reaches the link-local endpoint.' },
                { from: 'imds', to: 'v1', n: 3, style: 'danger', label: 'v1: answers', say: 'With **IMDSv1** a simple GET returns the **role\'s temporary credentials**. They leave the instance in the response.' },
                { from: 'imds', to: 'v2', n: 4, style: 'ok', label: 'v2: no token', say: 'With **IMDSv2 required**, the request has no session token, so it is **rejected**.' },
              ],
            },
          },
          {
            t: 'compare', title: 'IMDSv1 vs IMDSv2', cols: ['', 'IMDSv1', 'IMDSv2'], hl: 2, rows: [
              ['How', 'Simple **GET**', '**PUT** for a token (with TTL), then token **header** on every GET'],
              ['SSRF risk', '**Vulnerable**', '**Protected** (SSRF rarely sends a PUT with custom headers)'],
              ['Encryption / auth', 'None', 'Still none. It adds a **handshake**, not real authentication.'],
            ],
          },
          {
            t: 'code', title: 'IMDSv2 in two calls', lang: 'bash', code: 'TOKEN=$(curl -s -X PUT "http://169.254.169.254/latest/api/token" \\\n  -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")\ncurl -s -H "X-aws-ec2-metadata-token: $TOKEN" \\\n  http://169.254.169.254/latest/meta-data/', caption: 'User data is at `/latest/user-data` (not under `meta-data`).',
          },
          {
            t: 'table', title: 'The knobs', cols: ['Setting', 'Effect'], rows: [
              ['**`HttpTokens = required`**', 'Requires IMDSv2. Set per instance, in the launch template, or as an **account-level default** per Region.'],
              ['**`HttpPutResponseHopLimit`**', 'Default **1** keeps **containers** from getting a token. Use **2** if containers need IMDS.'],
              ['**`HttpEndpoint = disabled`**', 'Turns IMDS off entirely. Also breaks role credentials.'],
              ['**`ec2:MetadataHttpTokens`**', 'IAM / **SCP** condition on `RunInstances` to enforce IMDSv2.'],
              ['**`ec2-imdsv2-check`**', 'AWS Config rule that **finds** non-compliant instances (detective).'],
              ['**`aws:EC2InstanceSourceVPC`**', 'Condition keeping instance credentials usable only from the instance\'s own network.'],
            ],
          },
          {
            t: 'numbers', title: 'Limits to know', items: [
              ['169.254.169.254', 'IMDS address: link-local, reachable only from the instance'],
              ['1', 'default `HttpPutResponseHopLimit`: containers get no token'],
              ['2', 'hop limit when containers need IMDS'],
              ['21600 s', 'IMDSv2 token TTL used in the notes\' example, which is also the maximum (6 h)'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Web app flaw led to **stolen role credentials**', 'SSRF against **IMDSv1**. Fix: **require IMDSv2** (patching the app is not enough)'],
              ['Enforce IMDSv2 on **all new** instances', '**SCP / IAM** on `ec2:MetadataHttpTokens` + the **account-level default**'],
              ['Find instances still allowing IMDSv1', 'Config rule **`ec2-imdsv2-check`**'],
              ['Instance credentials used from **outside AWS**', 'GuardDuty **`InstanceCredentialExfiltration.OutsideAWS`**, and `aws:EC2InstanceSourceVPC` to prevent it'],
              ['Containers on the host must not read IMDS', 'Keep **hop limit = 1**'],
              ['Passwords in user data?', 'Never. User data is **not secret** and shares the same endpoint.'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['IMDS is reachable from the internet', '**Link-local** (169.254.169.254): only from inside the instance.'], ['IMDSv2 encrypts or authenticates metadata', 'It only adds a **token handshake** that SSRF cannot easily trigger.'], ['A security group can block the metadata endpoint', 'Link-local traffic is not filtered by SGs. Use **`HttpEndpoint = disabled`** or require v2.'], ['IMDSv2 stops an attacker with a shell on the box', 'No: with OS access they can do the PUT. See the revoke lab in D2.']] },
          { t: 'source', files: ['4. Identity and Access Management.md', '7.1 Exam Quick Recap.md'], sections: ['Instance Metadata', 'IMDSv1 vs IMDSv2', 'Hop Limit'] },
        ],
      },
    ],

    /* ---------- practice content ---------- */
    quiz: [
      { q: 'A mobile game lets players sign in with **Google**. The app must upload screenshots to an S3 bucket using **temporary AWS credentials** scoped to each player, with **no servers to manage**. What should the developer use?', opts: ['A Cognito **user pool** with a Lambda authorizer', 'An IAM user per player with access keys stored in the app', 'IAM Identity Center with Google as the identity source', 'A Cognito **identity pool** with Google as an identity provider'], ans: [3], explain: 'The identity pool exchanges the Google token for temporary credentials by assuming a mapped IAM role. A user pool only returns a JWT. Per-player IAM users with embedded keys are long-lived and cap at 5,000. Identity Center is for the workforce.', topic: 'd4-fed-cognito' },
      { q: 'A company has **60 accounts** in AWS Organizations and **8,000 employees** in Entra ID. Staff must sign in once and choose an account and role, and leavers must **lose access automatically**. Which solution has the **least operational overhead**?', opts: ['A SAML IdP in each account with roles created manually', 'IAM users in every account synced by a script', 'AWS Managed Microsoft AD with a one-way trust in each account', 'IAM Identity Center with Entra ID as the external IdP and SCIM provisioning'], ans: [3], explain: 'Identity Center centralises SSO and permission sets across the Organization, and SCIM syncs users and groups automatically. Per-account SAML and IAM users multiply admin work (and IAM users cap at 5,000). A directory trust does not give console SSO to member accounts.', topic: 'd4-fed-idc' },
      { q: 'A company with **10,000 users** reuses its on-premises Active Directory. The AWS workloads are **mission-critical** and must keep authenticating users even if the **Direct Connect link fails**. They also need **schema extensions**. Which service meets this?', opts: ['AD Connector', 'AWS Managed Microsoft AD with a trust to on-premises AD', 'Simple AD', 'Cognito user pool'], ans: [1], explain: 'Managed Microsoft AD runs a real directory in AWS, so it survives link failure, supports trusts and schema extensions. AD Connector stores nothing and fails with the link. Simple AD (Samba) has no schema extensions or trusts.', topic: 'd4-dir-options' },
      { q: 'A Lambda function generates S3 presigned URLs with a **7-day** expiry for customers. Customers report the links stop working after about **one hour**. What is the most likely cause?', opts: ['S3 presigned URLs cannot exceed one hour', 'The customers\' IP addresses changed', 'Block Public Access is enabled on the bucket', 'The URLs were signed with the Lambda execution role\'s temporary credentials, which expired'], ans: [3], explain: 'A presigned URL dies when the credentials that signed it expire. A role session (about an hour here) overrides the 7-day request. Up to 7 days needs IAM user long-term credentials. BPA is irrelevant to presigned access and URLs are not IP-bound.', topic: 'd4-s3-presigned' },
      { q: 'An S3 bucket policy allows `s3:GetObject` to `"Principal": "*"` on `arn:aws:s3:::example-bucket/*`, yet anonymous requests receive **Access Denied**. What is the most likely cause?', opts: ['Block Public Access is enabled on the bucket or the account', 'The bucket is missing an ACL', 'The identity policy of the anonymous user denies access', 'Versioning is enabled'], ans: [0], explain: 'Block Public Access ignores public grants even when the bucket policy allows them. Anonymous callers have no identity policy, ACLs are legacy, and versioning does not affect access.', topic: 'd4-s3-access' },
      { q: 'Account B\'s bucket policy lets Account A upload objects. The **bucket owner (Account B) cannot read** the objects Account A uploads. What is the simplest long-term fix?', opts: ['Set S3 Object Ownership to **Bucket owner enforced**', 'Enable versioning on the bucket', 'Make the bucket public', 'Attach an ACL for each object after upload'], ans: [0], explain: 'With ACLs enabled the uploading account owns its objects. Bucket owner enforced disables ACLs and makes the bucket owner own every object. Versioning and public access do not change ownership, and per-object ACLs do not scale.', topic: 'd4-s3-crossacct' },
      { q: 'Which **TWO** statements about S3 Object Lock **compliance mode** are true?', opts: ['A retention period can be shortened with `s3:BypassGovernanceRetention`', 'The root user cannot delete a locked object version before retention expires', 'The mode can be switched back to governance after 30 days', 'The retention period can be extended but not shortened', 'A lifecycle expiration rule removes locked versions when the rule period ends'], ans: [1, 3], explain: 'Compliance mode cannot be bypassed by anyone, root included, and retention can only be extended. The bypass permission applies to governance mode only. The mode cannot go back to governance, and lifecycle expiration cannot delete locked versions.', topic: 'd4-s3-lock' },
      { q: 'A web application vulnerability let an attacker steal the **instance role\'s credentials** via **SSRF** to the metadata endpoint. Which **TWO** actions prevent **new** instances from allowing IMDSv1?', opts: ['Write an SCP or IAM policy that denies `ec2:RunInstances` unless `ec2:MetadataHttpTokens` is `required`', 'Add a security group rule blocking 169.254.169.254', 'Set the **account-level default** in each Region to require IMDSv2', 'Deploy the AWS Config rule `ec2-imdsv2-check` and rely on it', 'Move the application\'s secrets into user data'], ans: [0, 2], explain: 'A condition on `ec2:MetadataHttpTokens` enforces v2 at launch, and the account-level default makes new instances require it. The Config rule only detects. Security groups do not filter the link-local endpoint, and user data is not secret.', topic: 'd4-imds' },
      { q: 'Account A\'s role is denied reading objects in Account B\'s bucket. The bucket policy and role policy both allow `s3:GetObject`. The objects use **SSE-KMS with the `aws/s3` AWS managed key**. What must the team do?', opts: ['Add `kms:Decrypt` to the bucket policy', 'Enable Block Public Access', 'Re-encrypt the objects with a **customer managed KMS key** whose key policy allows Account A', 'Share the `aws/s3` key policy with Account A'], ans: [2], explain: 'SSE-KMS adds a third door: the key policy. AWS managed keys have a fixed policy that cannot be shared cross-account, so a customer managed key is required. Bucket policies cannot grant KMS permissions and BPA is irrelevant to named accounts.', topic: 'd4-s3-crossacct' },
      { q: 'A web app needs to authorise calls to an **API Gateway** REST API using the signed-in user\'s token, with **sign-up and MFA** managed for the user base. Which is the best fit?', opts: ['A Cognito identity pool authenticated role', 'A Cognito **user pool** and its JWT with the API Gateway Cognito authorizer', '`sts:AssumeRoleWithSAML`', 'IAM users with access keys'], ans: [1], explain: 'User pools provide sign-up/sign-in, MFA and a JWT that API Gateway validates natively. Identity pools return AWS credentials for AWS services, not API Gateway JWT auth. SAML is for workforce IdPs.', topic: 'd4-fed-cognito' },
      { q: 'Employees sign in through the corporate ADFS portal and must land in the **AWS Management Console**. After ADFS authenticates the user, what receives the **SAML assertion** from the browser?', opts: ['The IAM console endpoint, which validates it directly', 'The AWS **sign-in endpoint** (`signin.aws.amazon.com/saml`), which calls STS and redirects to the console', 'The AWS CLI, which calls `AssumeRole`', 'Amazon Cognito'], ans: [1], explain: 'In the console flow the browser POSTs the assertion to the AWS SAML sign-in endpoint. That endpoint calls STS, builds the sign-in URL and redirects. The CLI path is the programmatic flow, and Cognito is for web identity.', topic: 'd4-fed-saml' },
      { q: 'Compliance requires that **permanently deleting object versions** needs a second factor. Versioning is enabled. What meets the requirement?', opts: ['Enable MFA Delete as an IAM administrator in the console', 'Enable MFA Delete using the bucket owner\'s **root** credentials through the CLI or API', 'Use Object Lock governance mode', 'Add `aws:SecureTransport` to the bucket policy'], ans: [1], explain: 'MFA Delete can only be enabled by the root user through the CLI/API, never the console or IAM users. Governance mode is a retention control, not an MFA requirement, and SecureTransport only enforces HTTPS.', topic: 'd4-s3-lock' },
      { q: 'A user deleted `report.csv` from a **versioned** bucket without specifying a version ID, and now needs it back with the **least effort**. What should be done?', opts: ['Restore from a CloudTrail log', 'Disable versioning', 'Delete the **delete marker**', 'Copy the object from Glacier'], ans: [2], explain: 'A DELETE without a version ID adds a delete marker; the versions remain. Deleting the marker makes the previous version current again. Versioning cannot be disabled, only suspended, and CloudTrail does not store object data.', topic: 'd4-s3-lock' },
      { q: 'Which **TWO** statements about **IAM Identity Center** are correct?', opts: ['Permission sets are created as IAM roles in each assigned member account', 'Several identity sources can be active at the same time', 'SCPs still apply to users who sign in through it', 'Permission sets can be assigned to accounts that are not in an AWS Organization', 'It supports AWS CLI v1 and v2 equally'], ans: [0, 2], explain: 'Each assignment creates an IAM role in the member account, so SCPs apply. Only one identity source is active, assigning permission sets across accounts requires AWS Organizations, and only CLI v2 is supported.', topic: 'd4-fed-idc' },
      { q: 'A backend must let a browser **upload a large file directly to S3** without exposing AWS credentials. The backend authenticates the user first. Which approach fits?', opts: ['Return a **presigned PUT URL**', 'Make the bucket publicly writable', 'Return a CloudFront signed URL for the upload', 'Embed an IAM user\'s access key in the page'], ans: [0], explain: 'Presigned URLs are the S3 mechanism for direct uploads (PUT). CloudFront signed URLs are for serving (download) content, a public bucket removes all control, and embedded keys can be stolen.', topic: 'd4-s3-presigned' },
    ],

    ordering: [
      { title: 'SAML console sign-in', prompt: 'An employee uses the corporate ADFS portal to reach the AWS console. Order the steps.', steps: ['User opens the IdP portal and signs in', 'IdP authenticates the user and returns a SAML assertion to the browser', 'Browser POSTs the assertion to the AWS SAML sign-in endpoint', 'The endpoint calls STS and builds the console sign-in URL', 'Browser is redirected to the AWS console, already signed in'], why: 'The user starts at the **IdP**, and the **AWS sign-in endpoint** (not the user) calls STS.' },
      { title: 'Cognito web identity federation', prompt: 'A mobile app user signs in with Google and reads from S3. Order the exchange.', steps: ['User signs in with Google and gets a Google token', 'App sends the token to the Cognito identity pool', 'Identity pool maps the user to the authenticated IAM role', 'Cognito assumes the role through STS', 'App receives temporary credentials and calls S3 directly'], why: 'IdP token → identity pool → role → **temporary credentials**. A user pool JWT can sit in front of the identity pool.' },
      { title: 'IAM Identity Center setup', prompt: 'Order the lab steps for giving a team access to member accounts.', steps: ['Enable IAM Identity Center in the management account', 'Choose the identity source', 'Create users and groups (or sync them)', 'Create permission sets', 'Assign groups and permission sets to accounts', 'Users sign in at the access portal and pick an account and role'], why: 'Permission sets become **IAM roles** in the assigned accounts.' },
      { title: 'IMDSv2 credential retrieval', prompt: 'A process on an instance fetches the role name and credentials with IMDSv2.', steps: ['PUT to /latest/api/token with a TTL header', 'Receive the session token', 'GET /meta-data/iam/security-credentials/ with the token header', 'Read the role name', 'GET the role name path with the token header to get the credentials'], why: 'A **PUT** first, then the token header on **every** GET. That is what blocks simple SSRF.' },
    ],

    matching: [
      { title: 'Identity service → what it is', pairs: [['AD Connector', 'Proxy to on-premises AD, stores nothing, breaks with the link'], ['Managed Microsoft AD', 'Real AD in AWS: trusts, schema extensions, survives link failure'], ['Cognito user pool', 'Sign-up / sign-in, MFA, JWT'], ['Cognito identity pool', 'Temporary AWS credentials and a guest role'], ['IAM Identity Center', 'Workforce SSO across Organization accounts via permission sets'], ['SAML federation', 'AssumeRoleWithSAML into a single account'] ] },
      { title: 'S3 protection vocabulary', pairs: [['Governance mode', 'Bypass with s3:BypassGovernanceRetention + header'], ['Compliance mode', 'Not even root can delete, retention can only grow'], ['Legal hold', 'ON/OFF flag with no expiry'], ['Bucket default retention', 'Applies to new uploads only, never legal hold'], ['MFA Delete', 'Root-only, CLI/API, needs versioning'], ['Delete marker', 'Hides a key while every version remains']] },
      { title: 'S3 Object Ownership', pairs: [['Bucket owner enforced', 'ACLs disabled, bucket owner always owns objects'], ['Bucket owner preferred', 'Owner only if upload sets bucket-owner-full-control'], ['Object writer', 'Uploading account always owns the object'], ['bucket-owner-full-control', 'Canned ACL giving the bucket owner control of an upload']] },
    ],

    flashcards: [
      { q: 'Managed Microsoft AD size limits?', a: '**Standard ≈ 30,000** objects, **Enterprise ≈ 500,000**. Always **2 DCs in 2 AZs**.', topic: 'd4-dir-options' },
      { q: 'What do AD Connector Small / Large control?', a: '**Compute capacity** (request throughput), **not** a user limit. Deploy several to spread load.', topic: 'd4-dir-options' },
      { q: 'AssumeRoleWithSAML vs AssumeRoleWithWebIdentity?', a: '**SAML** = workforce IdPs (ADFS, Okta, AD). **Web identity** = Google, Facebook, Cognito.', topic: 'd4-fed-choose' },
      { q: 'Which two conditions does the Cognito authenticated role trust policy check?', a: '`cognito-identity.amazonaws.com:aud` = your **pool ID** and `...:amr` = **authenticated**.', topic: 'd4-fed-cognito' },
      { q: 'How long can a SAML session last?', a: '**15 minutes to 12 hours**, capped by the role\'s `MaxSessionDuration`.', topic: 'd4-fed-saml' },
      { q: 'What does IAM Identity Center require, and which CLI?', a: '**AWS Organizations** (enabled from the management account). **AWS CLI v2** only.', topic: 'd4-fed-idc' },
      { q: 'Maximum presigned URL lifetime and with what credentials?', a: '**7 days (604,800 s)**, only with **IAM user long-term credentials**. Role credentials cap it at the session.', topic: 'd4-s3-presigned' },
      { q: 'Does creating a presigned URL check permissions?', a: '**No.** Signing is local. Permissions are checked **live on every use**, as the **signer**.', topic: 'd4-s3-presigned' },
      { q: 'Bucket policy size and count limits?', a: '**One** policy per bucket, **20 KB**.', topic: 'd4-s3-access' },
      { q: '`s3:ListBucket` vs `s3:GetObject` resource ARN?', a: '`arn:aws:s3:::bucket` for **ListBucket**, `arn:aws:s3:::bucket/*` for **GetObject**.', topic: 'd4-s3-access' },
      { q: '`aws:SourceIp` breaks over which endpoint type, and what replaces it?', a: '**Gateway VPC endpoints**. Use `aws:SourceVpce` or `aws:VpcSourceIp`.', topic: 'd4-s3-access' },
      { q: 'Condition keys for HTTPS, encryption on upload, and org-only access?', a: '`aws:SecureTransport`, `s3:x-amz-server-side-encryption`, `aws:PrincipalOrgID`.', topic: 'd4-s3-access' },
      { q: 'Which Block Public Access level wins?', a: 'The **account-level** setting overrides and applies to every bucket. Default **on** for new buckets.', topic: 'd4-s3-access' },
      { q: 'How are ACL grantees identified cross-account?', a: 'By **canonical user ID**, not the account ID or an ARN.', topic: 'd4-s3-crossacct' },
      { q: 'What is the default Object Ownership for new buckets (since April 2023)?', a: '**Bucket owner enforced**: ACLs disabled.', topic: 'd4-s3-crossacct' },
      { q: 'Which permission sets or removes a legal hold?', a: '**`s3:PutObjectLegalHold`**.', topic: 'd4-s3-lock' },
      { q: 'Can versioning return to Disabled?', a: '**No.** Disabled → Enabled → Suspended (and back to Enabled). "Off" means Suspended.', topic: 'd4-s3-lock' },
      { q: 'What does `HttpPutResponseHopLimit` default to and why?', a: '**1**: stops **containers** (one extra hop) from getting an IMDSv2 token. Use 2 if they need IMDS.', topic: 'd4-imds' },
      { q: 'GuardDuty finding for instance credentials used outside AWS?', a: '`UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` (`.InsideAWS` = used from another AWS account). Prevent with `aws:EC2InstanceSourceVPC`.', topic: 'd4-imds' },
    ],
  });
})();
