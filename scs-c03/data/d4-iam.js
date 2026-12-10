/* ============================================================
   D4 — Identity and Access Management (20%)  ·  PART A
   Source: 4. Identity and Access Management.md (lines ~207-1102)
           + 4.1 Lab - Permission Boundary.md
           + 7.1 Exam Quick Recap.md (Policy Evaluation, Roles/STS)
   Part B (Directory Service, federation, S3 security, IMDS) is
   written by data/d4b-federation-s3.js via SCS.extendDomain.
   Two topics are marked gap:true (Access Analyzer, Policy Simulator).
   ============================================================ */
(function () {
  'use strict';

  /* =========================================================
     WIDGET 1: policy evaluation simulator
     ========================================================= */
  SCS.registerWidget('d4-eval-sim', function (box) {
    const { h } = SCS;
    const CFG = [
      { k: 'scp', name: 'SCP', sub: 'caller side · Organizations', type: 'g' },
      { k: 'rcp', name: 'RCP', sub: 'resource side · Organizations', type: 'g' },
      { k: 'idp', name: 'Identity policy', sub: 'attached to the caller', type: 'a' },
      { k: 'res', name: 'Resource policy', sub: 'on the resource (bucket, key…)', type: 'a' },
      { k: 'bnd', name: 'Permissions boundary', sub: 'on the caller (user or role)', type: 'g' },
      { k: 'ses', name: 'Session policy', sub: 'passed in AssumeRole', type: 'g' },
    ];
    const OPT = {
      g: [['off', 'Not set'], ['allow', 'Allows it'], ['block', 'Set, but no allow'], ['deny', 'Explicit Deny']],
      a: [['off', 'Silent'], ['allow', 'Allows it'], ['deny', 'Explicit Deny']],
    };
    const NAME = { scp: 'SCP', rcp: 'RCP', idp: 'Identity policy', res: 'Resource policy', bnd: 'Permissions boundary', ses: 'Session policy' };
    const COL = { off: null, allow: 'var(--good)', block: 'var(--warn)', deny: 'var(--bad)' };
    const base = () => ({ scope: 'same', target: 'role', scp: 'off', rcp: 'off', idp: 'allow', res: 'off', bnd: 'off', ses: 'off' });
    let s = base();
    const PRE = [
      ['SCP has no allow for it', { scp: 'block' }],
      ['Admin policy + tight boundary', { bnd: 'block' }],
      ['Allow in identity, Deny in bucket policy', { res: 'deny' }],
      ['Bucket policy names the USER (boundary blocks)', { idp: 'off', res: 'allow', target: 'user', bnd: 'block' }],
      ['Bucket policy names the ROLE ARN (boundary blocks)', { idp: 'off', res: 'allow', target: 'role', bnd: 'block' }],
      ['Cross-account: only the bucket policy allows', { scope: 'cross', idp: 'off', res: 'allow' }],
      ['Cross-account: both sides allow', { scope: 'cross', res: 'allow' }],
    ];

    function evaluate() {
      const steps = []; let verdict = null; let why = '';
      const add = (ok, name, text) => steps.push({ ok, name, text });
      const stop = (name, text) => { add(false, name, text); verdict = false; why = text; };
      const cross = s.scope === 'cross';

      const dk = CFG.map((c) => c.k).filter((k) => s[k] === 'deny');
      if (dk.length) { stop('1 · Explicit Deny?', 'Yes, in the ' + dk.map((k) => NAME[k]).join(' and ') + '. An explicit Deny beats every Allow. Evaluation stops here.'); return { steps, verdict, why }; }
      add(true, '1 · Explicit Deny?', 'None in any policy. Continue.');

      if (s.rcp === 'block') { stop('2 · RCP', 'An RCP applies to the resource but does not allow this request. RCPs are a ceiling on the resource side.'); return { steps, verdict, why }; }
      add(true, '2 · RCP', s.rcp === 'off' ? 'No RCP in play: nothing limits the resource side.' : 'RCP allows it.');

      if (s.scp === 'block') { stop('3 · SCP', 'An SCP applies to the caller\'s account but does not allow this request. SCPs are a ceiling on principals and never grant.'); return { steps, verdict, why }; }
      add(true, '3 · SCP', s.scp === 'off' ? 'No SCP in play: nothing limits the principal side.' : 'SCP allows it.');

      if (!cross && s.res === 'allow' && s.target === 'user') {
        add(true, '4 · Resource policy', 'Same account, and the policy names the IAM user (or the role-SESSION ARN) directly. That Allow is enough by itself. The boundary and session policy do NOT limit it.');
        add(null, '5-7 · Identity, boundary, session', 'Skipped: not needed for this grant.');
        return { steps, verdict: true, why: 'Same-account resource policy naming the user/session ARN is sufficient, and boundaries do not limit it.' };
      }

      if (cross) {
        if (s.idp !== 'allow') { stop('4 · Identity policy (caller\'s account)', 'Cross-account needs BOTH sides. The caller\'s own identity policy does not allow it.'); return { steps, verdict, why }; }
        add(true, '4 · Identity policy (caller\'s account)', 'Allows the action on the other account\'s resource.');
        if (s.res !== 'allow') { stop('5 · Resource policy (other account)', 'The resource\'s policy does not allow the caller. A cross-account request needs the resource side to say yes too.'); return { steps, verdict, why }; }
        add(true, '5 · Resource policy (other account)', 'Allows the caller\'s principal or account.');
      } else {
        const viaId = s.idp === 'allow'; const viaRes = s.res === 'allow';
        if (!viaId && !viaRes) { stop('4 · Any grant?', 'Nothing allows it. Every request starts as an implicit deny, and SCP/RCP/boundary never grant.'); return { steps, verdict, why }; }
        add(true, '4 · Grant', viaId ? 'The identity policy allows it.' : 'The resource policy names the ROLE ARN, which counts as the grant, but it is still subject to the boundary and session policy.');
      }

      if (s.bnd === 'block') { stop('6 · Permissions boundary', 'A boundary is set and does not allow this action. Effective permissions = identity policy ∩ boundary.'); return { steps, verdict, why }; }
      add(true, '6 · Permissions boundary', s.bnd === 'off' ? 'No boundary set: no limit.' : 'Boundary allows it.');
      if (s.ses === 'block') { stop('7 · Session policy', 'A session policy was passed and does not allow this action. It can only narrow the session.'); return { steps, verdict, why }; }
      add(true, '7 · Session policy', s.ses === 'off' ? 'No session policy: no limit.' : 'Session policy allows it.');
      return { steps, verdict: true, why: 'Granted, no explicit Deny, and every ceiling that is set allows it.' };
    }

    function chip(k, v, label) {
      const b = h('button', { class: 'chip' + (s[k] === v ? ' on' : ''), onclick: () => { s[k] = v; draw(); } }, label);
      if (COL[v]) b.style.setProperty('--dc', COL[v]);
      return b;
    }
    function draw() {
      const r = evaluate();
      const showTarget = s.scope === 'same' && s.res === 'allow';
      SCS.clear(box).append(
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } },
          h('span', { class: 'muted' }, 'Scenario:'),
          h('button', { class: 'chip' + (s.scope === 'same' ? ' on' : ''), onclick: () => { s.scope = 'same'; draw(); } }, 'Same account'),
          h('button', { class: 'chip' + (s.scope === 'cross' ? ' on' : ''), onclick: () => { s.scope = 'cross'; draw(); } }, 'Cross-account (A → B)')),
        h('div', { style: { display: 'grid', gap: '8px', margin: '12px 0' } }, CFG.map((c) => h('div', { style: { display: 'grid', gridTemplateColumns: 'minmax(170px, 230px) 1fr', gap: '10px', alignItems: 'center' } },
          h('div', null, h('strong', null, c.name), h('div', { class: 'hint', style: { marginTop: 0 } }, c.sub)),
          h('div', { class: 'btnrow wrap', style: { margin: 0, gap: '6px' } }, OPT[c.type].map(([v, l]) => chip(c.k, v, l)))))),
        showTarget ? h('div', { class: 'btnrow wrap', style: { margin: '0 0 10px' } }, h('span', { class: 'muted' }, 'The resource policy\'s Principal is:'),
          h('button', { class: 'chip' + (s.target === 'user' ? ' on' : ''), onclick: () => { s.target = 'user'; draw(); } }, 'IAM user ARN / role-session ARN'),
          h('button', { class: 'chip' + (s.target === 'role' ? ' on' : ''), onclick: () => { s.target = 'role'; draw(); } }, 'Role ARN')) : null,
        h('div', { style: { fontSize: '22px', fontWeight: '800', color: r.verdict ? 'var(--good)' : 'var(--bad)', margin: '4px 0 6px' } }, r.verdict ? '✓ ALLOWED' : '✗ DENIED'),
        h('div', { class: 'sim-log', html: SCS.mdi('**Why:** ' + r.why) }),
        h('table', { class: 'sim-t' }, h('thead', null, h('tr', null, ['Check', 'Outcome'].map((x) => h('th', null, x)))),
          h('tbody', null, r.steps.map((x) => h('tr', null, h('td', { style: { whiteSpace: 'nowrap' } }, x.name), h('td', { class: x.ok === true ? 'sim-ok' : x.ok === false ? 'sim-no' : 'muted', style: { fontWeight: '500' }, html: (x.ok === true ? '✓ ' : x.ok === false ? '✗ ' : '– ') + SCS.mdi(x.text) }))))),
        h('div', { class: 'btnrow wrap' }, h('span', { class: 'muted' }, 'Try:'), PRE.map(([l, p]) => h('button', { class: 'btn sm', onclick: () => { s = Object.assign(base(), p); draw(); } }, l)), h('button', { class: 'btn sm ghost', onclick: () => { s = base(); draw(); } }, '↺ Reset')));
    }
    draw();
  });

  /* =========================================================
     WIDGET 2: policy reader (predict, then reveal)
     ========================================================= */
  SCS.registerWidget('d4-policy-reader', function (box) {
    const { h } = SCS;
    const SETS = [
      {
        tab: 'Ex 1 · time window',
        lead: 'Attached to a user. **Allowed or denied?**',
        code: ['{ "Statement": [', '  { "Effect": "Allow",', '    "Action": ["s3:PutObject","s3:PutObjectAcl","s3:GetObject","s3:GetObjectAcl","s3:DeleteObject"],', '    "Resource": "arn:aws:s3:::holidaygifts/*" },', '  { "Effect": "Deny",', '    "Action": ["s3:GetObject","s3:GetObjectAcl"],', '    "Resource": "arn:aws:s3:::holidaygifts/*",', '    "Condition": {', '      "DateGreaterThan": {"aws:CurrentTime": "2022-12-01T00:00:00Z"},', '      "DateLessThan":    {"aws:CurrentTime": "2022-12-25T06:00:00Z"} } }', '] }'].join('\n'),
        items: [
          ['20 Nov · `s3:GetObject` on `holidaygifts/a.png`', true, 'Outside the window, so the Deny\'s condition is false. The Allow applies.'],
          ['15 Dec · `s3:GetObject` on `holidaygifts/a.png`', false, 'Inside the window: **explicit Deny beats Allow**.'],
          ['15 Dec · `s3:DeleteObject` on `holidaygifts/a.png`', true, 'A deny only affects the **actions it lists**. Delete isn\'t listed.'],
          ['20 Dec · `s3:PutObject` on `holidaygifts/b.png`', true, 'Put isn\'t in the Deny statement.'],
          ['15 Dec · `s3:GetObjectAcl` on `holidaygifts/a.png`', false, 'Listed in the Deny, and the date is inside the window.'],
          ['2 Jan · `s3:GetObject` on `holidaygifts/a.png`', true, 'The window ended on 25 Dec 06:00 UTC.'],
        ],
      },
      {
        tab: 'Ex 2 · region deny (NotAction)',
        lead: 'This Deny is attached as an SCP. Assume **another policy allows everything**. Is the request allowed?',
        code: ['{ "Statement": [{', '  "Sid": "DenyNonApprovedRegions",', '  "Effect": "Deny",', '  "NotAction": ["cloudfront:*","iam:*","route53:*","support:*"],', '  "Resource": "*",', '  "Condition": { "StringNotEquals": {', '    "aws:RequestedRegion": ["ap-southeast-2","eu-west-1"] } }', '}] }'].join('\n'),
        items: [
          ['`ec2:RunInstances` in us-east-1', false, 'Region not approved and EC2 is not in `NotAction`: the Deny matches.'],
          ['`ec2:RunInstances` in ap-southeast-2', true, 'Approved region: the condition is false, so the Deny doesn\'t apply.'],
          ['`iam:CreateUser` (called via us-east-1)', true, 'IAM is in `NotAction`, so the Deny doesn\'t apply. (Global service.)'],
          ['`lambda:CreateFunction` in eu-central-1', false, '`NotAction` means **everything except** the list, so Lambda is covered.'],
          ['`cloudfront:CreateDistribution` (us-east-1)', true, 'CloudFront is in `NotAction`.'],
          ['`s3:CreateBucket` in eu-west-1', true, 'Approved region. (Still needs an Allow elsewhere: this policy never grants.)'],
        ],
      },
      {
        tab: 'Ex 3 · home folder',
        lead: 'Attached to every IAM user. Caller is **alice**. Allowed or denied?',
        code: ['{ "Statement": [', '  { "Effect": "Allow", "Action": ["s3:ListAllMyBuckets","s3:GetBucketLocation"], "Resource": "*" },', '  { "Effect": "Allow", "Action": "s3:ListBucket",', '    "Resource": "arn:aws:s3:::cl-animals4life",', '    "Condition": { "StringLike": { "s3:prefix": ["", "home/", "home/${aws:username}/*"] } } },', '  { "Effect": "Allow", "Action": "s3:*",', '    "Resource": ["arn:aws:s3:::cl-animals4life/home/${aws:username}",', '                 "arn:aws:s3:::cl-animals4life/home/${aws:username}/*"] }', '] }'].join('\n'),
        items: [
          ['`s3:ListAllMyBuckets`', true, 'Statement 1, account-level action on `*`.'],
          ['`s3:ListBucket` with prefix `home/`', true, 'Statement 2 allows the `home/` prefix. Alice can see the folder **names**, not inside others.'],
          ['`s3:ListBucket` with prefix `home/bob/`', false, 'Doesn\'t match `""`, `home/` or `home/alice/*`. Implicit deny.'],
          ['`s3:GetObject` on `home/alice/cat.png`', true, 'Statement 3: `s3:*` on her own folder\'s objects.'],
          ['`s3:PutObject` on `home/bob/x.txt`', false, 'No statement allows Bob\'s objects. Implicit deny.'],
          ['`s3:GetObject` on `public/logo.png`', false, 'Nothing allows `public/`. Implicit deny.'],
        ],
      },
    ];
    let cur = 0; let ans = {};
    const key = (i) => cur + ':' + i;
    function draw() {
      const set = SETS[cur]; const keys = set.items.map((_, i) => key(i)); const done = keys.filter((k) => ans[k] != null); const right = done.filter((k) => ans[k] === set.items[+k.split(':')[1]][1]);
      SCS.clear(box).append(
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, SETS.map((x, i) => h('button', { class: 'chip' + (i === cur ? ' on' : ''), onclick: () => { cur = i; draw(); } }, x.tab)), h('span', { class: 'push muted' }, 'Score: ' + right.length + ' / ' + done.length + ' answered')),
        h('pre', { class: 'code' }, h('code', null, set.code)),
        h('p', { class: 'muted', html: SCS.mdi(set.lead) }),
        h('div', { style: { display: 'grid', gap: '8px' } }, set.items.map((it, i) => {
          const a = ans[key(i)]; const shown = a != null; const ok = shown && a === it[1];
          return h('div', { style: { display: 'grid', gridTemplateColumns: '1fr auto', gap: '10px', alignItems: 'center', padding: '8px 12px', background: 'var(--panel2)', borderRadius: '9px', borderLeft: '3px solid ' + (shown ? (ok ? 'var(--good)' : 'var(--bad)') : 'var(--line)') } },
            h('div', null, h('div', { html: SCS.mdi(it[0]) }), shown ? h('div', { class: 'hint', html: SCS.mdi((ok ? '✓ ' : '✗ Answer: ' + (it[1] ? 'ALLOWED. ' : 'DENIED. ')) + it[2]) }) : null),
            h('div', { class: 'btnrow', style: { margin: 0, gap: '6px' } },
              h('button', { class: 'btn sm good', disabled: shown, onclick: () => { ans[key(i)] = true; draw(); } }, 'Allowed'),
              h('button', { class: 'btn sm bad', disabled: shown, onclick: () => { ans[key(i)] = false; draw(); } }, 'Denied')));
        })),
        h('div', { class: 'btnrow' }, h('button', { class: 'btn sm ghost', onclick: () => { ans = {}; draw(); } }, '↺ Reset all answers')));
    }
    draw();
  });

  /* =========================================================
     WIDGET 3: permissions boundary calculator
     ========================================================= */
  SCS.registerWidget('d4-boundary-calc', function (box) {
    const { h } = SCS;
    const SV = ['S3', 'EC2', 'CloudWatch', 'IAM', 'KMS', 'Lambda'];
    let idp, bnd, rp;
    const setP = (i, b) => { idp = new Set(i); bnd = new Set(b); rp = false; draw(); };
    const tog = (set, v) => { set.has(v) ? set.delete(v) : set.add(v); draw(); };
    const cell = (set, v, yes) => h('button', { class: 'btn sm ' + (set.has(v) ? 'good' : 'ghost'), onclick: () => tog(set, v) }, set.has(v) ? yes : '— none');
    function draw() {
      SCS.clear(box).append(
        h('p', { class: 'muted' }, 'Click a cell to toggle what the **identity policy** grants and what the **permissions boundary** allows. The effective permission is the **intersection**. A boundary never grants.'),
        h('table', { class: 'sim-t' }, h('thead', null, h('tr', null, ['Service', 'Identity policy', 'Boundary', 'Effective'].map((x) => h('th', null, x)))),
          h('tbody', null, SV.map((v) => {
            const a = idp.has(v); const b = bnd.has(v); const bypass = rp && v === 'S3';
            const ok = (a && b) || bypass;
            const why = bypass ? 'bucket policy names the user directly: boundary doesn\'t limit it' : a && b ? 'both allow' : a ? 'boundary is silent: implicit deny' : b ? 'boundary never grants: nothing allows it' : 'nothing allows it';
            return h('tr', null, h('td', null, h('strong', null, v)), h('td', null, cell(idp, v, '✓ allows')), h('td', null, cell(bnd, v, '✓ allows')), h('td', { class: ok ? 'sim-ok' : 'sim-no' }, (ok ? '✓ ALLOWED' : '✗ denied') + ' ', h('span', { class: 'muted', style: { fontWeight: '400' } }, '(' + why + ')')));
          }))),
        h('div', { class: 'btnrow wrap' },
          h('button', { class: 'chip' + (rp ? ' on' : ''), onclick: () => { rp = !rp; draw(); } }, (rp ? '☑' : '☐') + ' An S3 bucket policy names this IAM user directly'),
          h('span', { class: 'hint' }, 'Same account only. Resource policies naming the user (or a role session) are not limited by the boundary.')),
        h('div', { class: 'btnrow wrap' }, h('span', { class: 'muted' }, 'Presets:'),
          h('button', { class: 'btn sm', onclick: () => setP(SV, ['S3', 'EC2', 'CloudWatch']) }, 'Raja: AdministratorAccess + user boundary'),
          h('button', { class: 'btn sm', onclick: () => setP(['EC2', 'S3', 'IAM', 'CloudWatch'], ['EC2', 'S3']) }, 'Notes example: EC2·S3·IAM·CW vs EC2·S3'),
          h('button', { class: 'btn sm', onclick: () => setP([], SV) }, 'Boundary only, no identity policy'),
          h('button', { class: 'btn sm ghost', onclick: () => setP([], []) }, 'Clear')));
    }
    setP(SV, ['S3', 'EC2', 'CloudWatch']);
  });

  /* =========================================================
     DOMAIN
     ========================================================= */
  SCS.registerDomain({
    id: 'd4',
    tagline: 'Who can do what. Learn the evaluation logic cold: explicit deny first, then every ceiling (SCP, RCP, boundary, session policy) must allow, then one grant is enough in the same account but both sides are needed across accounts. Roles and STS replace long-term keys.',

    overview: [
      {
        t: 'mindmap', title: 'Domain 4 at a glance (this half + the federation / S3 half)', center: 'IAM and access control', branches: [
          { label: 'Identities and roles', children: [{ label: 'Users / groups', note: 'IAM users cap at **5,000**. Groups: no nesting, not principals, max 10 per user.' }, { label: 'Roles + trust policy', note: '**Trust = who** can assume. **Permissions = what** it can do.' }, { label: 'STS', note: 'Temporary credentials. Role chaining caps the session at **1 h**.' }, { label: 'SLR · PassRole', note: 'AWS defines SLRs. Restrict `iam:PassRole` to stop privilege escalation.' }] },
          { label: 'Policy evaluation', children: [{ label: 'Explicit Deny wins', note: 'Any Deny, in any policy, ends it.' }, { label: 'SCP / RCP', note: 'SCP limits **principals**. RCP limits **resources**. Neither grants.' }, { label: 'Boundary / session', note: 'Ceilings on identity permissions. Neither grants.' }, { label: 'Same vs cross-account', note: 'Same: identity **or** resource policy. Cross: **both** sides.' }] },
          { label: 'Analysis (gap)', children: [{ label: 'Access Analyzer', note: 'Finds external and unused access, validates and generates policies.' }, { label: 'Policy Simulator', note: 'Predicts the result of a specific request against policies.' }] },
          { label: 'Directory and federation (part B)', children: ['AWS Managed Microsoft AD', 'AD Connector', 'SAML / AssumeRoleWithSAML', 'OIDC / Cognito pools', 'IAM Identity Center + SCIM'] },
          { label: 'S3 access (part B)', children: ['Presigned URLs', 'Bucket policy / Block Public Access', 'Cross-account S3', 'Access points'] },
          { label: 'S3 data safety (part B)', children: [{ label: 'Object Lock', note: 'Compliance mode: **nobody**, not even root, can override. Governance: special permission.' }, 'Legal hold', 'Versioning + MFA Delete'] },
          { label: 'Instance metadata (part B)', children: [{ label: 'IMDSv2', note: 'Session-token based. Require it with `HttpTokens = required`.' }, 'SSRF credential theft'] },
        ],
      },
      {
        t: 'cards', title: 'Quick check: tap to flip', items: [
          { front: 'Identity policy **Allows** `s3:GetObject`, the permissions boundary **doesn\'t mention S3**. Result?', back: '**Denied.** The boundary never grants; absence in the boundary = implicit deny.' },
          { front: 'Cross-account: bucket policy allows account A, A\'s role has **no** identity policy. Result?', back: '**Denied.** Cross-account needs **both** sides.' },
          { front: 'Who can assume a role: trust policy or permissions policy?', back: 'The **trust policy**. Permissions policy = what the role can do.' },
          { front: 'Session ended after 1 h though MaxSessionDuration is 12 h?', back: '**Role chaining** caps the session at 1 h.' },
          { front: 'One policy, each user sees only `home/<their name>/`?', back: '`${aws:username}` (IAM users only). Roles: `${aws:userid}` or principal tags.' },
        ],
      },
    ],

    topics: [
      /* ============ 1. identities ============ */
      {
        id: 'd4-identities', title: 'IAM identities: users, groups, roles', difficulty: 1,
        summary: 'Which identity type fits which scenario, and the facts the exam hides in the details (limits, groups are not principals).',
        tags: ['users', 'groups', 'roles', 'limits'],
        blocks: [
          {
            t: 'overview',
            what: '**IAM** (Identity and Access Management) decides **who** can do **what** in an AWS account, and it has three building blocks. An **IAM user** is an identity for **one person or application** that needs **long-term** access: a password for the console and/or access keys for the CLI and SDKs. An **IAM group** is only a **container of users**, so you attach permissions once instead of per user. An **IAM role** is an identity with **no password and no keys** that a trusted principal **assumes** to receive **temporary** credentials.',
            why: 'Long-term keys leak and need rotating, so AWS now recommends roles for nearly everything; groups just save you repeating the same permissions on every user.',
            how: [
              'A **principal** (the thing making the request) signs a request with its credentials.',
              'AWS **authenticates** it ("who are you?"): password, access keys, or temporary credentials.',
              'AWS **authorizes** it ("what may you do?"): it evaluates every policy that applies (the identity\'s own, its groups\', resource policies).',
              'Users and groups hold permissions; a role is **assumed** and hands out expiring credentials instead.',
              'Every resource has an **ARN**, the unique name you put in the policy\'s `Resource`.',
            ],
            recall: 'Prefer roles over users: users carry long-term keys, groups only organise users and are not principals, and roles give temporary credentials to whoever their trust policy names.',
            terms: [
              ['Principal', 'Anything that can make a request to AWS: an IAM user, a role session, an AWS service, a federated user, or a whole account (in resource policies)'],
              ['ARN', 'Amazon Resource Name, the unique ID of a resource: `arn:partition:service:region:account-id:resource`, e.g. `arn:aws:s3:::catgifs`'],
              ['Long-term credentials', 'A password or access key + secret that stays valid until you change or delete it'],
              ['Temporary credentials', 'Key, secret and session token issued by STS that expire on their own (what roles use)'],
              ['Authentication vs authorization', 'Authentication proves who you are; authorization (policies) decides what you can do'],
            ],
            related: [['d4-roles', 'roles in depth'], ['d4-policy-basics', 'what the policies say'], ['d4-sts', 'where temporary credentials come from'], ['d4-fed-choose', 'when 5,000 users is not enough']],
          },
          {
            t: 'decision', title: 'Which construct do I use?', start: 'q', nodes: {
              q: { q: 'Who or what needs access to AWS?', opts: [{ l: 'Code on EC2 / Lambda / ECS / EKS', to: 'svc' }, { l: 'People or workloads in another AWS account', to: 'xa' }, { l: 'Employees with a corporate directory (AD, Okta, Entra ID)', to: 'wf' }, { l: 'Millions of mobile / web app users (social login)', to: 'app' }, { l: 'Several people who need identical permissions', to: 'grp' }, { l: 'A legacy tool that only supports static keys', to: 'usr' }] },
              svc: { answer: 'IAM role', why: 'EC2: instance role via an instance profile. Lambda: execution role. ECS: task role. EKS: Pod Identity / IRSA. Temporary STS credentials, nothing stored in code.' },
              xa: { answer: 'Cross-account role + sts:AssumeRole', why: 'One role in the target account trusts your account. 500 users can share it. Don\'t create duplicate IAM users.' },
              wf: { answer: 'Federation: IAM Identity Center (or SAML) + a role', why: 'Employees sign in with corporate credentials and assume a role. No IAM users to sync.' },
              app: { answer: 'Amazon Cognito (identity pool) + a role', why: 'You can\'t create 5 million IAM users (the limit is 5,000). Users sign in with Google/Apple/Facebook and get temporary credentials.' },
              grp: { answer: 'IAM group', why: 'An admin convenience for **users**: attach once, everyone inherits. Not an identity: no credentials, can\'t be a Principal, no nesting.' },
              usr: { answer: 'IAM user, with rotated access keys', why: 'The last resort. Long-term credentials leak and need rotation. AWS recommends avoiding IAM users.' },
            },
          },
          {
            t: 'compare', title: 'User vs group vs role', cols: ['Feature', 'User', 'Group', 'Role'], hl: 3, rows: [
              ['Is an identity', 'Yes', '**No**', 'Yes'],
              ['Has credentials', 'Long-term (password, access keys)', '**None**', 'Temporary (STS) only'],
              ['Can be a `Principal`', 'Yes', '**No**', 'Yes'],
              ['Can have policies', 'Yes', 'Yes (managed + inline)', 'Yes (trust + permissions)'],
              ['Can sign in', 'Yes', 'No', 'No: it is **assumed**'],
              ['Can contain / be nested', '–', '**Users only. No nesting.**', 'Assumed by many principals'],
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['5,000', 'IAM users per account (default quota)'], ['10', 'groups per user'], ['300', 'groups per account (default)']] },
          { t: 'callout', kind: 'memo', title: 'The rule', md: '**Before creating an access key, ask whether a role can do the job.** Roles give expiring credentials, no rotation and nothing to leak from a config file. A user\'s permissions are the **union** of own + group policies; one explicit Deny anywhere still wins.' },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['App on EC2 needs to read S3: where do the credentials come from?', '**Instance role** (via an instance profile). Never keys in a config file.'],
              ['Name a group as the `Principal` in a bucket policy', '**Not possible**: groups aren\'t principals.'],
              ['6,000 employees need AWS access', '**Federation** (Identity Center / SAML). IAM users are capped at **5,000** by default.'],
              ['Helpdesk is read-only normally, admin during incidents', '**Break-glass role** assumed on demand; every use is logged in CloudTrail.'],
              ['Put a role or another group inside a group', '**Neither**: groups hold users only and can\'t be nested.'],
              ['A user logs in with a password but can do nothing', '**Authentication ≠ authorization**: policies decide.'],
              ['What does the CLI use to authenticate an IAM user?', '**Access keys** (or temporary credentials), not username and password.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Group permissions override user permissions', 'All policies are **combined**; explicit Deny wins regardless of source.'],
              ['Groups can log in or assume roles', 'A group has no credentials and isn\'t an identity.'],
              ['IAM users are recommended for EC2 instances', 'Use an **instance role**.'],
              ['100,000 IAM users in one account is fine', '**5,000** is the default account quota. Federate.'],
            ],
          },
          { t: 'source', files: ['4. Identity and Access Management.md'], sections: ['IAM Users and ARNs', 'IAM Groups', 'IAM Roles', 'When to use IAM Roles'] },
        ],
      },

      /* ============ 2. policy basics ============ */
      {
        id: 'd4-policy-basics', title: 'Identity policies, ARNs, managed vs inline', difficulty: 1,
        summary: 'Statement anatomy, Deny > Allow > implicit deny, and why bucket and bucket/* are different resources.',
        tags: ['policy', 'ARN', 'managed', 'inline'],
        blocks: [
          {
            t: 'overview',
            what: 'An **identity policy** is a **JSON document attached to a user, group or role** that says **which actions** the identity may perform **on which resources**. It does nothing until it is attached. Each **statement** has an **Effect** (Allow or Deny), an **Action**, a **Resource** and an optional **Condition**. Policies are either **managed** (a standalone object that you attach to many identities, written by AWS or by you) or **inline** (embedded in a single identity and deleted with it).',
            why: 'A new identity can do nothing by default. Policies are how you grant exactly the access someone needs, in one reusable place that you change once.',
            how: [
              'Write a policy (or pick an AWS managed one) and attach it to a user, group or role.',
              'On each request AWS gathers **every** policy that applies (the identity\'s, its groups\', resource policies). It does not stop at the first match.',
              'Any **explicit Deny** wins; otherwise any **explicit Allow** grants; otherwise it is an **implicit deny**.',
              'The `Resource` is an **ARN**. A bucket and its objects are different ARNs (`bucket` vs `bucket/*`).',
            ],
            recall: 'Explicit Deny beats Allow, Allow beats nothing; prefer managed policies, and remember `bucket` and `bucket/*` are two different resources.',
            terms: [
              ['Statement', 'One permission rule inside a policy: Effect + Action + Resource (+ Condition)'],
              ['ARN', 'Amazon Resource Name: the unique ID of a resource, `arn:partition:service:region:account-id:resource`'],
              ['Implicit deny', 'The default: if nothing allows a request, it is refused'],
            ],
            needs: [['d4-identities', 'policies attach to these']],
            related: [['d4-eval-logic', 'the full decision order'], ['d4-policy-reading', 'practise on real policies']],
          },
          {
            t: 'mindmap', title: 'Anatomy of an IAM policy', center: 'IAM policy', branches: [
              { label: 'Statement', children: [{ label: 'Effect', note: 'Only **Allow** or **Deny**.' }, { label: 'Action / NotAction', note: 'e.g. `s3:GetObject`, `ec2:*`. `NotAction` = everything **except** the list.' }, { label: 'Resource', note: 'An ARN or `*`. Bucket vs object ARNs differ.' }, { label: 'Condition', note: 'Optional, frequently tested. Several keys in one block are ANDed.' }, 'Sid (readability only)'] },
              { label: 'Evaluation', children: [{ label: '1 Explicit Deny', note: 'Nothing overrides it.' }, '2 Explicit Allow', '3 Implicit deny', { label: 'No first-match', note: 'AWS evaluates **all** applicable policies, then decides.' }] },
              { label: 'Managed vs inline', children: [{ label: 'AWS managed', note: 'Created and updated by AWS.' }, { label: 'Customer managed', note: 'Yours. One edit updates every attached identity.' }, { label: 'Inline', note: 'Embedded in **one** identity and **deleted with it**.' }] },
              { label: 'Where permissions come from', children: ['User policies', 'Group policies', { label: 'Resource policies', note: 'Count too, e.g. an S3 bucket policy.' }] },
              { label: 'ARNs', children: [{ label: 'arn:partition:service:region:acct:resource', note: 'S3 bucket ARNs have **no region and no account**.' }, { label: 'bucket vs bucket/*', note: 'Bucket-level actions vs object-level actions.' }] },
            ],
          },
          {
            t: 'code', title: 'The catgifs policy', lang: 'JSON', code: '{\n  "Version": "2012-10-17",\n  "Statement": [\n    { "Sid": "FullAccess", "Effect": "Allow", "Action": "s3:*", "Resource": "*" },\n    { "Sid": "DenyCatBucket", "Effect": "Deny", "Action": "s3:*",\n      "Resource": ["arn:aws:s3:::catgifs", "arn:aws:s3:::catgifs/*"] }\n  ]\n}', caption: 'Allow all of S3 **except** the `catgifs` bucket. The Deny covers both the bucket and its objects.',
          },
          { t: 'layers', title: 'Decision order', layers: [{ label: '1. Explicit Deny', detail: 'Any statement, any policy. Final.' }, { label: '2. Explicit Allow', detail: 'Otherwise, an Allow grants it.' }, { label: '3. Implicit Deny', detail: 'Nothing allowed it: denied by default.' }] },
          {
            t: 'compare', title: 'Managed vs inline', cols: ['', 'Managed policy', 'Inline policy'], rows: [
              ['What it is', 'Standalone policy object', 'Embedded in **one** user, group or role'],
              ['Reuse', 'Attach to **many** identities', 'Can\'t be shared'],
              ['Updates', 'Change once, applies everywhere', 'Edit each one separately'],
              ['Lifecycle', 'Exists independently', '**Deleted with the identity**'],
              ['When', '**The default.** AWS recommends it', 'One-off exceptions, strict 1:1 link'],
            ],
          },
          {
            t: 'compare', title: 'S3 bucket vs object ARN', cols: ['ARN', 'Refers to', 'Needed for'], rows: [
              ['`arn:aws:s3:::catgifs`', 'The **bucket** itself', 'Bucket actions: `s3:ListBucket`, `s3:GetBucketLocation`'],
              ['`arn:aws:s3:::catgifs/*`', 'Every **object** in it', 'Object actions: `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['One policy allows `s3:*`, another denies `s3:DeleteObject`', 'Delete **denied**; everything else in S3 allowed.'],
              ['User has no policy mentioning S3', '**Implicit deny**: no Allow = no access.'],
              ['Change permissions for 500 developers at once', 'A **customer managed policy** attached to their group or role: one edit.'],
              ['`s3:ListBucket` fails though `Resource` is `catgifs/*`', 'ListBucket is bucket-level: needs **`arn:aws:s3:::catgifs`**.'],
              ['`s3:GetObject` fails though `Resource` is the bucket ARN only', 'Needs the **object ARN** `catgifs/*`.'],
              ['Delete the user: what happens to an inline policy? A managed one?', 'Inline is **deleted with it**; managed survives.'],
              ['Does AWS stop at the first statement that matches?', '**No.** It evaluates all applicable policies, then Deny > Allow > implicit deny.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['An Allow overrides a Deny', '**Explicit Deny always wins.**'],
              ['No policy means access is allowed', 'No Allow = **implicit deny**.'],
              ['Inline policies are preferred', 'Use **managed** whenever possible.'],
              ['A user\'s permissions come only from the policies attached to the user', 'Group and resource policies count as well.'],
            ],
          },
          { t: 'source', files: ['4. Identity and Access Management.md'], sections: ['IAM Identity Policies', 'Amazon Resource Name (ARN)', 'S3 Bucket vs Objects'] },
        ],
      },

      /* ============ 3. reading policies ============ */
      {
        id: 'd4-policy-reading', title: 'Reading real policies and policy variables', difficulty: 2,
        summary: 'The three deep-dive policies (time-window deny, region NotAction deny, home folder) plus ${aws:username}. Practise predicting the result.',
        tags: ['NotAction', 'condition', 'variables', 'S3'],
        blocks: [
          {
            t: 'overview',
            what: 'Reading an IAM policy means checking its **Effect, Action (or NotAction), Resource and Condition** one by one and predicting the result. **Policy variables** such as `${aws:username}` are **placeholders that AWS fills in from the request** when it evaluates the policy, so one policy can serve many users. This topic applies them to three worked examples: a deny that only applies in a time window, a region-restriction deny built with `NotAction`, and the S3 "home folder" policy.',
            why: 'Exam questions hand you a policy and ask what happens. A fixed reading order stops you tripping on `NotAction`, bucket-vs-object ARNs and conditions.',
            how: [
              '**Effect**: is this statement a grant (Allow) or a guardrail (Deny)?',
              '**Action / NotAction**: only these actions, or **everything except** these?',
              '**Resource**: does the ARN level (bucket vs `/*`) match the action?',
              '**Condition**: keys in one block are ANDed. If it is false, the statement simply does not apply.',
              '**Variables** like `${aws:username}` are swapped for the caller\'s real values at request time.',
            ],
            recall: 'A Deny hits only the actions it lists, `NotAction` in a Deny means everything except the list, and `${aws:username}` works for IAM users but not for role sessions.',
            terms: [
              ['NotAction', 'Matches every action except the ones listed. In a Deny it blocks all the others and never grants the listed ones'],
              ['Condition key', 'A request attribute a policy tests, such as `aws:RequestedRegion` or `aws:SourceIp`'],
              ['Policy variable', 'A placeholder like `${aws:username}` replaced with the request\'s values when the policy is evaluated'],
            ],
            needs: [['d4-policy-basics', 'statement anatomy first']],
            related: [['d4-eval-logic', 'how Deny and Allow combine'], ['d6-scp', 'region denies often live in SCPs'], ['d4-identities', 'users vs role sessions']],
          },
          {
            t: 'flow', title: 'Read any policy in four passes', steps: [
              { label: '**Effect**', detail: 'Allow grants, **Deny** is final. Is this statement a grant or a guardrail?' },
              { label: '**Action** or **NotAction**', detail: '`Action` = only these. `NotAction` = **everything except** these (with Deny, a favourite trick).' },
              { label: '**Resource** level', detail: 'Bucket ARN (bucket actions) vs `/*` (object actions). Do the action and ARN type match?' },
              { label: '**Condition**', detail: 'Keys in one block are **ANDed**. A false condition means the statement simply doesn\'t apply.' },
            ],
          },
          { t: 'widget', id: 'd4-policy-reader', title: '🎮 Predict the result, then reveal why' },
          {
            t: 'facts', title: 'Must-knows from the three policies', items: [
              'A Deny statement affects **only the actions it lists** (Example 1).',
              '`NotAction` in a Deny = deny **everything except** the list. It never grants the excluded actions (Example 2).',
              'Region restriction = Deny + `NotAction` (IAM, CloudFront, Route 53, Support are **global**) + **`aws:RequestedRegion`**.',
              '`s3:ListAllMyBuckets` lists **buckets**; `s3:ListBucket` lists **objects** in one bucket and is a bucket-level action. **`s3:prefix` only controls listing**, it doesn\'t grant read or write (Example 3).',
              'Policy variables are filled in **at request time**: `${aws:username}` becomes the caller\'s name. **IAM users only**, not role sessions.',
            ],
          },
          {
            t: 'table', title: 'Policy variables', cols: ['Variable', 'Value'], rows: [
              ['`${aws:username}`', 'The IAM **user\'s** name. **Not set for role sessions.**'],
              ['`${aws:userid}`', 'Unique ID. For a role session: `ROLEID:session-name`.'],
              ['`${aws:PrincipalTag/team}`', 'A tag on the user or role (ABAC).'],
              ['`${aws:SourceIp}`, `${aws:CurrentTime}`', 'Request context values.'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['One policy, each IAM user gets only their own S3 folder', 'Policy variable **`${aws:username}`** in the Resource.'],
              ['Same requirement but users are federated roles', '`${aws:username}` is **not set**: use `${aws:userid}` or **principal tags**.'],
              ['Each user may manage only their own access keys', '`iam:*AccessKey*` on `arn:aws:iam::*:user/${aws:username}`.'],
              ['Block every Region except two, without breaking IAM', 'Deny + **`NotAction`** (global services) + `aws:RequestedRegion` with `StringNotEquals`.'],
              ['A Deny lists `GetObject` only: can the user still `PutObject`?', '**Yes** (if allowed elsewhere): a Deny hits only the actions it lists.'],
              ['Console shows no bucket list although `ListBucket` is allowed', 'Needs **`s3:ListAllMyBuckets`** on `*`.'],
              ['Why are IAM, CloudFront, Route 53 and Support excluded from region denies?', 'They are **global** services (calls go to us-east-1): the Deny would break them.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['A Deny with a time window blocks all S3 actions in December', 'Only the **listed actions**, and only **inside** the window.'],
              ['`NotAction` in a Deny means "only the listed services are denied"', 'It means **everything except** the listed ones.'],
              ['The Deny policy grants access to the excluded services', 'A Deny **never grants**.'],
              ['`s3:prefix` lets the user read the folder', 'It only governs **listing**. Reading/writing needs the object-level statement.'],
            ],
          },
          { t: 'source', files: ['4. Identity and Access Management.md', '7.1 Exam Quick Recap.md'], sections: ['IAM Policy Variables', 'Policy Interpretation Deep Dive - Example 1, 2, 3'] },
        ],
      },

      /* ============ 4. roles ============ */
      {
        id: 'd4-roles', title: 'Roles: trust vs permissions, assume flow, instance roles', difficulty: 2,
        summary: 'A role has two policies and no long-term credentials. Follow AssumeRole step by step, then the EC2 instance-profile chain.',
        tags: ['roles', 'trust policy', 'instance profile'],
        blocks: [
          {
            t: 'overview',
            what: 'An **IAM role** is an identity with **no password and no access keys**. A trusted **principal assumes** it and receives **temporary security credentials**; while it uses them it **becomes the role** and has the role\'s permissions, not its own. Each role has two policies: a **trust policy** (who may assume it) and a **permissions policy** (what it may do). An **EC2 instance role** is a role handed to an instance through an **instance profile**.',
            why: 'Roles give people, services and other accounts access that expires on its own, so no long-term keys are stored anywhere. The same permissions can be offered to different callers by changing only the trust policy.',
            how: [
              'A principal calls **`sts:AssumeRole`**, naming the role.',
              'AWS checks the role\'s **trust policy**. If the caller is not trusted, no credentials are issued.',
              'STS returns temporary credentials: access key ID, secret and **session token** (plus an expiry).',
              'Every request signed with them is judged by the role\'s **permissions policy**.',
              'For EC2, the **instance profile** carries the role and the SDK reads refreshed credentials from the instance metadata service.',
            ],
            recall: 'Trust policy = who can assume the role; permissions policy = what it can do; STS issues the temporary credentials; EC2 attaches an instance profile, not the role itself.',
            terms: [
              ['Assume a role', 'Ask STS to swap your identity for the role\'s temporary credentials'],
              ['Trust policy', 'The role\'s own policy that names who may assume it'],
              ['Instance profile', 'The container that attaches one IAM role to an EC2 instance'],
              ['IMDS', 'Instance Metadata Service: the link-local endpoint `169.254.169.254` where an instance reads its role credentials'],
            ],
            needs: [['d4-identities', 'roles are one identity type'], ['d4-sts', 'issues the credentials']],
            related: [['d4-slr-passrole', 'roles that services use'], ['d4-imds', 'protect instance credentials'], ['d2-revoke', 'cutting off a stolen session']],
          },
          {
            t: 'diagram', title: 'Assuming a role', caption: 'Use **▶ Step**. The trust policy is checked once, **at assume time**.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'alice', x: 0, y: 1, label: 'Alice', sub: 'IAM user (read-only EC2)', kind: 'actor', icon: '👤', note: 'Alice\'s own permissions are **not** added to the role\'s while she uses it. She "becomes" the role.' },
                { id: 'trust', x: 1, y: 0, label: 'Trust policy', sub: 'who may assume?', kind: 'gate', note: 'Principal + `sts:AssumeRole` (+ conditions such as `sts:ExternalId`). If the caller isn\'t trusted, **no credentials are issued**.' },
                { id: 'sts', x: 2, y: 1, label: 'STS', sub: 'issues credentials', kind: 'd4', note: 'Doesn\'t grant permissions. The role\'s policies decide what the credentials can do.' },
                { id: 'creds', x: 3, y: 1, label: 'Temporary creds', sub: 'key · secret · token', kind: 'key', shape: 'pill', note: 'Access key ID, secret, **session token** (mandatory) and expiry. They expire automatically.' },
                { id: 'perm', x: 4, y: 0, label: 'Permissions policy', sub: 'what can it do?', kind: 'gate', note: 'e.g. EC2, S3, IAM, Lambda for an Admin role. Same permissions can be offered to different people by changing only the trust policy.' },
                { id: 'res', x: 4, y: 1, label: 'AWS resources', kind: 'store', shape: 'cyl' },
              ],
              edges: [
                { from: 'alice', to: 'sts', n: 1, label: 'AssumeRole', say: 'Alice calls **`sts:AssumeRole`** naming the Admin role.' },
                { from: 'trust', to: 'sts', n: 2, style: 'dash', say: 'STS checks the role\'s **trust policy**: is Alice a trusted principal?' },
                { from: 'sts', to: 'creds', n: 3, say: 'If trusted, STS returns **temporary credentials**.' },
                { from: 'creds', to: 'res', n: 4, label: 'signed calls', say: 'Alice signs requests with them and now holds the **role\'s** permissions, not her own.' },
                { from: 'perm', to: 'res', n: 5, style: 'dash', say: 'The role\'s **permissions policy** decides which calls succeed. When the session expires she is back to read-only.' },
              ],
            },
          },
          {
            t: 'compare', title: 'The two policies of a role', cols: ['', 'Trust policy', 'Permissions policy'], rows: [
              ['Answers', '**Who** can assume the role?', '**What** can the role do?'],
              ['Think of it as', 'The front door', 'What is inside the building'],
              ['Example', 'Allow `arn:aws:iam::111122223333:user/Alice` to call `sts:AssumeRole`', 'Allow `s3:GetObject`'],
              ['Evaluated', 'Only when the role is **assumed**', 'On **every** request made with the credentials'],
            ],
          },
          {
            t: 'flow', title: 'EC2 instance role: the credential chain', steps: [
              { label: '**EC2 instance**', detail: 'You attach the **instance profile**, not the role directly. One profile holds **one** role.' },
              { label: '**Instance profile**', detail: 'A container for the role. The console creates a matching profile when you create an EC2 role, so they look identical.' },
              { label: '**IAM role**', detail: 'Trust policy trusts `ec2.amazonaws.com`. Permissions policy says what the app can do.' },
              { label: '**STS**', detail: 'Issues temporary credentials; rotated automatically before they expire.' },
              { label: '**IMDS**', detail: '`169.254.169.254/latest/meta-data/iam/security-credentials/<role>`. CLI and SDKs find and refresh them. Anyone on the box (or an SSRF bug) can read them: require **IMDSv2**.' },
            ],
          },
          { t: 'numbers', title: 'Limits to know', items: [['15 min – 12 h', 'STS session for an assumed role (default 1 h)'], ['1 h', 'session cap when role chaining'], ['1', 'role per instance profile'], ['5,000', 'IAM users per account (default quota): why big user bases assume roles instead']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Which policy decides who can assume the role?', 'The **trust policy**.'],
              ['Which policy decides what the role can do?', 'The **permissions policy**.'],
              ['Attach a role to an EC2 instance', 'Attach the **instance profile** (container for one role).'],
              ['Change the role on a running instance', 'Allowed **without restarting** it.'],
              ['Staff in account A (500 users) need resources in account B', 'One **cross-account role** in B trusting A; users `AssumeRole`.'],
              ['Mobile app with 5 million social-login users', '**Cognito identity pool** + role, not IAM users.'],
              ['While Alice uses an assumed role, whose permissions apply?', 'The **role\'s only**. Her own are not added.'],
              ['App on EC2 has an access key in a config file', 'Replace it with an **instance role**.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Roles have passwords or access keys', 'They get **temporary** credentials from STS.'],
              ['The permissions policy decides who can assume the role', 'That is the **trust policy**.'],
              ['A role can be assumed by only one user', 'By **any principal** the trust policy names: users, roles, services, other accounts, federated users.'],
              ['Instance profile = IAM role', 'The profile is the **container** that attaches to the instance.'],
            ],
          },
          { t: 'source', files: ['4. Identity and Access Management.md'], sections: ['IAM Roles', 'When to use IAM Roles', 'EC2 Instance Roles & Profile'] },
        ],
      },

      /* ============ 5. SLR and PassRole ============ */
      {
        id: 'd4-slr-passrole', title: 'Service-linked roles, service roles and iam:PassRole', difficulty: 2,
        summary: 'Who defines the role, who can use it, and the permission that stops developers escalating privileges.',
        tags: ['SLR', 'PassRole', 'escalation'],
        blocks: [
          {
            t: 'overview',
            what: 'A **service-linked role (SLR)** is a special role **predefined by AWS and linked to one service**; it lets that service call other AWS services **on your behalf**. AWS defines both its trust and permissions, so you cannot edit them. A **service role** is a role you create for a service to assume (an **execution role**, like a Lambda function\'s, is the same idea for compute). **`iam:PassRole`** is the permission to **hand** an existing role to a service.',
            why: 'Services need permissions to act inside your account, but giving a service a role is itself a risk: anyone who may pass a powerful role to a service can use it to escalate their own privileges.',
            how: [
              'You enable a service such as GuardDuty and it creates its own SLR automatically (path `/aws-service-role/`).',
              'Only that one service can assume the SLR, with permissions AWS wrote.',
              'For roles you build (a Lambda execution role, an EC2 instance profile), you **choose the role** when you create the resource.',
              'AWS checks you hold **`iam:PassRole`** on that role; the **service**, not you, then assumes it.',
              'Restrict PassRole to approved role ARNs so nobody can pass an admin role.',
            ],
            recall: 'An SLR is AWS-defined and tied to one service, so you cannot edit it; PassRole means giving a role to a service (restrict it), AssumeRole means becoming the role yourself.',
            terms: [
              ['Service role', 'A role you create that an AWS service assumes to do work for you'],
              ['Execution role', 'A service role for compute, e.g. what a Lambda function runs as'],
              ['Privilege escalation', 'Ending up with more permissions than you were meant to have'],
            ],
            needs: [['d4-roles', 'SLRs are special roles']],
            related: [['d4-sts', 'AssumeRole is "becoming"'], ['d4-boundaries', 'another anti-escalation tool'], ['d6-cfn-security', 'stack roles use PassRole']],
          },
          {
            t: 'diagram', title: 'Why iam:PassRole must be restricted', caption: 'Use **▶ Step**. The developer never calls `AssumeRole`: the **service** does it for them.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'dev', x: 0, y: 1, label: 'Developer', sub: 'can launch EC2', kind: 'actor', icon: '🧑‍💻' },
                { id: 'pr', x: 1, y: 0, label: 'iam:PassRole', sub: 'which role ARNs?', kind: 'gate', note: 'Lets you **give** an existing role to a service. It does **not** let you use the role yourself. Restrict it to approved role ARNs.' },
                { id: 'api', x: 2, y: 1, label: 'ec2:RunInstances', sub: '+ instance profile', kind: 'service', note: 'Choosing the instance profile is the moment `PassRole` is checked.' },
                { id: 'role', x: 3, y: 0, label: 'AdminRole', sub: 'very powerful', kind: 'key', note: 'If the dev may pass **any** role, they can pick this one.' },
                { id: 'ec2', x: 4, y: 1, label: 'EC2 instance', sub: 'profile = AdminRole', kind: 'service' },
                { id: 'esc', x: 4, y: 2, label: 'Privilege escalation', sub: 'dev reads creds from IMDS', kind: 'danger', note: 'The developer now holds admin credentials via the instance. Fix: restrict `iam:PassRole` to specific roles.' },
              ],
              edges: [
                { from: 'dev', to: 'api', n: 1, label: 'RunInstances', say: 'The developer launches an instance and picks an **instance profile**.' },
                { from: 'pr', to: 'api', n: 2, style: 'dash', label: 'checked', say: 'AWS checks the caller may **pass** that role: `iam:PassRole` on the role ARN.' },
                { from: 'role', to: 'ec2', n: 3, label: 'attached', say: 'If `PassRole` is unrestricted, the **AdminRole** gets attached.' },
                { from: 'ec2', to: 'esc', n: 4, style: 'danger', label: 'creds from IMDS', say: 'Anyone with a shell reads the admin credentials from metadata. Escalated.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Service role vs service-linked role vs execution role', cols: ['', 'Service role', 'Service-linked role', 'Execution role'], hl: 2, rows: [
              ['Created by', 'You', 'The AWS service (or setup)', 'You'],
              ['Used by', 'An AWS service', '**One** specific service', 'A compute service (Lambda, ECS…)'],
              ['Permissions', 'You define', '**AWS defines.** Can\'t be edited', 'You define'],
              ['Trust policy', 'You define', '**AWS defines**', 'You define'],
              ['Example', 'Custom CloudFormation role', 'AWSServiceRoleForAmazonGuardDuty', 'Lambda execution role'],
            ],
          },
          {
            t: 'table', title: 'Three permissions that sound alike', cols: ['Permission', 'Allows', 'Note'], rows: [
              ['**`iam:PassRole`**', '**Giving** an existing role to a service (Lambda, EC2 profile…)', 'Doesn\'t let you use the role. Restrict to specific roles or users escalate.'],
              ['**`sts:AssumeRole`**', '**Becoming** the role yourself', 'Needs the role\'s trust policy to allow you too.'],
              ['**`iam:CreateServiceLinkedRole`**', 'Letting a service create its SLR', 'Often limited with the `iam:AWSServiceName` condition.'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Check against the exam guide', md: 'Beyond your notes: PassRole is commonly scoped with the **`iam:PassedToService`** condition key (e.g. only pass roles to `lambda.amazonaws.com`). Combine it with a specific `Resource` role ARN.' },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Developers can launch EC2 with an admin instance profile', 'Restrict **`iam:PassRole`** to approved role ARNs.'],
              ['Does PassRole let a user become the role?', '**No.** Becoming a role = `sts:AssumeRole`.'],
              ['Edit the permissions of `AWSServiceRoleForConfig`', '**Can\'t**: AWS defines both trust and permissions.'],
              ['Delete an SLR while the service still uses it', '**Not possible**: disable the service or remove its resources first.'],
              ['Enabling GuardDuty creates which role?', 'The SLR **`AWSServiceRoleForAmazonGuardDuty`**, automatically.'],
              ['Which role does a Lambda function use to write logs?', 'The function\'s **execution role**.'],
              ['Allow only certain services to have SLRs created', '`iam:CreateServiceLinkedRole` with the **`iam:AWSServiceName`** condition.'],
              ['Do SCPs apply to service-linked roles?', '**No.**'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['You define the permissions of an SLR', '**AWS** does.'],
              ['Any service can assume an SLR', 'Only the **one linked** service.'],
              ['You can delete an SLR any time', 'Not while the service still uses it.'],
              ['`iam:PassRole` is the same as `sts:AssumeRole`', 'Pass = **give** to a service. Assume = **become**.'],
            ],
          },
          { t: 'source', files: ['4. Identity and Access Management.md', '7.1 Exam Quick Recap.md'], sections: ['Service-Linked Roles (SLRs)', 'Roles, STS and Federation'] },
        ],
      },

      /* ============ 6. STS ============ */
      {
        id: 'd4-sts', title: 'STS: APIs, session lengths and role chaining', difficulty: 3,
        summary: 'Pick the right STS call, and know why a session dies after one hour although the role allows twelve.',
        tags: ['STS', 'AssumeRole', 'role chaining', 'session'],
        blocks: [
          {
            t: 'overview',
            what: 'The **AWS Security Token Service (STS)** is the service that **issues temporary security credentials**: an access key ID, secret access key, **session token** and expiry. It is called whenever an identity **assumes a role** or federates in. STS **does not grant permissions**: the role\'s (or user\'s) policies decide what the credentials can do.',
            why: 'Temporary credentials expire by themselves, so there is nothing long-lived to leak or rotate. STS is the single place every role and federation session comes from.',
            how: [
              'An identity calls an STS API such as `AssumeRole` (the API depends on who is calling).',
              'The role\'s **trust policy** decides whether the caller may.',
              'STS returns four values: key ID, secret, **session token**, expiry.',
              'Every request must send all of them, and the role\'s **permissions policy** decides the outcome.',
              'They expire automatically and cannot be refreshed: call STS again.',
            ],
            recall: 'STS issues credentials, never permissions; pick the API by who is calling (AssumeRole, WithSAML, WithWebIdentity, GetSessionToken), and role chaining caps a session at 1 hour.',
            terms: [
              ['Session token', 'The third credential part STS adds; it must be sent with every request'],
              ['Role chaining', 'Using one role session\'s credentials to assume another role'],
              ['Session policy', 'A policy passed with `AssumeRole` that narrows that one session'],
            ],
            needs: [['d4-roles', 'trust policy gates the call']],
            related: [['d2-revoke', 'revoking a leaked session'], ['d4-fed-saml', 'SAML federation uses STS'], ['d4-fed-cognito', 'Cognito hands out STS creds']],
          },
          {
            t: 'decision', title: 'Which STS API?', start: 'q', nodes: {
              q: { q: 'What is making the call?', opts: [{ l: 'An AWS principal assuming a role (same or other account)', to: 'ar' }, { l: 'Workforce signing in through a SAML IdP (ADFS, Okta)', to: 'saml' }, { l: 'OIDC / social login, EKS IRSA, GitHub Actions', to: 'web' }, { l: 'An IAM user that must call MFA-protected APIs', to: 'gst' }, { l: 'A custom identity broker (older pattern)', to: 'gft' }, { l: 'I only need to know who I am', to: 'gci' }] },
              ar: { answer: 'AssumeRole', why: '15 min to 12 h (bounded by the role\'s `MaxSessionDuration`). **Role chaining caps it at 1 h.**' },
              saml: { answer: 'AssumeRoleWithSAML', why: 'The caller doesn\'t need AWS credentials; the SAML assertion is the proof.' },
              web: { answer: 'AssumeRoleWithWebIdentity', why: 'OIDC providers, EKS IRSA, GitHub Actions. Mobile apps should prefer Cognito.' },
              gst: { answer: 'GetSessionToken (with MFA)', why: 'Temporary credentials for an IAM user, used to satisfy MFA conditions.' },
              gft: { answer: 'GetFederationToken', why: 'Custom identity broker for federated users. An older pattern.' },
              gci: { answer: 'GetCallerIdentity', why: '"Who am I?" Works even if **every** permission is denied.' },
            },
          },
          {
            t: 'diagram', title: 'Role chaining caps the session at 1 hour', caption: 'The usual exam stem: "MaxSessionDuration is 12 hours but the job fails after an hour."',
            spec: {
              cols: 5, rows: 2,
              nodes: [
                { id: 'u', x: 0, y: 0, label: 'IAM user', sub: 'not a role session', kind: 'actor', note: 'The base identity must hold **long-term or federated** credentials. If it is itself an assumed-role session (an instance role, a Lambda execution role, another assumed role), assuming Role B from it is **role chaining** too, so the 1 h cap applies.' },
                { id: 'a', x: 2, y: 0, label: 'Role A session', sub: 'up to MaxSessionDuration', kind: 'd4', note: 'Assumed directly: 15 min to 12 h (bounded by the role\'s MaxSessionDuration).' },
                { id: 'b', x: 4, y: 0, label: 'Role B session', sub: 'chained: max 1 h', kind: 'danger', note: '**Role chaining** = using role credentials to assume another role. Capped at **1 hour**, whatever B\'s MaxSessionDuration says. Asking for more than 1 h on a chained call fails.' },
                { id: 'd', x: 2, y: 1, label: 'Assume Role B directly', sub: 'from the base identity', kind: 'ok', note: 'The fix when you need longer sessions: don\'t chain. Up to B\'s MaxSessionDuration.' },
              ],
              edges: [
                { from: 'u', to: 'a', n: 1, label: 'AssumeRole', say: 'The base identity assumes **Role A**: a normal session.' },
                { from: 'a', to: 'b', n: 2, style: 'danger', label: 'AssumeRole again', say: 'Role A\'s credentials assume **Role B**: this is **role chaining**, capped at **1 hour**.' },
                { from: 'u', to: 'd', n: 3, style: 'ok', say: 'To avoid the cap, assume Role B **directly** from the base identity…' },
                { from: 'd', to: 'b', style: 'ok', label: 'up to 12 h', say: '…and the session can last up to B\'s MaxSessionDuration.' },
              ],
            },
          },
          {
            t: 'table', title: 'Session controls', cols: ['Control', 'What it does'], rows: [
              ['**Session policy**', 'Passed with `AssumeRole` to **narrow** the session below the role\'s permissions. Never widens.'],
              ['**Session tags**', 'Carry user attributes into the session for ABAC.'],
              ['**Source identity**', 'Records the original human in CloudTrail across role hops, for audit.'],
              ['**`sts:ExternalId`**', 'Third-party cross-account protection (see the External ID topic).'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Session ends after 1 h though MaxSessionDuration = 12 h', '**Role chaining** cap.'],
              ['IAM user must call an MFA-protected API', '**`GetSessionToken`** with an MFA code.'],
              ['SAML federation (ADFS, Okta)', '**`AssumeRoleWithSAML`**'],
              ['EKS IRSA, GitHub Actions, OIDC', '**`AssumeRoleWithWebIdentity`**'],
              ['Which STS call works even if all permissions are denied?', '**`GetCallerIdentity`**'],
              ['Narrow one session below the role\'s permissions', 'A **session policy** on `AssumeRole`.'],
              ['Carry user attributes into the session for ABAC / audit', '**Session tags** / **source identity**.'],
              ['Chained jobs need more than 1 h', 'Can\'t extend: assume the second role **directly** from the base identity (an IAM user or federated identity, not a role session).'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['STS grants the permissions', 'STS only issues credentials; the **role\'s policies** decide.'],
              ['Credentials can be refreshed', 'They expire; call STS again.'],
              ['Raise MaxSessionDuration to fix the 1 h chained session', 'The chaining cap overrides it.'],
              ['Leaked temporary credentials can be deleted', 'They can only be **denied**: revoke sessions (deny on `aws:TokenIssueTime`).'],
            ],
          },
          { t: 'source', files: ['4. Identity and Access Management.md', '7.1 Exam Quick Recap.md'], sections: ['Security Token Service', 'Roles, STS and Federation'] },
        ],
      },

      /* ============ 7. policy evaluation logic ============ */
      {
        id: 'd4-eval-logic', title: 'Policy evaluation logic (the big one)', difficulty: 3,
        summary: 'Explicit deny → every ceiling must allow → one grant. Walk the flow, then break it with the simulator.',
        tags: ['evaluation', 'SCP', 'RCP', 'boundary', 'session policy', 'explicit deny'],
        blocks: [
          {
            t: 'overview',
            what: '**Policy evaluation** is how AWS decides whether a request is allowed. Every request starts as an **implicit deny**. It is allowed only if something **grants** it (an identity policy, or a resource policy), **nothing explicitly denies it**, and every policy type that only sets a **limit** (**SCP, RCP, permissions boundary, session policy**) also allows it. Those limit policies **never grant** anything.',
            why: 'Many policy types can apply to one request. One fixed order explains every Allowed or Denied result and tells you which policy to go and fix.',
            how: [
              'Start from **implicit deny**.',
              'Look for an **explicit Deny** in any policy. If there is one, stop: denied.',
              'Check the **ceilings** that apply: the RCP, the SCP, the permissions boundary and the session policy must each allow it.',
              'Look for a **grant**: an identity policy, or (same account) a resource policy.',
              'Across accounts, **both** the caller\'s identity policy and the resource policy must allow.',
            ],
            recall: 'Explicit deny always wins; SCPs, RCPs, boundaries and session policies are ceilings that never grant; same account needs identity OR resource policy, cross-account needs both.',
            terms: [
              ['SCP', 'Service control policy: an Organizations ceiling on what principals in member accounts can do'],
              ['RCP', 'Resource control policy: an Organizations ceiling on access to resources, whoever the caller is'],
              ['Permissions boundary', 'A ceiling on what a user\'s or role\'s identity policies can give'],
              ['Session policy', 'A policy passed when assuming a role that narrows that one session'],
            ],
            needs: [['d4-policy-basics', 'Deny > Allow > implicit deny']],
            related: [['d6-scp', 'the principal-side ceiling'], ['d6-policy-types', 'RCPs and other org policies'], ['d4-boundaries', 'the per-identity ceiling'], ['d4-eval-cross-account', 'two accounts, two sides']],
          },
          { t: 'callout', kind: 'memo', title: 'The golden rule', md: 'Every request starts as an **implicit deny**. It is allowed **only if** something allows it **and** nothing explicitly denies it **and** every policy type that sets a limit (**SCP, RCP, boundary, session policy**) allows it too.\n\n**Same account:** (identity **OR** resource policy) **AND** SCP **AND** RCP **AND** boundary **AND** session policy, with **no explicit Deny** anywhere.\n\n*One exception:* a same-account resource policy that names the **IAM user** (or a role-**session**) ARN is enough on its own, and the boundary and session policy do not limit it. SCP and RCP still apply.' },
          {
            t: 'diagram', title: 'Same-account evaluation flow', caption: 'Use **▶ Step** to walk the happy path. Every "no" drops straight to a **DENY**. Click diamonds for the detail.',
            spec: {
              cols: 6, rows: 4,
              groups: [{ x: 2, y: 0, w: 2, h: 1, kind: 'aws', label: 'Organization guardrails' }],
              nodes: [
                { id: 'req', x: 0, y: 0, label: 'Request', sub: 'implicit deny by default', kind: 'actor', shape: 'pill' },
                { id: 'd1', x: 1, y: 0, label: 'Explicit\nDeny?', kind: 'danger', shape: 'diamond', note: 'Checked across **all** policies (identity, resource, SCP, RCP, boundary, session). One Deny anywhere = denied, and nothing can override it.' },
                { id: 'd2', x: 2, y: 0, label: 'RCP\nallows?', kind: 'gate', shape: 'diamond', note: '**Resource control policy**: maximum permissions **on resources** in the org, whoever calls them (S3, KMS, STS, SQS, Secrets Manager…). Never grants.' },
                { id: 'd3', x: 3, y: 0, label: 'SCP\nallows?', kind: 'gate', shape: 'diamond', note: '**Service control policy**: maximum permissions for **principals** in member accounts. Never grants.' },
                { id: 'd4', x: 4, y: 0, label: 'Resource\npolicy?', kind: 'gate', shape: 'diamond', note: 'Same account only: if the resource policy names the **IAM user ARN or role-session ARN** directly, that Allow is final: the boundary and session policy don\'t limit it. A policy naming the **role ARN** is still limited by them. Cross-account, a resource-policy Allow alone is not enough.' },
                { id: 'ok1', x: 5, y: 0, label: 'ALLOW', kind: 'ok', shape: 'pill' },
                { id: 'x1', x: 1, y: 1, label: 'DENY', kind: 'danger', shape: 'pill' },
                { id: 'x2', x: 2, y: 1, label: 'DENY', kind: 'danger', shape: 'pill' },
                { id: 'x3', x: 3, y: 1, label: 'DENY', kind: 'danger', shape: 'pill' },
                { id: 'd5', x: 4, y: 1, label: 'Identity\npolicy allows?', kind: 'gate', shape: 'diamond', note: 'The main grant. (Same account, a resource policy naming the role ARN also counts as the grant.) No Allow anywhere = **implicit deny**.' },
                { id: 'x5', x: 5, y: 1, label: 'DENY', sub: 'implicit', kind: 'danger', shape: 'pill' },
                { id: 'd6', x: 4, y: 2, label: 'Boundary\nallows?', kind: 'gate', shape: 'diamond', note: '**Permissions boundary** (user/role): ceiling on what identity policies can give. If not set, it limits nothing. Effective = identity ∩ boundary.' },
                { id: 'x6', x: 5, y: 2, label: 'DENY', kind: 'danger', shape: 'pill' },
                { id: 'd7', x: 3, y: 2, label: 'Session\npolicy allows?', kind: 'gate', shape: 'diamond', note: '**Session policy** passed in `AssumeRole`/federation: narrows one session. If none was passed, it limits nothing.' },
                { id: 'ok2', x: 2, y: 2, label: 'ALLOW', kind: 'ok', shape: 'pill' },
                { id: 'x7', x: 3, y: 3, label: 'DENY', kind: 'danger', shape: 'pill' },
              ],
              edges: [
                { from: 'req', to: 'd1', n: 1, say: 'Every request **starts as an implicit deny**.' },
                { from: 'd1', to: 'd2', n: 2, label: 'no', say: 'No **explicit Deny** in any policy. (One Deny anywhere would have ended it.)' },
                { from: 'd2', to: 'd3', n: 3, label: 'yes', say: 'The **RCP** (if the resource is in an organization) must allow.' },
                { from: 'd3', to: 'd4', n: 4, label: 'yes', say: 'The **SCP** (if the caller\'s account is in an organization) must allow.' },
                { from: 'd4', to: 'd5', n: 5, label: 'no / role ARN', say: 'The resource policy doesn\'t settle it by itself (it doesn\'t name the user/session directly), so the **identity policy** is checked.' },
                { from: 'd5', to: 'd6', n: 6, label: 'yes', say: 'The **identity policy allows**. Now the ceilings on the caller…' },
                { from: 'd6', to: 'd7', n: 7, label: 'yes', say: 'The **permissions boundary** (if set) allows it too.' },
                { from: 'd7', to: 'ok2', n: 8, label: 'yes', say: 'The **session policy** (if used) allows it. **ALLOWED.**' },
                { from: 'd4', to: 'ok1', label: 'yes (same acct)' },
                { from: 'd1', to: 'x1', label: 'yes' }, { from: 'd2', to: 'x2', label: 'no' }, { from: 'd3', to: 'x3', label: 'no' },
                { from: 'd5', to: 'x5', label: 'no' }, { from: 'd6', to: 'x6', label: 'no' }, { from: 'd7', to: 'x7', label: 'no' },
              ],
            },
          },
          { t: 'widget', id: 'd4-eval-sim', title: '🎮 Policy evaluation simulator: flip the policies, see the verdict and the reason' },
          {
            t: 'compare', title: 'The six policy types', cols: ['Policy type', 'Attached to', 'Grants?', 'What it limits / does'], rows: [
              ['**Identity policy**', 'User, group, role', '**Yes**', 'Main way to grant permissions in an account'],
              ['**Resource policy**', 'S3 bucket, KMS key, SQS, SNS…', '**Yes**', 'Grants to principals, including other accounts and anonymous users'],
              ['**SCP**', 'Org root, OU, account', 'No', '**Maximum permissions for principals** in member accounts'],
              ['**RCP**', 'Org root, OU, account', 'No', '**Maximum permissions on resources**, whoever the caller is'],
              ['**Permissions boundary**', 'User or role', 'No', 'Maximum an identity policy can give that user/role'],
              ['**Session policy**', 'An `AssumeRole`/federation call', 'No', 'Narrows **one session**'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['IAM policy allows EC2, SCP doesn\'t', '**Denied**: the SCP is a ceiling.'],
              ['IAM policy allows S3, permissions boundary doesn\'t', '**Denied.**'],
              ['IAM policy allows S3, session policy doesn\'t', '**Denied.**'],
              ['Same account: bucket policy allows the user, identity policy silent', '**Allowed.**'],
              ['Allowed by four policies, explicitly denied by one', '**Denied.** Explicit Deny wins.'],
              ['Which policy type limits **principals**? Which limits **resources**?', '**SCP** limits principals. **RCP** limits resources.'],
              ['Block access to our S3 buckets from outside the organization, all accounts', '**RCP** with `aws:PrincipalOrgID`.'],
              ['Do SCPs, RCPs, boundaries or session policies ever grant?', '**Never.** They only limit.'],
              ['Troubleshooting a deny: where to start?', 'Find **which policy type** causes it: explicit Deny first, then each ceiling.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['An SCP or boundary grants permissions', 'They **only limit**. Something else must grant.'],
              ['A boundary or session policy is required for every request', 'If not set, they limit **nothing**.'],
              ['A resource policy Allow bypasses an explicit Deny in the SCP', 'Explicit Deny **anywhere** wins, and SCP/RCP must allow too.'],
              ['The first matching statement decides', 'AWS evaluates **everything**, then applies Deny > Allow > implicit deny.'],
            ],
          },
          { t: 'source', files: ['4. Identity and Access Management.md', '7.1 Exam Quick Recap.md'], sections: ['Policy Evaluation Logic', 'Policy Evaluation (Quick Recap)'] },
        ],
      },

      /* ============ 8. cross-account ============ */
      {
        id: 'd4-eval-cross-account', title: 'Same-account vs cross-account evaluation', difficulty: 3,
        summary: 'Cross-account means both sides must allow. Who is limited by which SCP, RCP, boundary, and what changes when you assume a role into the other account.',
        tags: ['cross-account', 'resource policy', 'RCP', 'KMS'],
        blocks: [
          {
            t: 'overview',
            what: 'When a request crosses an account boundary, AWS checks **both accounts**. The caller\'s **identity policy** (account A) must allow the action on the other account\'s resource, **and** the **resource policy** (account B) must allow the caller. Inside one account either side alone is enough. If the caller instead **assumes a role** in B, the request is judged as a **same-account** request in B.',
            why: 'Two accounts have two owners, and neither can hand over the other\'s data alone, so both must say yes.',
            how: [
              'A principal in account A calls an API on a resource in account B.',
              '**A side:** its identity policy allows it, and A\'s SCP, boundary and session policy do not block it.',
              '**B side:** the resource policy (bucket, key or queue policy) allows A\'s principal, and B\'s RCP does not block it.',
              'If the data uses a customer managed KMS key, the **key policy** must allow the caller too.',
              'Any side missing means **Denied**. The alternative is to assume a role in B, which makes it a same-account request.',
            ],
            recall: 'Cross-account needs both sides to allow (plus the KMS key policy if encrypted); same account needs either; assume a role into B and it becomes same-account.',
            terms: [
              ['Resource policy', 'A policy attached to a resource (bucket, key, queue) naming who may use it, including other accounts'],
              ['Cross-account', 'The caller and the resource live in different AWS accounts'],
            ],
            needs: [['d4-eval-logic', 'the single-account rules first']],
            related: [['d5-key-policy', 'the third check for SSE-KMS'], ['d4-s3-crossacct', 'the S3 version of this'], ['d6-policy-types', 'RCPs guard B\'s resources'], ['d4-roles', 'assuming into B']],
          },
          { t: 'callout', kind: 'memo', title: 'One sentence', md: '**Same account:** identity policy **or** resource policy is enough. **Cross-account:** the caller\'s **identity policy** (account A) **and** the **resource policy** (account B) must **both** allow, plus the **KMS key policy** if the data is encrypted.' },
          {
            t: 'diagram', title: 'A principal in account A reads a bucket in account B', caption: 'Use **▶ Step**. The red flag in any exam stem is "one side allows": the answer is **Denied**.',
            spec: {
              cols: 6, rows: 3,
              groups: [{ x: 0, y: 0, w: 2, h: 3, kind: 'account', label: 'Account A (caller)' }, { x: 4, y: 0, w: 2, h: 3, kind: 'account', label: 'Account B (resource)' }],
              nodes: [
                { id: 'p', x: 0, y: 1, label: 'IAM role / user', sub: 'in account A', kind: 'actor', icon: '👤' },
                { id: 'ida', x: 1, y: 0, label: 'Identity policy', sub: 'must Allow', kind: 'gate', note: 'The caller\'s identity policy must allow the action **on account B\'s resource ARN**.' },
                { id: 'ga', x: 1, y: 2, label: 'SCP · boundary ·\nsession policy', sub: 'must not block', kind: 'gate', note: 'Caller-side ceilings. **A\'s** SCP applies to A\'s principals; B\'s SCP does **not** affect A\'s principals.' },
                { id: 'rp', x: 4, y: 0, label: 'Resource policy', sub: 'must Allow A', kind: 'gate', note: 'Bucket policy / key policy / queue policy naming A\'s principal or account.' },
                { id: 'kms', x: 5, y: 0, label: 'KMS key policy', sub: 'if SSE-KMS', kind: 'key', note: 'Encrypted data: the key policy (and the caller\'s KMS permission) must allow too.' },
                { id: 'rcp', x: 4, y: 2, label: 'RCP', sub: 'must not block', kind: 'gate', note: 'B\'s **resource control policy**: the org-wide way to limit who can reach B\'s resources (e.g. only `aws:PrincipalOrgID`).' },
                { id: 'res', x: 5, y: 1, label: 'S3 bucket', sub: 'account B', kind: 'store', shape: 'cyl' },
              ],
              edges: [
                { from: 'p', to: 'res', n: 1, label: 'GetObject', say: 'A principal in **A** calls `s3:GetObject` on a bucket in **B**.' },
                { from: 'ida', to: 'p', n: 2, style: 'dash', say: '**A side:** the identity policy must allow it.' },
                { from: 'ga', to: 'p', n: 3, style: 'dash', say: '**A side:** A\'s SCP, boundary and session policy must not block it.' },
                { from: 'rp', to: 'res', n: 4, style: 'dash', say: '**B side:** the bucket policy must allow A\'s principal.' },
                { from: 'rcp', to: 'res', n: 5, style: 'dash', say: '**B side:** B\'s RCP must not block it.' },
                { from: 'kms', to: 'res', n: 6, style: 'key dash', say: 'If the object is encrypted with a customer managed key, its **key policy** must also allow the caller.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Same-account vs cross-account', cols: ['', 'Same account', 'Cross-account'], hl: 2, rows: [
              ['Identity policy alone', '**Enough**', '**Not enough**: resource side must allow too'],
              ['Resource policy alone', '**Enough** if it names the user / role-session ARN (or the role ARN, subject to the boundary)', '**Not enough**: caller\'s identity policy must allow'],
              ['Caller\'s SCP / boundary / session policy', 'Apply', 'Apply (caller\'s account)'],
              ['RCP', 'Applies', 'Applies (resource\'s account)'],
              ['B\'s SCP vs A\'s principals', '–', '**Doesn\'t affect them**'],
              ['Role assumed into B', '–', 'Request becomes **same-account** in B: only B\'s policies apply'],
            ],
          },
          {
            t: 'table', title: 'The result table', cols: ['Account A (identity)', 'Account B (resource)', 'Result'], rows: [['Allow', 'Allow', '**Allowed**'], ['Allow', 'Deny / no allow', '**Denied**'], ['Deny / no allow', 'Allow', '**Denied**']],
          },
          {
            t: 'code', title: 'Illustrative RCP: only our organization may use our buckets', lang: 'JSON', code: '{\n  "Effect": "Deny",\n  "Principal": "*",\n  "Action": "s3:*",\n  "Resource": "*",\n  "Condition": {\n    "StringNotEqualsIfExists": { "aws:PrincipalOrgID": "o-exampleorgid" },\n    "BoolIfExists": { "aws:PrincipalIsAWSService": "false" }\n  }\n}', caption: 'The exam answer is "**RCP + `aws:PrincipalOrgID`**". Note the RCP **denies**: it never grants. It denies when the caller is outside the org **and** is not an AWS service principal (`BoolIfExists ... "false"`). This sample is illustrative, not from your notes.',
          },
          { t: 'callout', kind: 'exam', title: 'Resource policy vs boundary', md: 'A resource policy naming the **IAM user** (or a specific role **session**) is **not limited** by that identity\'s permissions boundary. One naming the **role ARN** is. An **explicit Deny** in the boundary still wins either way.' },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Cross-account: identity policy allows, bucket policy doesn\'t', '**Denied.**'],
              ['Cross-account: bucket policy allows, caller\'s identity policy silent', '**Denied.**'],
              ['Cross-account S3 read still denied though both policies allow, objects use SSE-KMS', 'The **KMS key policy** (and caller\'s KMS permission) must allow too.'],
              ['Account B\'s SCP: does it restrict account A\'s users on B\'s bucket?', '**No.** SCPs limit B\'s **own** principals. Use an **RCP** to limit who reaches B\'s resources.'],
              ['User in A assumes a role in B, then calls S3 in B', '**Same-account** request in B: B\'s policies decide.'],
              ['Org-wide: only our organization\'s principals may access S3 buckets', '**RCP** with **`aws:PrincipalOrgID`**.'],
              ['Resource policy names the IAM user, but the user\'s boundary has no S3', '**Allowed**: boundaries don\'t limit it. Naming the **role ARN** would be limited.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['A bucket policy alone gives account A access', 'The caller\'s **identity policy** must allow as well.'],
              ['Account B\'s SCP protects B\'s buckets from outsiders', 'Use an **RCP**. SCPs only limit principals in their own accounts.'],
              ['The role in B needs both accounts\' policies after the assume', 'After `AssumeRole` it\'s a **same-account** request in B.'],
              ['KMS isn\'t part of the evaluation', 'Encrypted data adds the **key policy** to the checklist.'],
            ],
          },
          { t: 'source', files: ['4. Identity and Access Management.md', '4.1 Lab - Permission Boundary.md', '7.1 Exam Quick Recap.md'], sections: ['Policy Evaluation Logic: Cross-Account Evaluation', 'Related exam facts about boundaries'] },
        ],
      },

      /* ============ 9. permissions boundaries ============ */
      {
        id: 'd4-boundaries', title: 'Permissions boundaries and delegated administration', difficulty: 3,
        summary: 'A boundary is a ceiling, never a grant. The Julie → Bob → Raja lab shows how to delegate IAM safely.',
        tags: ['boundary', 'delegation', 'escalation', 'lab'],
        blocks: [
          {
            t: 'overview',
            what: 'A **permissions boundary** is a **managed policy attached to an IAM user or role** that sets the **maximum permissions** its identity policies can give. It grants nothing by itself: **effective permissions = identity policy ∩ boundary**. Its main use is **delegated administration**, letting someone create users and roles without letting them escalate past a ceiling.',
            why: 'If you give a team admin `iam:*` so they can manage their own users, they can make themselves or anyone else a full admin. A boundary lets you delegate IAM safely.',
            how: [
              'Write a boundary policy listing the most that team members should ever get.',
              'Give the delegated admin their IAM permissions **plus a boundary** on themselves.',
              'Require (condition `iam:PermissionsBoundary`) that every user or role they create carries the user boundary.',
              'Deny them editing the boundary policies or deleting boundaries.',
              'Whatever policy is attached later (even AdministratorAccess), only the **intersection** with the boundary works.',
            ],
            recall: 'A boundary is a ceiling, never a grant; effective permissions = identity policy ∩ boundary; users and roles only, never groups.',
            terms: [
              ['Intersection (∩)', 'Only what both policies allow'],
              ['Delegated administration', 'Letting a non-admin manage IAM users or roles within limits you set'],
              ['Privilege escalation', 'Ending up with more permissions than you were meant to have'],
            ],
            needs: [['d4-identities', 'attaches to users and roles']],
            related: [['d4-eval-logic', 'where boundaries sit'], ['d6-scp', 'the org-wide ceiling'], ['d4-slr-passrole', 'PassRole escalation']],
          },
          { t: 'callout', kind: 'memo', title: 'The rule', md: '**Effective permissions = identity policy ∩ permissions boundary.** A boundary **never grants**. An explicit Deny in either wins. `AdministratorAccess` + a tight boundary = only what the boundary allows.' },
          {
            t: 'diagram', title: 'The lab: safe delegation with boundaries', caption: 'Use **▶ Step**. Bob can manage IAM but can\'t create anyone more powerful than the user boundary.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'julie', x: 0, y: 1, label: 'Julie', sub: 'account admin', kind: 'actor', icon: '👩‍💼' },
                { id: 'bob', x: 2, y: 1, label: 'Bob', sub: 'iam:* identity policy', kind: 'd4', icon: '🧑‍💻', note: 'Identity policy `a4ladminpermissionspolicy`: **`iam:*`**. Dangerous alone: Bob could make himself admin. Safe only because of his boundary.' },
                { id: 'bb', x: 2, y: 0, label: 'a4ladminboundary', sub: 'caps Bob', kind: 'gate', note: '**1)** create/change users **only with** `iam:PermissionsBoundary` = user boundary. **2)** can\'t change himself (`NotResource`). **3)** Deny editing the boundary policies. **4)** Deny `iam:DeleteUserPermissionsBoundary`.' },
                { id: 'raja', x: 4, y: 1, label: 'Raja', sub: 'AdministratorAccess', kind: 'd4', icon: '👤', note: 'Looks like an admin, but is capped by `a4luserboundary`.' },
                { id: 'ub', x: 4, y: 0, label: 'a4luserboundary', sub: 'caps every new user', kind: 'gate', note: 'Allows `s3:*`, `cloudwatch:*`, `ec2:*`, plus self-service credential management scoped with `${aws:username}` and two console read actions (`iam:ListUsers`, `iam:GetAccountPasswordPolicy`). No `iam:CreateUser`, no way to touch other principals, no KMS/Lambda/DynamoDB.' },
                { id: 'eff', x: 4, y: 2, label: 'Effective: S3 · EC2 · CloudWatch', sub: '+ own credentials only', kind: 'ok', note: 'AdministratorAccess ∩ a4luserboundary. KMS, Lambda, DynamoDB… are in the policy but not the boundary, so **denied**.' },
              ],
              edges: [
                { from: 'julie', to: 'bob', n: 1, label: 'iam:* + boundary', say: 'Julie gives Bob **`iam:*` plus a boundary** (`a4ladminboundary`).' },
                { from: 'bb', to: 'bob', style: 'dash', say: '' },
                { from: 'bob', to: 'raja', n: 2, label: 'create + attach', say: 'Bob creates Raja **with `--permissions-boundary` = `a4luserboundary` in the same call** (without it `CreateUser` is **denied**), **then** attaches **AdministratorAccess**. Allowed, because Raja already carries the required boundary.' },
                { from: 'ub', to: 'raja', style: 'dash', say: '' },
                { from: 'raja', to: 'eff', n: 3, label: 'intersection', say: 'Result: **AdministratorAccess ∩ a4luserboundary** = S3, EC2, CloudWatch only.' },
              ],
            },
          },
          { t: 'widget', id: 'd4-boundary-calc', title: '🎮 Boundary calculator: identity ∩ boundary' },
          {
            t: 'compare', title: 'Quick checks', cols: ['Identity policy', 'Boundary', 'Result'], rows: [
              ['Allow EC2', 'Allow EC2', '**EC2 allowed**'], ['Allow EC2', 'No EC2', '**Denied**'], ['AdministratorAccess', 'S3, EC2, CloudWatch', '**Only S3, EC2, CloudWatch**'], ['No S3', 'Allow S3', '**Denied**: a boundary never grants'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Attached to **users and roles only**, never groups. Must be a **managed policy**. A principal has **one** boundary.',
              'Limits **identity-based** permissions only. A resource policy naming the user (or a role session) still applies in full.',
              'The anti-escalation condition: **`iam:PermissionsBoundary`**. A delegated admin design must also **Deny editing the boundary policy** and **Deny `iam:DeleteUserPermissionsBoundary`**, or the boundary is decorative.',
              'Actions that **set** a boundary (`CreateUser`, `PutUserPermissionsBoundary`, role equivalents) are checked against the boundary ARN **in that request**. Actions like `AttachUserPolicy` check the boundary **already on the target**. (Your lab marks this as "likely", not certain.)',
              'The limiter flips per service: sometimes the boundary is the tighter side, sometimes the identity policy. Always check **both**.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['AdministratorAccess on a user with a restrictive boundary', 'Only what the **boundary** allows.'],
              ['Attach a boundary to a group', '**Not possible**: users and roles only.'],
              ['Let developers create roles for Lambda without escalating', 'Require a **boundary** on every role (`iam:PermissionsBoundary` condition) and deny removing/editing it.'],
              ['Stop the delegated admin editing the boundary policy', 'Explicit **Deny** on `CreatePolicyVersion`, `DeletePolicy`, `DeletePolicyVersion`, `SetDefaultPolicyVersion` for the boundary ARNs.'],
              ['Stop the delegated admin stripping boundaries off users', 'Deny **`iam:DeleteUserPermissionsBoundary`**.'],
              ['Boundary allows EC2; identity policy is silent on EC2', '**Denied**: a boundary never grants.'],
              ['Delegate "create users" safely', 'Bob gets `iam:*` **plus a boundary** that allows `CreateUser` only when `iam:PermissionsBoundary` = the user boundary.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['A permissions boundary grants permissions', 'It only sets a **ceiling**.'],
              ['A boundary overrides an explicit Deny', '**No.** Explicit Deny wins.'],
              ['Boundaries can be attached to groups', '**Users and roles** only.'],
              ['Giving a user `iam:*` is fine if you trust them', 'They can escalate to admin. Pair it with a **boundary**.'],
            ],
          },
          {
            t: 'handson', title: 'Hands-on: delegate user creation with boundaries (bob and raja)', time: '~30 min',
            goal: 'See that bob can create users only when the user boundary is attached, and that raja holds AdministratorAccess yet is still capped by the boundary.',
            prereq: ['An admin IAM user or role in a sandbox account, with the AWS CLI configured', 'The three lab policy files (01_a4luserboundary.json, 02_a4ladminboundary.json, 03_a4ladminpermissionspolicy.json)', 'In 02_a4ladminboundary.json, replace the account-number placeholders with your own account ID (the commands below show 111122223333: use yours too)'],
            steps: [
              'As the admin, create three **managed** policies from the files: `a4luserboundary`, `a4ladminboundary`, `a4ladminpermissionspolicy`.',
              'Create user **bob** with `a4ladminboundary` as his **permissions boundary** and attach `a4ladminpermissionspolicy` (`iam:*`) as his identity policy. Give bob access keys and save them as CLI profile `bob`.',
              'As bob, try to create user **raja without a boundary**. It must fail with **AccessDenied**, because the condition on `iam:PermissionsBoundary` is not met.',
              'As bob, create raja again, this time passing `--permissions-boundary` = the `a4luserboundary` ARN **in the same call**. It succeeds.',
              'As bob, attach **AdministratorAccess** to raja and create access keys for raja (profile `raja`). The attach works because raja already carries the required boundary.',
              'As raja, call S3 or EC2 (allowed), then try a service outside the boundary (for example KMS) and `iam create-user`. Both are **denied** despite AdministratorAccess.',
              'As bob, try to strip raja\'s boundary and to edit the boundary policy. Both are **explicitly denied** (`NoBoundaryUserDelete` and `NoBoundaryPolicyEdit` in `a4ladminboundary`).',
            ],
            commands: [
              { label: 'Create the boundary and permissions policies (admin)', lang: 'bash', code: 'aws iam create-policy --policy-name a4luserboundary \\\n  --policy-document file://01_a4luserboundary.json\naws iam create-policy --policy-name a4ladminboundary \\\n  --policy-document file://02_a4ladminboundary.json\naws iam create-policy --policy-name a4ladminpermissionspolicy \\\n  --policy-document file://03_a4ladminpermissionspolicy.json' },
              { label: 'Create bob with his boundary and permissions (admin)', lang: 'bash', code: 'aws iam create-user --user-name bob \\\n  --permissions-boundary arn:aws:iam::111122223333:policy/a4ladminboundary\naws iam attach-user-policy --user-name bob \\\n  --policy-arn arn:aws:iam::111122223333:policy/a4ladminpermissionspolicy\naws iam create-access-key --user-name bob' },
              { label: 'Bob: create raja without, then with, the boundary', lang: 'bash', code: 'aws iam create-user --user-name raja --profile bob   # AccessDenied\naws iam create-user --user-name raja --profile bob \\\n  --permissions-boundary arn:aws:iam::111122223333:policy/a4luserboundary\naws iam attach-user-policy --user-name raja --profile bob \\\n  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess' },
              { label: 'Bob: try to remove raja\'s boundary (denied)', lang: 'bash', code: 'aws iam delete-user-permissions-boundary \\\n  --user-name raja --profile bob' },
            ],
            verify: 'Raja\'s **effective** permissions are **AdministratorAccess ∩ a4luserboundary**: S3, EC2 and CloudWatch work, KMS or `iam:CreateUser` fail. Bob cannot create or change a user unless the user boundary is attached, cannot remove it, and cannot edit either boundary policy. **A boundary is a ceiling, never a grant, and the delegation is only safe because the boundary conditions and the two Deny statements close the escape hatches.**',
            cleanup: 'IAM has no cost, but leave no powerful users behind. As admin: detach AdministratorAccess from raja, delete raja\'s access keys and raja; detach bob\'s policy, delete his keys and bob; only then delete the three policies (they must no longer be attached to, or used as a boundary by, any user) and the CLI profiles.',
            source: '4.1 Lab - Permission Boundary.md' },
          { t: 'source', files: ['4. Identity and Access Management.md', '4.1 Lab - Permission Boundary.md'], sections: ['IAM Permissions Boundaries and Delegation', 'Lab: the three files and the required sequence'] },
        ],
      },

      /* ============ 10. External ID ============ */
      {
        id: 'd4-external-id', title: 'External ID and the confused deputy', difficulty: 2,
        summary: 'A third-party vendor with many customers needs a unique External ID per customer. It is not a secret.',
        tags: ['ExternalId', 'confused deputy', 'cross-account', 'SourceArn'],
        blocks: [
          {
            t: 'overview',
            what: '**`sts:ExternalId`** is an **extra condition in a cross-account role\'s trust policy**. It is used when a **third party** (a vendor, MSP or SaaS tool) manages **many customers\' accounts**: the vendor must send the right External ID with every `AssumeRole` call. It prevents the **confused deputy problem**, where a service that holds permissions is tricked into using them for the wrong customer.',
            why: 'The trust policy only proves the call comes from the vendor\'s account, not which customer the vendor is acting for. A unique ID per customer closes that gap.',
            how: [
              'Customer A creates a role that trusts the vendor\'s account and gives the vendor the role ARN.',
              'The vendor generates a **unique External ID** for A; A adds it as a condition on the trust policy.',
              'When working for A, the vendor calls `AssumeRole` and sends **A\'s** ID.',
              'If customer B types A\'s ARN into the vendor, the vendor sends **B\'s** ID, which does not match, so the call is denied.',
            ],
            recall: 'Third party with many customers: cross-account role plus a vendor-generated, per-customer External ID. It is not a secret; AWS services use `aws:SourceArn` / `aws:SourceAccount` instead.',
            terms: [
              ['Confused deputy', 'A trusted party tricked into using its authority for the wrong party'],
              ['aws:SourceArn / aws:SourceAccount', 'Resource-policy conditions that confirm which resource or account an AWS service is acting for'],
            ],
            needs: [['d4-roles', 'it lives in the trust policy'], ['d4-sts', 'AssumeRole is the call']],
            related: [['d4-eval-cross-account', 'both sides must allow']],
          },
          {
            t: 'diagram', title: 'The attack and the fix', caption: 'Use **▶ Step**. Company B abuses the vendor (the deputy) to reach Company A.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'a', x: 0, y: 0, label: 'Company A', sub: 'a legitimate customer', kind: 'actor', icon: '🏢' },
                { id: 'b', x: 0, y: 2, label: 'Company B', sub: 'another customer, malicious', kind: 'danger', icon: '😈', note: 'Learns A\'s role ARN. **Role ARNs aren\'t secret**: they can be leaked, guessed or seen.' },
                { id: 'v', x: 2, y: 1, label: 'Vendor system', sub: 'the deputy', kind: 'service', note: 'Trusts whatever role ARN the customer types in. Assumes the role using the **customer\'s** External ID.' },
                { id: 'r', x: 4, y: 0, label: 'Role in A', sub: 'trusts Vendor + ExternalId', kind: 'key', note: 'Trust policy: `Principal` = Vendor\'s account **and** `sts:ExternalId` = A\'s ID. Principal is the coarse check, ExternalId the fine check.' },
                { id: 'den', x: 4, y: 2, label: 'AccessDenied', sub: 'ExternalId mismatch', kind: 'ok', note: 'Vendor sent **B\'s** External ID. A\'s role wants **A\'s**. Denied.' },
              ],
              edges: [
                { from: 'a', to: 'v', style: 'dash', label: 'onboards, ID = A', say: '' },
                { from: 'b', to: 'v', n: 1, style: 'danger', label: 'A\'s role ARN', say: 'Company B types **A\'s role ARN** into the vendor\'s system as if it were its own.' },
                { from: 'v', to: 'r', n: 2, label: 'AssumeRole, B\'s ID', say: 'The vendor assumes A\'s role, sending **B\'s External ID** (the one it holds for the requesting customer).' },
                { from: 'r', to: 'den', n: 3, style: 'ok', label: 'mismatch', say: 'A\'s trust policy requires **A\'s** External ID. **Denied.** Without an External ID the trust check (Vendor account) would have passed.' },
              ],
            },
          },
          {
            t: 'code', title: 'Trust policy with External ID', lang: 'JSON', code: '{\n  "Version": "2012-10-17",\n  "Statement": {\n    "Effect": "Allow",\n    "Principal": { "AWS": "VendorAccountID" },\n    "Action": "sts:AssumeRole",\n    "Condition": { "StringEquals": { "sts:ExternalId": "13337" } }\n  }\n}', caption: '`Principal` = coarse trust (anyone in the vendor\'s account may **try**). `sts:ExternalId` = the fine-grained check.',
          },
          {
            t: 'compare', title: 'Which protection when?', cols: ['', 'Third party assumes your role', 'AWS service acts on your behalf'], hl: 1, rows: [
              ['Problem', 'Vendor with many customers = confused deputy', 'A service could be tricked into acting for another account'],
              ['Fix', '**`sts:ExternalId`** in the trust policy', '**`aws:SourceArn`** / **`aws:SourceAccount`** in the resource policy'],
              ['Needed within your own org?', 'No', '–'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Third-party SaaS needs access to our account; prevent confused deputy', 'Cross-account role + **External ID**.'],
              ['Who generates the External ID?', 'The **third party (vendor)**: only it can guarantee uniqueness across its customers.'],
              ['Wrong or missing External ID', '`AssumeRole` is **denied**.'],
              ['Is the External ID a secret or a password?', '**No.** Uniqueness per customer is what protects you.'],
              ['Same protection when an AWS **service** acts for you', '**`aws:SourceArn`** / **`aws:SourceAccount`** conditions.'],
              ['Roles assumed inside your own organization', '**No External ID** needed.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Keep the role ARN secret to stay safe', 'Security must **never** depend on an ARN being secret.'],
              ['The External ID replaces the `Principal`', 'It **adds to** it.'],
              ['The customer generates the External ID', 'The **vendor** does, so each customer gets a unique one.'],
              ['The External ID is a credential to protect like a password', 'It isn\'t a secret. It just has to be unique.'],
            ],
          },
          { t: 'source', files: ['4. Identity and Access Management.md', '7.1 Exam Quick Recap.md'], sections: ['IAM Role - External ID'] },
        ],
      },

      /* ============ 11. Access Analyzer (gap) ============ */
      {
        id: 'd4-access-analyzer', title: 'IAM Access Analyzer', difficulty: 2, gap: true,
        summary: 'Finds unintended external access and unused access, validates policies and generates least-privilege ones. (Exam guide skill 4.2.4, not in your notes.)',
        tags: ['Access Analyzer', 'findings', 'least privilege', 'policy generation'],
        blocks: [
          {
            t: 'overview',
            what: '**IAM Access Analyzer** is a **detective** feature that analyses **policies** (not traffic) to show **who can reach your resources** and which permissions go unused. Its external-access analyzer compares resource policies against a **zone of trust** (your account or organization) and raises a **finding** for any access from outside it. It also reports unused access, validates policies, generates least-privilege policies from CloudTrail activity and runs custom policy checks.',
            why: 'Policies are easy to get wrong, and a bucket or role shared outside your organization is hard to spot by hand. Access Analyzer surfaces it and helps you trim permissions toward least privilege.',
            how: [
              'Create an analyzer in a Region, choosing the **zone of trust**: the account or the organization.',
              'It analyses the policies of supported resources (S3, IAM roles, KMS keys, Lambda, SQS and more) using automated reasoning.',
              'Access granted to a principal outside the zone becomes an **active finding**.',
              'You **fix** the policy, or **archive** the finding (or add an archive rule) when the access is intended.',
              'Findings are published to EventBridge and Security Hub so you can alert or automate.',
            ],
            recall: 'Access Analyzer reads policies, not traffic: it finds access outside your zone of trust and unused access, and generates or checks policies; it reports, it does not block.',
            terms: [
              ['Zone of trust', 'The account or organization you treat as trusted; access from outside it produces a finding'],
              ['Finding', 'A report of one piece of external or unused access'],
              ['Archive rule', 'A rule that auto-archives findings for access you intended'],
            ],
            related: [['d4-policy-simulator', 'tests one request instead'], ['d1-securityhub', 'findings are forwarded'], ['d4-eval-cross-account', 'how outside access is granted'], ['d1-cloudtrail', 'input to policy generation']],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide and AWS documentation, kept conservative. Verify the specifics (resource-type list, defaults) in the **IAM Access Analyzer user guide** before relying on them.' },
          {
            t: 'diagram', title: 'External access analyzer: zone of trust', caption: 'It analyses **policies**, not traffic. Anything outside the zone of trust that a policy lets in becomes a **finding**.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 2, h: 3, kind: 'secure', label: 'Zone of trust (account or organization)' }],
              nodes: [
                { id: 'res', x: 1, y: 1, label: 'Resources with policies', sub: 'S3 · IAM roles · KMS · Lambda · SQS…', kind: 'store', note: 'Examples that can produce findings: **S3 buckets, IAM roles (trust policies), KMS keys, Lambda functions/layers, SQS queues, Secrets Manager secrets, SNS topics**, and more (EFS, ECR, snapshots…). The supported list grows over time.' },
                { id: 'an', x: 2, y: 0, label: 'Access Analyzer', sub: 'automated reasoning', kind: 'd4', note: 'Uses **automated reasoning** over the policies: no logs, no traffic needed. Regional: create it in each Region. Re-evaluates when policies change and periodically.' },
                { id: 'ext', x: 3, y: 2, label: 'External principal', sub: 'other account · public', kind: 'danger', icon: '🌐', note: 'Anyone outside the zone of trust. With an **account** zone, even another account in your org counts as external. With an **organization** zone, org members are trusted.' },
                { id: 'fi', x: 3, y: 0, label: 'Finding', sub: 'active · archived · resolved', kind: 'warn', note: '**Fix** the policy → rescan → resolved. **Intended** access → archive it, or add an **archive rule** to auto-archive matching findings.' },
                { id: 'out', x: 4, y: 0, label: 'EventBridge /\nSecurity Hub', kind: 'service', note: 'Findings are published so you can alert or automate remediation.' },
              ],
              edges: [
                { from: 'an', to: 'res', style: 'dash', label: 'analyses policy', say: '' },
                { from: 'ext', to: 'res', style: 'danger dash', label: 'can reach?', say: '' },
                { from: 'an', to: 'fi', label: 'finding' },
                { from: 'fi', to: 'out' },
              ],
            },
          },
          {
            t: 'mindmap', title: 'What Access Analyzer does', center: 'IAM Access Analyzer', branches: [
              { label: 'External access findings', children: [{ label: 'Zone of trust', note: 'Account or organization. An **organization** analyzer is created in the management or a delegated administrator account.' }, { label: 'Public / cross-account', note: 'Resource shared with a principal **outside** the zone.' }, { label: 'Archive rules', note: 'Auto-archive findings that match intended access.' }] },
              { label: 'Unused access findings', children: [{ label: 'Unused roles / keys / passwords', note: 'Identities that haven\'t been used within the tracking period you set.' }, { label: 'Unused permissions', note: 'Services and actions granted but never used. Helps right-size to least privilege.' }] },
              { label: 'Policy validation', children: [{ label: 'Checks grammar + best practice', note: 'Findings are errors, security warnings, warnings and suggestions. Available in the console editor and via API.' }] },
              { label: 'Policy generation', children: [{ label: 'From CloudTrail activity', note: 'Builds a least-privilege policy from the actions a principal actually used (up to **90 days** of CloudTrail). Needs a trail. Review before attaching.' }] },
              { label: 'Custom policy checks', children: [{ label: 'CheckNoNewAccess', note: 'Does an updated policy grant **more** than the reference?' }, { label: 'CheckAccessNotGranted', note: 'Does the policy grant any of these **specific actions/resources**?' }, { label: 'CheckNoPublicAccess', note: 'Does a resource policy allow **public** access?' }] },
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              '**External access** analysers are free; **unused access** analysers are a paid feature.',
              'Findings come from analysing **policies** with automated reasoning, so they don\'t depend on anyone having actually used the access.',
              'The **zone of trust** is the account or the organization. Pick the **organization** zone to avoid flagging your own org\'s accounts.',
              '**Custom policy checks** are designed for CI/CD: fail a pipeline before a policy that adds access is deployed.',
              'Finding states: **Active** → fix the policy (**Resolved**) or accept it (**Archived**). Use **archive rules** for repeat, intended access.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Find S3 buckets, roles or KMS keys shared outside the organization', 'Access Analyzer **external access analyzer**, organization zone of trust.'],
              ['Alert the team when a new external-access finding appears', 'Analyzer finding → **EventBridge** → SNS (also in Security Hub).'],
              ['Find IAM roles, access keys or permissions nobody uses', 'Access Analyzer **unused access** findings.'],
              ['Build a least-privilege policy from what a role actually did', '**Policy generation** from CloudTrail activity.'],
              ['Fail the pipeline if a template grants more access than before', '**Custom policy check** (`CheckNoNewAccess`) in CI/CD.'],
              ['Catch invalid or overly broad policy syntax before saving', '**Policy validation**.'],
              ['A finding is expected (a partner account is meant to have access)', '**Archive** it, or create an **archive rule**.'],
              ['Which accounts count as "external" with an account-level analyzer?', 'Every **other** account, even in your own organization.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Access Analyzer reads CloudTrail to find external access', 'It analyses **policies**. (CloudTrail is only the input to **policy generation**.)'],
              ['One analyzer covers all Regions', 'Analysers are **regional**.'],
              ['It blocks the external access', 'It **detects and reports**. Remediation is yours (or automated with EventBridge).'],
              ['Archived means fixed', 'Archived = accepted as intended; the policy hasn\'t changed.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "IAM Access Analyzer"'], sections: ['Findings and zone of trust', 'Policy validation', 'Policy generation', 'Custom policy checks', 'Unused access'] },
        ],
      },

      /* ============ 12. Policy Simulator (gap) ============ */
      {
        id: 'd4-policy-simulator', title: 'IAM Policy Simulator (and which analysis tool to use)', difficulty: 1, gap: true,
        summary: 'Tests what a specific request would do against policies, without making the call. How it differs from Access Analyzer. (Exam guide skill 4.2.5, not in your notes.)',
        tags: ['Policy Simulator', 'SimulatePrincipalPolicy', 'testing'],
        blocks: [
          {
            t: 'overview',
            what: 'The **IAM Policy Simulator** is a testing tool that **predicts whether a specific request would be allowed or denied** by the policies involved, **without making the real API call**. You pick a principal (or supply policy documents), the actions, the resources and any context values such as source IP, and it returns allowed or denied together with the **statement that matched**.',
            why: 'Changing policies in a live account is risky, and a denied request is hard to debug blind. The simulator lets you check the effect first and see which statement decides.',
            how: [
              'Choose what to test: an existing user, group or role (`SimulatePrincipalPolicy`), or policy documents you supply (`SimulateCustomPolicy`).',
              'Select the actions and resources to try.',
              'Provide **context keys** (source IP, MFA, tags) for any conditions in the policies.',
              'The simulator evaluates the policies and shows allowed or denied per action, with the matching statement.',
              'Nothing is changed and no real call is made, so treat the result as a prediction.',
            ],
            recall: 'Simulator = what-if test of one request against policies, with no real call; Access Analyzer = who has access and what is unused; CloudTrail = what actually happened.',
            terms: [
              ['Context key', 'A request attribute (source IP, MFA, tag, time) you must supply so conditions can be evaluated'],
              ['Matched statement', 'The policy statement that produced the allow or deny'],
            ],
            needs: [['d4-policy-basics', 'it evaluates these policies']],
            related: [['d4-access-analyzer', 'continuous analysis instead'], ['d4-eval-logic', 'the rules it applies'], ['d1-cloudtrail', 'shows what really happened']],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide and AWS documentation, kept conservative. The notes only mention "simulate policies" in passing in the delegated-admin lab.' },
          {
            t: 'decision', title: 'Which tool answers my question?', start: 'q', nodes: {
              q: { q: 'What do you need to know?', opts: [{ l: 'Would this principal be allowed to do X on Y (including after a change)?', to: 'sim' }, { l: 'Which of my resources are reachable from outside my account/org?', to: 'ext' }, { l: 'Which roles, keys or permissions are unused?', to: 'unused' }, { l: 'Generate a least-privilege policy from real activity', to: 'gen' }, { l: 'Does this new policy grant more than the old one?', to: 'chk' }, { l: 'What actually happened / who made the call?', to: 'ct' }, { l: 'A real call was denied: which policy blocked it?', to: 'dec' }] },
              sim: { answer: 'IAM Policy Simulator', why: 'What-if testing of a **specific** principal, action, resource and context against its policies. No real API call is made.' },
              ext: { answer: 'Access Analyzer: external access analyzer', why: 'Analyses resource policies for access **outside the zone of trust**. Not a per-request tester.' },
              unused: { answer: 'Access Analyzer: unused access (or IAM access advisor / last-accessed data)', why: 'Finds permissions and identities not used within the tracking period.' },
              gen: { answer: 'Access Analyzer: policy generation', why: 'Builds a policy from **CloudTrail** activity for a principal.' },
              chk: { answer: 'Access Analyzer: custom policy check (CheckNoNewAccess)', why: 'Compares a policy to a reference. Good for CI/CD gates.' },
              ct: { answer: 'CloudTrail', why: 'Records the API calls. Neither the Simulator nor Access Analyzer shows who did what.' },
              dec: { answer: 'CloudTrail + decode the authorization message', why: 'For some services the error carries an **encoded** message; decode it with `sts:DecodeAuthorizationMessage` (needs that permission).' },
            },
          },
          {
            t: 'compare', title: 'Policy Simulator vs Access Analyzer', cols: ['', 'IAM Policy Simulator', 'IAM Access Analyzer'], rows: [
              ['Question', '"Would **this** request be allowed?"', '"Who can reach my resources / what is unused?"'],
              ['You provide', 'Principal, actions, resources, context keys', 'Nothing: it scans policies'],
              ['Mode', 'On demand, what-if (including **unsaved** policies)', 'Continuous analysis and findings'],
              ['Output', 'Allowed / denied, and the **matching statement**', 'Findings, validation results, generated policies'],
              ['Real API call made?', '**No**', 'No (analyses policies)'],
              ['APIs', '`iam:SimulatePrincipalPolicy`, `iam:SimulateCustomPolicy`', '`CreateAnalyzer`, `ValidatePolicy`, `CheckNoNewAccess`…'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Evaluates **identity-based policies** (users, groups, roles) and can also be given a **permissions boundary** and a **resource-based policy** to include. Don\'t assume it models every layer (SCPs, RCPs, session policies) the way a live request does: treat the result as a prediction.',
              '**You supply the context**: source IP, MFA, tags, time… if a condition key isn\'t provided, the result may not match real life.',
              '**`SimulatePrincipalPolicy`** tests an existing principal. **`SimulateCustomPolicy`** tests policy documents you pass in, before you attach them.',
              'It **predicts**; it never changes anything and doesn\'t call the real service. Results can differ from the live environment: verify when it matters.',
              'Calling the simulate APIs needs its own IAM permission. Related: `GetContextKeysForPrincipalPolicy` lists the condition keys a policy uses.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Test whether a proposed boundary will block `s3:PutObject` before applying it', '**IAM Policy Simulator** (`SimulateCustomPolicy`).'],
              ['Check what an existing role can actually do on one bucket', '**`SimulatePrincipalPolicy`**.'],
              ['Which statement allows or denies this action?', 'The simulator shows the **matched statement**.'],
              ['Which resources are shared with other accounts?', '**Access Analyzer**, not the simulator.'],
              ['A real request was denied and you need the reason', 'Decode the authorization failure message (**`sts:DecodeAuthorizationMessage`**), check **CloudTrail**.'],
              ['Test a condition on `aws:SourceIp`', 'Supply the IP as a **context key** in the simulator.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['The simulator tells you what traffic really happened', 'It simulates **policy evaluation** only. CloudTrail shows real calls.'],
              ['Simulator and Access Analyzer do the same job', 'Simulator = **one request, on demand**. Analyzer = **who has access / unused / generated policy**, continuously.'],
              ['The simulator works without any inputs for conditions', 'Condition keys must be **provided**, or results can mislead.'],
              ['Simulator results are guaranteed', 'They\'re a **prediction**, not a live test.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "Testing IAM policies with the IAM policy simulator"'], sections: ['SimulatePrincipalPolicy / SimulateCustomPolicy', 'IAM Access Analyzer'] },
        ],
      },
    ],

    /* ---------- practice ---------- */
    quiz: [
      { q: 'A user has this identity policy attached:\n`{"Effect":"Allow","Action":"s3:*","Resource":"*"}`\nThe user is also in a group with this policy:\n`{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::reports/*"}`\nWhich statement is **correct**?', opts: ['The user\'s own policy outranks the group policy, so the user can delete anything', 'All S3 actions are denied because a Deny exists', 'The user can read and write `reports/` objects and delete objects in other buckets, but not delete objects in `reports`', 'The user can do nothing in S3 because policies from different sources conflict'], ans: [2], explain: 'All policies are combined; there is no precedence between user and group. The Deny covers only `s3:DeleteObject` on `reports/*`, so everything else the Allow grants still works.', topic: 'd4-policy-basics' },
      { q: 'An SCP attached to an OU contains:\n`{"Effect":"Deny","NotAction":["iam:*","cloudfront:*","route53:*","support:*"],"Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":["eu-west-1"]}}}`\nA user in that OU has `AdministratorAccess`, and the default `FullAWSAccess` SCP is still attached. Which **TWO** requests succeed?', opts: ['`ec2:RunInstances` in eu-west-1', '`ec2:RunInstances` in us-east-1', '`iam:CreateUser`', '`s3:CreateBucket` in us-west-2', '`lambda:CreateFunction` in eu-central-1'], ans: [0, 2], explain: '`NotAction` makes the Deny cover everything **except** IAM, CloudFront, Route 53 and Support. EC2 in eu-west-1 passes the region condition. `iam:CreateUser` is excluded from the Deny. The other three are in unapproved regions and not excluded, so they are denied.', topic: 'd4-policy-reading' },
      { q: 'A developer has `AdministratorAccess` attached. The developer\'s permissions boundary is:\n`{"Effect":"Allow","Action":["s3:*","ec2:*"],"Resource":"*"}`\nWhat can the developer do?', opts: ['Everything, because AdministratorAccess is attached', 'Only S3 and EC2 actions', 'Nothing, because a boundary containing an Allow is not a grant', 'S3, EC2 and IAM, because IAM is needed to use a boundary'], ans: [1], explain: 'Effective permissions = identity policy ∩ boundary = S3 and EC2. A boundary doesn\'t grant (so the "Nothing" answer is wrong, the identity policy grants), and it caps AdministratorAccess (so A is wrong).', topic: 'd4-boundaries' },
      { q: 'A role in account **111111111111** needs to read objects in a bucket in account **222222222222**. The bucket policy in 222222222222 contains:\n`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::partner-data/*"}`\nThe role has **no S3 permissions** in its identity policy, and requests fail with AccessDenied. What is required?', opts: ['Add `s3:GetObject` on `arn:aws:s3:::partner-data/*` to the role\'s identity policy in account 111111111111', 'Change the bucket policy `Principal` to `*`', 'Add an SCP in 222222222222 that allows the role', 'Add an inline policy to the bucket owner\'s root user'], ans: [0], explain: 'Cross-account access needs **both** sides to allow: the resource policy (done) and the caller\'s identity policy (missing). A `*` principal is unsafe, and SCPs never grant.', topic: 'd4-eval-cross-account' },
      { q: 'An S3 bucket policy in the same account contains:\n`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:user/alice"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::docs/*"}`\nAlice has **no identity policies** and a permissions boundary that allows only `ec2:*`. No explicit Deny exists anywhere. Can Alice read the object?', opts: ['No, the boundary doesn\'t allow S3', 'No, an identity policy is always required in the same account', 'Yes, a resource policy naming the user directly isn\'t limited by the user\'s boundary', 'Only if an SCP also allows `s3:GetObject` and the boundary is removed'], ans: [2], explain: 'In the same account a resource policy that names the IAM user (or a role-session ARN) is sufficient and the boundary doesn\'t limit it. (Naming the **role ARN** would be limited by the role\'s boundary.) An SCP is only needed if one is in play, and it would have to allow rather than be removed.', topic: 'd4-eval-cross-account' },
      { q: 'Developers cannot launch EC2 instances in a member account. Their identity policy allows `ec2:*`. The account is in an OU with this SCP, and the default FullAWSAccess SCP was detached from the OU:\n`{"Effect":"Allow","Action":["s3:*","cloudwatch:*"],"Resource":"*"}`\nWhat is the **simplest** fix?', opts: ['Attach a permissions boundary allowing `ec2:*` to each developer', 'Add `ec2:*` to the identity policy again', 'Add the EC2 actions to the SCP\'s Allow list (or re-attach an SCP that allows them)', 'Create a resource policy on the instances'], ans: [2], explain: 'An SCP is a ceiling: the effective permissions are the intersection of the SCP and the identity policy. The SCP doesn\'t allow EC2, so it is denied regardless of the identity policy. A boundary can\'t widen an SCP, and resource policies don\'t exist for launching instances.', topic: 'd4-eval-logic' },
      { q: 'A SaaS vendor requires read access to a customer\'s AWS account through a cross-account role. The customer wants to prevent the **confused deputy problem**. What should the customer do?', opts: ['Give the vendor an IAM user with access keys and rotate them monthly', 'Keep the role ARN secret and share it only with the vendor', 'Trust the vendor\'s account in the role\'s trust policy and require a unique `sts:ExternalId` supplied by the vendor', 'Add the vendor\'s account to the customer\'s Organization and apply an SCP'], ans: [2], explain: 'Trust policy `Principal` = vendor account + `sts:ExternalId` condition (generated by the vendor, unique per customer). Role ARNs aren\'t secret, IAM users add long-term keys, and an SCP doesn\'t address who the deputy acts for.', topic: 'd4-external-id' },
      { q: 'Which **TWO** statements about the `sts:ExternalId` condition are correct?', opts: ['The third party generates it so it is unique across its customers', 'It must be kept secret like a password', 'It replaces the `Principal` element of the trust policy', 'It is required for roles assumed within the customer\'s own organization', 'It is checked in addition to the `Principal`, and a wrong or missing value makes `AssumeRole` fail'], ans: [0, 4], explain: 'The vendor generates a unique ID per customer; it is not a secret and it adds to (never replaces) the `Principal` check. It isn\'t needed within your own org.', topic: 'd4-external-id' },
      { q: 'A security team finds that developers can launch EC2 instances with **any** instance profile and then read the instance\'s credentials, including those of a powerful admin role. How should the team stop the privilege escalation?', opts: ['Remove `sts:AssumeRole` from the developers', 'Restrict `iam:PassRole` so developers can only pass the approved role ARNs', 'Enable IMDSv2 on all instances', 'Attach a permissions boundary to the admin role\'s trust policy'], ans: [1], explain: 'Attaching a profile requires `iam:PassRole` on that role. Limiting it to approved roles removes the escalation path. `sts:AssumeRole` isn\'t what is used here; IMDSv2 doesn\'t help against someone with a shell; boundaries attach to roles/users, not trust policies.', topic: 'd4-slr-passrole' },
      { q: 'A pipeline signs in with IAM user credentials, assumes role **A** (MaxSessionDuration 12 h), then uses those credentials to assume role **B** (MaxSessionDuration 12 h). Long jobs fail after exactly one hour. What is the **least disruptive** fix?', opts: ['Raise role B\'s MaxSessionDuration to the maximum', 'Have the pipeline\'s IAM user assume role B directly instead of chaining through role A', 'Request `DurationSeconds` of 12 h on the second `AssumeRole`', 'Call `GetSessionToken` from role A\'s session'], ans: [1], explain: 'Role chaining caps the chained session at 1 hour regardless of MaxSessionDuration, and asking for more on a chained call fails. Assume B directly from the IAM user to get up to B\'s MaxSessionDuration.', topic: 'd4-sts' },
      { q: 'Employees sign in to AWS with SAML federation and assume roles. A policy gives each user access to `s3:::corp-bucket/home/${aws:username}/*`. Federated users report AccessDenied. What is the **most likely** cause?', opts: ['`${aws:username}` isn\'t populated for role sessions, so the variable never matches', 'SAML federation doesn\'t support S3', 'The policy needs `Version` 2008-10-17', 'Federated users must be added to an IAM group first'], ans: [0], explain: '`${aws:username}` is for IAM users only. For role sessions use `${aws:userid}` or principal tags (session tags from the SAML assertion). Groups don\'t apply to role sessions.', topic: 'd4-policy-reading' },
      { q: 'An administrator delegates IAM user management to Bob and wants to ensure Bob **cannot escalate privileges** or create users more powerful than a defined ceiling. Which **TWO** controls should be part of Bob\'s permissions boundary?', opts: ['Allow `iam:CreateUser` only when `iam:PermissionsBoundary` equals the approved user-boundary ARN', 'Attach the same boundary to the IAM group Bob belongs to', 'Deny actions that edit the boundary policies and deny `iam:DeleteUserPermissionsBoundary`', 'Give Bob `AdministratorAccess` and rely on CloudTrail', 'Allow `iam:*` on all resources without conditions'], ans: [0, 2], explain: 'The condition forces every new user to carry the boundary; denying edits to the boundary policy and removal of boundaries stops Bob from loosening it later. Boundaries can\'t be attached to groups, and admin or unconditioned `iam:*` defeats the purpose.', topic: 'd4-boundaries' },
      { q: 'Which **TWO** statements about **service-linked roles** are correct?', opts: ['AWS defines both the trust policy and the permissions, and you can\'t edit the permissions', 'Any AWS service can assume any service-linked role in the account', 'A service-linked role can be deleted at any time', 'Only the linked service can assume it', 'Service-linked roles are always created by the customer through the console'], ans: [0, 3], explain: 'SLRs are predefined by AWS, linked to one service, and can\'t be deleted while the service uses them. Most are created automatically when you enable or use the service.', topic: 'd4-slr-passrole' },
      { q: 'A security team must **continuously identify** S3 buckets, IAM roles and KMS keys across all accounts that are shared with principals **outside the organization**, and alert on new findings. Which solution fits?', opts: ['Amazon Macie scans of every bucket', 'IAM Access Analyzer external access analyzer with the organization as the zone of trust, with findings sent to EventBridge', 'AWS Config rule that checks for public buckets only', 'IAM Policy Simulator run on every resource policy daily'], ans: [1], explain: 'Access Analyzer analyses resource policies for access outside the zone of trust, covers roles and KMS keys as well as S3, and publishes findings to EventBridge. Macie finds sensitive data, a Config rule covers only what it\'s written for, and the simulator tests specific requests.', topic: 'd4-access-analyzer' },
      { q: 'A team wants to create a **least-privilege policy** for an application role based on the actions it **actually used** over the last weeks. Which feature supports this?', opts: ['IAM Policy Simulator `SimulatePrincipalPolicy`', 'GuardDuty IAM findings', 'IAM Access Analyzer policy generation from CloudTrail activity', 'AWS Config managed rule `iam-policy-no-statements-with-admin-access`'], ans: [2], explain: 'Policy generation builds a policy from the principal\'s CloudTrail activity (a trail is required, and the result should be reviewed). The simulator only predicts results for given inputs; GuardDuty detects threats; the Config rule only flags admin statements.', topic: 'd4-access-analyzer' },
      { q: 'Before attaching a new permissions boundary to a role, an engineer wants to **verify, without making any real API calls**, that the role would still be allowed `s3:GetObject` on one bucket and denied `s3:DeleteObject`. Which tool should they use?', opts: ['IAM Policy Simulator', 'IAM Access Analyzer external access analyzer', 'CloudTrail Lake', 'AWS Config conformance pack'], ans: [0], explain: 'The Policy Simulator evaluates a specific principal/action/resource against policies (including boundaries) and shows the matched statement without calling the service. Access Analyzer reports external access, not per-request results.', topic: 'd4-policy-simulator' },
    ],

    ordering: [
      { title: 'Same-account policy evaluation', prompt: 'Put the checks in the order the notes walk through them.', steps: ['Any explicit Deny in any policy? If yes: denied, stop', 'RCP allows the request (resource side of the org)', 'SCP allows the request (principal side of the org)', 'Resource policy naming the user/session ARN allows? If yes: allowed', 'Identity policy allows the request', 'Permissions boundary (if set) allows the request', 'Session policy (if used) allows the request, so it is allowed'], why: 'Deny first, then every **ceiling**, then the **grant**. A same-account resource policy naming the user/session is the one shortcut to Allow.' },
      { title: 'Delegated IAM administration (the boundary lab)', prompt: 'Julie delegates user management to Bob. Order the events.', steps: ['Julie gives Bob an `iam:*` identity policy plus the admin boundary', 'Bob creates Raja with `--permissions-boundary` set to the user boundary, in the same call', 'Bob attaches `AdministratorAccess` to Raja', 'Raja\'s effective permissions = AdministratorAccess ∩ user boundary (S3, EC2, CloudWatch only)'], why: 'The boundary must be on the user **at or before** the policy attachment, and `CreateUser` is denied without it.' },
      { title: 'Fixing the confused deputy with an External ID', prompt: 'Order the steps for a third-party vendor integration.', steps: ['The vendor generates a unique External ID for the customer', 'The customer adds an `sts:ExternalId` condition to the role\'s trust policy', 'The customer gives the vendor the role ARN', 'The vendor calls `AssumeRole` with the External ID of the requesting customer', 'STS checks the `Principal` and the External ID, then issues temporary credentials'], why: 'The **vendor** generates it. A wrong ID makes `AssumeRole` fail, so Company B can\'t use Company A\'s ARN.' },
      { title: 'Assuming a role', prompt: 'Order the role assumption flow.', steps: ['A principal calls `sts:AssumeRole`', 'AWS checks the role\'s trust policy', 'STS returns temporary credentials (key, secret, session token)', 'Requests made with them get the role\'s permissions policy', 'The session expires and the caller returns to their own permissions'], why: 'Trust policy at **assume time**; permissions policy on **every request**.' },
    ],

    matching: [
      { title: 'Policy type → what it does', pairs: [['SCP', 'Maximum permissions for principals in member accounts'], ['RCP', 'Maximum permissions on resources, whoever calls'], ['Permissions boundary', 'Ceiling on what a user/role\'s identity policies can give'], ['Session policy', 'Narrows a single AssumeRole session'], ['Resource policy', 'Grants access, including to other accounts and anonymous users'], ['Identity policy', 'Main grant for a user, group or role']] },
      { title: 'STS API → when to use it', pairs: [['AssumeRole', 'Cross-account access and same-account role assumption'], ['AssumeRoleWithSAML', 'Enterprise SAML federation (ADFS, Okta)'], ['AssumeRoleWithWebIdentity', 'OIDC / social login, EKS IRSA, GitHub Actions'], ['GetSessionToken', 'IAM user session, usually with MFA'], ['GetCallerIdentity', '"Who am I?": works even if everything is denied']] },
      { title: 'Role terms → meaning', pairs: [['Trust policy', 'Who can assume the role'], ['Permissions policy', 'What the role can do'], ['Instance profile', 'Container that attaches one role to an EC2 instance'], ['Service-linked role', 'Predefined by AWS for one service; you can\'t edit it'], ['iam:PassRole', 'Give an existing role to a service'], ['sts:AssumeRole', 'Become the role yourself']] },
      { title: 'Which tool? (gap topics)', pairs: [['IAM Policy Simulator', 'What-if test of one request against policies'], ['Access Analyzer external access', 'Resources shared outside the zone of trust'], ['Access Analyzer policy generation', 'Least-privilege policy built from CloudTrail activity'], ['Access Analyzer custom policy check', 'Does a new policy grant more than a reference?'], ['CloudTrail', 'Who actually made which API call']] },
    ],

    flashcards: [
      { q: 'Order of policy decision: Allow, Deny, implicit deny?', a: '**Explicit Deny → explicit Allow → implicit deny.**', topic: 'd4-policy-basics' },
      { q: 'Default quota of IAM users per account?', a: '**5,000.** Use federation beyond that.', topic: 'd4-identities' },
      { q: 'Groups: nesting? Principal? Per-user limit?', a: '**No nesting**, **not a principal**, max **10** groups per user.', topic: 'd4-identities' },
      { q: 'S3 ARN for `ListBucket` vs `GetObject`?', a: '`arn:aws:s3:::bucket` for `ListBucket`; `arn:aws:s3:::bucket/*` for `GetObject`.', topic: 'd4-policy-basics' },
      { q: 'What happens to an **inline** policy when its identity is deleted?', a: 'It is **deleted with** the identity. Managed policies survive.', topic: 'd4-policy-basics' },
      { q: 'What does `NotAction` do in a Deny statement?', a: 'Denies **everything except** the listed actions. It never grants those.', topic: 'd4-policy-reading' },
      { q: 'Which condition key restricts Regions?', a: '**`aws:RequestedRegion`** (with `StringNotEquals`, plus `NotAction` for global services).', topic: 'd4-policy-reading' },
      { q: 'Do multiple condition keys in one `Condition` block combine with AND or OR?', a: '**AND.**', topic: 'd4-policy-reading' },
      { q: 'What is in an instance profile?', a: 'One IAM role. EC2 attaches the profile, not the role.', topic: 'd4-roles' },
      { q: 'Instance credentials location?', a: 'IMDS: `169.254.169.254/latest/meta-data/iam/security-credentials/<role>`. Rotated automatically.', topic: 'd4-roles' },
      { q: 'Maximum session when role chaining?', a: '**1 hour**, regardless of MaxSessionDuration.', topic: 'd4-sts' },
      { q: 'Session length of `AssumeRole`?', a: '**15 minutes to 12 hours**, bounded by the role\'s MaxSessionDuration.', topic: 'd4-sts' },
      { q: 'Which STS API works even if every permission is denied?', a: '**`GetCallerIdentity`.**', topic: 'd4-sts' },
      { q: 'Same-account evaluation as a formula?', a: '(Identity **OR** resource policy) **AND** SCP **AND** RCP **AND** boundary **AND** session policy, with **no explicit Deny**.', topic: 'd4-eval-logic' },
      { q: 'SCP vs RCP in one line?', a: '**SCP** limits **principals**; **RCP** limits **resources**. Neither grants.', topic: 'd4-eval-logic' },
      { q: 'Which policy types never grant permissions?', a: 'SCP, RCP, permissions boundary and session policy.', topic: 'd4-eval-logic' },
      { q: 'Cross-account access needs which two things?', a: 'The caller\'s **identity policy** and the resource\'s **resource policy** (plus the **KMS key policy** if encrypted).', topic: 'd4-eval-cross-account' },
      { q: 'After a user in A assumes a role in B, whose policies decide?', a: '**B\'s.** It is a same-account request in B.', topic: 'd4-eval-cross-account' },
      { q: 'Boundary attachment targets?', a: '**Users and roles**, never groups. One boundary per principal. Must be a managed policy.', topic: 'd4-boundaries' },
      { q: 'Condition key that forces a boundary on newly created users/roles?', a: '**`iam:PermissionsBoundary`**.', topic: 'd4-boundaries' },
      { q: 'Who generates the External ID?', a: 'The **third party (vendor)**. It isn\'t a secret.', topic: 'd4-external-id' },
      { q: 'Equivalent of External ID for AWS services acting for you?', a: '**`aws:SourceArn`** / **`aws:SourceAccount`**.', topic: 'd4-external-id' },
      { q: 'Access Analyzer: what is the "zone of trust"?', a: 'The **account or organization** you treat as trusted. Access from outside it produces a finding.', topic: 'd4-access-analyzer' },
      { q: 'Name the three Access Analyzer custom policy checks.', a: '`CheckNoNewAccess`, `CheckAccessNotGranted`, `CheckNoPublicAccess`.', topic: 'd4-access-analyzer' },
      { q: 'Policy Simulator APIs?', a: '`iam:SimulatePrincipalPolicy` (existing principal) and `iam:SimulateCustomPolicy` (policy documents you pass in).', topic: 'd4-policy-simulator' },
    ],
  });
})();
