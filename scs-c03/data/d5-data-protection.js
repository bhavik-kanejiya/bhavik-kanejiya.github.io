/* ============================================================
   D5 — Data Protection (18%), first half: encryption and KMS
   Source: 5. Data Protection.md (HSM → custom key stores)
           + 7.1 Exam Quick Recap.md (Picking the Encryption and Key Option, KMS Must-Knows)
   Second half (Secrets Manager, databases, compute, transit, sensitive data, GenAI)
   lives in d5b-data-services.js via SCS.extendDomain.
   ============================================================ */
(function () {
  'use strict';

  const { h } = SCS;
  const chip = (label, on, fn, dis) => h('button', { class: 'chip' + (on ? ' on' : ''), style: dis ? { opacity: 0.4, cursor: 'not-allowed' } : null, onclick: dis ? null : fn }, label);

  /* ---------- widget 1: KMS access checker ---------- */
  SCS.registerWidget('d5-kms-checker', function (box) {
    let s;
    const reset = () => { s = { scope: 'same', keyType: 'cmk', kp: 'root', iam: true, grant: false, deny: false }; draw(); };
    const preset = (p) => { s = Object.assign({ scope: 'same', keyType: 'cmk', kp: 'root', iam: true, grant: false, deny: false }, p); draw(); };
    const set = (k, v) => { s[k] = v; if (s.keyType === 'aws') s.kp = 'root'; if (s.scope === 'cross') s.grant = false; draw(); };
    function evaluate() {
      const cross = s.scope === 'cross';
      const rows = [];
      let ok = false, why = '', fix = '';
      rows.push([s.deny ? '✗' : '✓', 'Explicit Deny anywhere?', s.deny ? 'Yes: an explicit deny always wins' : 'None']);
      if (s.keyType === 'aws' && cross) {
        return { ok: false, rows: rows.concat([['✗', 'Key type', 'AWS managed key: its policy can\'t be edited and it **can\'t be shared cross-account**']]), why: 'AWS managed keys (`aws/s3`, `aws/ebs`…) can\'t be used from another account. Nothing you configure changes that.', fix: 'Switch to a **customer managed key**, then allow the other account in its key policy.' };
      }
      if (s.deny) return { ok: false, rows, why: '**Explicit deny wins** over every allow (key policy, IAM or grant).', fix: 'Remove or narrow the Deny statement.' };
      if (!cross) {
        const viaKP = s.kp === 'named', viaIam = s.kp === 'root' && s.iam, viaGrant = s.grant;
        rows.push([viaKP ? '✓' : (s.kp === 'root' ? '·' : '✗'), 'Key policy', s.kp === 'named' ? 'Names the caller: **enough on its own**' : s.kp === 'root' ? 'Trusts the account: delegates to IAM' : 'Neither the account nor the caller is trusted']);
        rows.push([viaIam ? '✓' : (s.kp === 'root' ? '✗' : '·'), 'IAM policy', s.kp === 'root' ? (s.iam ? 'Allows the kms action: works **because** the key policy trusts the account' : 'No allow in IAM') : (s.iam ? 'Allows, but **has no effect** without key-policy trust' : 'No allow')]);
        rows.push([viaGrant ? '✓' : '·', 'Grant', s.grant ? 'Grant exists for the caller: its own allow' : 'No grant']);
        ok = viaKP || viaIam || viaGrant;
        if (ok) why = viaKP ? 'The **key policy names the caller directly**, so the key policy alone is enough.' : viaIam ? 'The key policy trusts the account (the default statement) **and** an IAM policy allows it. Both halves are present.' : 'A **grant** gives the caller access with no change to the key policy or IAM.';
        else { why = s.kp === 'none' ? 'The key policy **doesn\'t trust the account or the caller**, so IAM can\'t help. IAM never overrides the key policy.' : 'The key policy trusts the account, but **no IAM policy allows** the action, and there is no grant.'; fix = s.kp === 'none' ? 'Add the caller (or the account-root trust statement) to the **key policy**.' : 'Add an **IAM allow** for the kms action on this key.'; }
      } else {
        rows.push([s.kp !== 'none' ? '✓' : '✗', 'Key policy (key\'s account)', s.kp === 'root' ? 'Trusts the **other account**' : s.kp === 'named' ? 'Names the external principal' : 'Doesn\'t mention the other account']);
        rows.push([s.iam ? '✓' : '✗', 'IAM policy (caller\'s account)', s.iam ? 'Allows the kms action on the key ARN' : 'No IAM allow in the caller\'s account']);
        rows.push(['·', 'Grant', 'Not modelled cross-account. The exam answer is **both sides allow**']);
        ok = s.kp !== 'none' && s.iam;
        if (ok) why = 'Cross-account needs **both sides**: the key policy allows the other account/principal **and** an IAM policy in the caller\'s account allows it.';
        else { why = s.kp === 'none' ? 'The key policy never allows the other account, so nothing in that account can help.' : 'The key policy allows the other account but **its IAM policy doesn\'t delegate** the permission to this principal.'; fix = s.kp === 'none' ? 'Edit the **key policy** (customer managed key) to allow the other account or principal.' : 'Attach an **IAM policy** in the caller\'s account allowing `kms:*` actions on the key ARN.'; }
      }
      return { ok, rows, why, fix };
    }
    function draw() {
      const cross = s.scope === 'cross';
      const r = evaluate();
      const kpLabels = cross ? { root: 'Trusts the other account', named: 'Names the external principal', none: 'No mention of other account' } : { root: 'Trusts this account (default)', named: 'Names the caller directly', none: 'No trust for caller' };
      SCS.clear(box).append(
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } },
          h('span', { class: 'hint' }, 'Presets:'),
          h('button', { class: 'btn sm', onclick: () => preset({}) }, 'Console default key'),
          h('button', { class: 'btn sm', onclick: () => preset({ kp: 'none', iam: true }) }, 'Edited key policy, IAM allow'),
          h('button', { class: 'btn sm', onclick: () => preset({ kp: 'named', iam: false }) }, 'Named in key policy only'),
          h('button', { class: 'btn sm', onclick: () => preset({ scope: 'cross', kp: 'root', iam: false }) }, 'Cross-account, one side only'),
          h('button', { class: 'btn sm ghost', onclick: reset }, '↺ Reset')),
        h('div', { class: 'btnrow wrap' }, h('b', null, 'Caller is in: '), chip('Same account as the key', !cross, () => set('scope', 'same')), chip('A different account', cross, () => set('scope', 'cross'))),
        h('div', { class: 'btnrow wrap' }, h('b', null, 'Key: '), chip('Customer managed', s.keyType === 'cmk', () => set('keyType', 'cmk')), chip('AWS managed (aws/s3…)', s.keyType === 'aws', () => set('keyType', 'aws'))),
        h('div', { class: 'btnrow wrap' }, h('b', null, 'Key policy: '), ['root', 'named', 'none'].map((k) => chip(kpLabels[k], s.kp === k, () => set('kp', k), s.keyType === 'aws')), s.keyType === 'aws' ? h('span', { class: 'hint' }, 'fixed: AWS manages it') : null),
        h('div', { class: 'btnrow wrap' }, h('b', null, 'Also: '), chip('IAM policy allows the action', s.iam, () => set('iam', !s.iam)), chip('A grant exists for the caller', s.grant, () => set('grant', !s.grant), cross), chip('An explicit Deny applies', s.deny, () => set('deny', !s.deny))),
        h('table', { class: 'sim-t' }, h('thead', null, h('tr', null, ['', 'Check', 'Result'].map((x) => h('th', null, x)))),
          h('tbody', null, r.rows.map((x) => h('tr', null, h('td', { class: x[0] === '✓' ? 'sim-ok' : x[0] === '✗' ? 'sim-no' : '' }, x[0]), h('td', null, x[1]), h('td', { html: SCS.mdi(x[2]) }))))),
        h('div', { class: 'sim-log' },
          h('div', { class: r.ok ? 'sim-ok' : 'sim-no', style: { fontSize: '16px', marginBottom: '4px' } }, r.ok ? '✓ ALLOWED' : '✗ DENIED'),
          h('div', { html: SCS.mdi(r.why) }),
          r.fix ? h('div', { html: SCS.mdi('**Fix:** ' + r.fix), style: { marginTop: '6px' } }) : null));
    }
    reset();
  });

  /* ---------- widget 2: envelope encryption simulator ---------- */
  SCS.registerWidget('d5-envelope-sim', function (box) {
    let s;
    const reset = () => { s = { pdek: false, edek: false, ct: false, stored: false, kms: 0, bytes: 0, plain: true, msg: 'Goal: encrypt a 1 GB file. KMS can only encrypt **4 KB** directly, so use a **data key**. Click the steps in order.' }; draw(); };
    const A = {
      gen: () => { if (s.pdek || s.edek) { s.msg = 'You already hold a data key. Use it.'; return; } s.pdek = true; s.edek = true; s.kms++; s.msg = '`GenerateDataKey` → KMS returns **two copies of one DEK**: plaintext and encrypted (under the KMS key). Only a tiny request went to KMS, **not your data**.'; },
      enc: () => { if (!s.pdek) { s.msg = '⚠ No plaintext DEK in memory, so there is nothing to encrypt with. Call **GenerateDataKey** first (or `Decrypt` the stored one).'; return; } s.ct = true; s.plain = false; s.msg = 'The app encrypts the **whole file locally** with the plaintext DEK (fast, any size, no data sent to KMS).'; },
      drop: () => { if (!s.pdek) { s.msg = 'No plaintext DEK to discard.'; return; } s.pdek = false; s.msg = 'Plaintext DEK **wiped from memory**. Only the encrypted copy survives.'; },
      store: () => { if (!s.ct || !s.edek) { s.msg = '⚠ Store needs the ciphertext **and** the encrypted DEK. Encrypt first.'; return; } s.stored = true; s.msg = '**Encrypted DEK is stored next to the ciphertext** (S3 metadata, EBS, a file header). Useless without KMS.'; },
      plainstore: () => { s.msg = '❌ **Never store the plaintext DEK.** That is the exact leak envelope encryption prevents. Anyone with the disk could decrypt the data.'; },
      dec: () => { if (!s.stored) { s.msg = '⚠ Nothing stored yet. Encrypt and store first.'; return; } if (s.pdek) { s.msg = 'Already have the plaintext DEK.'; return; } s.pdek = true; s.kms++; s.msg = 'The app sends the **encrypted DEK** to KMS (`Decrypt`). If key policy/IAM allow, KMS returns the plaintext DEK. (The ciphertext says which key to use.)'; },
      decdata: () => { if (!s.pdek) { s.msg = '⚠ No plaintext DEK. Ask KMS to **Decrypt** the encrypted DEK first.'; return; } if (!s.stored) { s.msg = 'Nothing stored to decrypt yet.'; return; } s.plain = true; s.msg = 'Data decrypted **locally**. Now discard the plaintext DEK again.'; },
    };
    const b = (k, label, cls) => h('button', { class: 'btn sm ' + (cls || ''), onclick: () => { A[k](); draw(); } }, label);
    const cell = (label, on, txt) => h('tr', null, h('td', null, label), h('td', { class: on ? 'sim-ok' : '', html: SCS.mdi(txt) }));
    function draw() {
      SCS.clear(box).append(
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, b('gen', '1 · GenerateDataKey', 'primary'), b('enc', '2 · Encrypt data locally'), b('drop', '3 · Discard plaintext DEK'), b('store', '4 · Store encrypted DEK + ciphertext')),
        h('div', { class: 'btnrow wrap' }, b('dec', '5 · Decrypt the encrypted DEK (KMS)', 'primary'), b('decdata', '6 · Decrypt data locally'), b('plainstore', '⚠ Store the plaintext DEK?', 'bad'), h('button', { class: 'btn sm ghost', onclick: reset }, '↺ Reset')),
        h('table', { class: 'sim-t' }, h('tbody', null,
          cell('Plaintext DEK (app memory)', s.pdek, s.pdek ? '**present** (wipe it after use)' : 'not in memory'),
          cell('Encrypted DEK', s.edek, s.edek ? (s.stored ? 'stored with the data' : 'in memory only') : 'not created'),
          cell('Ciphertext of the file', s.ct, s.ct ? (s.stored ? 'stored' : 'created, not stored yet') : 'not created'),
          cell('File readable as plaintext', s.plain, s.plain ? 'yes' : 'no: encrypted'),
          cell('KMS API calls so far', s.kms > 0, '**' + s.kms + '** (data bytes sent to KMS: **0**)'))),
        h('div', { class: 'sim-log', html: SCS.mdi(s.msg) }));
    }
    reset();
  });

  /* ---------- widget 3: "which option?" rapid drill ---------- */
  SCS.registerWidget('d5-option-drill', function (box) {
    const OPTS = ['SSE-S3', 'SSE-KMS', 'DSSE-KMS', 'SSE-C', 'Client-side (Enc. SDK)', 'KMS key', 'CloudHSM', 'CloudHSM key store', 'External key store (XKS)', 'Imported key material', 'Multi-Region key', 'Asymmetric key', 'HMAC key', 'Envelope encryption', 'S3 Bucket Keys', 'Data key caching', 'Encryption context', 'Grant'];
    const Q = [
      ['Default S3 encryption, no key control', 0, 'Default since Jan 2023. S3 manages everything.'],
      ['Audit every key use and separate duties', 1, 'KMS logs each use to CloudTrail and you need S3 **and** KMS permissions.'],
      ['Compliance rule demands two layers of encryption', 2, 'DSSE-KMS = dual-layer.'],
      ['We send the key with each request; AWS must not store it', 3, 'SSE-C: HTTPS required, S3 keeps only a hash.'],
      ['AWS must never see the plaintext', 4, 'Encrypt before upload (Encryption SDK).'],
      ['Encrypt AWS services with the least effort', 5, 'KMS integrates with S3, EBS, RDS…'],
      ['Dedicated single-tenant HSM; app uses PKCS#11 / JCE / CNG', 6, 'CloudHSM, used directly (not via the KMS API).'],
      ['AWS service integration **and** keys in our dedicated HSMs', 7, 'KMS custom key store backed by CloudHSM.'],
      ['AWS service integration **and** keys must stay outside AWS', 8, 'XKS: KMS calls your proxy and on-prem HSM.'],
      ['We generate the key material and must make it unusable instantly', 9, 'Imported material (`EXTERNAL`): delete it at once.'],
      ['Decrypt in another Region after failover without re-encrypting', 10, 'Same key ID and material in each Region (`mrk-`).'],
      ['Digital signatures', 11, 'Asymmetric `SIGN_VERIFY` key.'],
      ['Message authentication codes', 12, 'HMAC KMS key.'],
      ['Encrypt more than 4 KB', 13, '`GenerateDataKey` + local encryption.'],
      ['Reduce SSE-KMS cost or KMS throttling from S3', 14, 'Bucket-level key: up to 99% fewer KMS requests.'],
      ['Encryption SDK app hitting KMS request quotas', 15, 'Cache data keys with max age (+ optional message/byte limits).'],
      ['Restrict a shared key to one app or team', 16, '`kms:EncryptionContext:<key>` conditions.'],
      ['Temporary key access for an AWS service', 17, 'Grants (use the grant token for immediate effect).'],
    ];
    let order, i, score, streak, answered;
    const shuffle = (a) => { a = a.slice(); for (let j = a.length - 1; j > 0; j--) { const k = Math.floor(Math.random() * (j + 1)); [a[j], a[k]] = [a[k], a[j]]; } return a; };
    const reset = () => { order = shuffle(Q.map((_, k) => k)); i = 0; score = 0; streak = 0; answered = null; draw(); };
    const pick = (k) => { if (answered != null) return; answered = k; const q = Q[order[i]]; if (k === q[1]) { score++; streak++; } else streak = 0; draw(); };
    const next = () => { i++; answered = null; draw(); };
    function draw() {
      if (i >= order.length) { SCS.clear(box).append(h('div', { class: 'sim-log', html: SCS.mdi('**Done: ' + score + ' / ' + Q.length + '.** Wrong ones come back if you replay.') }), h('div', { class: 'btnrow' }, h('button', { class: 'btn primary', onclick: reset }, '↺ Play again'))); return; }
      const q = Q[order[i]];
      SCS.clear(box).append(
        h('div', { class: 'sim-log', style: { fontSize: '15px' } },
          h('div', { class: 'hint', html: SCS.mdi('**' + (i + 1) + ' / ' + Q.length + '** · score ' + score + ' · streak ' + streak) }),
          h('div', { html: SCS.mdi('**Requirement:** ' + q[0]), style: { marginTop: '6px' } })),
        h('div', { class: 'btnrow wrap' }, OPTS.map((o, k) => h('button', { class: 'chip' + (answered === k ? ' on' : ''), style: answered != null && k === q[1] ? { borderColor: 'var(--good)', color: 'var(--good)' } : answered === k ? { borderColor: 'var(--bad)', color: 'var(--bad)' } : null, onclick: () => pick(k) }, o))),
        answered != null ? h('div', { class: 'sim-log', style: { marginTop: '10px' }, html: SCS.mdi((answered === q[1] ? '✅ **Correct.** ' : '❌ **Answer: ' + OPTS[q[1]] + '.** ') + q[2]) }) : null,
        answered != null ? h('div', { class: 'btnrow' }, h('button', { class: 'btn primary', onclick: next }, i + 1 >= order.length ? 'Finish' : 'Next →')) : null);
    }
    reset();
  });

  SCS.registerDomain({
    id: 'd5',
    tagline: 'Pick the right key and the right place to encrypt, then control who can use the key. The exam asks "which option wins?" (SSE-S3 vs SSE-KMS vs SSE-C vs CSE, KMS vs CloudHSM vs XKS) and "why is this denied?" (key policy first, IAM second).',

    overview: [
      {
        t: 'mindmap', title: 'Data protection at a glance', center: 'Data Protection', branches: [
          {
            label: 'Keys & HSMs', children: [
              { label: 'KMS', note: 'Regional, symmetric AES-256 by default, key material never leaves. ≤ **4 KB** directly.' },
              { label: 'CloudHSM', note: 'Dedicated single-tenant HSM. **PKCS#11 / JCE / CNG**, no direct AWS service integration.' },
              { label: 'Custom key store / XKS', note: 'KMS API + keys in **your** CloudHSM or **your own HSM outside AWS**.' },
              { label: 'Imported key material', note: 'BYOK. Delete instantly, but no auto-rotation and **you** keep the backup.' },
              { label: 'Multi-Region keys', note: 'Same key ID and material in several Regions. **Policies are not replicated.**' },
            ],
          },
          {
            label: 'Encrypting data', children: [
              { label: 'S3 SSE / CSE', note: 'SSE-S3 (default) · SSE-KMS (audit) · DSSE-KMS (2 layers) · SSE-C (you send the key) · CSE (S3 never sees plaintext).' },
              { label: 'Envelope encryption', note: 'DEK encrypts data, KMS key (KEK) wraps the DEK.' },
              { label: 'Bucket Keys', note: 'Up to 99% fewer KMS requests for SSE-KMS.' },
              { label: 'Encryption SDK', note: 'Client-side envelope encryption. Cache data keys to avoid KMS quotas.' },
            ],
          },
          {
            label: 'Who can use a key', children: [
              { label: 'Key policy first', note: 'IAM only works if the **key policy trusts the account** (or names the principal).' },
              { label: 'Grants', note: 'Allow-only, one key, mostly AWS services. Retire (grantee) vs revoke (admin).' },
              { label: 'Encryption context', note: 'Non-secret AAD. Must match exactly to decrypt. Logged in CloudTrail.' },
              'Admins vs users',
            ],
          },
          {
            label: 'Secrets & data stores', children: [
              { label: 'Secrets Manager', note: 'Covered in the second half of this domain: rotation, KMS, cross-account.' },
              { label: 'RDS / DynamoDB', note: 'Existing unencrypted RDS: snapshot → copy encrypted → restore. DynamoDB always encrypted, question is **which key**.' },
              'EMR / EKS',
              'SageMaker',
            ],
          },
          {
            label: 'Transit & isolation', children: [
              { label: 'ALB vs NLB', note: 'ALB = L7, WAF, routing. NLB = TCP pass-through, static IP.' },
              { label: 'TLS security policies', note: 'Listener policy sets minimum TLS version. `-FS-` = forward secrecy.' },
              'SSL offload',
              { label: 'Nitro Enclaves', note: 'Even root on the instance can\'t see the data. `kms:RecipientAttestation`.' },
            ],
          },
          {
            label: 'Sensitive data & GenAI', children: [
              { label: 'Macie', note: 'Finds sensitive data in S3.' },
              { label: 'CW Logs / SNS protection', note: 'Mask PII in log events and SNS messages.' },
              { label: 'Bedrock Guardrails', note: 'Prompt attack filter, denied topics, sensitive info filter, grounding check.' },
              'Model invocation logging',
            ],
          },
        ],
      },
      {
        t: 'cards', title: 'Quick check: tap to flip', items: [
          { front: 'IAM allows `kms:Decrypt` but you get AccessDenied. Why?', back: 'The **key policy** doesn\'t trust the account (or name the principal). IAM can\'t override the key policy.' },
          { front: '"Keys must stay in our **on-premises** HSM but S3 and EBS must use them"', back: '**External key store (XKS)**. SSE-C only covers S3, and CloudHSM keys live in AWS.' },
          { front: 'Share an encrypted snapshot or SSE-KMS object cross-account', back: 'Needs a **customer managed key** (AWS managed keys can\'t be shared) with the other account allowed in the key policy.' },
          { front: 'Which key encrypts the data in envelope encryption?', back: 'The **DEK**. The KMS key (KEK) only wraps the DEK and never leaves KMS.' },
        ],
      },
    ],

    topics: [
      /* ============ 1. KMS core ============ */
      {
        id: 'd5-kms-core', title: 'KMS: what a KMS key is and the 4 KB rule', difficulty: 2,
        summary: 'Logical key + HSM-backed material, symmetric vs asymmetric vs HMAC, aliases, and why big data needs data keys.',
        tags: ['KMS', 'key types', 'alias'],
        blocks: [
          {
            t: 'overview',
            what: 'AWS **Key Management Service (KMS)** is a regional AWS service that creates and manages **cryptographic keys** and does the encrypting, decrypting, signing and verifying for you. A **KMS key** is a logical object (ID, ARN, key policy, state) backed by secret **key material** held inside AWS-managed hardware (HSMs). The material never leaves KMS unencrypted, and KMS never stores your data.',
            why: 'Keys are what attackers want. Keeping them in one audited, access-controlled service lets apps and AWS services encrypt data without ever handling the master key themselves.',
            how: [
              'You create a **KMS key** (symmetric AES-256 by default) and optionally give it an **alias**.',
              'A **key policy** (plus IAM policies and grants) decides who may use it, and CloudTrail logs every call.',
              'An app or AWS service sends a request (`Encrypt`, `Decrypt`, `GenerateDataKey`) to the KMS API.',
              'KMS does the cryptography inside its HSMs and returns the result. The key itself never leaves.',
              'Direct `Encrypt` is limited to **4 KB**, so bigger data is protected with a **data key** (envelope encryption).',
            ],
            recall: 'KMS is a regional service that creates and manages keys and runs the crypto inside AWS HSMs: keys never leave, direct limit is 4 KB, bigger data uses data keys.',
            terms: [
              ['KMS key', 'the logical key object (ID, ARN, policy) that points at key material in KMS'],
              ['Alias', 'a friendly name like `alias/prod-db-key` that you can re-point at another key'],
              ['Data key (DEK)', 'a small key KMS hands out so you can encrypt large data locally'],
              ['HSM', 'tamper-resistant hardware that holds keys and performs the crypto'],
            ],
            needs: [['d5-key-policy', 'decides who may use the key']],
            related: [['d5-envelope', 'how big data is encrypted'], ['d5-key-types', 'who owns and controls a key'], ['d5-cloudhsm', 'dedicated HSM alternative']],
          },
          {
            t: 'diagram', title: 'The key hierarchy', caption: 'Use **▶ Step**. Click a node for the exam angle.',
            spec: {
              cols: 4, rows: 3,
              nodes: [
                { id: 'mat', x: 0, y: 1, label: 'Key material', sub: 'inside AWS HSMs', kind: 'key', icon: '🔐', note: 'The actual secret bits. Generated by KMS (default), **imported** by you, or held in a **custom key store**. **Never leaves KMS unencrypted.**' },
                { id: 'kms', x: 1, y: 1, label: 'KMS key', sub: 'logical object', kind: 'key', note: 'ID, ARN, **key policy** (exactly one), state, aliases. Can encrypt **at most 4 KB** directly. Regional.' },
                { id: 'alias', x: 1, y: 0, label: 'alias/prod-db-key', kind: 'service', shape: 'pill', note: 'Friendly name. Point it at another key later **without changing applications**.' },
                { id: 'dek', x: 2, y: 1, label: 'Data key (DEK)', sub: 'new per object / file', kind: 'warn', note: 'Created by `GenerateDataKey`. Plaintext copy encrypts the data, encrypted copy is stored with it.' },
                { id: 'data', x: 3, y: 1, label: 'Your data', sub: 'S3 · EBS · RDS', kind: 'store', shape: 'cyl', note: '**KMS never stores your data**, encrypted or not.' },
                { id: 'ct', x: 1, y: 2, label: 'CloudTrail', sub: 'every call logged', kind: 'd1', note: 'Every KMS API call is logged. **AWS owned keys can\'t be audited.**' },
              ],
              edges: [
                { from: 'mat', to: 'kms', n: 1, label: 'backs', say: 'The **key material** lives in KMS\'s HSMs; the KMS key is the logical handle for it.' },
                { from: 'alias', to: 'kms', n: 2, style: 'dash', label: 'points to', say: 'An **alias** names the key. Re-point it to rotate to a new key with no code change.' },
                { from: 'kms', to: 'dek', n: 3, label: 'wraps (KEK)', say: '`GenerateDataKey`: the KMS key acts as the **key-encryption key** that wraps each data key.' },
                { from: 'dek', to: 'data', n: 4, label: 'encrypts', say: 'The **DEK** encrypts the actual data, locally and at any size.' },
                { from: 'kms', to: 'ct', n: 5, style: 'dash', label: 'every use', say: 'Every use of the key is recorded in **CloudTrail**.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Three KMS key types', cols: ['', 'Symmetric (default)', 'Asymmetric', 'HMAC'], hl: 1, rows: [
              ['Material', 'One **AES-256** key', 'Public/private pair (RSA, ECC, SM2)', 'Secret key for MACs'],
              ['Used for', '**Almost all AWS service encryption** (S3, EBS, RDS…)', 'Sign/verify, or encrypt outside AWS with the public key', 'Create and verify HMAC tags'],
              ['AWS-service integration', '**Yes**', '**No**', 'No'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'KMS is **regional** and a **public** AWS service. Keys don\'t move between Regions (use **multi-Region keys** for that).',
              'KMS keys encrypt **≤ 4 KB** directly. Larger data → **envelope encryption**.',
              'Decrypting with a symmetric key needs **no key ID** in the same account: the ciphertext records which key encrypted it. (Cross-account calls must name the key ARN.)',
              'Access = **key policy + IAM + grants**. Every use is in **CloudTrail**.',
            ],
          },
          {
            t: 'numbers', title: 'Limits to know', items: [['4 KB', 'max a KMS key can encrypt directly'], ['AES-256', 'default symmetric KMS key'], ['1', 'key policy per KMS key'], ['7–30 days', 'key deletion wait (default 30)'], ['90–2,560 d', 'auto-rotation period (default 365)']],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Encrypt a 1 GB file "with KMS"', '**Envelope encryption**: `GenerateDataKey`, encrypt locally', 'Calling `Encrypt` directly caps at 4 KB.'],
              ['Who used this key, and when?', '**CloudTrail** (logs every KMS API call)', 'Not possible for AWS owned keys.'],
              ['Switch apps to a new key without touching code', 'Re-point the **alias**'],
              ['Same key needed in a second Region', '**Multi-Region key** (KMS keys are regional)'],
              ['Which key type do S3, EBS and RDS use?', '**Symmetric** KMS keys'],
              ['Does KMS keep a copy of my encrypted data?', '**No.** KMS stores keys, never your data.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['KMS is a global service', 'It is **regional**. Keys stay in their Region.'],
              ['IAM permission alone lets me use the key', 'The **key policy** must allow it (or trust the account) first.'],
              ['Large files are sent to KMS for encryption', 'Only the small **data key** goes to KMS. The data is encrypted locally.'],
            ],
          },
          {
            t: 'handson', title: 'Hands-on: encrypt and decrypt a small file with a KMS key', time: '~15 min',
            goal: 'Create a customer managed key, see the key policy the console builds, and encrypt then decrypt a file with the CLI (direct `Encrypt`, which is why it must be under 4 KB).',
            prereq: ['An IAM user that will be both key administrator and key user', 'AWS CLI configured as that user'],
            steps: [
              'In **KMS**, create a key: **Symmetric**, usage **Encrypt and decrypt**, key material origin **KMS**, and give it the alias `alias/<KEY_ALIAS>`.',
              'Choose your IAM user as **key administrator** and as **key user**. Then read the key policy the console generates.',
              'Spot its four statements: **Enable IAM User Permissions** (the account root), **Key Administrators** (manage the key, no encrypt/decrypt), **Use of the key** (encrypt, decrypt, data key operations) and **Attachment of persistent resources** (grants for AWS services).',
              'Create a small text file (well under 4 KB) and **encrypt** it with the alias (first command).',
              '**Decrypt** the ciphertext (second command). Notice that you pass **no key ID**.',
              'Compare the decrypted file with the original, and try opening the `.enc` file to see it is unreadable.',
            ],
            commands: [
              { label: 'Encrypt the file with the key alias', lang: 'bash', code: 'echo "find all the doggos, distract them with the yumz" > battleplans.txt\naws kms encrypt --key-id alias/<KEY_ALIAS> \\\n  --plaintext fileb://battleplans.txt --output text \\\n  --query CiphertextBlob | base64 --decode > not_battleplans.enc' },
              { label: 'Decrypt it (no key ID needed)', lang: 'bash', code: 'aws kms decrypt --ciphertext-blob fileb://not_battleplans.enc \\\n  --output text --query Plaintext | base64 --decode > decryptedplans.txt' },
            ],
            verify: '`decryptedplans.txt` matches the original. **Decrypt needed no key ID** because a symmetric key\'s ciphertext records which key encrypted it. `Encrypt` works directly here only because the file is **under 4 KB**; bigger data needs **envelope encryption** (data keys).',
            cleanup: 'Delete the local files (`battleplans.txt`, `not_battleplans.enc`, `decryptedplans.txt`). A customer managed key **bills monthly**, so **schedule deletion** of the key: the waiting period is **7-30 days** (default 30). While it is scheduled the key **cannot be used** (anything encrypted with it will not decrypt) and you can cancel. If you may still need it, **disable** it instead. After deletion, data encrypted with it is unrecoverable.',
            source: '5. Data Protection.md (Lab - Encrypting the battleplans with KMS)' },
          { t: 'source', files: ['5. Data Protection.md', '7.1 Exam Quick Recap.md'], sections: ['AWS Key Management Service (KMS)', 'KMS Must-Knows'] },
        ],
      },

      /* ============ 2. HSM / CloudHSM ============ */
      {
        id: 'd5-cloudhsm', title: 'HSMs, CloudHSM and KMS vs CloudHSM', difficulty: 2,
        summary: 'Dedicated hardware you control and APIs you must use (PKCS#11, JCE, CNG). When it beats KMS.',
        tags: ['HSM', 'CloudHSM', 'FIPS'],
        blocks: [
          {
            t: 'overview',
            what: 'A **Hardware Security Module (HSM)** is a dedicated, tamper-resistant device that **generates and stores cryptographic keys** and performs encryption, decryption and signing **inside the device**, so the keys are never exposed to the host. **AWS CloudHSM** gives you **dedicated, single-tenant HSMs** in AWS: AWS provides and maintains the hardware, but only you control the keys and the HSM users.',
            why: 'Keys left in application memory, the OS or backups can be stolen. An HSM keeps them in one hardened box, and CloudHSM adds exclusive control for strict compliance or for apps already built on standard HSM APIs.',
            how: [
              'You create a **cluster** and add HSMs, ideally in several AZs. Keys, users and policies sync across them.',
              'Each HSM gets an **ENI** in a subnet of your VPC, so your apps reach it privately.',
              'Your app uses the CloudHSM client with **PKCS#11, JCE or Microsoft CNG**, not the KMS API.',
              'The HSM does the crypto inside the device, and the app never sees the key.',
              'You manage HSM users, backups and capacity. AWS has **no access** to your key material.',
            ],
            recall: 'CloudHSM = dedicated single-tenant HSM that you control (PKCS#11 / JCE / CNG); KMS = shared, fully managed and integrated with AWS services.',
            terms: [
              ['HSM', 'a hardware device that stores keys and does crypto without exposing them'],
              ['Single-tenant', 'the hardware serves only you, not other customers'],
              ['PKCS#11 / JCE / CNG', 'standard crypto APIs for C, Java and Windows applications'],
              ['ENI', 'a virtual network card placed in your subnet'],
              ['FIPS 140', 'US government security standard for crypto modules (Level 3 here)'],
            ],
            related: [['d5-kms-core', 'managed, shared-HSM alternative'], ['d5-custom-key-stores', 'KMS API over your own HSM']],
          },
          {
            t: 'diagram', title: 'CloudHSM cluster in your VPC', caption: 'Click nodes. You run it; AWS only provides and maintains the hardware.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 3, h: 3, kind: 'vpc', label: 'Your VPC' }, { x: 3, y: 0, w: 2, h: 3, kind: 'aws', label: 'AWS-managed VPC' }],
              nodes: [
                { id: 'app', x: 0, y: 1, label: 'Your app', sub: 'CloudHSM client', kind: 'actor', icon: '🧑‍💻', note: 'Talks to the HSM with **PKCS#11, JCE or Microsoft CNG**. **Not the KMS API.**' },
                { id: 'e1', x: 1.5, y: 0, label: 'ENI (AZ-a)', kind: 'service', note: 'Each HSM gets an **ENI in your subnet**.' },
                { id: 'e2', x: 1.5, y: 2, label: 'ENI (AZ-b)', kind: 'service', note: 'Put HSMs in **several AZs** for high availability.' },
                { id: 'h1', x: 3.5, y: 0, label: 'HSM', sub: 'FIPS 140 Level 3', kind: 'key', icon: '🔐', note: 'Single-tenant. Keys, users and policies are **synchronised across the cluster**.' },
                { id: 'h2', x: 3.5, y: 2, label: 'HSM', sub: 'FIPS 140 Level 3', kind: 'key', icon: '🔐', note: '**AWS has no access** to your key material.' },
              ],
              edges: [
                { from: 'app', to: 'e1', n: 1, say: 'The app sends crypto operations through the **CloudHSM client** to an HSM ENI in your subnet.' },
                { from: 'app', to: 'e2', say: 'Same, to the second AZ.' },
                { from: 'e1', to: 'h1', n: 2, say: 'The operation (encrypt, sign, generate key) runs **inside the HSM**. The key never leaves it.' },
                { from: 'e2', to: 'h2' },
                { from: 'h1', to: 'h2', dir: '<->', n: 3, label: 'sync', say: 'Keys, users and policies are **synchronised** across the cluster. **You** manage users, keys, backups and capacity.' },
              ],
            },
          },
          {
            t: 'compare', title: 'KMS vs CloudHSM', cols: ['', 'AWS KMS', 'AWS CloudHSM'], hl: 2, rows: [
              ['Tenancy', 'Shared (AWS-managed) HSMs', '**Dedicated, single-tenant**'],
              ['Who manages', 'AWS (fully managed, scales)', '**You** (users, keys, backups, HA)'],
              ['API', 'KMS API', '**PKCS#11 · JCE · CNG**'],
              ['AWS service integration', '**Almost every service**', '**None directly** (only via a KMS custom key store)'],
              ['Operational overhead', 'Low', 'High'],
              ['FIPS 140', 'Level 3 now', 'Level 3'],
            ],
          },
          {
            t: 'callout', kind: 'memo', title: 'FIPS no longer decides it', md: 'Older material says "KMS = Level 2, CloudHSM = Level 3" and questions may still use that wording. Today **both are Level 3**. The deciding factors are **single tenancy, exclusive control and PKCS#11/JCE/CNG**.',
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Existing app uses **PKCS#11 / JCE / CNG**', '**CloudHSM**'],
              ['Keys in hardware only **we** control; AWS must not have access', '**CloudHSM**'],
              ['Encrypt S3 / EBS / RDS with native integration, least overhead', '**KMS**'],
              ['TLS offload on Nginx/Apache/IIS, Oracle TDE, private CA keys', '**CloudHSM**'],
              ['Native AWS service integration **and** keys in our dedicated HSM', '**KMS custom key store** backed by CloudHSM'],
              ['"CloudHSM supports S3 SSE directly"', 'False: **no direct service integration**'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['An HSM is just encrypted storage', 'It **performs** the crypto operations inside the device. Keys never leave it.'],
              ['CloudHSM is serverless like KMS', 'It is **single-tenant hardware you manage**.'],
              ['FIPS Level 3 means choose CloudHSM', 'KMS is Level 3 now too. Pick on **tenancy, control and API**.'],
            ],
          },
          { t: 'source', files: ['5. Data Protection.md'], sections: ['Hardware Security Module', 'CloudHSM', 'KMS vs CloudHSM'] },
        ],
      },

      /* ============ 3. S3 encryption ============ */
      {
        id: 'd5-s3-encryption', title: 'S3 encryption: SSE-S3, SSE-KMS, DSSE-KMS, SSE-C, CSE', difficulty: 3,
        summary: 'Five ways to encrypt an object. The exam asks who encrypts, who holds the key, and what you can audit.',
        tags: ['S3', 'SSE', 'CSE', 'role separation'],
        blocks: [
          {
            t: 'overview',
            what: '**S3 encryption** protects objects at rest. With **server-side encryption (SSE)** S3 encrypts each object as it stores it and decrypts it on read. With **client-side encryption (CSE)** you encrypt before uploading, so S3 only holds ciphertext. SSE comes in flavours that differ in who manages the key: **SSE-S3** (S3), **SSE-KMS** (KMS), **DSSE-KMS** (KMS, two layers) and **SSE-C** (you send the key with every request). All new objects are encrypted (SSE-S3 is the default since January 2023).',
            why: 'Stored data must stay unreadable if disks, backups or credentials are compromised. The five options trade effort against key control, auditability and how much AWS gets to see.',
            how: [
              'You upload the object over **HTTPS**. With SSE, S3 sees the plaintext briefly.',
              'S3 uses the key your chosen method points to: its own (SSE-S3), a **KMS key** (SSE-KMS, DSSE-KMS) or the key you sent (SSE-C).',
              'With SSE-KMS, S3 asks KMS for a **data key** (envelope encryption) and stores the encrypted data key with the object.',
              'On read, S3 decrypts. For SSE-KMS the reader needs S3 **and** `kms:Decrypt` permission.',
              '**Default bucket encryption** sets the method for new objects, and a bucket policy can force a specific one.',
            ],
            recall: 'SSE-S3 = S3 manages everything; SSE-KMS = KMS-managed keys with more control; SSE-C = you provide the key; CSE = you encrypt before upload.',
            terms: [
              ['SSE / CSE', 'server-side (S3 encrypts) vs client-side (you encrypt first)'],
              ['Ciphertext', 'the encrypted, unreadable form of the data'],
              ['Default bucket encryption', 'the method S3 applies to new objects when none is requested'],
              ['Role separation', 'S3 permission without KMS permission cannot read SSE-KMS data'],
            ],
            needs: [['d5-kms-core', 'SSE-KMS uses a KMS key'], ['d5-key-policy', 'key policy gates SSE-KMS reads']],
            related: [['d4-s3-access', 'who may reach the bucket'], ['d5-fewer-kms-calls', 'Bucket Keys cut SSE-KMS cost'], ['d4-s3-crossacct', 'sharing encrypted objects']],
          },
          {
            t: 'diagram', title: 'Who encrypts and who holds the key', caption: 'Click each node. **All new S3 objects are encrypted** (SSE-S3 by default since January 2023).',
            spec: {
              cols: 5, rows: 4,
              groups: [{ x: 2, y: 0, w: 1, h: 3, kind: 'aws', label: 'S3 encrypts (SSE)' }],
              nodes: [
                { id: 'app', x: 0, y: 1.5, label: 'Your app', kind: 'actor', icon: '🧑‍💻', note: 'Uploads over **HTTPS**. With SSE, S3 sees the plaintext briefly.' },
                { id: 's3', x: 2, y: 0, label: 'SSE-S3', sub: 'AES-256', kind: 'service', note: '**Default.** Simplest. No key control, no per-use audit.' },
                { id: 'k1', x: 4, y: 0, label: 'S3-managed key', kind: 'ghost', note: 'You never see or manage it.' },
                { id: 'sk', x: 2, y: 1, label: 'SSE-KMS', sub: 'DSSE-KMS = 2 layers', kind: 'service', note: 'Key policy, **CloudTrail audit of every key use**, **role separation**: you need S3 **and** KMS permissions to read.' },
                { id: 'k2', x: 4, y: 1, label: 'KMS key', kind: 'key', note: 'Customer managed key for cross-account or full control.' },
                { id: 'sc', x: 2, y: 2, label: 'SSE-C', sub: 'key sent per request', kind: 'service', note: 'S3 encrypts/decrypts but **doesn\'t store the key** (only a hash). **HTTPS required.**' },
                { id: 'k3', x: 4, y: 2, label: 'Your key', sub: 'in every request', kind: 'actor', note: 'You must send it with **every** PUT and GET.' },
                { id: 'cse', x: 2, y: 3, label: 'Client-side (CSE)', sub: 'S3 stores ciphertext', kind: 'ok', note: '**S3 never sees plaintext.** You manage keys, tools and code (e.g. the Encryption SDK).' },
                { id: 'k4', x: 4, y: 3, label: 'KMS or your own key', kind: 'key', note: 'Held and used on the client side.' },
              ],
              edges: [
                { from: 'app', to: 's3', label: 'plain PUT' }, { from: 'app', to: 'sk', label: 'PUT + KMS key' }, { from: 'app', to: 'sc', label: 'PUT + key header' }, { from: 'app', to: 'cse', style: 'ok', label: 'ciphertext PUT' },
                { from: 's3', to: 'k1' }, { from: 'sk', to: 'k2' }, { from: 'sc', to: 'k3', style: 'dash' }, { from: 'cse', to: 'k4', style: 'dash' },
              ],
            },
          },
          {
            t: 'compare', title: 'Pick the method', cols: ['Method', 'Key managed by', 'Pick it when…'], hl: 2, rows: [
              ['**SSE-S3**', 'S3', 'Default, simplest, **no key control or audit** needed'],
              ['**SSE-KMS**', 'KMS', '**Audit every key use**, key policies, **separation of duties**, rotation'],
              ['**DSSE-KMS**', 'KMS', 'Compliance requires **two layers** of encryption'],
              ['**SSE-C**', '**You** (sent each request)', 'We hold the key; AWS **must never store it**; S3 still does the work'],
              ['**CSE**', 'You / KMS (client side)', '**S3 must never see plaintext**'],
            ],
          },
          {
            t: 'code', title: 'Force a specific method with a bucket policy', lang: 'JSON', code: '{\n  "Effect": "Deny",\n  "Principal": "*",\n  "Action": "s3:PutObject",\n  "Resource": "arn:aws:s3:::my-bucket/*",\n  "Condition": {\n    "StringNotEquals": {\n      "s3:x-amz-server-side-encryption": "aws:kms"\n    }\n  }\n}', caption: 'Default bucket encryption sets the method for new objects only. To **enforce** it, deny `PutObject` unless the header matches (add `s3:x-amz-server-side-encryption-aws-kms-key-id` to pin the key). Changing the default is **not retroactive**: copy objects (e.g. **S3 Batch Operations**).',
          },
          {
            t: 'callout', kind: 'memo', title: 'Role separation from your lab', md: 'An IAM user with an inline **Deny `kms:*`** and full S3 permissions **can\'t read SSE-KMS objects**: S3 can\'t get the data key decrypted for them. S3 admins manage objects without being able to read the data unless they also have KMS permissions.\n\n"Access denied reading an object even with `s3:GetObject`" → missing **`kms:Decrypt`**.',
          },
          {
            t: 'numbers', title: 'Limits to know', items: [['Jan 2023', 'SSE-S3 became the default'], ['AES-256', 'SSE-S3 algorithm'], ['2', 'encryption layers in DSSE-KMS']],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Default S3 encryption, nothing else required', '**SSE-S3**'],
              ['Audit trail of key usage / separation of duties', '**SSE-KMS**'],
              ['S3 must **never** see plaintext', '**Client-side encryption**'],
              ['"We hold the keys; AWS must never store them; S3 should do the encryption"', '**SSE-C** (HTTPS required)'],
              ['Regulation needs two independent layers', '**DSSE-KMS**'],
              ['`s3:GetObject` allowed, still Access Denied on an SSE-KMS object', 'Missing **`kms:Decrypt`** (key policy / IAM)'],
              ['Share SSE-KMS objects with another account', '**Customer managed key** + allow the account in the key policy', 'The `aws/s3` key policy can\'t be changed.'],
              ['Make sure every upload uses SSE-KMS', 'Bucket policy **Deny `PutObject`** unless `s3:x-amz-server-side-encryption` matches'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['SSE-C: S3 stores my key', 'S3 keeps only a **hash**. You resend the key every time, over HTTPS.'],
              ['Changing default encryption re-encrypts old objects', '**Not retroactive.** Copy the objects.'],
              ['SSE-KMS and SSE-S3 give the same audit', 'Only **SSE-KMS** gives per-use CloudTrail records and key policy control.'],
              ['SSE means S3 never sees the data', 'Only **client-side** encryption does.'],
            ],
          },
          {
            t: 'handson', title: 'Hands-on: SSE-KMS and role separation', time: '~20 min',
            goal: 'See that an SSE-KMS object needs KMS permission as well as S3 permission: an explicit KMS deny blocks reads even for a user with full S3 access.',
            prereq: ['A test IAM user with full S3 **and** KMS permissions, e.g. AdministratorAccess (and a way to sign in as them)', 'Console access to S3, KMS and IAM'],
            steps: [
              'Create an **S3 bucket** `<BUCKET_NAME>`.',
              'In **KMS**, create a key: **Symmetric**, **Encrypt and decrypt**, origin **KMS**, **single-Region**, with an alias. Leave key administrators and key users **empty** for the lab.',
              'Upload one file, and under **Properties → Server-side encryption** choose **SSE-S3**. Upload a second file and choose **SSE-KMS** with your key.',
              'Set the bucket\'s **default encryption** (bucket **Properties**) to **SSE-KMS** with your key and upload a third file without choosing anything: it follows the default.',
              'Compare **KMS → AWS managed keys** (you cannot edit them) with your **customer managed key** (you can).',
              'Signed in as the test user, open each object first: all of them open, because the key policy trusts the account and the user\'s IAM permissions allow KMS.',
              'Attach the inline **Deny `kms:*`** policy to the test user (code below).',
              'Open each object again: the **SSE-S3** one still opens, the **SSE-KMS** ones (second and third) fail.',
            ],
            commands: [
              { label: 'Inline policy on the test user: explicit deny on all KMS actions', lang: 'json', code: '{\n  "Version": "2012-10-17",\n  "Statement": [{\n    "Effect": "Deny",\n    "Action": "kms:*",\n    "Resource": "*"\n  }]\n}' },
            ],
            verify: 'The SSE-KMS objects open before the deny and fail after it, although the user still has full S3 permissions: S3 **cannot get the data key decrypted** for them. That is **role separation**: S3 admins can manage objects without reading SSE-KMS data unless they also hold KMS permissions, and an **explicit deny always wins**.',
            cleanup: 'Remove the inline policy from the test user, then delete the objects and the bucket. A customer managed key **bills monthly**, so **schedule its deletion**: the waiting period is **7-30 days** (default 30), and while it is scheduled the key **cannot be used**, so anything still encrypted with it cannot be decrypted (you can cancel). Disable it instead if you may need it.',
            source: '5. Data Protection.md (Lab - Object Encryption and Role Separation)' },
          { t: 'source', files: ['5. Data Protection.md', '7.1 Exam Quick Recap.md'], sections: ['S3 Object Encryption CSE/SSE', 'Lab - Object Encryption and Role Separation', 'Picking the Encryption and Key Option'] },
        ],
      },

      /* ============ 4. envelope encryption ============ */
      {
        id: 'd5-envelope', title: 'Envelope encryption: DEK vs KEK', difficulty: 2,
        summary: 'GenerateDataKey, encrypt locally, discard, store the encrypted key, then Decrypt. The order is a favourite.',
        tags: ['envelope', 'DEK', 'GenerateDataKey'],
        blocks: [
          {
            t: 'overview',
            what: '**Envelope encryption** means encrypting your data with a **data key**, then encrypting that data key with another key. The **DEK** (data encryption key) is a symmetric key that encrypts the actual data, usually a new one per object or file. The **KEK** (key encryption key) wraps the DEK. In AWS the **KMS key is the KEK**, and it never leaves KMS.',
            why: 'KMS can encrypt only 4 KB directly, and sending big files to it would be slow and costly. A fast local DEK handles any size while the master key stays safe in KMS.',
            how: [
              'The app calls `GenerateDataKey` on a KMS key. KMS returns a **plaintext DEK** and an **encrypted copy** of it.',
              'The app encrypts the data locally with the plaintext DEK, then **discards** that DEK from memory.',
              'The encrypted DEK is stored **next to the ciphertext**. It is useless without KMS.',
              'To read, the app sends the encrypted DEK to KMS (`Decrypt`). If permissions allow, KMS returns the plaintext DEK.',
              'The app decrypts the data locally and discards the plaintext DEK again.',
            ],
            recall: 'The DEK encrypts the data; the KMS key (KEK) only wraps the DEK and never leaves KMS. S3 SSE-KMS, EBS, RDS and the Encryption SDK all work this way.',
            terms: [
              ['DEK', 'data encryption key: encrypts the actual data'],
              ['KEK', 'key encryption key: encrypts (wraps) the DEK; here, the KMS key'],
              ['Wrap', 'encrypt one key with another key'],
              ['GenerateDataKey', 'KMS API that returns a plaintext and an encrypted data key'],
            ],
            needs: [['d5-kms-core', 'the KMS key is the KEK']],
            related: [['d5-fewer-kms-calls', 'cutting GenerateDataKey calls'], ['d5-s3-encryption', 'SSE-KMS uses it'], ['d3-ebs-encryption', 'EBS volumes use it']],
          },
          {
            t: 'diagram', title: 'Encrypt: GenerateDataKey → encrypt locally → store', caption: 'Use **▶ Step**. Click nodes for the exam note.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'app', x: 0, y: 1, label: 'Your app', kind: 'actor', icon: '🧑‍💻', note: 'Holds the big file. **Never sends it to KMS.**' },
                { id: 'kms', x: 2, y: 0, label: 'AWS KMS', sub: 'KMS key = KEK', kind: 'key', note: 'The **KEK** stays in KMS and wraps every DEK.' },
                { id: 'edek', x: 3, y: 0, label: 'Encrypted DEK', kind: 'key', note: 'Safe to store beside the data: useless without KMS.' },
                { id: 'pdek', x: 2, y: 1, label: 'Plaintext DEK', sub: 'memory only', kind: 'warn', note: '**Never stored.** Used once, then discarded.' },
                { id: 'gone', x: 2, y: 2, label: 'Wiped', sub: 'DEK discarded', kind: 'ghost' },
                { id: 'store', x: 4, y: 1, label: 'S3 / EBS / disk', sub: 'ciphertext + encrypted DEK', kind: 'store', shape: 'cyl', note: 'Both pieces stored together.' },
              ],
              edges: [
                { from: 'app', to: 'kms', n: 1, label: 'GenerateDataKey', say: 'The app asks KMS for a **data key** under a KMS key. Only this small request goes to KMS.' },
                { from: 'kms', to: 'pdek', n: 2, label: 'plaintext copy', say: 'KMS returns the **plaintext DEK**…' },
                { from: 'kms', to: 'edek', n: 3, label: 'encrypted copy', say: '…and the **same DEK encrypted** under the KMS key.' },
                { from: 'pdek', to: 'store', n: 4, label: 'encrypt locally', say: 'The app **encrypts the data locally** with the plaintext DEK (fast, any size).' },
                { from: 'pdek', to: 'gone', n: 5, style: 'dash', label: 'discard', say: '**Discard the plaintext DEK** from memory.' },
                { from: 'edek', to: 'store', n: 6, label: 'store with data', say: 'Store the **encrypted DEK next to the ciphertext**.' },
              ],
            },
          },
          {
            t: 'diagram', title: 'Decrypt: send the encrypted DEK to KMS', caption: 'Two elbows: the request goes up to KMS, the plaintext DEK comes back.',
            spec: {
              cols: 4, rows: 3,
              nodes: [
                { id: 'store', x: 0, y: 1, label: 'Stored data', sub: 'ciphertext + encrypted DEK', kind: 'store', shape: 'cyl' },
                { id: 'app', x: 1, y: 1, label: 'Your app', kind: 'actor', icon: '🧑‍💻' },
                { id: 'kms', x: 3, y: 0, label: 'AWS KMS', sub: 'checks key policy / IAM', kind: 'key', note: 'Returns the plaintext DEK **only if** permissions allow `kms:Decrypt`.' },
                { id: 'plain', x: 2, y: 2, label: 'Plaintext data', kind: 'ok', note: 'Then discard the plaintext DEK again.' },
              ],
              edges: [
                { from: 'store', to: 'app', n: 1, label: 'read both parts', say: 'The app reads the **ciphertext and the encrypted DEK**.' },
                { from: 'app.t', to: 'kms.l', n: 2, label: 'Decrypt(enc. DEK)', say: 'It sends only the **encrypted DEK** to KMS (`Decrypt`). The ciphertext records which KMS key wrapped it.' },
                { from: 'kms.b', to: 'app.r', n: 3, style: 'ok', label: 'plaintext DEK', say: 'If the key policy / IAM allow it, KMS returns the **plaintext DEK**.' },
                { from: 'app', to: 'plain', n: 4, label: 'decrypt locally', say: 'The app decrypts the data **locally**, then discards the DEK.' },
              ],
            },
          },
          { t: 'widget', id: 'd5-envelope-sim', title: '🎮 Try it: run the envelope yourself' },
          {
            t: 'facts', title: 'Must-knows', items: [
              '**DEK** = data encryption key (encrypts the data). **KEK** = the **KMS key** (wraps the DEK, never leaves KMS).',
              'Why: KMS direct limit is **4 KB**, and sending big data to KMS is slow and costly.',
              '`GenerateDataKey` → plaintext + encrypted DEK. **`GenerateDataKeyWithoutPlaintext`** → encrypted DEK only (encrypt later).',
              'Used by S3 SSE-KMS, EBS, RDS and the Encryption SDK. **D**oes **E**ncryption = DEK; **K**eeps **E**ncryption **K**eys safe = KEK.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Which key encrypts the actual data?', 'The **DEK** (data key)'],
              ['Which key never leaves KMS?', 'The **KMS key (KEK)**'],
              ['Why use envelope encryption?', 'Encrypt **large data fast** locally; keep key management **central and secure**'],
              ['Need an encrypted data key now, plaintext not needed until later', '**`GenerateDataKeyWithoutPlaintext`**'],
              ['Where is the encrypted DEK stored?', '**With the ciphertext** (object metadata, file header…)'],
              ['What do you send to KMS to decrypt a big file?', 'Only the **encrypted DEK** via `Decrypt`'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Store the plaintext DEK for speed', 'Never. Discard it after use.'],
              ['The KMS key encrypts the file', 'It encrypts (wraps) the **DEK**. The DEK encrypts the file.'],
              ['A KMS key can encrypt a 1 GB object directly', '**4 KB** limit → envelope encryption.'],
            ],
          },
          { t: 'source', files: ['5. Data Protection.md'], sections: ['Envelope Encryption'] },
        ],
      },

      /* ============ 5. key types, rotation, deletion ============ */
      {
        id: 'd5-key-types', title: 'AWS owned vs managed vs customer managed keys, rotation and deletion', difficulty: 2,
        summary: 'Who controls the key policy, who can share cross-account, how often it rotates, and the 7–30 day deletion wait.',
        tags: ['CMK', 'rotation', 'deletion'],
        blocks: [
          {
            t: 'overview',
            what: 'Every KMS key has an **ownership model** that decides who controls it. **AWS owned keys** are used inside services and are invisible to you. **AWS managed keys** (`aws/s3`, `aws/ebs`…) are created in your account by AWS when you use a service: you can see them but cannot change their policy. **Customer managed keys** are created and fully controlled by you. The topic also covers **rotation** (new key material over time) and **deletion** (a scheduled, cancellable wait).',
            why: 'Some data just needs encryption with zero effort, while other data needs compliance, cross-account sharing, or the ability to disable or delete the key. The ownership model decides what you can configure and audit.',
            how: [
              'A service picks a key: an **AWS owned key** by default (e.g. DynamoDB), an **AWS managed key** for simple encryption, or a **customer managed key** you choose.',
              'Only customer managed keys let you edit the key policy, share the key cross-account, or disable and delete it.',
              '**Rotation** creates new key material on a schedule (AWS managed: yearly; customer managed: optional, 90-2,560 days or on demand). Old material is kept, and the key ID does not change.',
              '**Deletion** is scheduled with a **7-30 day** wait during which the key is unusable and you can cancel. Afterwards, data encrypted with it is unrecoverable.',
              'If you might need the key again, **disable** it instead of deleting it.',
            ],
            recall: 'AWS managed keys = easy but AWS controls them; customer managed keys = you control everything (policy, cross-account, rotation, disable/delete).',
            terms: [
              ['Key rotation', 'switching to new key material while keeping the old for decrypting'],
              ['Key material', 'the secret bits behind a KMS key'],
              ['Disable', 'make a key unusable but reversible, unlike deletion'],
            ],
            needs: [['d5-kms-core', 'what a KMS key is']],
            related: [['d5-key-policy', 'only editable on customer managed keys'], ['d5-import-key', 'imported material cannot auto-rotate']],
          },
          {
            t: 'compare', title: 'Three ownership models', cols: ['', 'AWS owned', 'AWS managed (`aws/s3`…)', 'Customer managed'], hl: 3, rows: [
              ['Visible in your account', 'No', 'Yes', 'Yes'],
              ['Key policy', 'n/a', '**Can\'t modify**', '**Fully yours**'],
              ['Cross-account use', 'n/a', '**Not supported**', '**Supported**'],
              ['Rotation', 'AWS', 'Every **year**, fixed', '**Optional**, 90–2,560 days (default 365), or on demand'],
              ['Audit in CloudTrail', '**No**', 'Yes', 'Yes'],
              ['Cost', 'Free', 'No monthly fee (API calls charged)', 'Monthly fee + API calls'],
              ['Pick it for', 'Defaults (e.g. DynamoDB)', 'Simple encryption', 'Compliance, role separation, sharing, disable/delete'],
            ],
          },
          {
            t: 'numbers', title: 'Numbers to know', items: [['90–2,560 d', 'Auto-rotation period (customer managed)'], ['365 d', 'Default rotation / AWS managed rotation'], ['7–30 d', 'Deletion waiting period'], ['30 d', 'Default deletion wait']],
          },
          {
            t: 'flow', title: 'Deleting a key (and why "disable" is safer)', steps: [
              { label: '**Schedule deletion**', detail: 'You can\'t delete instantly: choose a **7–30 day** waiting period (default 30). The key is unusable during the wait.' },
              { label: '**Wait / cancel**', detail: 'You can **cancel** during the window. Anything encrypted still decrypts again once the key is re-enabled.' },
              { label: '**Deleted**', detail: 'Everything encrypted with the key is **unrecoverable**. If you might need it again, **disable** it instead.' },
            ],
          },
          {
            t: 'callout', kind: 'memo', title: 'Rotation keeps old material', md: 'Rotation creates **new key material** but **keeps the old**, so earlier ciphertext still decrypts. The **key ID and ARN don\'t change**, so nothing in your applications changes.\n\nAutomatic rotation is for **symmetric encryption keys with KMS-generated material**. It is **not** available for asymmetric keys, imported material or keys in a custom key store.',
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Which key type supports **cross-account** access?', '**Customer managed key**'],
              ['Which key type lets you write a **custom key policy**?', '**Customer managed key**'],
              ['Share an encrypted EBS snapshot / SSE-KMS object cross-account', 'Must be a **customer managed key**; allow the other account in the key policy. AWS managed keys can\'t be shared.'],
              ['Which key is created automatically by AWS services?', '**AWS managed key**'],
              ['Compliance + separation of duties', '**Customer managed key**'],
              ['You might still need data encrypted by this key', '**Disable** it (don\'t schedule deletion)'],
              ['Does rotation re-encrypt existing data?', '**No.** Old key material is kept for decrypting old data.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Edit the `aws/s3` key policy to add a partner account', 'You **can\'t edit** AWS managed keys. Use a customer managed key.'],
              ['Rotation changes the key ID', 'ID and ARN are **unchanged**.'],
              ['Deletion is immediate once confirmed', 'Always a **7–30 day** wait. You can cancel.'],
              ['I can audit use of an AWS owned key', '**No.** AWS owned keys aren\'t visible or auditable.'],
            ],
          },
          { t: 'source', files: ['5. Data Protection.md', '7.1 Exam Quick Recap.md'], sections: ['AWS Managed Keys vs Customer managed Keys', 'AWS Key Management Service (KMS)', 'KMS Must-Knows'] },
        ],
      },

      /* ============ 6. imported key material ============ */
      {
        id: 'd5-import-key', title: 'Imported key material (BYOK) and key origins', difficulty: 3,
        summary: 'You generate the key, KMS never rotates it, and you can pull it away instantly. Four origins, one per scenario.',
        tags: ['BYOK', 'EXTERNAL', 'origin'],
        blocks: [
          {
            t: 'overview',
            what: 'A KMS key is **metadata** (ID, policy, aliases, state) plus **key material** (the secret bits). The key\'s **origin** says where the material came from and cannot be changed later. By default KMS generates it (`AWS_KMS`). **Imported key material (BYOK, "bring your own key")** means you generate the material outside AWS, for example in your on-premises HSM, and import it (origin `EXTERNAL`). Two other origins keep the material in your CloudHSM cluster or in an HSM outside AWS.',
            why: 'Some regulations require keys generated outside AWS, a backup copy you hold, or the ability to make a key unusable instantly. Importing gives you that control, at the price of owning durability.',
            how: [
              'Create a KMS key with origin **`EXTERNAL`**. It starts empty, with no material.',
              'Download the **wrapping public key** and import token from KMS.',
              'Generate your key material outside AWS, wrap it with the wrapping key and **import** it (optionally with an expiry date).',
              'The key now works like any other. `DeleteImportedKeyMaterial` makes it unusable at once, and re-importing the same material brings it back.',
              'There is no automatic rotation, and you keep the only durable backup.',
            ],
            recall: 'BYOK: you generate it, you back it up, it never auto-rotates, but you can delete the material instantly and re-import it.',
            terms: [
              ['BYOK', 'bring your own key: you supply the key material'],
              ['Origin', 'where the key material comes from: `AWS_KMS`, `EXTERNAL`, `AWS_CLOUDHSM`, `EXTERNAL_KEY_STORE`'],
              ['Wrapping key', 'public key from KMS used to encrypt your material for the trip'],
            ],
            needs: [['d5-kms-core', 'the key it plugs into']],
            related: [['d5-key-types', 'generated keys rotate and delete differently'], ['d5-custom-key-stores', 'the other two origins']],
          },
          {
            t: 'flow', title: 'Importing key material', steps: [
              { label: '**Create a KMS key with origin `EXTERNAL`**', detail: 'An empty key with **no material yet**. The origin can\'t be changed later.' },
              { label: '**Download the wrapping public key and import token**', detail: 'KMS gives you a public key to wrap your material with.' },
              { label: '**Wrap your key material**', detail: 'Generated **outside AWS** (e.g. your on-prem HSM) and encrypted with the wrapping key.' },
              { label: '**Import it** (optional expiry date)', detail: 'The key becomes usable. When the expiry passes, KMS **deletes the material automatically**.' },
              { label: '**Delete or re-import**', detail: '`DeleteImportedKeyMaterial` makes the key **unusable immediately** (metadata and policy stay). Re-import the **same** material to bring it back.' },
            ],
          },
          {
            t: 'compare', title: 'Generated vs imported material', cols: ['', 'Generated (`AWS_KMS`)', 'Imported (`EXTERNAL`)'], hl: 2, rows: [
              ['Generated by', 'KMS', '**You**'],
              ['Automatic rotation', 'Yes (optional)', '**No**'],
              ['Delete material immediately', 'No (7–30 day wait)', '**Yes**'],
              ['Expiry date on material', 'No', 'Optional'],
              ['Re-import', 'No', 'Yes'],
              ['Who keeps the durable backup', 'AWS', '**You**'],
            ],
          },
          {
            t: 'table', title: 'The four key origins', cols: ['Origin', 'Where the material lives'], rows: [
              ['`AWS_KMS`', 'Generated by KMS (default)'],
              ['`EXTERNAL`', '**Imported** by you (BYOK)'],
              ['`AWS_CLOUDHSM`', 'Your **CloudHSM cluster** (custom key store)'],
              ['`EXTERNAL_KEY_STORE`', 'Your own HSM **outside AWS** (XKS)'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Regulation: keys must be **generated outside AWS** by us', '**Imported key material**'],
              ['Must be able to make the key unusable **instantly**', 'Imported material → **`DeleteImportedKeyMaterial`**'],
              ['Keep the same key material inside and outside AWS', '**Imported key material** (you keep your own backup)'],
              ['Rotate an imported key', '**Not automatic.** Import new material on demand, or create a new key and move the **alias**.'],
              ['Lost the material and expired the key with no backup', '**Data is gone.** You own durability.'],
              ['Delete imported material: is the KMS key gone?', '**No.** Metadata, policy and ID stay; the key just can\'t be used.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['I can decrypt KMS ciphertext outside AWS with the raw material', '**No.** KMS ciphertext carries KMS-specific metadata.'],
              ['Imported keys auto-rotate', 'They **can\'t**.'],
              ['Imported material works in a custom key store', 'Not available for keys in a **custom key store**.'],
              ['Deleting imported material needs a 7–30 day wait', 'That is for **generated** keys only.'],
            ],
          },
          { t: 'source', files: ['5. Data Protection.md'], sections: ['Importing Key Material vs Generated Key Material'] },
        ],
      },

      /* ============ 7. asymmetric + signing ============ */
      {
        id: 'd5-asymmetric', title: 'Asymmetric keys, HMAC and digital signing', difficulty: 2,
        summary: 'Private key never leaves KMS, public key can leave. Sign with private, verify with public.',
        tags: ['asymmetric', 'SIGN_VERIFY', 'HMAC'],
        blocks: [
          {
            t: 'overview',
            what: 'An **asymmetric KMS key** is a **key pair**: a **private key that never leaves KMS** and a **public key you can download and share**. Its usage is fixed at creation: **encrypt/decrypt** or **sign/verify** (ECC can also do key agreement). A **digital signature** proves who signed some data (authenticity), that it has not changed (integrity), and that the signer cannot deny it (non-repudiation). An **HMAC key** is a different KMS key type: a secret for creating and checking message authentication codes.',
            why: 'A symmetric KMS key can never be exported or used by anyone without AWS credentials. A public key can: partners can encrypt data for you or verify your signatures with no AWS credentials while the private key stays in KMS.',
            how: [
              'Create the key choosing a spec (RSA, ECC or SM2) and a usage (`ENCRYPT_DECRYPT` or `SIGN_VERIFY`).',
              'Download the public key with `GetPublicKey` and share it freely.',
              '**Encrypt outside AWS:** anyone encrypts with the public key, and only KMS can decrypt using the private key (if the key policy allows).',
              '**Sign:** the app hashes the file and calls `Sign`. KMS signs the digest with the private key.',
              '**Verify:** the receiver hashes the file and checks the signature with the public key, through KMS `Verify` or locally.',
            ],
            recall: 'Private key never leaves KMS, public key can leave. Sign with private, verify with public. AWS-integrated services only use symmetric keys.',
            terms: [
              ['Key pair', 'two linked keys: whatever one locks (or signs), only the other can open (or verify)'],
              ['Digest / hash', 'a fixed-size fingerprint of the data, e.g. SHA-256'],
              ['Non-repudiation', 'the signer cannot later deny having signed'],
              ['HMAC', 'a keyed checksum proving a message was made by someone holding the secret'],
            ],
            needs: [['d5-kms-core', 'asymmetric keys are KMS keys']],
            related: [['d5-mrk', 'sign in one Region, verify in another'], ['d5-key-policy', 'controls who may call Sign and Decrypt']],
          },
          {
            t: 'diagram', title: 'Sign a file with KMS and verify it', caption: 'Use **▶ Step**. Verification doesn\'t need KMS: the public key is enough.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'a', x: 0, y: 0, label: 'App A', sub: 'hashes the file', kind: 'actor', icon: '🧑‍💻', note: 'Hashes the file (e.g. SHA-256). Small messages (up to 4 KB) can be sent raw (`MessageType = RAW`).' },
                { id: 'kms', x: 2, y: 0, label: 'KMS asymmetric key', sub: 'SIGN_VERIFY', kind: 'key', note: 'The **private key never leaves KMS**. Key usage is fixed at creation.' },
                { id: 'pub', x: 4, y: 0, label: 'Public key', sub: 'GetPublicKey', kind: 'service', note: '**Can be downloaded** and shared. Anyone can verify, even outside AWS.' },
                { id: 'sig', x: 2, y: 1, label: 'Signature', kind: 'warn', note: 'Proves **authenticity**, **integrity** and **non-repudiation**.' },
                { id: 'b', x: 4, y: 2, label: 'App B', sub: 'checks the signature', kind: 'ok', icon: '✅', note: 'Hashes the received file and verifies against the signature.' },
              ],
              edges: [
                { from: 'a', to: 'kms', n: 1, label: 'Sign(digest)', say: 'App A sends the **digest** to KMS `Sign`.' },
                { from: 'kms', to: 'sig', n: 2, label: 'signature', say: 'KMS signs with the **private key** and returns the **signature**.' },
                { from: 'sig', to: 'b', n: 3, label: 'file + signature', say: 'App A sends the **file plus the signature** to App B.' },
                { from: 'kms', to: 'pub', style: 'dash', label: 'GetPublicKey', say: '' },
                { from: 'b', to: 'kms', n: 4, style: 'ok', label: 'Verify(...)', say: 'App B hashes the file and calls KMS `Verify`: checked with the **public key**…' },
                { from: 'pub', to: 'b', n: 5, style: 'ok dash', label: 'or verify offline', say: '…or App B downloads the public key once and **verifies locally**, even outside AWS.' },
              ],
            },
          },
          {
            t: 'table', title: 'Key specs and usage (fixed at creation)', cols: ['Key spec', 'Usage options', 'Notes'], rows: [
              ['**RSA** 2048–4096', '`ENCRYPT_DECRYPT` **or** `SIGN_VERIFY`', 'General purpose'],
              ['**ECC** (NIST, secp256k1)', '`SIGN_VERIFY` (or `KEY_AGREEMENT` for NIST curves)', 'Smaller keys, faster signing; secp256k1 for crypto-currency'],
              ['**SM2**', 'Encrypt/decrypt or sign/verify', '**China Regions only**'],
            ],
          },
          {
            t: 'compare', title: 'Symmetric vs asymmetric', cols: ['', 'Symmetric', 'Asymmetric'], hl: 2, rows: [
              ['Keys', 'One', 'Public + private'],
              ['Speed', 'Faster', 'Slower'],
              ['Integrated with S3, EBS, RDS…', '**Yes**', '**No**'],
              ['Signing', 'No', '**Yes**'],
              ['Use outside AWS without KMS calls', 'No', '**Yes** (public key)'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Prove a file came from App A and wasn\'t modified', '**Asymmetric key, `SIGN_VERIFY`**: sign with private, verify with public'],
              ['Users **outside AWS** must encrypt or verify without AWS credentials', '**Asymmetric key**: share the **public key**'],
              ['Message authentication codes', '**HMAC** KMS key'],
              ['Encrypt EBS / RDS / S3 with an asymmetric KMS key', '**Always wrong.** Integrated services only use **symmetric** keys.'],
              ['Which key signs, which verifies?', 'Sign = **private**; verify = **public**'],
              ['Change an asymmetric key from SIGN_VERIFY to ENCRYPT_DECRYPT', '**Can\'t.** Create a new key.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['I can export the private key from KMS', 'Never. **Public key only.**'],
              ['Signing proves the data is secret', 'Signing proves **who** and **unchanged**. It doesn\'t hide the data.'],
              ['RDS can use an RSA KMS key', '**Symmetric only** for AWS service integration.'],
            ],
          },
          { t: 'source', files: ['5. Data Protection.md'], sections: ['Asymmetric Keys in AWS KMS', 'Digital Signing using AWS KMS'] },
        ],
      },

      /* ============ 8. fewer KMS calls ============ */
      {
        id: 'd5-fewer-kms-calls', title: 'Cutting KMS calls: Bucket Keys, Encryption SDK, data key caching', difficulty: 2,
        summary: 'Two different fixes for two different throttling problems. Match the fix to the symptom.',
        tags: ['bucket keys', 'Encryption SDK', 'caching'],
        blocks: [
          {
            t: 'overview',
            what: 'Envelope encryption asks KMS for a new data key (`GenerateDataKey`) every time, and KMS enforces **request quotas**, so busy workloads hit throttling, cost and latency. Two features reduce the calls. **S3 Bucket Keys** let S3 use a short-lived bucket-level key to create data keys for many objects itself (SSE-KMS only). **Data key caching** in the **AWS Encryption SDK**, a client-side encryption library, reuses data keys for a short time.',
            why: 'At high volume, one KMS call per object or message makes encryption slow, expensive and throttled. Reusing keys safely cuts the calls while your KMS key stays in charge.',
            how: [
              'By default every upload or message encrypted asks KMS for a fresh data key.',
              '**Bucket Keys:** S3 gets one short-lived bucket-level key from KMS and derives data keys for many objects inside S3, up to **99%** fewer requests.',
              '**Data key caching:** the first encryption calls `GenerateDataKey`, and later ones reuse the key from an in-memory cache.',
              'Cache limits (**maximum age** required, message and byte counts optional) force a new key when reached.',
              'Your KMS key still protects everything. With Bucket Keys, CloudTrail shows the bucket ARN as the encryption context.',
            ],
            recall: 'SSE-KMS cost or throttling → S3 Bucket Keys. Encryption SDK hitting KMS quotas → data key caching with age, message and byte limits.',
            terms: [
              ['Throttling', 'KMS rejecting requests above its per-second quota'],
              ['AWS Encryption SDK', 'AWS library that does client-side envelope encryption for you'],
              ['Data key caching', 'reusing a data key for a limited time instead of requesting a new one'],
            ],
            needs: [['d5-envelope', 'the data-key calls being reduced'], ['d5-s3-encryption', 'Bucket Keys apply to SSE-KMS']],
            related: [['d5-grants-context', 'encryption context changes with Bucket Keys']],
          },
          {
            t: 'diagram', title: 'S3 Bucket Keys', caption: 'Use **▶ Step**. The bucket key is created by KMS once, then S3 derives data keys inside S3.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 2, y: 0, w: 1, h: 3, kind: 'aws', label: 'S3 bucket' }],
              nodes: [
                { id: 'c', x: 0, y: 1, label: 'Many uploads', sub: 'thousands of PUTs', kind: 'actor', icon: '📤' },
                { id: 'bk', x: 2, y: 0, label: 'Bucket key', sub: 'short-lived', kind: 'key', note: 'Creates data keys for many objects **inside S3**. Doesn\'t weaken encryption.' },
                { id: 's3', x: 2, y: 1, label: 'Objects', sub: 'SSE-KMS', kind: 'store', shape: 'cyl', note: 'Bucket keys work **only with SSE-KMS**. Not retroactive.' },
                { id: 'kms', x: 4, y: 1, label: 'AWS KMS', sub: 'your KMS key', kind: 'key', note: 'Far fewer requests (up to **99%** fewer). CloudTrail now shows the **bucket ARN** as encryption context.' },
              ],
              edges: [
                { from: 'c', to: 's3', n: 1, label: 'PUT ×1000', say: 'Many objects are written to an SSE-KMS bucket.' },
                { from: 's3', to: 'kms', n: 2, label: 'one request', say: 'S3 asks KMS **once** (not once per object).' },
                { from: 'kms', to: 'bk', n: 3, label: 'bucket key', say: 'KMS returns a short-lived **bucket-level key**.' },
                { from: 'bk', to: 's3', n: 4, label: 'derive data keys', say: 'S3 derives **per-object data keys** locally from the bucket key.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Which fix for which symptom?', cols: ['', 'S3 Bucket Keys', 'Data key caching (Encryption SDK)'], hl: 1, rows: [
              ['Applies to', '**S3 SSE-KMS** buckets', 'Apps using the **AWS Encryption SDK**'],
              ['Symptom', 'KMS cost / throttling from S3 traffic', 'KMS request quotas from many small encryptions'],
              ['How', 'Bucket-level key; S3 makes data keys internally', 'Reuse data keys via a **caching CMM** in memory'],
              ['Security trade-off', 'None: still protected by your KMS key', 'Keys reused, so **limit** them'],
              ['Retroactive', 'No (new objects)', 'n/a'],
            ],
          },
          {
            t: 'table', title: 'Data key caching thresholds', cols: ['Threshold', 'Meaning', 'Required?'], rows: [
              ['**Maximum age**', 'How long a cached key may be used', '**Yes**'],
              ['Maximum messages encrypted', 'Messages per key', 'Optional'],
              ['Maximum bytes encrypted', 'Data per key', 'Optional'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              '**Encryption SDK** = client-side envelope encryption (Java, Python, JS, .NET, C, CLI). New data key per encryption by default; can wrap with **several** KMS keys, even in other Regions.',
              'KMS symmetric request quotas: **5,500, 10,000 or 50,000 requests/second** depending on Region.',
              'Newer SDK versions: the **AWS KMS Hierarchical keyring** is the recommended way to cut KMS calls.',
              'DynamoDB items → **AWS Database Encryption SDK**.',
              'With Bucket Keys, policies that check the **object** ARN in the encryption context must use the **bucket** ARN.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Reduce SSE-KMS cost or KMS throttling from heavy S3 traffic', '**Enable S3 Bucket Keys**'],
              ['Encryption SDK app hits KMS quotas', '**Data key caching**'],
              ['Do Bucket Keys weaken encryption?', '**No.**'],
              ['Apply Bucket Keys to existing objects', 'Not retroactive: **copy the objects**'],
              ['Which caching threshold is mandatory?', '**Maximum age**'],
              ['Bucket Keys with SSE-C or SSE-S3?', 'Not applicable: **SSE-KMS only**'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Bucket Keys work with DSSE-KMS and client-side encryption', '**SSE-KMS only.**'],
              ['Data key caching is free of trade-offs', 'Reusing keys trades some security for speed: **set age / message / byte limits**.'],
              ['Switch to SSE-S3 to cut KMS cost', 'You lose KMS audit and key control. Use **Bucket Keys**.'],
            ],
          },
          { t: 'source', files: ['5. Data Protection.md'], sections: ['Bucket Keys', 'AWS Encryption SDK & Data Key Caching'] },
        ],
      },

      /* ============ 9. key policy ============ */
      {
        id: 'd5-key-policy', title: 'KMS security model: the key policy comes first', difficulty: 3,
        summary: 'KMS is the one service where IAM alone is not enough. Know the evaluation order and the admin/user split.',
        tags: ['key policy', 'IAM', 'role separation', 'cross-account'],
        blocks: [
          {
            t: 'overview',
            what: 'A **key policy** is the **resource policy attached to a KMS key**, like a bucket policy, and every KMS key has **exactly one**. It is the primary control over who can use or manage the key. KMS differs from most AWS services: the key policy must **explicitly trust** the principal (or the whole account) first. Only then do IAM policies and grants add permissions.',
            why: 'Keys protect the most sensitive data, so access cannot depend on IAM alone. Making the key policy opt in means a broad IAM policy cannot quietly open a key, and key managers can be kept apart from key users.',
            how: [
              'Each key has one key policy listing which principals may do what.',
              'The default **"Enable IAM User Permissions"** statement trusts the account (`…:root`), which **delegates** decisions to IAM policies in that account.',
              'On a request, an **explicit Deny** anywhere means denied.',
              'Otherwise KMS needs an Allow from the key policy, from an IAM policy (only if the key policy trusts the account), or from a grant.',
              'Cross-account use needs **both** sides: the key policy allows the other account, and an IAM policy there allows its user.',
              '**Key administrators** manage the key but cannot encrypt or decrypt. **Key users** do crypto but cannot manage the key.',
            ],
            recall: 'KMS access starts with the key policy: it establishes trust first, and only then can IAM policies or grants give permissions. One policy per key.',
            terms: [
              ['Resource policy', 'a policy attached to the thing being accessed (key, bucket) rather than to the user'],
              ['Principal', 'the user, role, account or service the policy applies to'],
              ['Account-trust statement', 'allows `…:root`, which delegates to IAM and does not give everyone root powers'],
              ['Key administrator / key user', 'manage the key vs use the key for crypto'],
            ],
            needs: [['d5-kms-core', 'the key being protected'], ['d4-eval-logic', 'explicit deny always wins']],
            related: [['d5-grants-context', 'the third source of KMS permission'], ['d4-eval-cross-account', 'both sides must allow'], ['d4-policy-basics', 'what IAM policies are']],
          },
          {
            t: 'callout', kind: 'memo', title: 'The rule that decides most KMS questions', md: 'For most services the account trusts itself, so an IAM allow is enough. **KMS is different: the key policy must trust the principal (or the account) first.** Without that, IAM policies have **no effect**. Every key has **exactly one** key policy.',
          },
          {
            t: 'diagram', title: 'How KMS decides', caption: 'An explicit deny always wins; after that you need **one** allow route.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'req', x: 0, y: 1, label: 'Request', sub: 'kms:Decrypt', kind: 'actor', icon: '🔑' },
                { id: 'd1', x: 1, y: 1, label: 'Explicit\nDeny?', shape: 'diamond', kind: 'danger', note: 'A Deny in the key policy, IAM, SCP, or boundary **always wins**.' },
                { id: 'd2', x: 2, y: 1, label: 'Key policy\nnames caller?', shape: 'diamond', kind: 'gate', note: 'If the key policy names the user/role directly, **the key policy alone is enough**.' },
                { id: 'd3', x: 3, y: 1, label: 'Account trusted\n+ IAM allows?', shape: 'diamond', kind: 'gate', note: 'The default **"Enable IAM User Permissions"** statement (`…:root`) **delegates to IAM**. It doesn\'t give everyone access.' },
                { id: 'd4', x: 4, y: 1, label: 'Grant for\ncaller?', shape: 'diamond', kind: 'gate', note: 'Grants are allow-only, scoped to one key, mostly used by AWS services.' },
                { id: 'no', x: 1, y: 2, label: 'DENIED', sub: 'explicit deny', kind: 'danger' },
                { id: 'no2', x: 4, y: 2, label: 'DENIED', sub: 'no route', kind: 'danger' },
                { id: 'a1', x: 2, y: 0, label: 'ALLOWED', sub: 'key policy', kind: 'ok' },
                { id: 'a2', x: 3, y: 0, label: 'ALLOWED', sub: 'IAM via root trust', kind: 'ok' },
                { id: 'a3', x: 4, y: 0, label: 'ALLOWED', sub: 'grant', kind: 'ok' },
              ],
              edges: [
                { from: 'req', to: 'd1' },
                { from: 'd1.b', to: 'no.t', style: 'danger', label: 'yes' },
                { from: 'd1', to: 'd2', label: 'no' },
                { from: 'd2.t', to: 'a1.b', style: 'ok', label: 'yes' },
                { from: 'd2', to: 'd3', label: 'no' },
                { from: 'd3.t', to: 'a2.b', style: 'ok', label: 'yes' },
                { from: 'd3', to: 'd4', label: 'no' },
                { from: 'd4.t', to: 'a3.b', style: 'ok', label: 'yes' },
                { from: 'd4.b', to: 'no2.t', style: 'danger', label: 'no' },
              ],
            },
          },
          { t: 'widget', id: 'd5-kms-checker', title: '🎮 KMS access checker: toggle the pieces and see why it is allowed or denied' },
          {
            t: 'code', title: 'The default key policy statement', lang: 'JSON', code: '{\n  "Sid": "Enable IAM User Permissions",\n  "Effect": "Allow",\n  "Principal": { "AWS": "arn:aws:iam::111122223333:root" },\n  "Action": "kms:*",\n  "Resource": "*"\n}', caption: 'This **trusts the account**, so IAM policies in the account can grant access to the key. **Remove it** and only principals named in the key policy can use the key, whatever IAM says.',
          },
          {
            t: 'table', title: 'Key policy + IAM policy', cols: ['Key policy', 'IAM policy', 'Result'], rows: [
              ['Trusts the account (default statement)', 'Allows', '**Allowed**'],
              ['Trusts the account', 'Doesn\'t allow', '**Denied**'],
              ['Names the user/role directly', 'Anything (but an explicit Deny still wins)', '**Allowed** (key policy alone is enough)'],
              ['Doesn\'t trust the account or the principal', 'Allows', '**Denied** (IAM can\'t override the key policy)'],
            ],
          },
          {
            t: 'compare', title: 'Separate the people who manage keys from those who use them', cols: ['Role', 'Can', 'Can\'t'], rows: [
              ['**Key administrators**', 'Create, enable/disable, rotate, change policy, schedule deletion', '**Encrypt or decrypt data**'],
              ['**Key users**', '`Encrypt`, `Decrypt`, `GenerateDataKey`, `ReEncrypt`', '**Manage the key**'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['IAM policy allows `kms:Decrypt` but Access Denied', 'The **key policy** doesn\'t trust the account or the principal'],
              ['Nobody can use or manage the key after a bad policy edit', 'Contact **AWS Support** to recover access'],
              ['Separate key managers from key users', '**Key administrators vs key users** in the key policy'],
              ['Cross-account use of a key', '**Both sides allow**: key policy allows the other account/principal **and** IAM in that account allows its user'],
              ['Lock a key down tightly', '**Remove the account-trust statement**; name only the principals needed'],
              ['Share an encrypted snapshot with another account', '**Customer managed key** + allow the other account in the key policy (then share the snapshot)'],
              ['S3 admin can list objects but can\'t read SSE-KMS data', '**Role separation**: no `kms:Decrypt` for that admin'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['IAM Allow is always enough, like for S3', 'Not for KMS. The **key policy** must trust the account or name the principal.'],
              ['The `…:root` statement gives the root user access to everyone', 'It **delegates to IAM**; it doesn\'t grant everyone access.'],
              ['A key can have several key policies', '**Exactly one.**'],
              ['Key administrators can read the data', 'Admins manage; only **key users** use the key for crypto. (An admin who can edit the key policy could still grant themselves use, so protect `kms:PutKeyPolicy`.)'],
              ['An IAM allow in my account overrides the key owner\'s policy', 'The key owner\'s policy always has to allow it (cross-account needs **both**).'],
            ],
          },
          { t: 'source', files: ['5. Data Protection.md', '7.1 Exam Quick Recap.md'], sections: ['KMS Security Model & Key Policy', 'Lab - Encrypting the battleplans with KMS', 'KMS Must-Knows'] },
        ],
      },

      /* ============ 10. grants + encryption context ============ */
      {
        id: 'd5-grants-context', title: 'Grants and encryption context', difficulty: 3,
        summary: 'Grants: temporary, allow-only delegation, mostly for AWS services. Encryption context: non-secret integrity check you can enforce in policy.',
        tags: ['grants', 'encryption context', 'AAD'],
        blocks: [
          {
            t: 'overview',
            what: 'A **grant** is a narrowly scoped, temporary permission on **one KMS key**, given to a **grantee** for specific operations without editing the key policy or IAM policies. AWS services such as EBS, RDS and Secrets Manager use them. **Encryption context** is a set of **non-secret key-value pairs** passed with an encryption request and bound to the ciphertext as **additional authenticated data (AAD)**: decryption works only if the same pairs are supplied.',
            why: 'Grants let a service get just enough key access for as long as it needs it, with no policy rewrites. Encryption context stops ciphertext being decrypted for the wrong record or app, and leaves a readable label in the logs.',
            how: [
              'Someone with `kms:CreateGrant` creates a grant on one key, naming the grantee and the allowed operations.',
              'The grant can take **up to ~5 minutes** to take effect. The **grant token** returned by `CreateGrant` lets you use it immediately.',
              'The grantee uses it. When done, the grantee **retires** it, or a key administrator **revokes** it.',
              'For encryption context, the caller passes pairs such as `{"department": "finance"}` to `Encrypt` or `GenerateDataKey`.',
              'Decrypt must supply the **exact same pairs** or it fails. The pairs appear in plaintext in CloudTrail, and policy conditions (`kms:EncryptionContext:<key>`) can require them.',
            ],
            recall: 'Grants = allow-only, one key, temporary delegation mostly for AWS services. Encryption context = non-secret integrity label that must match exactly and is logged.',
            terms: [
              ['Grantee', 'the principal that receives the grant'],
              ['Grant token', 'value that lets a brand-new grant work before it has propagated'],
              ['AAD', 'extra data that is authenticated but not encrypted'],
              ['Retire vs revoke', 'the grantee ends it vs an administrator forces it off'],
            ],
            needs: [['d5-key-policy', 'grants add to the key policy']],
            related: [['d5-s3-encryption', 'S3 sets context automatically'], ['d5-sec-secrets-manager', 'uses the secret ARN as context'], ['d5-fewer-kms-calls', 'Bucket Keys change the context ARN']],
          },
          {
            t: 'diagram', title: 'How AWS services use grants (encrypted RDS)', caption: 'Use **▶ Step**. No key policy changes were needed.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'you', x: 0, y: 1, label: 'You', sub: 'create encrypted RDS', kind: 'actor', icon: '🧑‍💻', note: 'You need `kms:CreateGrant` (usually with **`kms:GrantIsForAWSResource`** = true).' },
                { id: 'rds', x: 1, y: 1, label: 'RDS', kind: 'service', note: 'Creates a **grant** so it can use the key for your database.' },
                { id: 'kms', x: 3, y: 0, label: 'KMS key', sub: 'grants stored here', kind: 'key', note: 'Grants are **allow only**, **one key**, listed operations, optional encryption context constraints.' },
                { id: 'ebs', x: 2, y: 2, label: 'EBS', kind: 'service', note: 'Creates its own grant to `GenerateDataKey` for the volume.' },
                { id: 'ec2', x: 4, y: 2, label: 'EC2', sub: 'attaches the volume', kind: 'service', note: 'Gets a grant to **Decrypt** the data key when the volume is attached.' },
              ],
              edges: [
                { from: 'you', to: 'rds', n: 1, label: 'create DB', say: 'You create an **encrypted RDS** instance with your KMS key.' },
                { from: 'rds', to: 'kms', n: 2, label: 'CreateGrant', say: 'RDS creates a **grant** on the key.' },
                { from: 'rds', to: 'ebs', n: 3, label: 'lets EBS grant', say: 'RDS lets **EBS** create its own grant.' },
                { from: 'ebs', to: 'kms', n: 4, label: 'data key', say: 'EBS uses its grant to **generate an encrypted data key** for the volume.' },
                { from: 'ec2', to: 'kms', n: 5, label: 'Decrypt', say: 'EC2 is given a grant to **decrypt the data key** when the volume is attached.' },
                { from: 'ebs', to: 'ec2', n: 6, label: 'attach volume', say: 'The encrypted volume is attached. **No key policy change was needed.**' },
              ],
            },
          },
          {
            t: 'compare', title: 'Key policy vs IAM policy vs grant', cols: ['', 'Key policy', 'IAM policy', 'Grant'], hl: 3, rows: [
              ['Type', 'Resource-based', 'Identity-based', 'Delegation on one key'],
              ['Supports Deny', '**Yes**', '**Yes**', '**No** (allow only)'],
              ['Temporary', 'No', 'No', '**Yes** (until retired or revoked)'],
              ['Scoped to one KMS key', 'Yes', 'No', 'Yes'],
              ['Commonly used by AWS services', 'No', 'No', '**Yes**'],
            ],
          },
          {
            t: 'table', title: 'Grant lifecycle', cols: ['Action', 'Who', 'Meaning'], rows: [
              ['**CreateGrant**', 'Someone with `kms:CreateGrant`', 'Give a principal permission on the key'],
              ['**RetireGrant**', 'The **grantee** (if the grant allows it) or the retiring principal', '"I\'ve finished with this grant"'],
              ['**RevokeGrant**', 'A **key administrator**', 'Forcefully remove it'],
            ],
          },
          {
            t: 'callout', kind: 'memo', title: 'Grant token', md: 'A new grant can take **up to ~5 minutes** to take effect everywhere (early AccessDenied). Pass the **grant token** from `CreateGrant` in the request to use it **immediately**.',
          },
          {
            t: 'code', title: 'Encryption context: require it in a policy', lang: 'JSON', code: '{\n  "Effect": "Allow",\n  "Action": "kms:Decrypt",\n  "Resource": "*",\n  "Condition": {\n    "StringEquals": {\n      "kms:EncryptionContext:department": "finance"\n    }\n  }\n}', caption: 'Also `kms:EncryptionContextKeys` to require that certain **keys** are present. Callers must pass the **same** key-value pairs they used to encrypt.',
          },
          {
            t: 'facts', title: 'Encryption context must-knows', items: [
              'Optional **non-secret** key-value pairs bound to the ciphertext as **AAD**. **Symmetric keys only.**',
              '**Encryption = confidentiality; encryption context = integrity.** Wrong or missing pairs → **decryption fails**.',
              '**Not encrypted**: it appears in plaintext in **CloudTrail**. Never put secrets in it.',
              'AWS services set it automatically: S3 SSE-KMS uses `aws:s3:arn`; Secrets Manager uses the secret\'s ARN.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Temporary KMS access for an AWS service, no key policy change', '**Grant**'],
              ['New grant still gives AccessDenied for a few minutes', 'Propagation delay: use the **grant token**'],
              ['Grantee finished with the grant', '**RetireGrant** (grantee). **RevokeGrant** = admin removes it.'],
              ['Restrict which app or team can decrypt with a shared key', '**Encryption context** conditions'],
              ['Prove which record a KMS call was for', 'Encryption context is **logged in CloudTrail**'],
              ['Let users create grants only for AWS services', '`kms:GrantIsForAWSResource` condition'],
              ['Can a grant explicitly deny access?', '**No.** Grants only allow.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['A grant can deny', 'Allow only.'],
              ['One grant can span several keys', '**One key per grant.**'],
              ['Encryption context keeps my data secret', 'It is **authenticated, not encrypted**. It is visible in CloudTrail.'],
              ['Decrypt works with a different context if the key is right', 'Context must **match exactly**.'],
            ],
          },
          { t: 'source', files: ['5. Data Protection.md'], sections: ['AWS KMS Grants', 'KMS & Encryption Context'] },
        ],
      },

      /* ============ 11. multi-Region keys ============ */
      {
        id: 'd5-mrk', title: 'Multi-Region keys', difficulty: 2,
        summary: 'Same key ID and material in several Regions. Policies, grants and aliases are not replicated.',
        tags: ['multi-Region', 'DR', 'mrk-'],
        blocks: [
          {
            t: 'overview',
            what: '**Multi-Region keys (MRKs)** are sets of KMS keys in different Regions that share the same **key ID** (starting `mrk-`) and the same **key material**. One is the **primary** and the rest are **replicas**, each a fully working KMS key that you manage separately. An ordinary KMS key is Regional and cannot be used in another Region.',
            why: 'Data encrypted in one Region can be decrypted in another without cross-Region calls or re-encrypting. That helps disaster recovery, active-active apps and low latency.',
            how: [
              'Choose **multi-Region** when you create the key. A key cannot be converted later.',
              'Replicate it to other Regions. KMS copies the same key material and ID there.',
              'Each replica has its **own** key policy, grants, aliases, tags and state. **Policies are not replicated**, so set each one.',
              'Encrypt in Region A, copy the ciphertext to Region B and decrypt there with the local replica.',
              'Rotation happens on the primary and is copied. You can promote a replica to primary, and a primary with replicas cannot be deleted until they are gone.',
            ],
            recall: 'Same key ID and material in several Regions for failover without re-encrypting. Policies, grants and aliases are per replica, and custom key stores are not supported.',
            terms: [
              ['Primary / replica', 'the original multi-Region key and its copies in other Regions'],
              ['`mrk-` prefix', 'marks a key ID as multi-Region'],
              ['Region', 'a separate AWS geographic area; ordinary keys never leave theirs'],
            ],
            needs: [['d5-kms-core', 'KMS keys are Regional by default']],
            related: [['d5-key-policy', 'must be set on each replica'], ['d5-custom-key-stores', 'cannot hold multi-Region keys']],
          },
          {
            t: 'diagram', title: 'Encrypt in one Region, decrypt in another', caption: 'Use **▶ Step**. The replica is a **fully functional** KMS key.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 2, h: 3, kind: 'region', label: 'us-east-1 (primary)' }, { x: 3, y: 0, w: 2, h: 3, kind: 'region', label: 'eu-west-1 (replica)' }],
              nodes: [
                { id: 'p', x: 0, y: 1, label: 'Primary key', sub: 'mrk-1234…', kind: 'key', note: 'Key policy, grants, aliases and tags are **independent** per key. Rotation happens here.' },
                { id: 'a', x: 1, y: 0, label: 'App (US)', sub: 'encrypts', kind: 'actor', icon: '🖥️' },
                { id: 'ct', x: 2, y: 0, label: 'Ciphertext', sub: 'copied / backed up', kind: 'store', shape: 'cyl', note: 'e.g. an encrypted backup or DynamoDB global table item copied to another Region.' },
                { id: 'b', x: 3, y: 0, label: 'App (EU)', sub: 'decrypts locally', kind: 'ok', icon: '🖥️' },
                { id: 'r', x: 4, y: 1, label: 'Replica key', sub: 'same key ID + material', kind: 'key', note: '**Set its key policy yourself.** Replicas are not given the primary\'s policy.' },
              ],
              edges: [
                { from: 'p', to: 'r', n: 1, label: 'replicate material', say: '`ReplicateKey` creates a **replica** with the **same key ID and key material** in another Region. **Policies are not copied**.' },
                { from: 'a', to: 'p', n: 2, label: 'Encrypt', say: 'The US app encrypts with the primary.' },
                { from: 'a', to: 'ct', n: 3, say: 'The ciphertext is copied to the other Region (S3 replication, backup copy, global table).' },
                { from: 'ct', to: 'b', n: 4, say: 'The EU app reads the ciphertext.' },
                { from: 'b', to: 'r', n: 5, style: 'ok', label: 'Decrypt (local)', say: 'It decrypts **with the local replica**: no cross-Region call and **no re-encryption**.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Shared vs independent', cols: ['Shared by all replicas', 'Independent per replica'], rows: [
              ['Key ID (`mrk-…`)', '**Key policy**'],
              ['Key material', 'Grants'],
              ['Origin, key spec, key usage', 'Aliases'],
              ['Automatic rotation setting', 'Tags, description, enabled/disabled state'],
            ],
          },
          {
            t: 'facts', title: 'High-yield facts', items: [
              'Key IDs start with **`mrk-`**. One **primary** plus replicas; each replica is a full KMS key.',
              'Single-Region vs multi-Region is **fixed at creation**: no conversion either way.',
              'Promote a replica with **`UpdatePrimaryRegion`**; the old primary becomes a replica.',
              'A primary **can\'t be deleted while it has replicas** (state `PendingReplicaDeletion`). Promote another replica first to keep the key.',
              '**Not supported in custom key stores** (CloudHSM or XKS).',
              'Use cases: **disaster recovery**, active-active apps, lower latency, signing in one Region and verifying in another.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Data must be decryptable in another Region after failover **without re-encrypting**', '**Multi-Region keys**'],
              ['Encrypted backups copied to a DR Region while the origin Region is down', '**Multi-Region key replica** decrypts locally'],
              ['Replica key has no access for the DR team', 'Key policies are **not replicated**: set the replica\'s policy'],
              ['Convert an existing single-Region key to multi-Region', '**Can\'t.** Create a new multi-Region key.'],
              ['Multi-Region key in a CloudHSM / XKS key store', '**Not supported**'],
              ['Schedule deletion of the primary that still has replicas', 'Waits in **`PendingReplicaDeletion`** until replicas are deleted'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Replicas copy the key policy', '**Not replicated.** Set each one.'],
              ['A multi-Region key is one global key object', 'It is **independent keys** sharing ID + material.'],
              ['Rotation must be done on every replica', 'Done on the **primary**; new material is copied to replicas.'],
            ],
          },
          { t: 'source', files: ['5. Data Protection.md'], sections: ['KMS Multi Region Keys'] },
        ],
      },

      /* ============ 12. custom key stores + choosing ============ */
      {
        id: 'd5-custom-key-stores', title: 'Custom key stores (CloudHSM, XKS) and choosing the right option', difficulty: 3,
        summary: 'Keep the KMS API and service integration while the key material lives in your HSMs. Then the capstone: pick the option from the requirement.',
        tags: ['XKS', 'custom key store', 'decision'],
        blocks: [
          {
            t: 'overview',
            what: 'A **custom key store** lets you keep using KMS (its API, key policies and AWS service integrations) while the **key material lives in HSMs you control**. There are two types: an **AWS CloudHSM key store** (material in your own CloudHSM cluster in AWS) and an **external key store (XKS)** (material in your own HSM outside AWS, reached through an **XKS proxy** you run).',
            why: 'Some organisations must hold keys in dedicated hardware, or keep them out of AWS entirely, yet still want S3, EBS and RDS to encrypt through KMS.',
            how: [
              'You build the HSM side: a **CloudHSM cluster** (at least 2 HSMs advised, same account and Region) or your own HSM plus an **XKS proxy**.',
              'You create the custom key store in KMS and connect it.',
              'You create KMS keys in it (origin `AWS_CLOUDHSM` or `EXTERNAL_KEY_STORE`) and use them through the normal KMS API.',
              'When a service calls KMS, the crypto operation runs **inside your HSM**.',
              'If the HSM or proxy is down, services cannot decrypt. Keys are **symmetric only**, with no multi-Region and no automatic rotation.',
            ],
            recall: 'Custom key store = KMS API and service integration with keys in your HSM: CloudHSM key store for dedicated hardware in AWS, XKS when keys must stay outside AWS.',
            terms: [
              ['XKS proxy', 'service you run that relays KMS requests to your outside HSM'],
              ['Key origin', 'where the material lives: `AWS_CLOUDHSM` or `EXTERNAL_KEY_STORE` here'],
              ['`kmsuser`', 'the crypto user KMS uses on your CloudHSM cluster'],
            ],
            needs: [['d5-cloudhsm', 'the CloudHSM key store runs on it'], ['d5-kms-core', 'the KMS API stays the front door']],
            related: [['d5-import-key', 'the other BYOK-style origin'], ['d5-mrk', 'not supported in custom key stores']],
          },
          {
            t: 'diagram', title: 'Two custom key store topologies', caption: 'Click nodes. Both keep the **KMS API and AWS service integration**.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 3, h: 3, kind: 'aws', label: 'AWS KMS' }, { x: 3, y: 0, w: 2, h: 1, kind: 'vpc', label: 'Your CloudHSM cluster' }, { x: 3, y: 2, w: 2, h: 1, kind: 'onprem', label: 'Outside AWS' }],
              nodes: [
                { id: 'svc', x: 0, y: 1, label: 'S3 / EBS / RDS', sub: 'native integration', kind: 'service', note: 'Services call **KMS**. They don\'t know about the HSM behind it.' },
                { id: 'kms', x: 1, y: 1, label: 'KMS API', sub: 'key policy · grants', kind: 'key', note: 'Same API, key policies and CloudTrail. **Symmetric encryption keys only.**' },
                { id: 'cks', x: 2, y: 0, label: 'CloudHSM key store', sub: 'origin AWS_CLOUDHSM', kind: 'd5', note: 'One cluster backs one key store, same account and Region. KMS uses crypto user **`kmsuser`**.' },
                { id: 'h1', x: 3, y: 0, label: 'HSM', sub: 'AZ-a', kind: 'key', note: 'Crypto operations happen **inside your cluster**. CloudHSM keeps its **own audit logs**.' },
                { id: 'h2', x: 4, y: 0, label: 'HSM', sub: 'AZ-b (≥ 2 advised)', kind: 'key' },
                { id: 'xks', x: 2, y: 2, label: 'External key store', sub: 'origin EXTERNAL_KEY_STORE', kind: 'd5', note: '**"Hold your own key."** Keys never stored in AWS.' },
                { id: 'px', x: 3, y: 2, label: 'XKS proxy', sub: 'you run it', kind: 'gate', note: 'KMS calls your proxy. **If the proxy or HSM is down, AWS services can\'t decrypt.** You own availability and latency.' },
                { id: 'oh', x: 4, y: 2, label: 'Your HSM', sub: 'on-prem / 3rd party', kind: 'actor', icon: '🏢', note: 'Key material lives only here.' },
              ],
              edges: [
                { from: 'svc', to: 'kms' }, { from: 'kms', to: 'cks' }, { from: 'cks', to: 'h1' }, { from: 'h1', to: 'h2', dir: '<->', label: 'sync' },
                { from: 'kms', to: 'xks' }, { from: 'xks', to: 'px' }, { from: 'px', to: 'oh' },
              ],
            },
          },
          {
            t: 'compare', title: 'CloudHSM key store vs external key store (XKS)', cols: ['', 'CloudHSM key store', 'External key store (XKS)'], hl: 2, rows: [
              ['Key material lives in', '**Your CloudHSM cluster** in AWS', '**Your HSM outside AWS**'],
              ['Connection', 'KMS ↔ cluster (same account and Region)', 'KMS → **XKS proxy** you run → your HSM'],
              ['Key origin', '`AWS_CLOUDHSM`', '`EXTERNAL_KEY_STORE`'],
              ['Reason', 'Dedicated single-tenant HSM + KMS convenience', 'Keys must **never be stored in AWS**'],
              ['Trade-off', 'You run the cluster (≥ 2 HSMs advised)', 'You own **availability and latency**'],
            ],
          },
          {
            t: 'callout', kind: 'warn', title: 'Limits of both types', md: '**Symmetric encryption keys only** (no asymmetric or HMAC) · **no multi-Region keys** · **no automatic rotation** (and no imported key material). A custom key store uses the **KMS API**, not PKCS#11/JCE.',
          },
          {
            t: 'decision', title: 'Which encryption / key option?', start: 'start', nodes: {
              start: { q: 'What is the requirement mostly about?', opts: [{ l: 'Encrypting S3 objects', to: 's3a' }, { l: 'Key material in my own / dedicated HSM', to: 'hsm' }, { l: 'Signing, MACs, or outsiders encrypting', to: 'asym' }, { l: 'Using KMS keys at scale (AWS services, big data, DR, access)', to: 'kms' }] },
              s3a: { q: 'Must S3 / AWS never see plaintext?', opts: [{ l: 'Yes', to: 'cse' }, { l: 'No', to: 's3b' }] },
              s3b: { q: 'Do you send your own key with every request?', opts: [{ l: 'Yes, AWS must not store it', to: 'ssec' }, { l: 'No', to: 's3c' }] },
              s3c: { q: 'Need key-use audit, key policy or separation of duties?', opts: [{ l: 'Yes', to: 's3d' }, { l: 'No, defaults are fine', to: 'sses3' }] },
              s3d: { q: 'Does compliance require two layers of encryption?', opts: [{ l: 'Yes', to: 'dsse' }, { l: 'No', to: 'ssekms' }] },
              cse: { answer: 'Client-side encryption', why: 'Encrypt before upload (AWS Encryption SDK). S3 only ever stores ciphertext.' },
              ssec: { answer: 'SSE-C', why: 'S3 encrypts/decrypts with the key you send each request (HTTPS). It stores only a hash.' },
              sses3: { answer: 'SSE-S3', why: 'The default. S3 manages everything: no key control, no per-use audit.' },
              dsse: { answer: 'DSSE-KMS', why: 'Dual-layer server-side encryption with KMS.' },
              ssekms: { answer: 'SSE-KMS (+ Bucket Keys for cost)', why: 'CloudTrail per-use audit, key policy, role separation. Use a customer managed key to share cross-account.' },
              hsm: { q: 'Do apps need PKCS#11 / JCE / CNG directly, with no AWS service integration?', opts: [{ l: 'Yes', to: 'chsm' }, { l: 'No, AWS services must use it', to: 'hsm2' }] },
              hsm2: { q: 'Where must the key material live?', opts: [{ l: 'Dedicated HSMs I run in AWS', to: 'cks' }, { l: 'Outside AWS, in my on-prem HSM', to: 'xks' }, { l: 'I generate it and must delete it instantly', to: 'byok' }] },
              chsm: { answer: 'CloudHSM', why: 'Dedicated, single-tenant, you control it. Not the KMS API, not directly integrated with AWS services.' },
              cks: { answer: 'KMS custom key store backed by CloudHSM', why: 'KMS API and service integration, with keys in your CloudHSM cluster.' },
              xks: { answer: 'External key store (XKS)', why: 'Keys never stored in AWS. You own proxy availability and latency.' },
              byok: { answer: 'Imported key material (BYOK)', why: 'You generate the material and can delete it instantly. No auto-rotation, you keep the backup.' },
              asym: { q: 'What do you need?', opts: [{ l: 'Digital signatures', to: 'sign' }, { l: 'Outsiders must encrypt without AWS credentials', to: 'pub' }, { l: 'Message authentication codes', to: 'hmac' }] },
              sign: { answer: 'Asymmetric key, SIGN_VERIFY', why: 'Sign with the private key (never leaves KMS), verify with the public key.' },
              pub: { answer: 'Asymmetric key: share the public key', why: 'RSA ENCRYPT_DECRYPT. Only KMS can decrypt with the private key.' },
              hmac: { answer: 'HMAC KMS key', why: 'Create and verify MAC tags.' },
              kms: { q: 'Which problem?', opts: [{ l: 'Just encrypt AWS services, least effort', to: 'plain' }, { l: 'Encrypt more than 4 KB', to: 'env' }, { l: 'Decrypt in another Region without re-encrypting', to: 'mrk' }, { l: 'KMS cost or throttling', to: 'cost' }, { l: 'Restrict a shared key to one app/team', to: 'ctx' }, { l: 'Temporary access for an AWS service', to: 'grant' }] },
              plain: { answer: 'Symmetric KMS key (customer managed if you need control or sharing)', why: 'KMS integrates with almost every AWS service.' },
              env: { answer: 'Envelope encryption', why: '`GenerateDataKey`, encrypt locally with the DEK, store the encrypted DEK.' },
              mrk: { answer: 'Multi-Region keys', why: 'Same key ID and material in each Region. Policies are not replicated.' },
              cost: { answer: 'S3 Bucket Keys (S3) or data key caching (Encryption SDK)', why: 'Pick by where the calls come from.' },
              ctx: { answer: 'Encryption context conditions', why: '`kms:EncryptionContext:<key>` in the key/IAM policy.' },
              grant: { answer: 'Grant', why: 'Allow-only, one key, temporary. Use the grant token for immediate effect.' },
            },
          },
          { t: 'widget', id: 'd5-option-drill', title: '🎮 Rapid drill: read the requirement, pick the option' },
          {
            t: 'numbers', title: 'Limits to know', items: [['2+', 'HSMs advised in a CloudHSM key-store cluster'], ['1', 'CloudHSM cluster per custom key store (same account and Region)'], ['Symmetric', 'only key type supported (no asymmetric, HMAC)']],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Keys generated and stored only in our **on-premises HSM**, yet used by S3 and EBS', '**External key store (XKS)**'],
              ['AWS integration **and** keys in our dedicated CloudHSM', '**KMS custom key store (CloudHSM)**'],
              ['Direct PKCS#11 / JCE / CNG access', '**CloudHSM** directly'],
              ['Simplest key management with AWS integration', '**Standard KMS**'],
              ['Custom key store and automatic rotation / multi-Region / asymmetric keys', '**Not supported**'],
              ['Which crypto user does KMS use on the CloudHSM cluster?', '**`kmsuser`**'],
              ['XKS proxy or on-prem HSM goes offline', 'AWS services using those keys **can\'t decrypt**'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['A custom key store uses PKCS#11', 'It uses the **KMS API**. Only plain CloudHSM uses PKCS#11/JCE/CNG.'],
              ['SSE-C is the on-premises-keys answer for EBS and RDS', 'SSE-C is **S3 only**. Services need **XKS**.'],
              ['CloudHSM key store keys can be asymmetric or multi-Region', '**Symmetric only, no multi-Region.**'],
            ],
          },
          { t: 'source', files: ['5. Data Protection.md', '7.1 Exam Quick Recap.md'], sections: ['AWS KMS Custom Key Stores', 'KMS vs CloudHSM', 'Picking the Encryption and Key Option'] },
        ],
      },
    ],

    /* ---------- practice content ---------- */
    quiz: [
      { q: 'A company must share an **encrypted EBS snapshot** with another AWS account. The snapshot is encrypted with the **AWS managed key** `aws/ebs`. What should the security engineer do?', opts: ['Add the other account to the `aws/ebs` key policy and share the snapshot', 'Share the snapshot; the other account decrypts it with its own `aws/ebs` key', 'Copy the snapshot encrypted with a **customer managed key**, allow the other account in that key policy, and share the copy', 'Make the snapshot public so any account can copy it'], ans: [2], explain: 'AWS managed keys can\'t have their policy edited and **can\'t be shared cross-account**. Re-encrypt with a **customer managed key**, allow the other account in the key policy (the other account also needs IAM permissions to use it), then share. Another account\'s `aws/ebs` key is a different key and can\'t decrypt it. Public sharing of an encrypted snapshot isn\'t possible and would be insecure anyway.', topic: 'd5-key-types' },
      { q: 'Regulation requires that encryption keys are **generated and stored only in the company\'s on-premises HSM** and never in AWS. S3 and EBS must still be encrypted with these keys through **native AWS integration**. Which solution meets this?', opts: ['KMS with a CloudHSM key store', 'AWS KMS **external key store (XKS)**', 'S3 SSE-C with the key sent on each request', 'KMS customer managed key with imported key material'], ans: [1], explain: 'XKS keeps the key material in your own HSM outside AWS while services still use the KMS API. CloudHSM key stores keep keys **in AWS**. SSE-C covers **S3 only** (not EBS). Imported key material is stored (wrapped) in KMS.', topic: 'd5-custom-key-stores' },
      { q: 'A company must guarantee that **AWS never sees the plaintext** of files stored in S3. Which approach satisfies this?', opts: ['SSE-KMS with a customer managed key', 'SSE-C over HTTPS', 'DSSE-KMS', 'Client-side encryption with the AWS Encryption SDK before upload'], ans: [3], explain: 'With SSE (including SSE-KMS, DSSE-KMS and SSE-C) the data reaches S3 as plaintext and S3 encrypts it. Only **client-side encryption** keeps plaintext away from S3.', topic: 'd5-s3-encryption' },
      { q: 'A developer\'s IAM policy allows `kms:Decrypt` on a customer managed key in the **same account**, yet calls return AccessDenied. The key policy was edited and now contains only a statement allowing the role `DataAdmin`. What explains this and what fixes it?', opts: ['The IAM policy needs `kms:*` instead of `kms:Decrypt`', 'The key policy no longer trusts the account or the developer; add the developer (or the account-root trust statement) to the **key policy**', 'The key needs a grant token before IAM applies', 'The key must be an AWS managed key for IAM to work'], ans: [1], explain: 'KMS access starts with the **key policy**. Without the account-trust ("Enable IAM User Permissions") statement or a statement naming the developer, IAM policies have no effect. Wildcard actions, grant tokens and AWS managed keys don\'t change that.', topic: 'd5-key-policy' },
      { q: 'An IAM user has no other permissions and must **read objects encrypted with SSE-KMS** using a customer managed key (key policy trusts the account). Which **TWO** permissions are required?', opts: ['`s3:GetObject` on the objects', '`kms:CreateGrant` on the key', '`kms:Decrypt` on the key', '`s3:PutBucketEncryption` on the bucket', '`kms:ScheduleKeyDeletion` on the key'], ans: [0, 2], explain: 'Reading needs **S3** permission to get the object **and KMS** permission to decrypt the data key (`kms:Decrypt`). This is the role-separation effect: S3 permissions alone aren\'t enough. The other actions are unrelated to reading.', topic: 'd5-s3-encryption' },
      { q: 'A data lake bucket uses **SSE-KMS** with a customer managed key and receives millions of requests. KMS throttling and costs are rising, but KMS key policy control and CloudTrail logging of key use must be kept. What is the **simplest** fix?', opts: ['Switch the bucket to SSE-S3', 'Enable **S3 Bucket Keys** on the bucket', 'Use SSE-C with a key from Secrets Manager', 'Move the objects to client-side encryption'], ans: [1], explain: 'Bucket Keys cut KMS requests by up to 99% and keep SSE-KMS (your key policy, CloudTrail logging of KMS use) in place, although CloudTrail then shows fewer events with the bucket ARN as encryption context. SSE-S3 would remove the KMS audit and key control. SSE-C and client-side encryption add operational burden.', topic: 'd5-fewer-kms-calls' },
      { q: 'An application uses the **AWS Encryption SDK** to encrypt millions of small messages and exceeds the KMS request quota. What change reduces KMS calls with the least modification?', opts: ['Enable data key caching with a caching CMM and a maximum age', 'Call `kms:Encrypt` directly for each message', 'Replace the KMS key with a multi-Region key', 'Enable S3 Bucket Keys'], ans: [0], explain: 'Data key caching reuses data keys (limits: **max age required**, plus optional message/byte limits). Direct `Encrypt` makes more KMS calls and caps at 4 KB; multi-Region keys address DR; Bucket Keys are for S3 SSE-KMS only.', topic: 'd5-fewer-kms-calls' },
      { q: 'Compliance requires that key material is **generated in the company\'s own HSM** and that the company can make the key **unusable immediately**, without waiting for a scheduled deletion. Which solution fits?', opts: ['A KMS key with `AWS_KMS` origin and a 7-day scheduled deletion', 'An AWS managed key', 'A multi-Region key', 'A customer managed key with **imported key material** (`EXTERNAL`), deleting the material when needed'], ans: [3], explain: 'Imported material is generated by you and can be removed immediately with `DeleteImportedKeyMaterial` (re-import restores it). Generated keys can only be scheduled for deletion (7–30 days). AWS managed and multi-Region keys give no such control.', topic: 'd5-import-key' },
      { q: 'Which **TWO** statements about **multi-Region keys** are true?', opts: ['Replicas share the key ID and key material of the primary', 'The key policy is automatically copied from the primary to each replica', 'A replica can be promoted to primary', 'Multi-Region keys can be created in a CloudHSM custom key store', 'An existing single-Region key can be converted to multi-Region'], ans: [0, 2], explain: 'Replicas share ID (`mrk-…`) and material, and a replica can be promoted (`UpdatePrimaryRegion`). Key policies, grants and aliases are **not** replicated; custom key stores don\'t support MRKs; the type is fixed at creation.', topic: 'd5-mrk' },
      { q: 'Several microservices share one customer managed KMS key. Security wants KMS itself to ensure the **payroll** service can decrypt only ciphertext that it produced. What should be done?', opts: ['Create one grant per microservice', 'Store the application name in the ciphertext metadata', 'Rotate the key every 90 days', 'Have services pass an **encryption context** and add `kms:EncryptionContext:app` = `payroll` conditions to the policy'], ans: [3], explain: 'Encryption context is authenticated additional data: decryption fails unless the same pairs are passed, and policies can require specific values. A plain grant doesn\'t bind a service to its own ciphertext (a grant would need an encryption-context constraint, which is the same mechanism), metadata isn\'t enforced by KMS, and rotation is unrelated.', topic: 'd5-grants-context' },
      { q: 'A partner outside AWS (no AWS credentials) must send confidential files that only the company\'s AWS workload can decrypt. The private key must never leave AWS. Which design works?', opts: ['A symmetric KMS key shared via its key policy to the partner', 'An asymmetric KMS key (RSA, `ENCRYPT_DECRYPT`); give the partner the **public key**', 'An asymmetric ECC key with `SIGN_VERIFY` usage', 'An HMAC KMS key'], ans: [1], explain: 'The partner encrypts locally with the downloaded public key; only KMS holds the private key. A symmetric key would need AWS credentials; ECC `SIGN_VERIFY` can\'t encrypt; HMAC is for message authentication.', topic: 'd5-asymmetric' },
      { q: 'An engineer scheduled a production customer managed key for deletion by mistake 10 days ago, and applications now fail. The waiting period was left at the default. What should be done?', opts: ['Create a new key with the same alias and re-encrypt the data', 'Wait for the deletion to finish and restore from the key backup', 'Cancel the key deletion and re-enable the key', 'Re-import the key material'], ans: [2], explain: 'During the 7–30 day waiting period (default 30) deletion can be **cancelled**; the key then comes back disabled and must be enabled. After deletion the data is unrecoverable: there is no way to restore a deleted key. A new key with the same alias can\'t decrypt old ciphertext.', topic: 'd5-key-types' },
      { q: 'A company will move an on-premises application that uses **PKCS#11** to AWS and needs **dedicated HSMs that only the company controls**. Which **TWO** responsibilities stay with the company when it uses AWS CloudHSM?', opts: ['Creating HSM users and managing keys', 'Deploying HSMs across multiple AZs for availability', 'Maintaining and replacing the HSM hardware', 'Native integration with S3 SSE', 'Patching the data centre facility'], ans: [0, 1], explain: 'With CloudHSM **you** manage HSM users, keys, backups and HA (multi-AZ). AWS provides and maintains the hardware. CloudHSM has no direct S3 SSE integration (use a KMS custom key store for that).', topic: 'd5-cloudhsm' },
      { q: 'S3 administrators must be able to manage buckets and objects but **must not be able to read** sensitive object contents. Which design achieves this?', opts: ['Use SSE-S3: objects are encrypted at rest, so admins can\'t read them', 'Use SSE-KMS with a customer managed key whose key policy allows `kms:Decrypt` only to the application role', 'Use SSE-KMS with the AWS managed `aws/s3` key', 'Enable default encryption on the bucket'], ans: [1], explain: 'With a customer managed key you control who can use it: admins without `kms:Decrypt` can\'t read the data even with S3 permissions (**role separation**). SSE-S3 decrypts transparently for anyone with `s3:GetObject`, so encryption alone doesn\'t separate duties; the `aws/s3` key policy can\'t be tailored; default encryption alone doesn\'t restrict readers.', topic: 'd5-key-policy' },
      { q: 'Which **TWO** statements about **KMS grants** are true?', opts: ['A grant can include an explicit deny', 'A grant token lets a new grant take effect immediately', 'One grant can cover several KMS keys', 'A key administrator can **revoke** a grant', 'Only IAM users (not AWS services) can be grantees'], ans: [1, 3], explain: 'Grants only **allow**, apply to **one key**, and are mostly used by AWS services. The grant token avoids the up-to-5-minute propagation delay, and a key administrator can forcefully **revoke** a grant (the grantee **retires** its own).', topic: 'd5-grants-context' },
    ],

    ordering: [
      { title: 'Envelope encryption: encrypting a large file', prompt: 'Put the steps of encrypting a 1 GB file with KMS in order.', steps: ['App calls `GenerateDataKey` on the KMS key', 'KMS returns a plaintext DEK and an encrypted DEK', 'App encrypts the file locally with the plaintext DEK', 'App discards the plaintext DEK from memory', 'App stores the encrypted DEK with the ciphertext'], why: 'Only the small key request goes to KMS; the plaintext DEK never reaches storage. (Discarding it and storing the encrypted DEK are independent; what matters is that the plaintext DEK is never stored.)' },
      { title: 'Envelope encryption: decrypting', prompt: 'Order the steps for reading that file back.', steps: ['App reads the ciphertext and the encrypted DEK', 'App sends the encrypted DEK to KMS `Decrypt`', 'KMS checks key policy / IAM and returns the plaintext DEK', 'App decrypts the file locally with the plaintext DEK', 'App discards the plaintext DEK'], why: 'KMS only ever handles the data key. Permission is checked at the `Decrypt` call.' },
      { title: 'Importing your own key material', prompt: 'Order the BYOK import process.', steps: ['Create a KMS key with origin `EXTERNAL` (no material yet)', 'Download the wrapping public key and import token', 'Wrap your key material with the wrapping key', 'Import the wrapped material (optionally set an expiry)', 'Use the key; later `DeleteImportedKeyMaterial` to make it unusable at once'], why: 'The origin is chosen at creation. Imported keys never auto-rotate and you keep the backup.' },
      { title: 'Signing and verifying with KMS', prompt: 'Order a digital-signature exchange between App A and App B.', steps: ['App A hashes the file to a digest', 'App A calls KMS `Sign` with the digest', 'KMS returns the signature (made with the private key)', 'App A sends the file and the signature to App B', 'App B hashes the file and verifies the signature with the public key'], why: 'Sign with the private key (stays in KMS); verify with the public key (can be downloaded).' },
    ],

    matching: [
      { title: 'S3 requirement → encryption option', pairs: [['Default, no key control', 'SSE-S3'], ['Audit every key use, separation of duties', 'SSE-KMS'], ['Compliance needs two layers', 'DSSE-KMS'], ['You send the key each request, AWS never stores it', 'SSE-C'], ['S3 must never see plaintext', 'Client-side encryption']] },
      { title: 'Concept → definition', pairs: [['DEK', 'Encrypts the actual data'], ['KEK (KMS key)', 'Wraps the DEK and never leaves KMS'], ['Key policy', 'The one resource policy that must trust the principal first'], ['Grant', 'Temporary, allow-only delegation on one key'], ['Encryption context', 'Non-secret AAD that must match to decrypt'], ['Alias', 'Friendly name you can re-point to another key']] },
      { title: 'Key origin → where the material lives', pairs: [['AWS_KMS', 'Generated by KMS'], ['EXTERNAL', 'Imported by you (BYOK)'], ['AWS_CLOUDHSM', 'Your CloudHSM cluster'], ['EXTERNAL_KEY_STORE', 'Your own HSM outside AWS']] },
      { title: 'Need → option', pairs: [['PKCS#11 / JCE / CNG application', 'CloudHSM'], ['KMS API + keys in my CloudHSM', 'CloudHSM key store'], ['KMS API + keys in my on-prem HSM', 'External key store (XKS)'], ['Decrypt in another Region after failover', 'Multi-Region key'], ['Cut SSE-KMS requests from S3', 'Bucket Keys'], ['Cut KMS calls from Encryption SDK app', 'Data key caching']] },
    ],

    flashcards: [
      { q: 'What is the maximum amount of data KMS can encrypt directly?', a: '**4 KB.** Larger data → envelope encryption with a data key.', topic: 'd5-kms-core' },
      { q: 'Customer managed key auto-rotation period?', a: '**90–2,560 days** (default 365), or rotate on demand. AWS managed keys rotate every year. Automatic rotation: symmetric keys with KMS-generated material only.', topic: 'd5-key-types' },
      { q: 'KMS key deletion waiting period?', a: '**7–30 days** (default 30). Cancel during the wait, or **disable** the key instead.', topic: 'd5-key-types' },
      { q: 'Does key rotation change the key ID or ARN?', a: '**No.** New material is added, old material is kept for decrypting old data.', topic: 'd5-key-types' },
      { q: 'Which keys can AWS services (S3, EBS, RDS) use?', a: '**Symmetric** KMS keys only. Never asymmetric or HMAC.', topic: 'd5-asymmetric' },
      { q: 'What do multi-Region key IDs start with, and what is NOT replicated?', a: '`mrk-`. **Key policies, grants, aliases and tags** are not replicated.', topic: 'd5-mrk' },
      { q: 'Which API returns only the encrypted data key?', a: '**`GenerateDataKeyWithoutPlaintext`**', topic: 'd5-envelope' },
      { q: 'How long can a new KMS grant take to propagate, and how do you skip the wait?', a: 'Up to about **5 minutes**. Pass the **grant token** from `CreateGrant`.', topic: 'd5-grants-context' },
      { q: 'Who retires a grant, and who revokes it?', a: '**Retire** = the grantee (or retiring principal). **Revoke** = a key administrator.', topic: 'd5-grants-context' },
      { q: 'Which crypto user does KMS use on a CloudHSM key store?', a: '**`kmsuser`**. One cluster backs one key store, same account and Region.', topic: 'd5-custom-key-stores' },
      { q: 'KMS and CloudHSM FIPS 140 level today?', a: 'Both **Level 3**. Decide on single tenancy, exclusive control, PKCS#11/JCE/CNG.', topic: 'd5-cloudhsm' },
      { q: 'What does S3 keep of an SSE-C key?', a: 'Only a **hash**. You resend the key with every request, over HTTPS.', topic: 'd5-s3-encryption' },
      { q: 'Default S3 encryption for new objects?', a: '**SSE-S3** (since January 2023). Not retroactive for older objects.', topic: 'd5-s3-encryption' },
      { q: 'Which Encryption SDK caching threshold is mandatory?', a: '**Maximum age.** Maximum messages and bytes are optional.', topic: 'd5-fewer-kms-calls' },
      { q: 'KMS key usage for an asymmetric key can be changed later?', a: '**No.** Key usage (and origin) are fixed at creation.', topic: 'd5-asymmetric' },
      { q: 'Which key spec is China Regions only?', a: '**SM2.**', topic: 'd5-asymmetric' },
      { q: 'A primary multi-Region key still has replicas and is scheduled for deletion. What happens?', a: 'It waits in **`PendingReplicaDeletion`** until all replicas are deleted. Promote another replica to keep the key.', topic: 'd5-mrk' },
      { q: 'Who can see the encryption context values after the fact?', a: 'Anyone who reads **CloudTrail**: it is logged in plaintext, so never put secrets in it.', topic: 'd5-grants-context' },
    ],
  });
})();
