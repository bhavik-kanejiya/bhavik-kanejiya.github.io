/* ============================================================
   Worked example: delegated user creation with a permissions boundary (Julie / Bob / Raja lab)
   Topics: d4-boundaries · d4-eval-logic · d6-scp · d4-identities · d4-slr-passrole
   Source: 4. Identity and Access Management.md (Permissions Boundaries and Delegation), 4.1 Lab - Permission Boundary.md,
           2.Labs Notes/01_a4luserboundary.json, 02_a4ladminboundary.json, 03_a4ladminpermissionspolicy.json (trimmed, placeholder account)
   ============================================================ */
(function () {
  'use strict';
  const J = (lines) => lines.join('\n');

  // Line numbers in the notes / layers below are 1-based lines of these arrays (one array item = one line).
  const BOB_IDENTITY = J([
    '{',                                                              // 1
    '  "Version": "2012-10-17",',                                     // 2
    '  "Statement": [',                                               // 3
    '    {',                                                          // 4
    '      "Sid": "IAM",',                                            // 5
    '      "Effect": "Allow",',                                       // 6
    '      "Action": "iam:*",',                                       // 7
    '      "Resource": "*"',                                          // 8
    '    },',                                                         // 9
    '    {',                                                          // 10
    '      "Sid": "CloudWatchLimited",',                              // 11
    '      "Effect": "Allow",',                                       // 12
    '      "Action": [',                                              // 13
    '        "cloudwatch:GetDashboard", "cloudwatch:GetMetricData",', // 14
    '        "cloudwatch:ListDashboards", "cloudwatch:ListMetrics"',  // 15
    '      ],',                                                       // 16
    '      "Resource": "*"',                                          // 17
    '    }',                                                          // 18
    '  ]',                                                            // 19
    '}',                                                              // 20
  ]);

  const BOB_BOUNDARY = J([
    '{',                                                                                  // 1
    '  "Version": "2012-10-17",',                                                         // 2
    '  "Statement": [',                                                                   // 3
    '    {',                                                                              // 4
    '      "Sid": "CreateOrChangeOnlyWithBoundary",',                                     // 5
    '      "Effect": "Allow",',                                                           // 6
    '      "Action": [',                                                                  // 7
    '        "iam:CreateUser", "iam:AttachUserPolicy", "iam:DetachUserPolicy",',          // 8
    '        "iam:PutUserPolicy", "iam:DeleteUserPolicy", "iam:PutUserPermissionsBoundary"', // 9
    '      ],',                                                                           // 10
    '      "Resource": "*",',                                                             // 11
    '      "Condition": { "StringEquals": {',                                             // 12
    '        "iam:PermissionsBoundary": "arn:aws:iam::111122223333:policy/a4luserboundary" } }', // 13
    '    },',                                                                             // 14
    '    {',                                                                              // 15
    '      "Sid": "CloudWatchAndOtherIAMTasks",',                                         // 16
    '      "Effect": "Allow",',                                                           // 17
    '      "Action": ["cloudwatch:*", "iam:GetUser", "iam:ListUsers", "iam:GetPolicy",',  // 18
    '                 "iam:CreatePolicy", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion"],', // 19
    '      "NotResource": "arn:aws:iam::111122223333:user/bob"',                          // 20
    '    },',                                                                             // 21
    '    {',                                                                              // 22
    '      "Sid": "NoBoundaryPolicyEdit",',                                               // 23
    '      "Effect": "Deny",',                                                            // 24
    '      "Action": ["iam:CreatePolicyVersion", "iam:DeletePolicy",',                    // 25
    '                 "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion"],',        // 26
    '      "Resource": [',                                                                // 27
    '        "arn:aws:iam::111122223333:policy/a4luserboundary",',                        // 28
    '        "arn:aws:iam::111122223333:policy/a4ladminboundary"',                        // 29
    '      ]',                                                                            // 30
    '    },',                                                                             // 31
    '    {',                                                                              // 32
    '      "Sid": "NoBoundaryUserDelete",',                                               // 33
    '      "Effect": "Deny",',                                                            // 34
    '      "Action": "iam:DeleteUserPermissionsBoundary",',                               // 35
    '      "Resource": "*"',                                                              // 36
    '    }',                                                                              // 37
    '  ]',                                                                                // 38
    '}',                                                                                  // 39
  ]);

  const USER_BOUNDARY = J([
    '{',                                                                                  // 1
    '  "Version": "2012-10-17",',                                                         // 2
    '  "Statement": [',                                                                   // 3
    '    {',                                                                              // 4
    '      "Sid": "ServicesLimitViaBoundaries",',                                         // 5
    '      "Effect": "Allow",',                                                           // 6
    '      "Action": ["s3:*", "cloudwatch:*", "ec2:*"],',                                 // 7
    '      "Resource": "*"',                                                              // 8
    '    },',                                                                             // 9
    '    {',                                                                              // 10
    '      "Sid": "AllowIAMConsoleForCredentials",',                                      // 11
    '      "Effect": "Allow",',                                                           // 12
    '      "Action": ["iam:ListUsers", "iam:GetAccountPasswordPolicy"],',                 // 13
    '      "Resource": "*"',                                                              // 14
    '    },',                                                                             // 15
    '    {',                                                                              // 16
    '      "Sid": "AllowManageOwnPasswordAndAccessKeys",',                                // 17
    '      "Effect": "Allow",',                                                           // 18
    '      "Action": ["iam:*AccessKey*", "iam:ChangePassword", "iam:GetUser"],',          // 19
    '      "Resource": "arn:aws:iam::*:user/${aws:username}"',                            // 20
    '    }',                                                                              // 21
    '  ]',                                                                                // 22
    '}',                                                                                  // 23
  ]);

  const SCP = J([
    '{',                                                                                  // 1
    '  "Version": "2012-10-17",',                                                         // 2
    '  "Statement": [',                                                                   // 3
    '    {',                                                                              // 4
    '      "Sid": "DenyAttachingAdministratorAccess",',                                   // 5
    '      "Effect": "Deny",',                                                            // 6
    '      "Action": ["iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy"],', // 7
    '      "Resource": "*",',                                                             // 8
    '      "Condition": {',                                                               // 9
    '        "ArnEquals": { "iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess" }', // 10
    '      }',                                                                            // 11
    '    }',                                                                              // 12
    '  ]',                                                                                // 13
    '}',                                                                                  // 14
  ]);

  SCS.registerExample({
    id: 'ex-boundary-delegation',
    title: 'Delegated user creation with a permissions boundary',
    domain: 'd4',
    difficulty: 3,
    tags: ['permissions boundary', 'delegation', 'privilege escalation', 'iam:PermissionsBoundary'],
    topics: ['d4-boundaries', 'd4-eval-logic', 'd6-scp', 'd4-identities', 'd4-slr-passrole'],
    summary: 'Bob may create IAM users for developers, but **only if every user carries the approved boundary**. Give Raja `AdministratorAccess` and he still gets only S3, EC2 and CloudWatch: **a boundary is a ceiling, never a grant**.',

    scenario: 'The platform team (Julie) wants **Bob**, a delegated administrator, to onboard developers himself in account `111122223333`. If Julie simply gave Bob `iam:*`, he could make himself (or anyone) a full admin.\n\nSo Julie gives Bob `iam:*` **plus a permissions boundary** that lets him create users and attach policies **only when the user carries the approved boundary** (`a4luserboundary`, which caps developers at S3, EC2 and CloudWatch) and that **denies** him editing or removing the boundaries.\n\nBob now runs `iam:CreateUser` for **Raja** and then attaches `AdministratorAccess`. Which controls make this safe, and what are Raja\'s effective permissions?',

    diagram: {
      cols: 5, rows: 3,
      groups: [
        { x: 0, y: 0, w: 5, h: 3, kind: 'account', label: 'Account 111122223333 · member of an AWS Organization' },
      ],
      nodes: [
        { id: 'bb', x: 0, y: 0, label: 'a4ladminboundary', sub: 'ceiling on Bob', kind: 'gate', note: 'Bob\'s **permissions boundary**. It only allows `CreateUser`, `AttachUserPolicy`, `PutUserPolicy`… **when `iam:PermissionsBoundary` = the approved user boundary**, plus some housekeeping, and it **Denies** editing the boundary policies and `iam:DeleteUserPermissionsBoundary`.' },
        { id: 'bob', x: 0, y: 1, label: 'Bob', sub: 'delegated admin · iam:*', kind: 'd4', icon: '🧑‍💻', note: 'Identity policy `a4ladminpermissionspolicy`: **`iam:*`** plus a few CloudWatch reads. Dangerous alone (he could make himself admin), safe because his boundary caps him.' },
        { id: 'scp', x: 2, y: 0, label: 'Organizations SCP', sub: 'optional guardrail', kind: 'warn', note: 'Not part of the lab. An **SCP** on the account is a ceiling for **every** principal in it (never a grant). Used here as the "what if the platform team also forbids it" switch.' },
        { id: 'iam', x: 2, y: 1, label: 'IAM API', sub: 'evaluates every call', kind: 'service', icon: '🛡️', note: 'Every request is an **implicit deny** until allowed. Allowed only if an Allow exists, **every ceiling** (SCP, boundary) also allows it, and **no explicit Deny** matches.' },
        { id: 'raja', x: 4, y: 1, label: 'Raja', sub: 'AdministratorAccess', kind: 'd4', icon: '👤', note: 'A developer user created by Bob. Holds the admin **policy**, but not admin **power**: his boundary caps him.' },
        { id: 'eff', x: 4, y: 0, label: 'Effective: S3 · EC2 · CloudWatch', sub: '+ own credentials only', kind: 'ok', note: '**AdministratorAccess ∩ a4luserboundary.** Plus self-service password and access keys on his own user (`${aws:username}`) and two console read actions.' },
        { id: 'ub', x: 3, y: 2, label: 'a4luserboundary', sub: 'ceiling on developers', kind: 'gate', note: 'The **approved boundary**. Allows `s3:*`, `cloudwatch:*`, `ec2:*`, self-service credentials. No `iam:CreateUser`, nothing on other principals, no KMS, DynamoDB or Lambda.' },
        { id: 'no', x: 4, y: 2, label: 'DynamoDB · KMS · Lambda…', sub: 'denied', kind: 'danger', note: 'Allowed by `AdministratorAccess` but **absent from the boundary** = implicit deny. A boundary never grants, and it silently removes everything it does not list.' },
      ],
      edges: [
        { from: 'bb', to: 'bob', style: 'dash' },
        { from: 'scp', to: 'iam', style: 'dash' },
        { from: 'ub', to: 'raja', style: 'dash' },
        { from: 'bob.r', to: 'iam.l', n: 1, label: 'CreateUser', say: 'Bob calls **`iam:CreateUser`** for `raja` and passes **`--permissions-boundary` = the `a4luserboundary` ARN** in the same call. IAM checks Bob\'s `iam:*` (Allow) **and** Bob\'s boundary: its `CreateOrChangeOnlyWithBoundary` statement matches because the `iam:PermissionsBoundary` condition equals the approved ARN. **Allowed.**' },
        { from: 'iam.r', to: 'raja.l', n: 2, label: 'user + boundary', style: 'ok', say: 'Raja exists **with the approved boundary already attached**. Without `--permissions-boundary`, step 1 would have been **denied**: the condition in Bob\'s boundary would not match.' },
        { from: 'bob.b', to: 'iam.b', n: 3, label: 'AttachUserPolicy', mid: 50, say: 'Bob attaches **`AdministratorAccess`** to Raja. Same statement, same condition. This call is **most likely** checked against the boundary **Raja already has** (the lab notes tag that as "likely"), which is why the boundary should be set **at or before** the attach. **Allowed.** Raja now holds an admin policy: harmless only because of step 2.' },
        { from: 'raja', to: 'eff', n: 4, style: 'ok', say: 'Raja calls S3, EC2 or CloudWatch: `AdministratorAccess` allows it **and** the boundary allows it. **Allowed.**' },
        { from: 'raja', to: 'no', n: 5, style: 'danger', say: 'Raja calls DynamoDB, KMS, Lambda…: `AdministratorAccess` allows it but the boundary does not list it. **Intersection = nothing, denied.** And he cannot create users: `iam:CreateUser` is not in his boundary.' },
      ],
    },

    files: [
      {
        id: 'bob-identity', label: 'Bob: identity policy', lang: 'JSON',
        where: 'Managed policy `a4ladminpermissionspolicy`, **attached to Bob** as his permissions (the grant). (Trimmed from the lab: one CloudWatch read action fewer.)',
        code: BOB_IDENTITY,
        notes: [
          { lines: [4, 9], text: '**The grant: `iam:*` on everything.** On its own this lets Bob do anything in IAM, including attaching `AdministratorAccess` to himself. It is only safe because Bob **also** has a boundary. Remember: a boundary can remove permissions from this policy, but never add any.' },
          { lines: [10, 18], text: 'A few read-only CloudWatch actions. Bob\'s boundary allows `cloudwatch:*`, so here the **identity policy is the tighter side**: effective = just these four. The limiting side flips per service.' },
        ],
      },
      {
        id: 'bob-boundary', label: 'Bob: boundary', lang: 'JSON',
        where: 'Managed policy `a4ladminboundary`, **set as the permissions boundary of Bob**. (Trimmed from the lab: shorter action list.)',
        code: BOB_BOUNDARY,
        notes: [
          { lines: [4, 11], text: '**What Bob may do to users:** create them, attach and detach policies, put or delete inline policies, set a boundary. Note what is **missing**: `iam:DeleteUserPermissionsBoundary` and `iam:CreatePolicyVersion` are not allowed here.' },
          { lines: [12, 13], text: '**The anti-escalation condition.** `StringEquals` on **`iam:PermissionsBoundary`** = the ARN of `a4luserboundary`. Every action in the statement works only for the approved boundary: no boundary, or a different one, and the statement does not match, so the action is **implicitly denied**.' },
          { lines: [15, 21], text: '**Housekeeping allows** (the lab has many more). `NotResource` = everything except Bob\'s own user, so this statement does not let him manage himself. It includes `DeletePolicyVersion` and `SetDefaultPolicyVersion`, which is why the next Deny is needed: `SetDefaultPolicyVersion`, for one, could swap in an older, wider version of a boundary policy.' },
          { lines: [22, 31], text: '**Explicit Deny: nobody edits the boundary policies.** Without it Bob could make an older, wider version of `a4luserboundary` the default (or add a new wide version) and every developer would grow. An explicit Deny cannot be overridden by any Allow, so the allows above do not matter for these two ARNs.' },
          { lines: [32, 37], text: '**Explicit Deny: nobody strips a boundary from a user.** Otherwise Bob could remove Raja\'s boundary and Raja\'s `AdministratorAccess` would become real. This action is also simply absent from the allows, so the Deny is belt and braces. (Role equivalent: `iam:DeleteRolePermissionsBoundary`.)' },
        ],
      },
      {
        id: 'user-boundary', label: 'Raja: user boundary', lang: 'JSON',
        where: 'Managed policy `a4luserboundary`, set as the **permissions boundary of every user Bob creates**. (Trimmed from the lab: shorter credential-management list.)',
        code: USER_BOUNDARY,
        notes: [
          { lines: [4, 9], text: '**The ceiling for developers:** full S3, CloudWatch and EC2, nothing else. Anything outside these three services is implicitly denied, **even with `AdministratorAccess`**.' },
          { lines: [10, 15], text: 'Two read actions the console needs to render the credentials page.' },
          { lines: [16, 21], text: '**Self-service credentials scoped to self** with the policy variable `${aws:username}` (IAM users only). Raja can rotate **his own** keys and password, no one else\'s. There is no `iam:CreateUser` or `AttachUserPolicy` anywhere: Raja cannot create or promote anybody.' },
        ],
      },
      {
        id: 'scp', label: 'Optional SCP', lang: 'JSON',
        where: 'Service control policy on account `111122223333` or its OU. **Not in the lab**: added here to show an explicit Deny. (SCPs do **not** apply to the management account, and the lab itself ran in the management account; here the account is a **member** account so the SCP bites. They also do not affect service-linked roles.)',
        code: SCP,
        notes: [
          { lines: [5, 8], text: '**An explicit Deny on attaching the AWS managed `AdministratorAccess` policy** to users, roles or groups. SCPs never grant; they set the ceiling for **the principals** in the member account (users, roles, root), though not service-linked roles.' },
          { lines: [9, 11], text: 'The Deny matches only when the policy being attached is `AdministratorAccess` (condition key `iam:PolicyARN`). This is stricter than the boundary in one way: the boundary makes an attached admin policy **harmless**, the SCP **stops that exact managed policy** being attached. It is narrow: it does not stop an inline policy or a customer-managed copy, which the boundary still neutralises.' },
        ],
      },
    ],

    sim: {
      request: 'Bob runs **`iam:CreateUser`** for `raja` with `--permissions-boundary` set to the approved `a4luserboundary`, **then `iam:AttachUserPolicy`** to give Raja `AdministratorAccess`.',
      success: '**Both calls succeed.** Bob\'s identity policy grants `iam:*`, his boundary allows these actions **because the request carries the approved boundary**, and nothing denies. Raja ends up with `AdministratorAccess` attached but **effective permissions = AdministratorAccess ∩ a4luserboundary** = S3, EC2, CloudWatch and his own credentials. Bob never needed to be trusted not to escalate.',
      layers: [
        { id: 'scp', kind: 'deny', on: false, label: 'An **SCP** denies attaching AdministratorAccess (explicit Deny)', file: 'scp', lines: [4, 12], node: 'scp', whyOn: 'An **explicit Deny** beats every Allow. `CreateUser` still works, but the **attach** is refused: Bob\'s `iam:*`, his boundary and the approved-boundary condition are all irrelevant. Note the difference: the boundary would have made Raja\'s admin policy **harmless**; the SCP stops that attach.', fix: 'Attach a narrower managed policy instead (the SCP only matches `AdministratorAccess`), or have the Organizations admin scope the SCP.' },
        { id: 'id', label: 'Bob\'s identity policy grants iam:*', file: 'bob-identity', lines: [4, 9], node: 'bob', whyOff: 'Bob has **no Allow** for IAM. His boundary allows the actions, but **a boundary never grants**: it only limits what an identity policy can give. No Allow = implicit deny on `CreateUser`.', fix: 'Attach an identity policy that grants the IAM actions (`a4ladminpermissionspolicy`).' },
        { id: 'bb', label: 'Bob\'s boundary allows creating users and attaching policies', file: 'bob-boundary', lines: [4, 11], node: 'bb', whyOff: 'Bob\'s `iam:*` is **cut down** by his own boundary: with no matching Allow in the ceiling, `CreateUser` and `AttachUserPolicy` are not in the intersection and are implicitly denied. **Effective = identity policy ∩ boundary**: a wide identity policy does not help.', fix: 'Add the `CreateOrChangeOnlyWithBoundary` statement to Bob\'s boundary.' },
        { id: 'cond', label: 'The request names the **approved boundary** (iam:PermissionsBoundary matches)', file: 'bob-boundary', lines: [12, 13], node: 'bb', whyOff: '`CreateUser` is **denied**: the condition on `iam:PermissionsBoundary` is not met (no boundary, or a different one), so the Allow in Bob\'s boundary does not apply and nothing else allows it. This is the single control that stops Bob creating a more powerful user.', fix: 'Pass `--permissions-boundary arn:aws:iam::111122223333:policy/a4luserboundary` in the same `create-user` call.' },
      ],
    },

    twists: [
      { q: 'Bob runs `CreateUser` for Raja **without** `--permissions-boundary`.', a: '**Denied.** The only Allow for `CreateUser` carries the `iam:PermissionsBoundary` condition, so with no boundary in the request nothing allows it. Bob\'s `iam:*` cannot help because his boundary does not allow the action. The notes mark one related point as **likely** (not certain): `AttachUserPolicy` and similar actions are checked against the boundary **already on the target user**, which is why the boundary has to be set at or before the attach, never after.' },
      { q: 'What are Raja\'s effective permissions, and what if his identity policy were **empty** but his boundary allowed S3?', a: '**Effective = identity policy ∩ boundary.** With `AdministratorAccess`: S3, EC2, CloudWatch and his own credentials only. With an **empty** identity policy: **nothing**, because the boundary allows S3 but never grants it. A boundary is a ceiling, not a grant.' },
      { q: 'A bucket policy (or secret policy) in the **same account** names `arn:aws:iam::111122223333:user/raja` as Principal and allows an action outside his boundary.', a: 'It **works.** Boundaries limit **identity-based** permissions only: a resource policy that names the **IAM user** directly still grants in full in the same account. (One that names a **role ARN** is limited by the role\'s boundary.) An **explicit Deny** in the boundary would still win.' },
      { q: 'Boundary or SCP: which one stops Bob making users too powerful?', a: 'The **boundary**: it is per user or role and sets what **one identity** can do. An **SCP** is a ceiling on **every principal in an account or OU**, set by the Organizations admin. Both only limit, neither grants, and the effective permission is the **intersection** of everything, with an explicit Deny anywhere winning. SCPs do not apply to the **management account**; boundaries apply anywhere.' },
      { q: 'Bob tries to change `a4luserboundary` (make another version the default, or create a new one) or to delete Raja\'s boundary.', a: '**Denied by explicit Deny** (`NoBoundaryPolicyEdit`, `NoBoundaryUserDelete`). Look at what Bob\'s allows say: `CreatePolicyVersion` and `DeleteUserPermissionsBoundary` are **not** allowed anyway (implicit deny), but `SetDefaultPolicyVersion` and `DeletePolicyVersion` **are** in his housekeeping allows, so only the explicit Deny stops him swapping in an older, wider version of every developer\'s ceiling. And once a boundary is removed from Raja, his `AdministratorAccess` becomes real. A delegation design that does not **close both doors** has a decorative boundary.' },
      { q: 'Same idea for developers who create **roles** for Lambda, or a boundary on a **group**?', a: 'Roles: yes. Give them `iam:CreateRole` (and `iam:PutRolePermissionsBoundary`, plus the role-policy actions such as `iam:AttachRolePolicy` and `iam:PutRolePolicy`) **only with the `iam:PermissionsBoundary` condition**, and deny editing the boundary policy or removing it (`iam:DeleteRolePermissionsBoundary`). Groups: **no**, boundaries attach to **users and roles only**, and must be **managed** policies. A principal has **one** boundary.' },
    ],

    takeaway: 'Safe delegation = **Allow with `iam:PermissionsBoundary` condition + Deny editing the boundary policy + Deny removing it from users**. The boundary on the users is a **ceiling**: effective = identity policy ∩ boundary, so `AdministratorAccess` under a tight boundary is only what the boundary lists. It never grants, and an explicit Deny (or an SCP) always wins.',
  });
})();
