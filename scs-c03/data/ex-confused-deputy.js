/* ============================================================
   Worked example: third-party access without the confused-deputy problem
   (cross-account role + trust policy with sts:ExternalId)
   Topics: d4-external-id · d4-roles · d4-sts · d4-eval-cross-account · d6-scp
   Structure copied from ex-xacct-s3-kms.js (see _AUTHORING.md §12).
   ============================================================ */
SCS.registerExample({
  id: 'ex-confused-deputy',
  title: 'Third-party access without the confused deputy (External ID)',
  domain: 'd4',
  difficulty: 2,
  tags: ['External ID', 'confused deputy', 'cross-account', 'trust policy', 'STS'],
  topics: ['d4-external-id', 'd4-roles', 'd4-sts', 'd4-eval-cross-account', 'd6-scp'],
  summary: 'A monitoring SaaS vendor assumes a read-only role in your account. The **Principal** limits who may call (the vendor\'s account); the **External ID** says which **customer** the vendor is acting for. Both accounts must allow the call, and the role\'s own permissions policy decides what happens next.',

  scenario: "You run workloads in account **111122223333** and buy a monitoring service from a SaaS vendor whose AWS account is **444455556666**. The vendor needs **read-only** access to your EC2 inventory and CloudWatch metrics, and nothing else.\n\nYou do **not** give the vendor access keys. Instead you create a role called `VendorMonitoringRole` that **trusts the vendor's account**, and the vendor's service assumes it with `sts:AssumeRole`. The vendor has many customers, so it generated a unique **External ID** for you and told you to put it in the trust policy.\n\nThe request to trace: for **customer 1** (you), the vendor's service calls `sts:AssumeRole` on `arn:aws:iam::111122223333:role/VendorMonitoringRole`, passing your External ID, and then calls `ec2:DescribeInstances` in `ap-southeast-2` (the vendor scans every Region). Which controls must line up for that to work, and what does the External ID actually protect against?",

  diagram: {
    cols: 5, rows: 3,
    groups: [
      { x: 0, y: 0, w: 2, h: 3, kind: 'aws', label: 'Vendor account · 444455556666' },
      { x: 3, y: 0, w: 2, h: 3, kind: 'account', label: 'Your account · 111122223333' },
    ],
    nodes: [
      { id: 'vendor', x: 0, y: 1, label: 'Vendor service', sub: 'monitoring SaaS', kind: 'actor', icon: '🏢', note: 'The **deputy**: it acts on behalf of many customers using the access each one granted it. It keeps one **unique External ID per customer** and must send the ID of the customer it is working for. Its own **identity policy** must allow `sts:AssumeRole`: cross-account assume-role needs an Allow on **both** sides.' },
      { id: 'sts', x: 2, y: 0, label: 'STS', sub: 'checks the trust policy', kind: 'gate', icon: '🎫', note: 'Evaluates the **trust policy** of the role named in the call: is the caller\'s account trusted (**Principal**), is the action `sts:AssumeRole`, and does the `Condition` hold (**`sts:ExternalId`** equals the value in the call)? Together with the Allow on the vendor\'s side, only then does it issue temporary credentials. STS grants no permissions itself.' },
      { id: 'role', x: 4, y: 0, label: 'VendorMonitoringRole', sub: 'read-only, trusts the vendor', kind: 'd4', icon: '🔑', note: 'Two policies: the **trust policy** (who may assume it, including the External ID) and the **permissions policy** (what the session may do: read-only EC2 and CloudWatch).' },
      { id: 'scp', x: 4, y: 1, label: 'Org SCP', sub: 'ceiling for your accounts', kind: 'gate', icon: '🛡️', note: 'An SCP limits **principals in your accounts**. It does **not** apply to the vendor\'s own principal in the vendor\'s account, but it **does** apply to the **role session** once it exists, because the role lives in your account.' },
      { id: 'res', x: 4, y: 2, label: 'EC2 + CloudWatch', sub: 'ap-southeast-2', kind: 'service', icon: '📊', note: 'The calls the vendor makes with the role\'s temporary credentials. They are authorised by the role\'s **permissions policy**, not by anything the vendor has in its own account.' },
    ],
    edges: [
      { from: 'vendor.t', to: 'sts.l', n: 1, label: 'AssumeRole', say: 'The vendor calls `sts:AssumeRole` on `VendorMonitoringRole` in **your** account and passes **customer 1\'s External ID**. Its own identity policy allows `sts:AssumeRole`, so the vendor\'s side of the cross-account check is satisfied.' },
      { from: 'sts.r', to: 'role.l', n: 2, label: 'trust check', say: 'STS evaluates the role\'s **trust policy**: the **Principal** is the vendor\'s account (coarse check) and `sts:ExternalId` equals the ID in the call (fine check). Both must hold.' },
      { from: 'sts.b', to: 'vendor.r', n: 3, label: 'temp credentials', style: 'ok', say: 'The checks pass, so STS returns **temporary credentials** for the role (access key ID, secret, session token). They expire automatically.' },
      { from: 'vendor.b', to: 'res.l', n: 4, label: 'DescribeInstances', say: 'The vendor now acts **as the role**. This call is allowed only if the role\'s **permissions policy** allows it **and** no explicit Deny (such as an SCP on your account) matches.' },
    ],
  },

  files: [
    {
      id: 'trust', label: 'Trust policy (yours)', lang: 'JSON',
      where: '**Trust policy** of `VendorMonitoringRole` in **your** account (`111122223333`)',
      code: [
        '{',
        '  "Version": "2012-10-17",',
        '  "Statement": [',
        '    {',
        '      "Sid": "AllowVendorWithExternalId",',
        '      "Effect": "Allow",',
        '      "Principal": { "AWS": "arn:aws:iam::444455556666:root" },',
        '      "Action": "sts:AssumeRole",',
        '      "Condition": {',
        '        "StringEquals": { "sts:ExternalId": "d1a9c3e2-7b4f-4e8a-9a51-2f6c0b7e3d18" }',
        '      }',
        '    }',
        '  ]',
        '}',
      ].join('\n'),
      notes: [
        { lines: [5, 6], text: 'A trust policy is a **resource-based policy** attached to the role. This is **your** Allow for the cross-account call.' },
        { lines: [7, 7], text: 'The **Principal** is the **vendor\'s account** (`:root` means "this account", not the root user). It is the **coarse** check: it delegates to the vendor\'s IAM, so only principals in that account that the **vendor\'s own policies** allow can actually make the call.' },
        { lines: [8, 8], text: 'The only action a trust policy grants: **`sts:AssumeRole`**. Trust says who may assume the role; it grants no access to resources.' },
        { lines: [9, 11], text: 'The **fine** check. `sts:ExternalId` must equal this value, or the call is denied. The vendor **generated** it for **you** (unique per customer). It is **not a secret** or a password; what matters is that no other customer of the vendor holds the same value. It **adds to** the Principal check, it does not replace it.' },
      ],
    },
    {
      id: 'perms', label: 'Permissions policy (yours)', lang: 'JSON',
      where: '**Permissions policy** attached to `VendorMonitoringRole` in **your** account',
      code: [
        '{',
        '  "Version": "2012-10-17",',
        '  "Statement": [',
        '    {',
        '      "Sid": "ReadOnlyInventoryAndMetrics",',
        '      "Effect": "Allow",',
        '      "Action": [',
        '        "ec2:DescribeInstances",',
        '        "ec2:DescribeVolumes",',
        '        "cloudwatch:GetMetricData",',
        '        "cloudwatch:ListMetrics"',
        '      ],',
        '      "Resource": "*"',
        '    }',
        '  ]',
        '}',
      ].join('\n'),
      notes: [
        { lines: [5, 6], text: 'A normal **identity-style Allow** on the role. This is the **second** policy of a role: the trust policy decides **who** may assume it, this one decides **what the session can do**.' },
        { lines: [7, 12], text: '**Least privilege by action:** four read-only calls, no writes, no data-plane reads (no S3, no secrets). If the vendor is compromised, this is the whole blast radius.' },
        { lines: [13, 13], text: '`Resource: "*"` because these Describe/List/metric-read actions do not support resource-level permissions, so `*` is the only value that works. Scope is controlled by the **action list**.' },
      ],
    },
    {
      id: 'vendor', label: 'Vendor policy (444455556666)', lang: 'JSON',
      where: 'Identity policy of the IAM role the vendor\'s service runs as, in the **vendor\'s** account. **Not yours to edit**: shown because cross-account assume-role needs it.',
      code: [
        '{',
        '  "Version": "2012-10-17",',
        '  "Statement": [',
        '    {',
        '      "Sid": "AssumeCustomerMonitoringRoles",',
        '      "Effect": "Allow",',
        '      "Action": "sts:AssumeRole",',
        '      "Resource": "arn:aws:iam::*:role/VendorMonitoringRole"',
        '    }',
        '  ]',
        '}',
      ].join('\n'),
      notes: [
        { lines: [5, 6], text: '**The vendor\'s own Allow.** The trust policy in your account is not enough on its own: for **cross-account** `AssumeRole`, the caller\'s account must also allow the call. Without this statement the vendor\'s call fails before it can succeed.' },
        { lines: [7, 7], text: 'The action being allowed: `sts:AssumeRole`.' },
        { lines: [8, 8], text: 'A wildcard account ID: the vendor\'s service may try this role name **in any customer account**. That is exactly why it is a **deputy**: nothing here says *which* customer it is working for. Only the **External ID** in each customer\'s trust policy does.' },
      ],
    },
    {
      id: 'scp', label: 'SCP (your org)', lang: 'JSON',
      where: 'Service control policy on **your account** (or its OU) in AWS Organizations',
      code: [
        '{',
        '  "Version": "2012-10-17",',
        '  "Statement": [',
        '    {',
        '      "Sid": "DenyUnapprovedRegions",',
        '      "Effect": "Deny",',
        '      "NotAction": [',
        '        "iam:*",',
        '        "sts:*",',
        '        "organizations:*",',
        '        "support:*",',
        '        "route53:*",',
        '        "cloudfront:*"',
        '      ],',
        '      "Resource": "*",',
        '      "Condition": {',
        '        "StringNotEquals": { "aws:RequestedRegion": ["eu-west-1", "eu-central-1"] }',
        '      }',
        '    }',
        '  ]',
        '}',
      ].join('\n'),
      notes: [
        { lines: [5, 14], text: 'A **Deny** on everything **except** the listed global services (`NotAction`; the list is **abridged**, AWS\'s published Region-deny example is longer). SCPs never grant; an explicit Deny beats every Allow.' },
        { lines: [15, 15], text: '`Resource: "*"`: the Deny covers every resource the condition matches.' },
        { lines: [16, 18], text: 'It matches when the call targets a Region **other than** `eu-west-1` / `eu-central-1`. The vendor\'s `DescribeInstances` in `ap-southeast-2` matches, so the **role session** is denied even though the permissions policy allows it. The SCP applies to the session because the role is in **your** account.' },
      ],
    },
  ],

  sim: {
    request: 'For **customer 1**, the vendor\'s service calls `sts:AssumeRole` on `arn:aws:iam::111122223333:role/VendorMonitoringRole` with customer 1\'s External ID, then calls `ec2:DescribeInstances` in `ap-southeast-2` with the temporary credentials.',
    success: '**Every layer is satisfied and nothing denies.** The vendor\'s account allows the call, your trust policy accepts the vendor\'s account **and** the External ID, STS issues credentials, and the role\'s permissions policy allows `DescribeInstances`. Cross-account assume-role needs an Allow on **both** sides; the External ID is an extra condition on top of the Principal.',
    layers: [
      { id: 'deny', kind: 'deny', on: false, label: 'Your org has a **Region-lock SCP** (only `eu-west-1`, `eu-central-1`)', file: 'scp', lines: [4, 19], node: 'scp', whyOn: 'The assume-role **succeeds** and credentials are issued, but the vendor\'s call to `ap-southeast-2` is **explicitly denied**: your SCP applies to the **role session** because the role lives in your account, and an explicit Deny beats the role\'s Allow. The SCP does **not** affect the vendor\'s own principal making the `AssumeRole` call (and `sts:*` is in the `NotAction` list anyway). When a role "looks right" but is denied, look for SCPs, permission boundaries, session policies and Deny statements.', fix: 'Have the vendor scan only approved Regions, or add the Region to the SCP\'s allowed list if it is intended.' },
      { id: 'vendor', label: 'Vendor side: its identity policy allows `sts:AssumeRole` on your role', file: 'vendor', lines: [4, 9], node: 'vendor', whyOff: 'Cross-account `AssumeRole` needs an Allow in **both** accounts. Your trust policy is fine, but the vendor\'s own account does not allow its service to call `sts:AssumeRole` on that role, so the call is refused (implicit deny) and no credentials are issued.', fix: 'The vendor must allow `sts:AssumeRole` on the customer role ARN in its service\'s identity policy. This is the vendor\'s side, not something you can fix in your account.' },
      { id: 'principal', label: 'Trust policy: `Principal` is the vendor\'s account', file: 'trust', lines: [7, 7], node: 'sts', whyOff: 'The trust policy does not name the vendor\'s account, so the caller is **not trusted**. STS refuses `AssumeRole` and issues nothing. A role\'s permissions policy never matters if the trust policy says no.', fix: 'Put the vendor\'s account (`arn:aws:iam::444455556666:root`) as the `Principal`.' },
      { id: 'extid', label: 'Trust policy: the External ID the vendor sends matches the condition', file: 'trust', lines: [9, 11], node: 'sts', whyOff: 'The Principal check passes, but the `sts:ExternalId` the vendor sends does **not** equal the value in your condition (or is missing), so `AssumeRole` is **denied**. This is the **confused-deputy protection** working: a call made for the wrong customer carries the wrong ID.', fix: 'The vendor must send **your** External ID (the one it generated for you), and your trust policy must contain that same value.' },
      { id: 'perms', label: 'Permissions policy allows `ec2:DescribeInstances`', file: 'perms', lines: [4, 14], node: 'role', whyOff: 'The `AssumeRole` call **succeeds** (trust is fine) and the vendor gets credentials, but the role has **no Allow** for the action, so `DescribeInstances` fails with an implicit deny. Assuming a role grants nothing by itself.', fix: 'Add the needed read-only actions to the role\'s permissions policy.' },
    ],
  },

  twists: [
    { q: 'Another customer of the vendor learns your role ARN and enters it into the vendor\'s portal (the **confused deputy** attack).', a: 'The vendor\'s service tries to assume **your** role, but it sends the External ID it holds for the customer **who made the request** (customer 2). Your condition expects **customer 1\'s** ID, so the call is **denied**. The Principal check alone would have passed, because the caller really is the vendor. This works because the **vendor generates** each ID, one per customer, and always sends the requester\'s. Role ARNs are not secret; the design must not depend on that.' },
    { q: 'The trust policy has **no** `sts:ExternalId` condition.', a: 'The trust policy only proves the call comes from the **vendor\'s account**, not which customer it acts for. Any customer who gives the vendor your ARN can make the vendor assume your role. It is not public (principals outside the vendor\'s account are still refused), but the vendor can be **confused** into using its access for the wrong customer. Same result if the vendor reuses **one** External ID for all customers.' },
    { q: 'Is the External ID a secret? Should it be the same as a password or API key?', a: 'No. It is **not a secret and not a credential**, and anyone who can read the role\'s trust policy sees it. Its job is to be **unique per customer** and generated by the **vendor** (only the vendor can guarantee uniqueness across its customers). A shared or customer-chosen value defeats the purpose.' },
    { q: 'Why a **role** and not an IAM user with access keys for the vendor?', a: 'A role gives the vendor only **temporary credentials** that expire, with no long-term keys for you to hand over, rotate or lose. Access is cut off by editing the trust policy (new `AssumeRole` calls fail; credentials already issued last until they expire unless you revoke the sessions). An IAM user would need long-term access keys shared with a third party, and there is no `AssumeRole` step where an External ID could be checked. For third-party access the answer is a **cross-account role + External ID**.' },
    { q: 'How is this different from `aws:SourceArn` / `aws:SourceAccount`?', a: '**External ID** protects a role that a **third-party account** assumes with `sts:AssumeRole` (a vendor with many customers). **`aws:SourceArn` / `aws:SourceAccount`** protect when an **AWS service** acts on your behalf (for example CloudTrail writing to your S3 bucket, or SNS delivering to your SQS queue): you add the condition in the **resource policy** (and, where the service documents it, in a service role\'s trust policy) so the service can only act for your resource or account. Third-party SaaS: External ID. AWS service: SourceArn / SourceAccount.' },
    { q: 'How long can the vendor keep the credentials, and does the SCP stop the vendor\'s `AssumeRole` call itself?', a: 'Sessions last from 15 minutes up to the role\'s **`MaxSessionDuration`** (1 hour by default, up to 12 hours). If the vendor\'s `AssumeRole` call is itself made with another **role\'s** temporary credentials (role → role), that is **role chaining**, and the session is capped at **1 hour** regardless. Your SCP does **not** restrict the vendor\'s own principal making the call; it only limits the **role session** inside your account.' },
  ],

  takeaway: 'Third party + many customers = **cross-account role with a vendor-generated, per-customer External ID** in the trust policy `Condition`. The **Principal** is the coarse check (which account), the **External ID** the fine check (which customer), both sides must allow `sts:AssumeRole`, and the **permissions policy** still decides what the session can do. Role ARNs and External IDs are not secrets; for AWS services use `aws:SourceArn` / `aws:SourceAccount` instead.',
});
