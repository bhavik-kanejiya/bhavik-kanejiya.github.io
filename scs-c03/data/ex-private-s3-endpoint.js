/* ============================================================
   Worked example: a genuinely private S3 bucket, reachable only through a VPC gateway endpoint
   Topics: d3-endpoints · d3-endpoint-policies · d4-s3-access (+ d4-eval-logic, d4-roles, d3-internet-paths)
   See _AUTHORING.md §12.
   ============================================================ */
SCS.registerExample({
  id: 'ex-private-s3-endpoint',
  title: 'A private S3 bucket reachable only through a VPC gateway endpoint',
  domain: 'd3',
  difficulty: 3,
  tags: ['gateway endpoint', 'endpoint policy', 'aws:SourceVpce', 'S3', 'data perimeter'],
  topics: ['d3-endpoints', 'd3-endpoint-policies', 'd4-s3-access', 'd4-eval-logic', 'd4-roles', 'd3-internet-paths'],
  summary: 'An instance in a private subnet reads a sensitive bucket, and **nobody can read it from the internet or a laptop**. A private subnet plus an endpoint is **not** enough: the **bucket policy** must Deny everything that does not arrive through the endpoint.',

  scenario: 'Account `111122223333` has an EC2 instance in a **private subnet** (no NAT gateway, no internet gateway). Its instance role `AppReaderRole` must read objects under `reports/` in the bucket `acme-sensitive-data`.\n\nThe requirement: **nobody may read the bucket from the internet or from a laptop**, even with valid credentials, even an administrator. And the VPC itself should only be able to reach **this** bucket through S3, so a compromised instance cannot copy data to someone else\'s bucket.\n\nFour controls do the work: a **gateway endpoint** with an **endpoint policy**, the **route table** entry for the S3 prefix list, a **bucket policy** with a Deny unless `aws:SourceVpce` matches, and the role\'s **identity policy**. Which ones are Allows, which ones are filters, and what happens when one is missing?',

  diagram: {
    cols: 5, rows: 3,
    groups: [
      { x: 0, y: 0, w: 3, h: 3, kind: 'vpc', label: 'VPC · private subnet · no NAT / IGW' },
    ],
    nodes: [
      { id: 'ec2', x: 0, y: 1, label: 'EC2 + AppReaderRole', sub: 'private subnet', kind: 'service', icon: '🖥️', note: 'The caller. Its **identity policy** is the only **Allow** in this setup: the bucket policy contains just a Deny, and the endpoint policy only filters. The instance keeps calling the normal S3 name: a gateway endpoint changes **routing**, not DNS.' },
      { id: 'rt', x: 1, y: 1, label: 'Route table', sub: 'pl-xxxx → vpce-…', kind: 'gate', note: 'A gateway endpoint works through a **prefix-list route** that AWS adds to the route tables you select. It is more specific than `0.0.0.0/0`, so it wins. A subnet whose route table is **not** selected does not use the endpoint: the most common reason it "doesn\'t work". The instance\'s security group (outbound 443) and the subnet\'s NACL still apply.' },
      { id: 'vpce', x: 2, y: 1, label: 'S3 gateway endpoint', sub: 'policy: this bucket only', kind: 'd3', note: 'S3 and DynamoDB only, **free**, no ENI, no security group, automatically highly available, **same Region only**. Its **endpoint policy** filters what can be reached through it (the way **out**) and never grants.' },
      { id: 's3', x: 4, y: 1, label: 'acme-sensitive-data', sub: 'Deny unless via endpoint', kind: 'store', shape: 'cyl', note: 'The bucket policy **Denies `s3:*` for everyone** when `aws:SourceVpce` is not our endpoint. That is the way **in**. Without it the bucket is only protected by IAM, and valid credentials work from anywhere.' },
      { id: 'laptop', x: 4, y: 0, label: 'Laptop / console', sub: 'valid admin credentials', kind: 'danger', icon: '💻', note: 'Credentials are not the problem: **the network path is**. A request from here has no `aws:SourceVpce` key, so the bucket Deny matches, administrators included.' },
    ],
    edges: [
      { from: 'ec2', to: 'rt', n: 1, label: 'GetObject', say: 'The role calls `s3:GetObject` on `acme-sensitive-data/reports/...`. The packet goes to S3\'s **public IP**; the VPC router looks it up in the subnet\'s route table.' },
      { from: 'rt', to: 'vpce', n: 2, label: 'S3 route', say: 'The **prefix-list route** for S3 matches (it is more specific than any default route) and the target is the **gateway endpoint**. If this route were missing, the packet would have no way out of a subnet without NAT or IGW.' },
      { from: 'vpce', to: 's3', n: 3, label: 'via vpce-…', say: 'The **endpoint policy** is checked (this bucket, `GetObject`: allowed) and the request reaches S3 over the AWS network, carrying `aws:SourceVpce = vpce-0abc123def456789a`. The **bucket Deny** looks for a request that does **not** come through that endpoint: this one does, so it does not match.' },
      { from: 's3.b', to: 'ec2.b', n: 4, label: 'object', mid: 40, style: 'ok', say: 'The role\'s **identity policy** allows `GetObject` on `reports/*` and nothing denies it, so the object is returned. Same account, so one Allow is enough.' },
      { from: 'laptop.b', to: 's3.t', n: 5, label: 'Deny', style: 'danger dash', say: 'The same credentials used from a laptop reach S3 over the internet. No endpoint is involved, so `aws:SourceVpce` is **absent**, `StringNotEquals` is **true** for a missing key, and the Deny fires. Explicit Deny beats every Allow.' },
    ],
  },

  files: [
    {
      id: 'bucket', label: 'Bucket policy', lang: 'JSON',
      where: 'On the bucket `acme-sensitive-data`',
      code: [
        '{',
        '  "Version": "2012-10-17",',
        '  "Id": "PrivateViaEndpointOnly",',
        '  "Statement": [',
        '    {',
        '      "Sid": "DenyUnlessThroughOurEndpoint",',
        '      "Effect": "Deny",',
        '      "Principal": "*",',
        '      "Action": "s3:*",',
        '      "Resource": [',
        '        "arn:aws:s3:::acme-sensitive-data",',
        '        "arn:aws:s3:::acme-sensitive-data/*"',
        '      ],',
        '      "Condition": {',
        '        "StringNotEquals": { "aws:SourceVpce": "vpce-0abc123def456789a" }',
        '      }',
        '    }',
        '  ]',
        '}',
      ].join('\n'),
      notes: [
        { lines: [3, 6], text: 'The policy holds **only a Deny**. A Deny never grants, so the role\'s access comes from its **identity policy** (same account: an Allow in either place is enough, and here it is the identity policy). This policy only **closes doors**.' },
        { lines: [7, 9], text: '**Deny, Principal `*`, `s3:*`.** In a Deny, `*` means **everyone**: administrators and the instance role itself, and even the account root user is denied the data. Nobody is exempt, which is why this policy can lock you out (the root user\'s role is recovery: see the last twist).' },
        { lines: [10, 13], text: '**Both ARNs.** The bucket ARN covers bucket-level actions (`ListBucket`, `GetBucketPolicy`, `PutBucketPolicy`), the `/*` ARN covers object actions. List only one and half the API stays open.' },
        { lines: [14, 16], text: '**The model.** `aws:SourceVpce` exists **only** on requests that came through a VPC endpoint. A request from the internet has **no such key**, and `StringNotEquals` on a missing key is **true**, so the Deny fires. A request through *our* endpoint has the key and it matches, so the condition is false and the Deny **does not fire**. A wrong ID (a typo, or an endpoint that was recreated and got a new `vpce-` ID) also makes the condition true: everyone is denied. Use `aws:SourceVpc` to match any endpoint in the VPC.' },
      ],
    },
    {
      id: 'endpoint', label: 'Endpoint policy', lang: 'JSON',
      where: 'Attached to the **S3 gateway endpoint** `vpce-0abc123def456789a`',
      code: [
        '{',
        '  "Version": "2012-10-17",',
        '  "Statement": [',
        '    {',
        '      "Sid": "ReadObjectsFromOneBucket",',
        '      "Effect": "Allow",',
        '      "Principal": "*",',
        '      "Action": "s3:GetObject",',
        '      "Resource": "arn:aws:s3:::acme-sensitive-data/*"',
        '    },',
        '    {',
        '      "Sid": "ListThatBucket",',
        '      "Effect": "Allow",',
        '      "Principal": "*",',
        '      "Action": "s3:ListBucket",',
        '      "Resource": "arn:aws:s3:::acme-sensitive-data"',
        '    }',
        '  ]',
        '}',
      ].join('\n'),
      notes: [
        { lines: [4, 6], text: 'An "Allow" that **filters**. It says what may travel **through this endpoint**; it grants nothing. Anything not listed (another bucket, `PutObject`, any other service call on S3) is implicitly denied **through this endpoint**. The default policy is full access, so this restriction exists only because we wrote it.' },
        { lines: [7, 7], text: '`Principal: "*"` is **not** public. It means "the endpoint adds no restriction on who": the caller still needs its own Allow from IAM, and the bucket policy still applies.' },
        { lines: [8, 9], text: '**Object actions use the `/*` ARN.** This is the way **out**: the VPC can read objects from this one bucket and from no other. A compromised instance cannot copy data to an attacker\'s bucket through this endpoint.' },
        { lines: [11, 17], text: '`s3:ListBucket` is a **bucket-level** action, so it needs the **bare bucket ARN**. Putting it on `/*` is the classic broken policy: listing silently fails. (This only **permits** listing through the endpoint: our role has no `ListBucket` Allow, so it could not list anyway.)' },
      ],
    },
    {
      id: 'identity', label: 'Identity policy', lang: 'JSON',
      where: 'Attached to `AppReaderRole`, the instance role',
      code: [
        '{',
        '  "Version": "2012-10-17",',
        '  "Statement": [',
        '    {',
        '      "Sid": "ReadSensitiveReports",',
        '      "Effect": "Allow",',
        '      "Action": "s3:GetObject",',
        '      "Resource": "arn:aws:s3:::acme-sensitive-data/reports/*"',
        '    }',
        '  ]',
        '}',
      ].join('\n'),
      notes: [
        { lines: [4, 7], text: '**The only real Allow.** The bucket policy has none and the endpoint policy cannot grant, so without this statement the request ends in an implicit deny.' },
        { lines: [8, 8], text: 'Narrower than the endpoint policy on purpose: the endpoint lets the VPC reach the whole bucket, the role may read only `reports/`. The **effective** access is the intersection of all layers.' },
      ],
    },
    {
      id: 'route', label: 'Route table', lang: 'text',
      where: 'Route table of the private subnet (selected when the endpoint was created)',
      code: [
        'Destination          Target',
        '10.0.0.0/16          local',
        'pl-xxxx (S3)         vpce-0abc123def456789a',
      ].join('\n'),
      notes: [
        { lines: [2, 2], text: 'The VPC\'s own range. Note there is **no `0.0.0.0/0` route**: this subnet has no NAT and no internet gateway.' },
        { lines: [3, 3], text: 'The entry AWS adds when you select this route table on the endpoint: destination = the AWS-managed **prefix list** of S3\'s IP ranges, target = the endpoint. With no default route this is the **only** way to S3. It is not IAM at all: a missing route is a **network** problem (timeout), not an AccessDenied.' },
      ],
    },
  ],

  sim: {
    request: '`AppReaderRole` on the instance calls `s3:GetObject` on `acme-sensitive-data/reports/q3.csv`. The subnet has no NAT gateway and no internet gateway.',
    success: '**Allowed.** The identity policy allows `GetObject` on `reports/*`, the endpoint policy allows this bucket, and the route sends the request through the endpoint, so `aws:SourceVpce` matches and the bucket\'s Deny **does not fire** (its condition is false). From a laptop the same credentials would be denied.\n\n**How to read the switches:** the real Deny fires when the request does **not** come through our endpoint. Here the **route** switch ON means "the request goes through the endpoint" (so the Deny stays quiet); OFF means it cannot (in this subnet: a timeout, with a NAT/IGW: the Deny would answer AccessDenied). The **Deny** switch is reserved for the other way to trip it: the policy names the wrong `vpce-` ID.',
    layers: [
      { id: 'deny', kind: 'deny', on: false, label: 'The bucket policy lists the **wrong `vpce-` ID** (typo, or the endpoint was recreated)', file: 'bucket', lines: [5, 17], whyOn: 'The request still travels through the endpoint, but the Deny says "deny unless `aws:SourceVpce` is **this** ID" and the ID in the policy is not the one on the request, so the condition is true and the **explicit Deny** fires. It beats the identity Allow, and the endpoint policy and route are fine. Even the instance role is locked out of its own bucket. Recreating an endpoint gives it a **new** `vpce-` ID.', fix: 'Put the current endpoint ID in the policy (or use `aws:SourceVpc`, which survives recreation), and keep a way back: the instance may not be able to fix the policy itself, because this Deny also covers `s3:PutBucketPolicy`. The documented recovery is the **root user** of the bucket-owning account.', node: 's3' },
      { id: 'route', label: 'The route table sends S3 traffic through the endpoint (so the request carries `aws:SourceVpce` and the bucket Deny stays quiet)', file: 'route', lines: [3, 3], node: 'rt', verdict: 'Request times out', whyOff: 'With no prefix-list route the request never reaches the endpoint, so it is not "through the endpoint". In this private subnet (no NAT, no IGW) there is **no path at all**: the call **times out**, a network problem and not AccessDenied. If a NAT or IGW path existed instead, the request would reach S3 over the internet **without** `aws:SourceVpce`, the real bucket Deny condition would be true and S3 would answer **AccessDenied**: the Deny is what makes that path useless. (That case is not a separate switch here: this one stands for "does the request go through the endpoint?".)', fix: 'On the endpoint, select the subnet\'s route table (**associate** it). AWS adds the prefix-list route.' },
      { id: 'id', label: 'Identity policy allows `s3:GetObject` on `reports/*`', file: 'identity', lines: [4, 9], node: 'ec2', whyOff: 'Nothing allows the role. The bucket policy only Denies (never grants) and the endpoint policy only filters, so the request ends in an **implicit deny** and S3 answers AccessDenied. (In the same account a bucket-policy Allow for the role would also work, but this bucket policy has none.)', fix: 'Add an Allow for `s3:GetObject` on `arn:aws:s3:::acme-sensitive-data/reports/*` to the role.' },
      { id: 'ep', label: 'Endpoint policy allows this bucket', file: 'endpoint', lines: [4, 17], node: 'vpce', whyOff: 'The request enters the endpoint, but the endpoint policy has no statement for this bucket and action. Anything not allowed is **implicitly denied through that endpoint**, so AccessDenied, even though IAM allows and the bucket Deny does not fire. A filter that lists nothing for you blocks you.', fix: 'Add the bucket (`arn:aws:s3:::acme-sensitive-data/*`) and the action to the endpoint policy. The endpoint need not be recreated; a policy change can take a few minutes to take effect.' },
    ],
  },

  twists: [
    { q: 'The same role (or an administrator) calls S3 from a **laptop or the console**.', a: '**Denied.** No endpoint is involved, so `aws:SourceVpce` is **absent**; `StringNotEquals` on a missing key is **true**, so the Deny fires. Valid credentials and even `AdministratorAccess` do not help, because an explicit Deny beats every Allow. Console access to the bucket\'s data from outside the VPC is blocked too.' },
    { q: 'The subnet also has a **NAT gateway**. Does the endpoint policy still apply?', a: 'The endpoint policy applies only to traffic that **goes through the endpoint**. For S3 in the same Region the prefix-list route is more specific than `0.0.0.0/0`, so it wins. But any request that does not use the endpoint (a subnet whose route table is not associated, or a bucket in another Region, which a gateway endpoint cannot reach) leaves through the NAT and is **not filtered** by the endpoint policy. So an endpoint policy is a hard exfiltration limit only when the endpoint is the **only** way out. For *this* bucket the Deny still blocks such a request, because it carries no `aws:SourceVpce`.' },
    { q: 'The endpoint policy allows `s3:*` on every resource, but the role has **no** S3 Allow.', a: '**Denied.** An endpoint policy never grants: it is evaluated **together with** the identity and bucket policies and can only narrow them. `Principal: "*"` there is not "public" either. The default full-access policy changes nothing about who is allowed. Nor does an endpoint policy make the bucket private: it only controls what the **VPC** can reach (the way out), so without the bucket Deny, valid credentials still work from the internet.' },
    { q: '**Block Public Access**: does it keep the internet out of this bucket?', a: 'It is **irrelevant** here. Block Public Access only stops **public (anonymous) grants** from taking effect. Someone holding valid credentials is not anonymous, so it would not stop them; the bucket Deny does. Keep it on as a safety net, and note that `Principal: "*"` in a **Deny** is not a public grant.' },
    { q: 'On-premises servers (VPN / Direct Connect) must also read the bucket. Could we use an **interface endpoint** instead?', a: 'A **gateway** endpoint is usable only from inside its VPC (not from on-premises, a peered VPC or a Transit Gateway); it supports only **S3 and DynamoDB**, is **free**, uses **route tables**, has no ENI or security group and no DNS change. An **interface endpoint** (PrivateLink) has an ENI with a private IP, needs a security group, costs per hour and per GB, and **can** be reached from on-premises (clients must resolve the endpoint\'s DNS names to its private IPs). Its `vpce-` ID is different, so it must be **added** to the `aws:SourceVpce` list or the bucket Deny blocks it (`StringNotEquals` accepts a list: the Deny fires only if the ID matches none of them).' },
    { q: 'We apply the Deny and now **nobody**, including admins, can edit the bucket policy. What now?', a: 'This is the intended behaviour, so **plan the way back first**. Options: (1) an exception for an admin role (`StringNotEquals` on `aws:PrincipalArn`), a trade-off that lets that role in from outside the VPC; (2) change the policy from inside the VPC, which needs the role to hold `s3:PutBucketPolicy` **and** the endpoint policy to allow bucket-level actions (ours lists only `GetObject` and `ListBucket`); (3) the documented last resort: sign in as the **root user** of the bucket-owning account and edit or delete the policy. Also remember AWS services that read or write the bucket for you (for example log delivery) do not come through your endpoint either, so the Deny can block them too.' },
  ],

  takeaway: 'A **private subnet and a gateway endpoint do not make a bucket private**. The **endpoint policy** limits the way **out** and never grants; the **bucket policy Deny on `aws:SourceVpce`** closes the way **in**; the **identity policy** is the only Allow; the **route table** entry is what actually sends the traffic through. Add the Deny, and keep a way back.',
});
