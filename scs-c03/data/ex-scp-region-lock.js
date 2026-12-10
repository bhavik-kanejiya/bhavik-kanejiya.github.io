/* ============================================================
   Worked example: an SCP that locks workloads to approved Regions, with a break-glass exemption
   Topics: d6-scp · d6-policy-types · d6-org-structure · d4-eval-logic · d4-boundaries · d4-policy-reading
   Style note: policy code is written as arrays of lines joined with "\n" so that the
   1-based line numbers in `notes` / `sim.layers[].lines` are easy to check.
   ============================================================ */
SCS.registerExample({
  id: 'ex-scp-region-lock',
  title: 'Region-lock SCP with a break-glass exemption',
  domain: 'd6',
  difficulty: 3,
  tags: ['SCP', 'aws:RequestedRegion', 'NotAction', 'break-glass', 'Organizations'],
  topics: ['d6-scp', 'd6-policy-types', 'd6-org-structure', 'd4-eval-logic', 'd4-boundaries', 'd4-policy-reading'],
  summary: 'A **deny-list SCP** keeps every workload account inside two EU Regions, with `NotAction` for global services and a **break-glass role** exempted by condition. The SCP only **limits**: three SCP levels **and** IAM must still allow.',

  scenario: 'Your company may use only **`eu-west-1`** and **`eu-central-1`**. The workload account `111122223333` sits in the **Workloads OU**; the management account is `777788889999`.\n\nThe platform team attaches a **Region-lock SCP** (a Deny) to the Workloads OU. Global services such as IAM and CloudFront must keep working, and a **break-glass role** `BreakGlassAdmin` must still be able to act in any Region during an emergency.\n\nA developer using `DevRole` in the workload account calls `ec2:RunInstances` in **`sa-east-1`**. Which controls must allow it, which one blocks it, and how does the exemption work?',

  diagram: {
    cols: 5, rows: 3,
    groups: [
      { x: 1, y: 1, w: 3, h: 1, kind: 'aws', label: 'AWS Organizations · SCP chain' },
    ],
    nodes: [
      { id: 'dev', x: 0, y: 1, label: 'DevRole', sub: 'account 111122223333', kind: 'd6', icon: '🧑‍💻', note: 'A developer role in a **member account**. It is limited by every SCP above it, like every other principal there (the member account\'s root user too).' },
      { id: 'root', x: 1, y: 1, label: 'Root SCP', sub: 'FullAWSAccess', kind: 'gate', note: 'Each level needs an **Allow**. `FullAWSAccess` (allow `*`) is attached by default. An SCP Allow is only a pass through the ceiling, never a grant.' },
      { id: 'ou', x: 2, y: 1, label: 'OU: Workloads', sub: 'Allow + Region lock', kind: 'gate', note: 'Carries **two** SCPs: `FullAWSAccess` (the Allow this level needs) and `RegionLockEU` (the Deny). The Deny does not replace the Allow: remove the Allow and everything below is implicitly denied.' },
      { id: 'acct', x: 3, y: 1, label: 'Account SCP', sub: 'FullAWSAccess', kind: 'gate', note: 'The account itself also needs an Allow SCP. All of root, OU and account must allow.' },
      { id: 'iam', x: 4, y: 1, label: 'DevRole IAM policy', sub: 'the actual grant', kind: 'd4', note: 'SCPs never grant, so the identity policy must **also** allow `ec2:RunInstances`. Effective access = SCP chain **∩** IAM.' },
      { id: 'ec2', x: 4, y: 2, label: 'EC2 in sa-east-1', sub: 'ec2:RunInstances', kind: 'service', note: 'The request is evaluated with `aws:RequestedRegion = sa-east-1`, the Region of the endpoint that was called.' },
      { id: 'bg', x: 2, y: 2, label: 'BreakGlassAdmin', sub: 'exempt via condition', kind: 'warn', icon: '🚨', note: 'The Deny carries `ArnNotLike` on `aws:PrincipalARN`, so for this role the Deny does **not match**. It is **not** exempt from the rest: it still needs an Allow at every SCP level **and** an IAM grant.' },
    ],
    edges: [
      { from: 'dev', to: 'root', n: 1, label: 'request', say: '`DevRole` calls `ec2:RunInstances` on the **`sa-east-1`** endpoint. AWS builds the request context: the principal ARN, the action and **`aws:RequestedRegion = sa-east-1`**. The request starts as an implicit deny.' },
      { from: 'root', to: 'ou', n: 2, label: 'allowed', say: 'The **root** has `FullAWSAccess`, so it allows the action. An SCP Allow is only a pass, **not a grant**.' },
      { from: 'ou', to: 'acct', n: 3, label: 'Deny?', say: 'The **Workloads OU** also has `FullAWSAccess`, so it allows. This is where the lock bites: **if the Region-lock Deny is attached**, `ec2:RunInstances` is not in `NotAction`, `sa-east-1` is not an approved Region and `DevRole` is not the break-glass role, so every condition is true and the request ends with an **explicit Deny**. (The diagram draws the levels in a row to teach them; AWS evaluates all SCP levels together, and a Deny at any level wins.)' },
      { from: 'acct', to: 'iam', n: 4, label: 'allowed', say: 'The **account** needs its own Allow SCP too. Root, OU and account must **each** allow, and no level may contain a matching Deny.' },
      { from: 'iam.b', to: 'ec2.t', n: 5, style: 'ok', label: 'granted', say: 'The SCPs are only a **ceiling**. `DevRole`\'s **identity policy** must also allow `ec2:RunInstances`. With an Allow at every level and no matching Deny, the instance launches.' },
      { from: 'bg.t', to: 'ou.b', style: 'ok dash', label: 'Deny skipped', say: '' },
    ],
  },

  files: [
    {
      id: 'scp', label: 'Region-lock SCP', lang: 'JSON',
      where: 'SCP `RegionLockEU`, attached to the **Workloads OU** (alongside `FullAWSAccess`)',
      code: [
        '{',
        '  "Version": "2012-10-17",',
        '  "Statement": [',
        '    {',
        '      "Sid": "DenyOutsideApprovedRegions",',
        '      "Effect": "Deny",',
        '      "NotAction": [',
        '        "iam:*", "organizations:*", "sts:*", "support:*",',
        '        "trustedadvisor:*", "health:*", "budgets:*", "ce:*",',
        '        "cur:*", "pricing:*", "cloudfront:*", "route53:*",',
        '        "route53domains:*", "globalaccelerator:*", "shield:*",',
        '        "waf:*", "wafv2:*"',
        '      ],',
        '      "Resource": "*",',
        '      "Condition": {',
        '        "StringNotEquals": {',
        '          "aws:RequestedRegion": ["eu-west-1", "eu-central-1"]',
        '        },',
        '        "ArnNotLike": {',
        '          "aws:PrincipalARN": "arn:aws:iam::111122223333:role/BreakGlassAdmin"',
        '        }',
        '      }',
        '    }',
        '  ]',
        '}',
      ].join('\n'),
      notes: [
        { lines: [5, 6], text: 'An **explicit Deny** in an SCP beats every Allow (IAM, other SCPs) and no lower level can undo it. It is a **deny list** statement: it sits **next to** `FullAWSAccess` and blocks only what matches. Written as a Deny, it covers new AWS services automatically.' },
        { lines: [7, 13], text: '**`NotAction` with Deny = "deny everything except these".** The listed services are **global**: AWS serves their endpoints from `us-east-1`, so a plain Region Deny would block IAM, CloudFront, Route 53 and Support in every Region. The list is **abridged** to the main global services: AWS\'s published Region-deny samples exempt many more services and account-level actions (for example some S3 account-level actions), so start from those for real. **Mistake 1:** with `Action` instead of `NotAction` you would deny **only** these global services outside the EU: the opposite of the goal. **Mistake 2:** `NotAction` only removes actions from **this Deny**. It does **not allow** them: they still need an Allow in IAM.' },
        { lines: [14, 15], text: '`Resource: "*"`: an SCP restricts by action and condition. **Every operator below is AND-ed**: the Deny applies only when **all** the condition blocks are true.' },
        { lines: [16, 18], text: '**Why `aws:RequestedRegion`:** a global condition key present on requests, holding the **Region the call was sent to**, so one statement covers every regional service. `StringNotEquals` with a list is true when the Region matches **none** of the values: any unapproved Region triggers the Deny. **Mistake:** `StringEquals` with this list would deny the **approved** Regions.' },
        { lines: [19, 21], text: '**The break-glass exemption.** `ArnNotLike` on `aws:PrincipalARN` is true for everyone **except** `BreakGlassAdmin`. Together with the Region test the Deny means "unapproved Region **AND** not the break-glass role". For an assumed role, `aws:PrincipalARN` holds the **role** ARN (not the session ARN). **Mistakes:** `ArnLike` inverts the rule (only break-glass is blocked); `arn:aws:iam::*:role/...` lets any account admin in the OU create a role with that name and bypass the lock. The exemption removes the Region lock for **all** Regions and is **not a grant**: the role still needs Allows. Alert on its use.' },
      ],
    },
    {
      id: 'tree', label: 'OU tree & attachments', lang: 'text',
      where: 'How the SCPs are attached in **AWS Organizations** (managed from the management account `777788889999`)',
      code: [
        'Root                             SCP: FullAWSAccess',
        '└─ OU Workloads                  SCP: FullAWSAccess + RegionLockEU',
        '   └─ Account 111122223333       SCP: FullAWSAccess',
        '',
        'Management account 777788889999 sits at the root,',
        'but no SCP ever limits it.',
      ].join('\n'),
      notes: [
        { lines: [1, 1], text: '**Root level.** `FullAWSAccess` is the Allow this level needs. Every level must allow, so a missing Allow here denies every **member** account below, whatever the OU or account says.' },
        { lines: [2, 2], text: '**The OU holds both SCPs.** `FullAWSAccess` provides the Allow, `RegionLockEU` provides the Deny. A Deny-only SCP grants nothing: detach `FullAWSAccess` and this level has no Allow, so **everything** under it is implicitly denied (even `eu-west-1`).' },
        { lines: [3, 3], text: '**Account level.** An SCP can also be attached directly to the account, and then it needs its own Allow. All three levels (root, OU, account) must allow.' },
        { lines: [5, 6], text: 'The **management account** is **never limited by SCPs**, even when they are attached to the root, which is why you keep workloads out of it. **Service-linked roles** are not limited either.' },
      ],
    },
    {
      id: 'full', label: 'FullAWSAccess SCP', lang: 'JSON',
      where: 'AWS managed SCP `FullAWSAccess`, attached by default to the root, every OU and every account',
      code: [
        '{',
        '  "Version": "2012-10-17",',
        '  "Statement": [',
        '    {',
        '      "Effect": "Allow",',
        '      "Action": "*",',
        '      "Resource": "*"',
        '    }',
        '  ]',
        '}',
      ].join('\n'),
      notes: [
        { lines: [4, 8], text: 'Allows everything, which is exactly why it is safe to leave attached: it is only the **ceiling**, not a grant. The actual restrictions come from **Deny** SCPs such as `RegionLockEU`. If you remove it and attach no other allowing SCP, **everything is denied**. This is the **deny-list** strategy.' },
      ],
    },
    {
      id: 'iam', label: 'DevRole IAM policy', lang: 'JSON',
      where: 'Identity policy attached to `DevRole` in the **workload account** `111122223333`',
      code: [
        '{',
        '  "Version": "2012-10-17",',
        '  "Statement": [',
        '    {',
        '      "Sid": "DevelopersUseEc2",',
        '      "Effect": "Allow",',
        '      "Action": ["ec2:RunInstances", "ec2:Describe*"],',
        '      "Resource": "*"',
        '    }',
        '  ]',
        '}',
      ].join('\n'),
      notes: [
        { lines: [4, 6], text: 'This is the **grant**. SCPs never give permissions, so without this Allow the request is an implicit deny even though every SCP level allows.' },
        { lines: [7, 7], text: '`ec2:RunInstances` plus read-only `Describe*`. Nothing here mentions a Region.' },
        { lines: [8, 8], text: '`"*"` is deliberate: `RunInstances` touches several resource types (instance, image, subnet, volume, security group…), and the point is that this policy is **Region-agnostic**. The Region lock lives in the SCP. An IAM Allow can never override an SCP Deny.' },
      ],
    },
  ],

  sim: {
    request: '`DevRole` (account `111122223333`) calls `ec2:RunInstances` in **`sa-east-1`**, a Region the company does not approve.',
    success: '**Every control allows and nothing denies**, so the instance launches. Note that the SCP chain and IAM are fine here: with **no Region-lock SCP attached**, nothing stops a launch in `sa-east-1`. Switch the Region lock **on** to see the explicit Deny, or switch an Allow **off** to see an implicit deny.',
    layers: [
      { id: 'lock', kind: 'deny', on: false, label: 'The **Region-lock SCP** (RegionLockEU) is attached to the Workloads OU', file: 'scp', lines: [4, 23], node: 'ou', whyOn: 'The Deny matches on **all three** tests: `ec2:RunInstances` is not in `NotAction`, `sa-east-1` is not in the approved list, and `DevRole` is not the break-glass role (the condition blocks are AND-ed). It is an **explicit Deny in an SCP**, so it beats the Allows in every other layer, including the developer\'s IAM policy, even if that grants `ec2:*`. The AccessDenied message typically says the request was denied by a service control policy. **Who is calling is not modelled here:** the simulator always plays `DevRole`. For `BreakGlassAdmin` the `ArnNotLike` test would be false, the Deny would not match, and this layer would not block it (the Allows would still be needed).', fix: 'Launch in `eu-west-1` or `eu-central-1`. For a genuine emergency use the exempted **break-glass role**. Don\'t add `sa-east-1` to the list unless the business approves the Region.' },
      { id: 'root', label: 'Root: an SCP allows the action (FullAWSAccess)', file: 'tree', lines: [1, 1], node: 'root', whyOff: 'Every level on the path needs an **Allow**. With nothing at the **root** that allows `ec2:RunInstances`, the SCP chain ends in an **implicit deny** for every member account below it, whatever the OU, the account or IAM say. A lower Allow cannot make up for a missing higher one.', fix: 'Attach `FullAWSAccess` (or another SCP that allows the action) to the root.' },
      { id: 'ou', label: 'OU Workloads: an SCP allows the action (FullAWSAccess)', file: 'tree', lines: [2, 2], node: 'ou', whyOff: 'The OU still has `RegionLockEU`, but that is a **Deny** and grants nothing. With `FullAWSAccess` detached, no SCP at this level allows `ec2:RunInstances`, so every account under the OU gets an **implicit deny**, **even in `eu-west-1`**.', fix: 'Re-attach `FullAWSAccess` to the OU. A Region lock is a Deny added **next to** it, not instead of it.' },
      { id: 'acct', label: 'Account 111122223333: an SCP allows the action (FullAWSAccess)', file: 'tree', lines: [3, 3], node: 'acct', whyOff: 'The account is the last SCP level and also needs an Allow. Without one the request is an **implicit deny**, even though the root and the OU allow it.', fix: 'Attach `FullAWSAccess` to the account (or another SCP that allows the action).' },
      { id: 'iam', label: 'DevRole\'s identity policy allows ec2:RunInstances', file: 'iam', lines: [4, 9], node: 'iam', whyOff: 'SCPs **never grant**. All three SCP levels allow, but nothing gives `DevRole` the permission, so the result is an **implicit deny**. EC2 has no resource policy, so the identity policy is the only place the grant can come from.', fix: 'Add an Allow for `ec2:RunInstances` to `DevRole`\'s identity policy.' },
    ],
  },

  twists: [
    { q: 'Someone in the **management account** (`777788889999`) launches an instance in `sa-east-1`. Or a **service-linked role** does. Blocked?', a: '**No to both.** SCPs never limit the **management account** (even when attached to the root) or **service-linked roles**, so AWS services keep working: that is why workloads don\'t belong in the management account. SCPs **do** limit every user and role in member accounts, **including a member account\'s root user**. SCPs only affect principals **in the accounts they apply to**; to limit who may use your **resources**, whoever calls, use an **RCP**.' },
    { q: 'Why `NotAction` with IAM, CloudFront, Route 53…? Why not just deny every Region except the two EU ones?', a: 'Global services have a single endpoint that AWS serves from **`us-east-1`** (IAM, Organizations, CloudFront, Route 53, Support…). A plain Region Deny would block them **everywhere** and could lock you out of IAM. `NotAction` means "deny everything **except** these". Don\'t "fix" it by approving `us-east-1`: that opens **every regional service** there. Which Region a given global call reports can vary by service, so rely on AWS\'s published sample list. And `NotAction` only excludes from the Deny: those actions still need an **Allow**.' },
    { q: 'Why a **deny list**? Could we remove `FullAWSAccess` and **allow-list** the Regions instead?', a: 'The **deny list** is the standard answer: keep `FullAWSAccess`, add a Deny. The lock is keyed by **Region**, so new services are covered automatically. An **allow list** (remove `FullAWSAccess`, allow named services) is tighter but high maintenance, and new services stay blocked until added. Region restriction is conventionally a **Deny with a condition**; SCP **Allow** statements historically could not carry conditions (newer SCP syntax may relax this: check current docs before relying on an Allow with `aws:RequestedRegion`).' },
    { q: 'An admin **detaches `FullAWSAccess`** from the Workloads OU. `RegionLockEU` is still attached. What happens to a launch in `eu-west-1`?', a: '**It is denied** (implicit deny), as is everything else from accounts under that OU. The Region lock is a **Deny**: it grants nothing, and the OU now has no Allow. Fix by re-attaching `FullAWSAccess` (or attaching an allow-list SCP). IAM Allows, even `AdministratorAccess`, cannot help: the SCP chain is the ceiling. The management account and service-linked roles are still unaffected.' },
    { q: 'Could a **permissions boundary** or a Deny in the developers\' **identity policy** do the same job?', a: 'Same logic, different reach: each is AND-ed with the grant, and **none grants anything**. An **identity-policy Deny** only protects the roles that carry it, and account admins can edit it. A **permissions boundary** is per user or role: every new role needs one set, by whoever creates the role. An **SCP** covers **every principal in the accounts** (admins and the root user included) and can only be changed from the **management account** (or a delegated administrator for policies). Org-wide Region lock = SCP.' },
    { q: 'The exemption is written with **`ArnLike`** instead of `ArnNotLike`, or the role ARN is `arn:aws:iam::*:role/BreakGlassAdmin`. What goes wrong?', a: '**`ArnLike`** inverts it: the Deny applies only when the caller **is** `BreakGlassAdmin`, so the break-glass role is blocked outside the EU and **every developer is unrestricted**. The **`*` account wildcard** (handy in a published sample so one SCP fits many accounts) means anyone who can create IAM roles in any account under the OU can create a role with that name and bypass the lock: pin the account ID (or protect the role name with another SCP). For an assumed role the key holds the **role ARN**, not the session ARN.' },
  ],

  takeaway: 'A Region lock is a **Deny SCP**: `NotAction` for global services, `aws:RequestedRegion` with `StringNotEquals`, and `ArnNotLike` on `aws:PrincipalARN` for the break-glass role, with **all conditions AND-ed**. It sits **next to** `FullAWSAccess` (every level still needs an Allow), it never grants (IAM must allow too), and it never touches the **management account** or **service-linked roles**.',
});
