/* ============================================================
   01-foundations.js — "Start here" primer page (not a domain)
   Source: 0. AWS Fundamentals.md (account setup, IAM basics, root-only
   actions, access keys). Everything else is marked as a gap callout.
   Fact-checked against AWS documentation (IAM User Guide "Tasks that
   require root user credentials", ARN format, shared responsibility).
   ============================================================ */
(function () {
  'use strict';

  SCS.registerPage('foundations', {
    title: 'Foundations', icon: '🧱', order: 0.5, /* engine does `order || 9`, so a literal 0 would sort last */
    blurb: 'Start here if AWS security terms feel unfamiliar. This page covers what every domain quietly assumes: who is responsible for what, where things live, how to read an ARN, what the root user is, and how identities and credentials fit together.',
    blocks: [
      /* 1. how to use */
      {
        t: 'callout', kind: 'tip', title: 'How to use this page',
        md: 'Read it once, top to bottom (about 15 minutes), then come back whenever a term in a domain topic feels fuzzy.\n\n- Blocks with the **"not in your notes yet"** pill are standard AWS fundamentals added here, not from your notes. Blocks marked "(your notes)" come from your `0. AWS Fundamentals` notes.\n- The domains go deep on IAM (**D4**), encryption (**D5**) and governance (**D6**). This page is only the vocabulary you need *before* them.\n- The flashcards and matching drills from this page appear in the Practice area under D6.\n- When you are done: **Service Map** (every security service as one element), **Golden Rules** and **Exam Technique** (how to choose between two good-looking answers), then the domains by weight and weak spot, starting with **D4 IAM**, which everything else leans on.',
      },

      /* 2. shared responsibility */
      {
        t: 'callout', kind: 'gap', title: 'Shared responsibility model',
        md: 'AWS is responsible for the security **of** the cloud: the hardware, data centres, global network and the software of managed services. You are responsible for security **in** the cloud: your data, identities and permissions, network settings, and anything you configure or install.\n\n**The more managed the service, the more AWS takes on. Your data and your access control are always yours.** Some areas are *shared*: patching is AWS\'s job for the infrastructure and yours for the guest OS and your applications.\n\n**How it is tested:** if a question asks who must patch the guest OS of an EC2 instance, the answer is **you**. The OS under an RDS database is **AWS**\'s. For anything about *who may access the data*, it is always **you**. AWS\'s own compliance reports (D1 topic **AWS Artifact**) show only AWS\'s side.',
      },
      {
        t: 'compare', title: 'How the line moves: EC2 vs RDS vs S3 vs Lambda',
        cols: ['', 'AWS looks after', 'You look after'],
        rows: [
          ['**EC2** (virtual machine)', 'Physical hosts, hypervisor, data centre, network', 'Guest OS and **patching**, security groups, installed software, instance role, data, encryption choices'],
          ['**RDS** (managed database)', 'Hardware, **OS patching**, the managed service, the backup mechanism', 'Who can connect (security groups, DB users, IAM auth), encryption setting, parameter settings, backup retention, **when engine upgrades happen** (maintenance window, minor-version auto-upgrade, major upgrades), data'],
          ['**S3** (object storage)', 'Hardware, durability, the service itself', 'Bucket and IAM policies, Block Public Access, encryption setting, versioning, logging, data'],
          ['**Lambda** (serverless)', 'Servers, OS, patching of the **AWS-managed runtimes**, scaling', 'Your **code** and its dependencies (and any container image or custom runtime you bring), the function\'s **execution role**, the data it touches'],
        ],
      },

      /* 3. regions / AZs / edge */
      {
        t: 'callout', kind: 'gap', title: 'Regions, Availability Zones, edge locations',
        md: 'A **Region** is a geographic area (for example `eu-west-1`) made of several isolated **Availability Zones (AZs)**. An AZ is one or more data centres with their own power and networking, linked to the other AZs in the Region by fast private links. **Edge locations** are many small sites around the world used by services such as CloudFront and Route 53 to get closer to users. Your data stays in the Region you choose unless *you* move or replicate it.',
      },
      {
        t: 'diagram', title: 'Where things live',
        caption: 'Click a node for the exam angle. Resources are created **in** a Region and **in** an AZ; a few services are global.',
        spec: {
          cols: 5, rows: 3,
          groups: [
            { x: 0, y: 0, w: 3, h: 3, kind: 'region', label: 'One Region (e.g. eu-west-1)' },
            { x: 3, y: 0, w: 2, h: 3, kind: 'internet', label: 'Global footprint' },
          ],
          nodes: [
            { id: 'az1', x: 0, y: 0, label: 'AZ 1', sub: 'data centres', kind: 'service', note: 'Subnets and EC2 instances live in **one** AZ. Spread across AZs for availability.' },
            { id: 'az2', x: 1, y: 0, label: 'AZ 2', sub: 'data centres', kind: 'service', note: 'Names like `eu-west-1a` differ per account. Use **AZ IDs** (see D6 RAM) to match AZs across accounts.' },
            { id: 'az3', x: 2, y: 0, label: 'AZ 3', sub: 'data centres', kind: 'service', note: 'An AZ failure should not take down a multi-AZ design.' },
            { id: 'reg', x: 1, y: 2, label: 'Regional services', sub: 'EC2 · KMS · VPC · GuardDuty', kind: 'd3', note: 'Most services are **regional**: keys, trails, detectors and rules must be created in each Region you use.' },
            { id: 'edge', x: 3, y: 0, label: 'Edge locations', sub: 'CloudFront · Route 53', kind: 'gate', note: 'Cache content and answer DNS close to users. Cached content still comes from an origin in a Region.' },
            { id: 'glob', x: 4, y: 1, label: 'Global services', sub: 'IAM · Organizations', kind: 'd4', note: '**IAM** has one set of users, roles and policies for the whole account, not one per Region.' },
            { id: 'user', x: 3, y: 2, label: 'Users', sub: 'anywhere', kind: 'actor', note: 'Requests reach the nearest edge location or go straight to a Regional endpoint.' },
          ],
          edges: [
            { from: 'reg.t', to: 'az1.b', dir: '-', style: 'dash' },
            { from: 'reg.t', to: 'az2.b', dir: '-', style: 'dash' },
            { from: 'reg.t', to: 'az3.b', dir: '-', style: 'dash' },
            { from: 'user.t', to: 'edge.b', style: 'ok', flow: true },
          ],
        },
      },
      {
        t: 'compare', title: 'Global vs regional services',
        cols: ['Scope', 'Services', 'What it means for you'],
        rows: [
          ['**Global** (one per account or org)', '**IAM**, **AWS Organizations**, **Route 53**, **CloudFront**', 'Configured once. IAM users, roles and policies apply in every Region. (Their management endpoints sit in us-east-1.)'],
          ['**Scope depends on what you attach it to**', '**AWS WAF**, **Shield Advanced**, **ACM** certificates', '**WAF**: a web ACL for CloudFront has the **global** scope `CLOUDFRONT` (created in **us-east-1**); for an ALB, API Gateway and similar it is **regional** and lives in that Region. **Shield Advanced**: one subscription per account, protections attached per resource (CloudFront and Route 53 are global; load balancers and Elastic IPs are regional). **ACM** is regional: a certificate is only usable in the Region it was issued in, so a **CloudFront** certificate must be in **us-east-1**.'],
          ['**Regional** (most services)', 'EC2, VPC, **KMS**, **CloudTrail** trails, GuardDuty, Security Hub, Config, Lambda, RDS, IAM Identity Center', 'Separate copy per Region. Enable detection services in **every** Region you use, then aggregate. (A CloudTrail trail can be marked multi-Region; an Identity Center instance lives in one Region you choose.)'],
          ['**Global name, regional data**', '**S3**', 'Bucket names are unique across all accounts in the partition (effectively worldwide), but a bucket and its objects live in **one** Region.'],
          ['**The us-east-1 exceptions**', 'CloudFront certificates (ACM), WAF for CloudFront, Lambda@Edge functions, global service events in CloudTrail', 'The things that trip people up all point to **us-east-1**: see rule 12 on the **Golden Rules** page. Most security services are regional, so enabling one in one Region says nothing about the others.'],
        ],
      },

      /* 4. ARN */
      {
        t: 'callout', kind: 'gap', title: 'Reading an ARN',
        md: 'An **Amazon Resource Name (ARN)** is the unique ID of any AWS resource. Policies use ARNs in their `Resource` element, and you will see them in almost every scenario question. Three examples (fake account ID):\n\n- `arn:aws:iam::123456789012:user/alice`: IAM is global, so the **region part is empty**; the account is there.\n- `arn:aws:s3:::example-bucket/reports/q1.csv`: an S3 bucket or object ARN has **no region and no account** (the bucket name is globally unique). Bucket-level actions (such as `s3:ListBucket`) use the bucket ARN; object actions (such as `s3:GetObject`) need `…/*` or an object path.\n- `arn:aws:kms:eu-west-1:123456789012:key/<key-id>`: a KMS key is regional, so it has both region and account.',
      },
      {
        t: 'table', title: 'ARN anatomy: arn:partition:service:region:account-id:resource', rowHead: true,
        cols: ['Part', 'Meaning', 'Example'],
        rows: [
          ['`arn`', 'Fixed prefix', '`arn`'],
          ['partition', 'Which AWS "world": `aws` (standard), `aws-cn` (China), `aws-us-gov` (GovCloud)', '`aws`'],
          ['service', 'Which service owns it', '`s3`, `iam`, `kms`, `ec2`'],
          ['region', 'Region of the resource. **Empty** for global services such as IAM and for S3 buckets', '`eu-west-1`'],
          ['account-id', '12-digit account that owns it. **Empty** for S3 buckets', '`123456789012`'],
          ['resource', 'Type and name of the thing (the exact layout varies by service), e.g. `user/alice`, `key/<id>`, `instance/<id>`', '`role/AuditRole`'],
        ],
      },

      /* 5. account + root */
      {
        t: 'text', title: 'The AWS account and the root user',
        md: 'An **AWS account** is the basic container for resources and the billing boundary. When you create it you sign in with the **root user** (the email address used to sign up). The root user has **complete, unrestricted access** to everything in the account, and **IAM policies cannot be used to limit it**. (One exception: in an AWS Organizations *member* account, an **SCP** does restrict the root user. The management account is never restricted by SCPs.) Because of that, day to day work is done through IAM identities, and the root user is locked away with MFA.',
      },
      {
        t: 'compare', title: 'Actions only the root user can perform (your notes, checked)',
        cols: ['Your notes say', 'Verdict', 'What AWS documents'],
        rows: [
          ['Change or recover the **root password**', '**Yes** (standalone accounts)', 'Changing the root **email**, **password** and **access keys** needs root. Recovery runs through the root email inbox.'],
          ['**Change billing information**', '**Not root-only**', 'Contact information, alternate contacts and payment currency preference do **not** need root. Your notes\' bracket is right: once IAM access to billing is activated and policies are attached, IAM can do it. AWS only says "some Billing tasks" are root-only.'],
          ['**Close the AWS account**', '**Yes** (standalone accounts)', 'In an Organization the management account (or a delegated administrator) can close member accounts. Reopening a closed standalone account also needs root.'],
          ['**Change support plans**', '**Not on AWS\'s list**', 'Not in the IAM User Guide\'s list of root-only tasks. AWS Control Tower\'s documentation says it can be done by root **or** an IAM user with the right permissions. Do not rely on this one.'],
          ['Manage some **account-level contacts**', '**Not root-only**', 'Account name, contact information and alternate contacts do not require root.'],
          ['**Enable / disable root MFA**', '**Practically yes, not a listed task**', 'Root MFA is managed from the root user\'s own security credentials, so you sign in as root. It is not a separate item on AWS\'s list. With Organizations **centralized root access** the management account can remove member-account root credentials, including MFA.'],
          ['View or download certain **tax documents**', '**Narrower than the notes**', 'AWS says "certain tax **invoices**": an IAM user with `aws-portal:ViewBilling` can view and download VAT invoices from AWS Europe, but not those from AWS Inc. or AISPL.'],
        ],
      },
      {
        t: 'callout', kind: 'gap', title: 'What AWS\'s list actually contains (not in your notes yet)',
        md: 'The IAM User Guide\'s list of tasks that **require root** also includes:\n\n- **Activate IAM access to the Billing and Cost Management console** (see the checklist below).\n- **Restore IAM user permissions** when the only IAM administrator revoked their own.\n- **Enable MFA Delete** on an S3 bucket (see D4 Object Lock, versioning and MFA Delete).\n- **Edit or delete an S3 bucket policy** (or an **SQS** resource policy) that **denies all principals**. Older material says "invalid VPC ID or endpoint ID".\n- Reopen a closed standalone account, register as a Reserved Instance Marketplace seller, sign up for AWS GovCloud (US), and recover an unmanageable KMS key through AWS Support.\n- A "create a CloudFront key pair" item shows up in older material; it is **not** on the current list (use key groups).\n\n**Organizations (centralized root access):** the management account or a delegated administrator for IAM can remove a member account\'s root credentials and perform some privileged tasks on it (delete a deny-all S3 bucket policy or SQS policy, allow root password recovery). Accounts **created in** Organizations have **no root credentials** by default.\n\nRule of thumb: if the question says "the only IAM admin removed their own permissions" or "a bucket policy denies everyone", the answer is **sign in as root** (or a privileged task from the management account).',
      },
      {
        t: 'flow', title: 'First-day account checklist (your notes)',
        steps: [
          { label: 'Activate IAM access to billing', detail: 'Switched on while signed in as **root**. This setting alone **does not** give anyone billing permissions: you must **also attach IAM policies** to the users or roles that need the Billing and Cost Management console.' },
          { label: 'Set up MFA (2FA) on the root user', detail: 'The root user cannot be restricted by IAM, so MFA is its main protection. Then stop using root for daily work.' },
          { label: 'Set billing preferences', detail: 'PDF invoices, **Free Tier alerts**, and **CloudWatch billing alerts**. Billing metrics are published only in **us-east-1**, so create billing alarms there.' },
          { label: 'Create a budget', detail: 'A budget warns you when spend or forecast crosses a threshold, so a leaked key running crypto-miners is noticed sooner (billing data lags by hours, so it is a safety net, not real-time detection).' },
        ],
      },

      /* 6. IAM recap */
      {
        t: 'diagram', title: 'IAM in one picture: identify, authenticate, authorise',
        caption: 'Press **▶ Step** to walk through it. D4 covers every part in depth.',
        spec: {
          cols: 5, rows: 2,
          groups: [{ x: 1, y: 0, w: 2, h: 1, kind: 'account', label: 'Your AWS account · IAM' }],
          nodes: [
            { id: 'who', x: 0, y: 0, label: 'Principal', sub: 'person · app · AWS service', kind: 'actor', note: 'The "who" making a request: a user, a role session, or an AWS service acting for you.' },
            { id: 'authn', x: 1, y: 0, label: 'Authenticate', sub: 'prove who you are', kind: 'd4', note: 'Done with **credentials**: password + MFA, an access key, or temporary STS credentials.' },
            { id: 'authz', x: 2, y: 0, label: 'Authorise', sub: 'policies decide', kind: 'gate', note: 'Policies attached to the user, group or role say what is **allowed or denied**. Default is deny.' },
            { id: 'res', x: 3, y: 0, label: 'AWS resource', sub: 'S3 · EC2 · KMS', kind: 'store', shape: 'cyl', note: 'Allowed requests reach the resource. Denied requests stop at the policy check.' },
            { id: 'cred', x: 0, y: 1, label: 'Credentials', sub: 'password · key · token', kind: 'key', shape: 'pill', note: 'What the principal presents to prove its identity.' },
          ],
          edges: [
            { from: 'cred.t', to: 'who.b', style: 'key', n: 1, say: 'The principal holds **credentials** (a password, an access key, or temporary credentials).' },
            { from: 'who', to: 'authn', n: 2, label: 'request', say: 'IAM **authenticates**: "prove you are who you claim to be."' },
            { from: 'authn', to: 'authz', n: 3, say: 'IAM **authorises**: it evaluates the policies. Anything not explicitly allowed is denied.' },
            { from: 'authz', to: 'res', style: 'ok', n: 4, label: 'allowed', say: 'If allowed, the request reaches the **resource**.' },
          ],
        },
      },
      {
        t: 'compare', title: 'The four building blocks (your notes)',
        cols: ['Block', 'What it is', 'Remember'],
        rows: [
          ['**User**', 'Identity for a **human or application** that needs access to your account', 'One username and password; **can have multiple access keys** (at most 2 at a time)'],
          ['**Group**', 'Collection of related users (development team, finance, HR)', 'Attach policies once to the group instead of to each person'],
          ['**Role**', 'Used by **AWS services**, or to grant **external access** to your account', 'Gives temporary credentials; no password or long-term key'],
          ['**Policy**', 'Document that allows or denies actions', 'Identity policies are attached to a **user, group or role**; resource-based policies are attached to a **resource**'],
        ],
      },
      {
        t: 'facts', title: 'IAM facts to carry into D4 (your notes)',
        items: [
          '**IAM is free** and a **global** service: it applies to every Region.',
          'IAM manages **identities** (create, modify, delete users and roles), then **authenticates** and **authorises** them.',
          'IAM controls identities **in its own account**. It has **no direct control** over external accounts or users.',
          'Separate access per person or app matters: if everyone shares the same access, **one leaked credential is a disaster**.',
          'Deeper dives: see **D4 IAM identities**, **policy evaluation** and **roles and STS** topics.',
        ],
      },

      /* 7. policy anatomy */
      {
        t: 'callout', kind: 'gap', title: 'Anatomy of a policy statement',
        md: 'A policy is a list of **statements**. Each statement answers: *Allow or deny* (`Effect`) *which operations* (`Action`) *on which resources* (`Resource`), optionally *only when* (`Condition`). Policies that attach **to a resource** (bucket policy, key policy, role trust policy) also say *who* (`Principal`).\n\n- `Effect`: `Allow` or `Deny`. An **explicit Deny always wins**.\n- `Action`: the API operations, like `s3:GetObject`. Wildcards allowed (`s3:*`). `NotAction` means "everything except these": with `Allow` it grants all the *other* actions (it does not deny the listed ones), so it is mostly used with `Deny`.\n- `Resource`: an ARN or list of ARNs (`NotResource` is the "everything except" form).\n- `Principal`: who. Used **only in resource-based policies** (including role trust policies). Not used in identity policies, where the attached identity is the principal.\n- `Condition`: optional tests, e.g. source IP, MFA present, tag value.',
      },
      {
        t: 'code', lang: 'json', title: 'A tiny identity policy',
        code: '{\n  "Version": "2012-10-17",\n  "Statement": [{\n    "Effect": "Allow",\n    "Action": "s3:GetObject",\n    "Resource": "arn:aws:s3:::example-bucket/*"\n  }]\n}',
        caption: 'Reads: this identity may download objects from example-bucket. No `Principal` because it is attached to an identity.',
      },

      /* 8. credential types */
      {
        t: 'compare', title: 'Credential types: what proves who you are',
        cols: ['Credential', 'What it consists of', 'Lifetime', 'Typically used for'],
        rows: [
          ['**Password** (+ MFA)', 'Username + password; MFA code as second factor', 'Until changed', 'A human signing in to the **console**. An IAM user has only **one** password.'],
          ['**Access key** (long-term)', '**Access Key ID** + **Secret Access Key**', 'Until you delete or rotate it', 'CLI, SDK or scripts. The secret is shown **once only**: download it then, or create a new key. A user can have **multiple** keys (at most 2).'],
          ['**Temporary credentials** (STS)', 'Access key ID + secret + **session token**', 'Expire automatically', 'Roles, federation, EC2 instance roles, Lambda. **Preferred** over long-term keys.'],
        ],
      },
      {
        t: 'callout', kind: 'memo', title: 'Why roles beat access keys',
        md: 'Long-term access keys never expire on their own, so a leaked one stays dangerous until someone finds it. A role hands out **short-lived credentials** that rotate automatically. Exam rule of thumb: **roles and temporary credentials beat IAM users and long-term keys** (Golden Rules, rule 4). Never create access keys for the root user.',
      },

      /* 9. vocabulary */
      {
        t: 'table', title: 'Security vocabulary in plain words', rowHead: true,
        cols: ['Term', 'Plain meaning', 'Example'],
        rows: [
          ['**Defence in depth**', 'Several independent layers, so one failure does not expose everything', 'NACL + security group + IAM + encryption'],
          ['**Least privilege**', 'Give only the permissions needed for the task, nothing more', 'A role that can read one bucket, not `s3:*`'],
          ['**Preventive control**', 'Stops the bad thing from happening', 'IAM policies, SCPs, security groups and NACLs, WAF'],
          ['**Detective control**', 'Notices it happened or is misconfigured', 'CloudTrail, GuardDuty, AWS Config, Security Hub'],
          ['**Corrective control**', 'Fixes or contains it afterwards', 'EventBridge + Lambda, SSM Automation, revoking sessions'],
          ['**Encryption at rest**', 'Data is encrypted while stored', 'SSE-KMS on S3, encrypted EBS volumes'],
          ['**Encryption in transit**', 'Data is encrypted while moving over a network', 'TLS / HTTPS'],
          ['**Control plane**', 'API calls that create, change, delete or describe resources', '`RunInstances`, `PutBucketPolicy` (CloudTrail **management** events)'],
          ['**Data plane**', 'Calls that use a resource and its data', '`GetObject` on S3 (CloudTrail **data** events, off by default)'],
          ['**Principal**', 'The entity making a request', 'A user, a role session, an AWS service'],
          ['**Trust boundary**', 'A line where the level of trust changes; crossing it needs checks', 'Internet to VPC, one account to another'],
        ],
      },

      /* 10. map */
      {
        t: 'mindmap', title: 'Where do I go next? The six exam domains',
        center: 'SCS-C03',
        branches: [
          { label: 'D1 Detection', children: [{ label: 'GuardDuty', note: 'Finds active threats. Detects only.' }, { label: 'CloudTrail + logs', note: 'API history, Flow Logs, CloudWatch.' }, { label: 'Security Hub', note: 'Aggregates findings and scores posture.' }, 'Macie · Inspector', { label: 'WAF', note: 'In this dashboard the WAF topic is under D1. It protects edge and web entry points, so it also matters for D3.' }] },
          { label: 'D2 Incident Response', children: [{ label: 'EventBridge → fix', note: 'Findings trigger SNS or Lambda.' }, { label: 'Detective', note: 'Root cause and blast radius.' }, 'Isolate · revoke sessions', 'Forensics'] },
          { label: 'D3 Infrastructure Security', children: ['VPC · SG · NACL', 'VPC endpoints', { label: 'CloudFront · Shield', note: 'Edge protection and DDoS defence.' }, 'Network Firewall'] },
          { label: 'D4 IAM', children: [{ label: 'Policy evaluation', note: 'Explicit deny, then allow, then implicit deny.' }, 'Roles · STS', 'Federation · Identity Center', 'Cognito · S3 access'] },
          { label: 'D5 Data Protection', children: [{ label: 'KMS', note: 'The key policy must allow access: IAM alone is not enough.' }, 'CloudHSM', 'Secrets Manager', 'RDS · DynamoDB · TLS'] },
          { label: 'D6 Governance', children: [{ label: 'Organizations + SCPs', note: 'Guardrails that only limit.' }, 'Control Tower', { label: 'AWS Config', note: 'Configuration history and rules.' }, 'CloudFormation'] },
        ],
      },
      {
        t: 'table', title: 'Domain map and where to practise', rowHead: true,
        cols: ['Domain', 'It tests', 'Weight', 'Practise in this dashboard'],
        rows: [
          ['**D1 Detection**', 'Logging, monitoring, and finding threats and misconfigurations', '16%', 'CloudWatch, CloudTrail, Flow Logs, WAF, Security Lake, GuardDuty, Security Hub, Inspector and Macie, Artifact'],
          ['**D2 Incident Response**', 'Reacting to findings, containing and investigating', '14%', 'IR lifecycle, automated response, revoking credentials, compromised EC2, Detective, Acceptable Use Policy'],
          ['**D3 Infrastructure Security**', 'Network and edge protection, compute hardening', '18%', 'VPC, SG vs NACL, endpoints, VPN, Direct Connect, DNS, CloudFront, Shield, Network Firewall, Firewall Manager, EBS, patching'],
          ['**D4 Identity and Access Management**', 'Who can do what: policies, roles, federation', '20%', 'Identities, policies, roles, STS, evaluation logic, boundaries, federation, Cognito, Identity Center, S3 access, IMDS'],
          ['**D5 Data Protection**', 'Encryption, keys, secrets, data services', '18%', 'KMS, CloudHSM, S3 encryption, envelope encryption, Secrets Manager, RDS, ELB and TLS, GenAI'],
          ['**D6 Security Foundations and Governance**', 'Multi-account control, compliance, infrastructure as code', '14%', 'Organizations, SCPs, Control Tower, Config, Service Catalog, RAM, Trusted Advisor, CloudFormation'],
        ],
      },

      /* 11. decision */
      {
        t: 'decision', title: 'Which kind of identity or credential should I use?', start: 'root',
        nodes: {
          root: { q: 'Who or what needs access?', opts: [{ l: 'A person using the console or CLI', to: 'human' }, { l: 'An application running on AWS (EC2, Lambda, ECS)', to: 'a_role' }, { l: 'Something running outside AWS', to: 'a_out' }, { l: 'Another AWS account', to: 'a_x' }, { l: 'Customers of my app', to: 'a_cog' }] },
          human: { q: 'Is there a central workforce directory or SSO?', opts: [{ l: 'Yes: company identity provider', to: 'a_ic' }, { l: 'No, one small account', to: 'a_user' }] },
          a_ic: { answer: 'IAM Identity Center (federation)', why: 'Single sign-on with temporary credentials into many accounts. Covered in D4.' },
          a_user: { answer: 'IAM user with MFA, in a group', why: 'Password for the console, MFA enabled, permissions through **group** policies. Use access keys only if the CLI is genuinely required. (AWS\'s current guidance prefers Identity Center even here, using its built-in directory; the IAM user is the simple fallback your notes describe.)' },
          a_role: { answer: 'An IAM role (instance profile, execution role or task role)', why: 'Temporary credentials delivered automatically; **no access keys on the instance**.' },
          a_out: { answer: 'Temporary credentials via a role if at all possible', why: 'A long-term **access key** is the last resort: it never expires on its own and is the usual source of leaks. (IAM Roles Anywhere can swap a certificate from your own CA for temporary credentials.)' },
          a_x: { answer: 'Cross-account role', why: 'The other account **assumes a role in your account** that trusts it. Same idea as any role: temporary credentials, no shared passwords.' },
          a_cog: { answer: 'Amazon Cognito', why: 'Customer identity: user pools sign users in, identity pools give them AWS credentials. Not IAM users.' },
        },
      },

      /* practice rows */
      {
        t: 'scenarios', title: 'Scenario → answer',
        rows: [
          ['Who must patch the guest operating system of an EC2 instance?', '**You** (customer). AWS patches the host. For RDS, AWS patches the underlying OS and you control when engine upgrades happen.'],
          ['The only IAM administrator removed their own permissions, and nobody can manage IAM', '**Sign in as the root user** and restore the IAM permissions.'],
          ['IAM access to billing is activated, but an admin still sees "access denied" on the Billing console', '**Attach IAM billing policies** to the user or role. Activation alone grants nothing.'],
          ['A policy needs to name one specific S3 object', 'Use its **ARN**: `arn:aws:s3:::bucket/key`. No region or account in S3 ARNs.'],
          ['An app on EC2 must call AWS APIs with no long-lived secrets stored', '**IAM role** (instance profile) giving temporary credentials.'],
          ['A developer lost the secret access key shown at creation', 'It cannot be shown again. **Create a new key** and delete the old one.'],
          ['Security tool must run in every Region you use', 'Most services are **regional**: enable per Region (IAM and Organizations are global).'],
          ['An ACM certificate must be used on a CloudFront distribution', 'Request or import it in **us-east-1**.'],
        ],
      },
      {
        t: 'traps', title: 'Common beginner traps',
        items: [
          ['"Activating IAM billing access lets my admins see billing"', 'It only unlocks the console. They still need **IAM policies**.'],
          ['"I can restrict the root user with an IAM policy"', 'IAM policies cannot limit root. Protect it with **MFA** and avoid using it. (An **SCP** can restrict the root user of a member account.)'],
          ['"IAM users in one Region can\'t be used in another"', 'IAM is **global**: one set of identities for every Region.'],
          ['"AWS secures my S3 data, so I do not need to configure anything"', 'AWS secures the **service**. Bucket policies, encryption setting and public access are **yours**.'],
          ['"A user can have only one access key"', 'A user can have **multiple access keys** (at most 2), but only one password.'],
          ['"I can download the secret access key again later"', 'It is available **once**, at creation.'],
          ['"The bucket ARN in `Resource` also covers the objects"', 'Object actions need `arn:aws:s3:::bucket/*`; bucket actions such as `s3:ListBucket` need `arn:aws:s3:::bucket`.'],
        ],
      },
      { t: 'source', files: ['0. AWS Fundamentals.md'], sections: ['AWS Basics', 'Key things to setup', 'IAM Basics', 'Critical Actions Only Root User Can Perform', 'IAM Access Key'] },
    ],
  });

  SCS.registerExtra({
    cards: [
      { domain: 'd6', q: 'Shared responsibility: what is "security OF the cloud"?', a: 'AWS: hardware, data centres, global network and the software of managed services.' },
      { domain: 'd6', q: 'Shared responsibility: what is "security IN the cloud"?', a: 'You: data, identities and permissions, network configuration, and anything you install or configure.' },
      { domain: 'd6', q: 'Who patches the OS of an RDS instance vs an EC2 instance?', a: 'RDS: AWS patches the OS (you choose maintenance windows and engine upgrades). EC2 guest OS: you.' },
      { domain: 'd6', q: 'Is IAM global or regional?', a: 'Global: one set of users, roles and policies applies to every Region. It is also free.' },
      { domain: 'd6', q: 'Name the global services from the Foundations page.', a: 'IAM, AWS Organizations, Route 53 and CloudFront. (S3 has global bucket names but regional data.)' },
      { domain: 'd6', q: 'What scope does AWS WAF use for a CloudFront distribution, and where is the web ACL created?', a: 'Scope CLOUDFRONT (global), created in us-east-1. For an ALB or API Gateway the scope is REGIONAL, in that Region.' },
      { domain: 'd6', q: 'In which Region must an ACM certificate for CloudFront be?', a: 'us-east-1. ACM is regional; an ALB uses a certificate from its own Region.' },
      { domain: 'd6', q: 'What is an Availability Zone?', a: 'One or more isolated data centres inside a Region, linked to the other AZs by fast private links.' },
      { domain: 'd6', q: 'ARN format?', a: 'arn:partition:service:region:account-id:resource. IAM ARNs have an empty region; S3 bucket and object ARNs have an empty region and account.' },
      { domain: 'd6', q: 'Which elements make up a policy statement?', a: 'Effect, Action, Resource, Condition (optional), and Principal only in resource-based policies (including trust policies).' },
      { domain: 'd6', q: 'Which policies include a Principal element?', a: 'Resource-based policies (bucket, key policies) and role trust policies. Identity policies do not.' },
      { domain: 'd6', q: 'Can IAM policies restrict the root user?', a: 'No. Protect root with MFA and avoid it for daily work. (An SCP can restrict the root user of an Organizations member account.)' },
      { domain: 'd6', q: 'Activate IAM access to billing: is that enough for an IAM admin to see billing?', a: 'No. You must also attach the required IAM policies to the users or roles. (Activating it needs the root user.)' },
      { domain: 'd6', q: 'First-day account checklist?', a: 'Activate IAM billing access (and attach policies), set up MFA, set billing preferences (PDF invoice, Free Tier alerts, CloudWatch billing alerts), create a budget.' },
      { domain: 'd6', q: 'Name root-only tasks that AWS lists.', a: 'Change root email/password/access keys (standalone account), close the account, restore IAM permissions, activate IAM billing access, enable S3 MFA Delete, fix a deny-all S3 bucket or SQS policy, view certain tax invoices.' },
      { domain: 'd6', q: 'Which items in the notes\' root-only list are NOT root-only?', a: 'Changing contact details and billing settings like payment currency, and (per AWS\'s list) support-plan changes. Tax documents are narrower: certain tax invoices only.' },
      { domain: 'd6', q: 'Who or what is an IAM user for? And a role?', a: 'User: a human or application needing access to the account. Role: for AWS services or external access, with temporary credentials.' },
      { domain: 'd6', q: 'How many access keys and passwords can an IAM user have?', a: 'Multiple access keys (at most 2), but only one username and password.' },
      { domain: 'd6', q: 'When can you download a secret access key?', a: 'Once, at creation. After that you can only create a new key.' },
      { domain: 'd6', q: 'What makes up temporary STS credentials?', a: 'Access key ID + secret access key + session token. They expire automatically.' },
      { domain: 'd6', q: 'Preventive vs detective vs corrective control?', a: 'Preventive stops it (SCP, WAF). Detective notices it (GuardDuty, Config). Corrective fixes it (EventBridge + Lambda).' },
      { domain: 'd6', q: 'Control plane vs data plane?', a: 'Control plane: API calls that manage resources (management events). Data plane: calls that use the data, such as S3 GetObject (data events).' },
      { domain: 'd6', q: 'Authenticate vs authorise?', a: 'Authenticate: prove who you are. Authorise: decide what that identity may do.' },
    ],
    matching: [
      {
        domain: 'd6', title: 'Foundations: credential type → description',
        pairs: [
          ['Password + MFA', 'Human console sign-in; one per IAM user'],
          ['Access key (long-term)', 'Key ID + secret, shown once, never expires on its own'],
          ['STS temporary credentials', 'Key ID + secret + session token, expires automatically'],
          ['IAM role', 'Identity with no password or key of its own, assumed by services or other accounts'],
          ['Root user', 'Account owner that IAM policies cannot restrict; protect with MFA'],
        ],
      },
      {
        domain: 'd6', title: 'Foundations: global vs regional vs root-only',
        pairs: [
          ['IAM', 'Global, one set per account, free'],
          ['KMS key', 'Regional'],
          ['S3 bucket name', 'Unique across accounts, data stays in one Region'],
          ['ACM certificate for CloudFront', 'Must be in us-east-1'],
          ['Activate IAM access to the Billing console', 'Only the root user can do this'],
          ['Create an IAM user', 'An IAM admin can do this (no root needed)'],
        ],
      },
    ],
  });
})();
