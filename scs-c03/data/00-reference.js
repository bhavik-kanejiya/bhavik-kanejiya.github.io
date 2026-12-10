/* ============================================================
   00-reference.js — cross-cutting content (not owned by one domain)
   Home diagram · Service periodic table · Strategy · Lookalikes ·
   Troubleshooting · Numbers · Golden rules  (+ extra flashcards / drills)
   Source: 7.1 Exam Quick Recap.md, 7.2 Exam Techniques.md
   ============================================================ */
(function () {
  'use strict';

  /* ------------------------------------------------------------
     Periodic table of AWS security services
     sym · name · cat · domain · job · tell
     ------------------------------------------------------------ */
  SCS.registerServices([
    { sym: 'Gd', name: 'GuardDuty', cat: 'Detect', domain: 'd1', job: 'Detects **active threats**: compromised instances, stolen credentials, crypto-mining.', tell: 'ML + threat intel on CloudTrail, Flow Logs, DNS. **Detects only.** Regional → enable everywhere, delegated admin.' },
    { sym: 'In', name: 'Inspector', cat: 'Detect', domain: 'd1', job: 'Finds **vulnerabilities (CVEs)** and unintended network exposure.', tell: 'EC2 (SSM Agent or agentless), ECR images, Lambda.' },
    { sym: 'Mc', name: 'Macie', cat: 'Detect', domain: 'd1', job: 'Finds **sensitive data** (PII, credentials) in S3.', tell: '**S3 only.** Policy findings (risky bucket settings) ≠ sensitive data findings (content). Custom data identifiers.' },
    { sym: 'Sh', name: 'Security Hub', cat: 'Detect', domain: 'd1', job: '**Aggregates findings** (ASFF) from many services and scores posture (FSBP, CIS, PCI, NIST).', tell: 'Needs **AWS Config** recording. Regional, not retroactive, cross-Region aggregation. Renamed Security Hub CSPM in 2025.' },
    { sym: 'Sl', name: 'Security Lake', cat: 'Detect', domain: 'd1', job: '**Stores** raw logs and findings in a data lake you own, normalised to OCSF.', tell: 'Storage, not prioritisation. OCSF = schema (not a service).' },
    { sym: 'Tr', name: 'CloudTrail', cat: 'Detect', domain: 'd1', job: 'Records **API calls**: who, what, when, from where.', tell: '~5 min delay. Event History = 90 days. **Data events off by default.** Organization trail + SCP to protect it.' },
    { sym: 'Cw', name: 'CloudWatch', cat: 'Detect', domain: 'd1', job: 'Metrics, logs and alarms.', tell: 'Memory/disk need the **CloudWatch agent**. Metric filter → alarm → SNS. Subscription filters ship logs onward.' },
    { sym: 'Fl', name: 'VPC Flow Logs', cat: 'Detect', domain: 'd1', job: 'Metadata of **accepted/rejected** connections.', tell: 'Not real time; never captures IMDS, DNS server, DHCP. ACCEPT in + REJECT out → **NACL**.' },
    { sym: 'At', name: 'Athena', cat: 'Detect', domain: 'd1', job: 'Serverless **SQL over logs in S3**.', tell: 'Glue crawler builds the tables; Lake Formation for row/column control.' },
    { sym: 'Cg', name: 'AWS Config', cat: 'Govern', domain: 'd6', job: 'Records **resource configuration** over time and evaluates rules.', tell: 'Detective control. Remediate via **SSM Automation**. Security Hub and Firewall Manager depend on it.' },
    { sym: 'Dt', name: 'Detective', cat: 'Respond', domain: 'd2', job: '**Investigates** a finding: root cause, blast radius, "what else did this IP touch?"', tell: 'Behaviour graph, 1 year of data. Older material: GuardDuty on for **48 h** first (AWS dropped that rule in 2024).' },
    { sym: 'Eb', name: 'EventBridge', cat: 'Respond', domain: 'd2', job: 'Routes events to targets: the **glue of automated response**.', tell: 'Finding → EventBridge → SNS (notify) or Lambda / Step Functions (fix). Security services don\'t email you directly.' },
    { sym: 'Ss', name: 'Systems Manager', cat: 'Protect', domain: 'd3', job: 'Session Manager, Patch Manager, Automation, Run Command.', tell: 'Shell with **no inbound ports**, IAM-controlled, logged. Needs agent + instance role + route to SSM.' },
    { sym: 'Wf', name: 'WAF', cat: 'Network', domain: 'd3', job: 'Layer-7 filtering: SQLi, XSS, bad IPs, geo, **rate limits**.', tell: 'CloudFront, ALB, API GW, AppSync, Cognito. **Not NLB/EC2.** Test rules in **Count** mode first.' },
    { sym: 'Sd', name: 'Shield', cat: 'Network', domain: 'd3', job: 'DDoS protection. Standard = free L3/L4. Advanced = L7 + response team + cost protection.', tell: 'Advanced: $3,000/month, 1-year commit; must **add protection** to each resource.' },
    { sym: 'Nf', name: 'Network Firewall', cat: 'Network', domain: 'd3', job: 'Stateful inspection, IPS signatures, domain allow-lists for **VPC traffic**.', tell: 'Needs **route table** changes. Stateless "pass" skips stateful rules (use forward).' },
    { sym: 'Df', name: 'DNS Firewall', cat: 'Network', domain: 'd3', job: 'Blocks the **DNS lookup** of bad domains (Route 53 Resolver).', tell: 'Custom DNS servers bypass the Resolver and so bypass this.' },
    { sym: 'Fm', name: 'Firewall Manager', cat: 'Govern', domain: 'd3', job: 'Pushes WAF / Shield / Network Firewall / DNS Firewall / SG policies to **every account**.', tell: 'Needs Organizations + **Config**.' },
    { sym: 'Sg', name: 'Security Group', cat: 'Network', domain: 'd3', job: 'Instance (ENI) firewall: **stateful, allow-only**.', tell: 'Reference other SGs; self-reference for clusters. Can\'t deny.' },
    { sym: 'Na', name: 'NACL', cat: 'Network', domain: 'd3', job: 'Subnet firewall: **stateless, allow + deny**, lowest rule number wins.', tell: 'Needs **ephemeral ports 1024–65535** for replies. Cuts open connections immediately.' },
    { sym: 'Vx', name: 'VPC Endpoints', cat: 'Network', domain: 'd3', job: 'Private access to AWS services: **Gateway** (S3, DynamoDB) and **Interface** (PrivateLink).', tell: 'Endpoint policies. Interface needs Private DNS. Gateway endpoints are free.' },
    { sym: 'Fr', name: 'CloudFront', cat: 'Network', domain: 'd3', job: 'CDN with TLS, **OAC**, signed URLs/cookies, geo restriction, field-level encryption.', tell: 'ACM certs must be in **us-east-1**. Lambda@Edge too.' },
    { sym: 'Ac', name: 'ACM', cat: 'Data', domain: 'd3', job: 'Issues and renews **TLS certificates**; with an ALB / CloudFront the private key stays in ACM (public certs are non-exportable unless you opt in).', tell: 'Imported certs **don\'t auto-renew**.' },
    { sym: 'Ia', name: 'IAM', cat: 'Identity', domain: 'd4', job: 'Users, roles, policies: **who can do what**.', tell: 'Explicit deny > allow > implicit deny. Same account: identity OR resource. Cross-account: both.' },
    { sym: 'St', name: 'STS', cat: 'Identity', domain: 'd4', job: 'Issues **temporary credentials** for roles and federation.', tell: '15 min – 12 h (default 1 h). Role chaining = 1 h max.' },
    { sym: 'Ic', name: 'Identity Center', cat: 'Identity', domain: 'd4', job: 'Workforce **SSO** across accounts and apps (SAML/OIDC, permission sets).', tell: 'Central workforce identity; replaces per-account IAM users.' },
    { sym: 'Co', name: 'Cognito', cat: 'Identity', domain: 'd4', job: 'Customer identity: **User pools** (sign-in) and **Identity pools** (AWS credentials).', tell: 'User pool = authentication, identity pool = authorisation to AWS.' },
    { sym: 'Aa', name: 'Access Analyzer', cat: 'Identity', domain: 'd4', job: 'Finds **external and unused access**; validates policies; generates least-privilege policies.', tell: 'Known gap in your notes: skills 4.2.4 / 4.2.5.' },
    { sym: 'Km', name: 'KMS', cat: 'Data', domain: 'd5', job: 'Managed **encryption keys**; envelope encryption; key policies and grants.', tell: '**Key policy first.** 4 KB direct limit. AWS managed keys can\'t be shared cross-account. Deletion wait 7–30 days.' },
    { sym: 'Hs', name: 'CloudHSM', cat: 'Data', domain: 'd5', job: 'Dedicated **single-tenant HSM** you control (FIPS 140 Level 3).', tell: 'You manage the keys and HA. KMS custom key store can sit on top.' },
    { sym: 'Sx', name: 'Secrets Manager', cat: 'Data', domain: 'd5', job: 'Stores and **rotates** secrets (DB creds, API keys).', tell: 'Rotation Lambda needs a network path to the DB and to Secrets Manager. 7–30 day recovery window.' },
    { sym: 'Bg', name: 'Bedrock Guardrails', cat: 'Data', domain: 'd5', job: 'Content and sensitive-info filters for **GenAI** apps.', tell: 'PII masking, denied topics, prompt-attack filters.' },
    { sym: 'Or', name: 'Organizations', cat: 'Govern', domain: 'd6', job: 'Multi-account structure with **SCPs** (and RCPs).', tell: 'SCPs limit, never grant. Don\'t affect the management account. OU nesting: 5 levels.' },
    { sym: 'Ct', name: 'Control Tower', cat: 'Govern', domain: 'd6', job: 'Landing zone with **guardrails** (preventive SCP, detective Config).', tell: 'Account Factory for baseline accounts.' },
    { sym: 'Ra', name: 'RAM', cat: 'Govern', domain: 'd6', job: 'Shares resources (subnets, TGW, …) across accounts.', tell: 'Use **AZ IDs** to match AZs across accounts.' },
    { sym: 'Ta', name: 'Trusted Advisor', cat: 'Govern', domain: 'd6', job: 'Account-wide **best-practice checks**: open ports, public snapshots, root MFA.', tell: 'Full checks need Business/Enterprise support.' },
    { sym: 'Ar', name: 'Artifact', cat: 'Govern', domain: 'd1', job: 'AWS\'s **own** compliance reports (SOC, PCI) and the HIPAA BAA.', tell: 'AWS\'s side of shared responsibility only. Audit Manager = evidence about *your* account.' },
    { sym: 'Cf', name: 'CloudFormation', cat: 'Govern', domain: 'd6', job: 'Infrastructure as code: repeatable, reviewable security baselines.', tell: 'Stack roles, change sets, DeletionPolicy, custom resources.' },
  ]);

  /* ------------------------------------------------------------
     HOME — big-picture diagram
     ------------------------------------------------------------ */
  SCS.registerPage('home', {
    blocks: [
      {
        t: 'diagram', title: 'The big picture: one request, six domains',
        caption: 'Click any node for the exam angle. **Top row** is the data path (prevent). **Middle** is identity. **Bottom** is detect → respond, with governance underneath.',
        spec: {
          cols: 6, rows: 4,
          groups: [
            { x: 0, y: 0, w: 6, h: 1, kind: 'secure', label: 'PREVENT · D3 infrastructure · D5 data' },
            { x: 0, y: 2, w: 6, h: 1, kind: 'region', label: 'DETECT (D1) → RESPOND (D2)' },
            { x: 0, y: 3, w: 6, h: 1, kind: 'account', label: 'GOVERN (D6) · every account, every region' },
          ],
          nodes: [
            { id: 'user', x: 0, y: 0, label: 'Client', sub: 'internet', kind: 'actor', icon: '🌐', note: 'Everything starts untrusted. Layers below assume the one before can fail (defence in depth).' },
            { id: 'edge', x: 1, y: 0, label: 'Edge', sub: 'CloudFront · WAF · Shield', kind: 'd3', note: '**WAF** = L7 rules (SQLi, XSS, rate limit). **Shield** = DDoS. **CloudFront** terminates TLS (ACM cert in us-east-1) and hides the origin (OAC).' },
            { id: 'vpc', x: 2, y: 0, label: 'VPC filters', sub: 'NACL → Security group', kind: 'd3', note: 'NACL is stateless and, of the two, the only one that can **deny** an IP. Security groups are stateful and allow-only. NACL is evaluated before the SG inbound.' },
            { id: 'app', x: 3, y: 0, label: 'Workload', sub: 'EC2 · Lambda · ECS', kind: 'service', note: 'Admin access via **Session Manager** (no inbound ports). Instance gets a **role**, never access keys.' },
            { id: 'kms', x: 4, y: 0, label: 'KMS key', sub: 'key policy first', kind: 'd5', shape: 'pill', note: 'IAM allow is not enough: the **key policy** must trust the principal. AWS managed keys can\'t be shared cross-account.' },
            { id: 'data', x: 5, y: 0, label: 'S3 · RDS · EBS', sub: 'encrypted at rest', kind: 'store', shape: 'cyl', note: 'Same account: identity **or** resource policy. Cross-account: **both** (+ key policy).' },
            { id: 'iam', x: 3, y: 1, label: 'IAM role + STS', sub: 'identity (D4)', kind: 'd4', note: 'Policy evaluation: explicit **deny** > allow > implicit deny. SCPs / boundaries / session policies only **limit**.' },
            { id: 'trail', x: 0, y: 2, label: 'CloudTrail', sub: 'API calls', kind: 'd1', note: 'Data events are **off** by default. ~5 min delay. Org trail + SCP so members can\'t stop it.' },
            { id: 'flow', x: 1, y: 2, label: 'Flow Logs · DNS', sub: 'network metadata', kind: 'd1', note: 'Not real time; metadata only. Packet contents need Traffic Mirroring.' },
            { id: 'gd', x: 2, y: 2, label: 'GuardDuty', sub: 'detects only', kind: 'd1', note: 'Reads its **own copy** of CloudTrail, Flow Logs and DNS: you don\'t need them on. Regional.' },
            { id: 'hub', x: 3, y: 2, label: 'Security Hub', sub: 'aggregate + score', kind: 'd1', note: 'ASFF findings + compliance score. Needs **Config**. Not retroactive.' },
            { id: 'eb', x: 4, y: 2, label: 'EventBridge', sub: 'route finding', kind: 'd2', note: 'Security services don\'t email you: **EventBridge → SNS / Lambda**.' },
            { id: 'fix', x: 5, y: 2, label: 'Lambda · SSM', sub: 'isolate · revoke', kind: 'd2', note: 'Swap SG to isolation SG, deactivate key, **revoke active sessions**. Then **Detective** for root cause.' },
            { id: 'org', x: 1, y: 3, label: 'Organizations + SCP', sub: 'guardrails', kind: 'd6', note: 'SCPs set the **maximum**; never grant. Can\'t restrict the management account.' },
            { id: 'cfg', x: 3, y: 3, label: 'AWS Config', sub: 'config history + rules', kind: 'd6', note: 'Compliance rules feed Security Hub. Remediate with SSM Automation.' },
            { id: 'ct', x: 4, y: 3, label: 'Control Tower', sub: 'landing zone', kind: 'd6', note: 'Preventive guardrails (SCP) + detective guardrails (Config) as a package.' },
          ],
          edges: [
            { from: 'user', to: 'edge', style: 'flow ok', flow: true }, { from: 'edge', to: 'vpc', style: 'ok', flow: true }, { from: 'vpc', to: 'app', style: 'ok', flow: true },
            { from: 'app', to: 'kms', style: 'key', label: 'encrypt' }, { from: 'kms', to: 'data', style: 'key' },
            { from: 'app.b', to: 'iam.t', dir: '<->', label: 'assume role' },
            { from: 'iam.r', to: 'kms.b', style: 'dash key', label: 'kms:Decrypt', lx: 6 },
            { from: 'trail', to: 'gd', style: 'dash' }, { from: 'flow', to: 'gd', style: 'dash' }, { from: 'gd', to: 'hub' }, { from: 'cfg.t', to: 'hub.b', label: 'rules', style: 'dash' },
            { from: 'hub', to: 'eb' }, { from: 'eb', to: 'fix', style: 'danger' },
            { from: 'org', to: 'cfg', style: 'dash', dir: '-', label: 'prevent | detect' },
          ],
        },
      },
    ],
  });

  /* ------------------------------------------------------------
     STRATEGY page
     ------------------------------------------------------------ */
  SCS.registerPage('strategy', {
    title: 'Exam Technique', icon: '🧠', order: 1,
    blurb: 'You said the first practice paper went badly while your notes are strong. That points at technique and recall, not content. This page is the playbook from 7.2 Exam Techniques, made interactive.',
    blocks: [
      { t: 'numbers', title: 'Exam mechanics', items: [['65', 'questions (50 scored + 15 unscored)'], ['170 min', '≈ 2.5 min per question'], ['750/1000', 'pass mark, compensatory'], ['0', 'penalty for guessing: never leave blank'], ['4', 'formats: MC · multi-response · ordering · matching'], ['25/50/25', '% easy / medium / hard']] },
      {
        t: 'flow', title: 'Three-pass strategy', steps: [
          { label: 'Pass 1: bank the easy 25%', detail: 'Answer fast. Low risk of mistakes. **Don\'t** agonise: if you can\'t decide in ~2 minutes, flag it and move on.' },
          { label: 'Pass 2: mediums, flag the hard', detail: 'Give your best answer on the 50% medium questions. **Mark for review** anything that reads as hard.' },
          { label: 'Pass 3: hard ones last', detail: 'Spend the time you saved. Later questions may **remind you** of something important from earlier ones, so don\'t guess until the end.' },
        ],
      },
      {
        t: 'flow', title: 'The 7-step method for any scenario question', steps: [
          { label: 'Rule out the crazy', detail: 'Features that don\'t exist, wrong service category, something a service simply can\'t do. Usually 1–2 answers disappear immediately.' },
          { label: 'Find what matters', detail: 'Highlight services, constraints and **absolute words**: "at all times", "must", "never".' },
          { label: 'Identify the ask + criteria', detail: 'What is actually being asked? Then the **tie-breaker**: cost, security, performance, or effort.' },
          { label: 'Strip answer fluff', detail: 'Wording repeated across every answer means nothing. Compare only what differs.' },
          { label: 'Compare unique keywords', detail: 'Match each answer\'s unique keywords against the scenario keywords. Eliminate what doesn\'t fit.' },
          { label: 'What remains is the answer', detail: 'If two survive, choose quickly using the tie-breaker.' },
          { label: 'Don\'t panic: flag and move', detail: 'A stuck question costs the same as an easy one. Flag it.' },
        ],
      },
      {
        t: 'compare', title: 'Tie-breaker: the overall criteria', cols: ['Criteria', 'Typical wording', 'Usually points toward'], rows: [
          ['**Cost**', '"most cost-effective", "lowest cost"', 'Built-in features and managed services, no extra infrastructure'],
          ['**Security**', '"most secure", "least privilege"', 'Roles over access keys, encryption, the narrowest permissions'],
          ['**Performance**', '"lowest latency", "highest throughput"', 'Caching, edge services, the right instance/storage type'],
          ['**Effort / time**', '"least operational overhead", "minimal changes", "as quickly as possible"', 'Native integrations, managed services, **no custom code**'],
        ],
      },
      {
        t: 'traps', title: 'Elimination signals', items: [
          ['Custom code (Lambda, scripts) when a native feature exists', 'Usually wrong, especially with "least operational overhead".'],
          ['An answer that works "most of the time"', 'Breaking an absolute word ("at all times", "must", "never") makes it wrong.'],
          ['A service doing something it can\'t do', 'e.g. a load balancer terminating instances. Wrong.'],
          ['Broad permissions / long-term access keys', 'Wrong when the question says "most secure" or "least privilege".'],
          ['A correct statement that answers a different question', 'Re-read what\'s actually asked.'],
        ],
      },
      {
        t: 'decision', title: '🧭 Which service? (interactive decision tree)', start: 'root', nodes: {
          root: { q: 'What do you need to do?', opts: [{ l: 'Detect a threat', to: 'det' }, { l: 'Find a weakness / sensitive data', to: 'weak' }, { l: 'Investigate / respond', to: 'resp' }, { l: 'Record / audit', to: 'rec' }, { l: 'Filter or block traffic', to: 'net' }] },
          det: { q: 'What kind of threat signal?', opts: [{ l: 'Compromised EC2 / stolen credentials / crypto-mining', to: 'a_gd' }, { l: 'Malware on EC2 with no agent', to: 'a_gdm' }, { l: 'Malware in uploaded S3 objects', to: 'a_gds3' }] },
          a_gd: { answer: 'Amazon GuardDuty', why: 'Continuous ML + threat-intel detection. It reads its own copy of CloudTrail, Flow Logs and DNS. **Detects only.**' },
          a_gdm: { answer: 'GuardDuty Malware Protection for EC2', why: 'Agentless: scans EBS snapshots when suspicious behaviour is found.' },
          a_gds3: { answer: 'GuardDuty Malware Protection for S3', why: 'Scans newly uploaded objects.' },
          weak: { q: 'What are you looking for?', opts: [{ l: 'Software vulnerabilities (CVEs)', to: 'a_in' }, { l: 'PII / sensitive data in S3', to: 'a_mc' }, { l: 'Open ports / public snapshots / root MFA (account best practice)', to: 'a_ta' }, { l: 'Which resources are shared externally', to: 'a_aa' }, { l: 'Config drift / compliance over time', to: 'a_cg' }] },
          a_in: { answer: 'Amazon Inspector', why: 'EC2, ECR images, Lambda. Also checks network reachability.' },
          a_mc: { answer: 'Amazon Macie', why: 'S3 only. Custom data identifiers for your own formats.' },
          a_ta: { answer: 'Trusted Advisor', why: 'Account-wide best-practice checks. Full set needs Business/Enterprise support.' },
          a_aa: { answer: 'IAM Access Analyzer', why: 'External access findings for S3, IAM roles, KMS, etc. (gap in your notes: study this.)' },
          a_cg: { answer: 'AWS Config', why: 'Configuration history + rules. Remediate with SSM Automation.' },
          resp: { q: 'Which stage?', opts: [{ l: 'Many findings from many services, one view + score', to: 'a_sh' }, { l: 'Root cause / blast radius of a finding', to: 'a_dt' }, { l: 'React automatically the instant something happens', to: 'a_eb' }, { l: 'Temporary credentials were leaked', to: 'a_rv' }] },
          a_sh: { answer: 'AWS Security Hub', why: 'Aggregates ASFF findings. Needs Config. Cross-Region aggregation for one home region.' },
          a_dt: { answer: 'Amazon Detective', why: 'Behaviour graph over 1 year, fed by CloudTrail, Flow Logs and GuardDuty findings.' },
          a_eb: { answer: 'EventBridge → Lambda / SNS', why: 'CloudTrail itself takes ~5 min; EventBridge reacts to the API call event.' },
          a_rv: { answer: 'Revoke active sessions (AWSRevokeOlderSessions)', why: 'Deny where aws:TokenIssueTime < now. Trust-policy edits do **not** revoke existing sessions.' },
          rec: { q: 'Record what?', opts: [{ l: 'Who called which API', to: 'a_tr' }, { l: 'Network connections accepted/rejected', to: 'a_fl' }, { l: 'Resource configuration history', to: 'a_cg' }, { l: 'AWS\'s own SOC / PCI reports', to: 'a_ar' }, { l: 'Evidence about my account for an audit', to: 'a_au' }] },
          a_tr: { answer: 'AWS CloudTrail', why: 'Event History = 90 days of management events. Data events must be enabled.' },
          a_fl: { answer: 'VPC Flow Logs', why: 'Metadata only. For packet contents use Traffic Mirroring.' },
          a_ar: { answer: 'AWS Artifact', why: 'AWS\'s side of shared responsibility.' },
          a_au: { answer: 'AWS Audit Manager', why: 'Collects evidence about **your** account. Not Artifact.' },
          net: { q: 'What do you need?', opts: [{ l: 'Block SQLi / XSS / bad IPs / rate limit', to: 'a_wf' }, { l: 'DDoS protection', to: 'a_sd' }, { l: 'Stateful inspection + IPS inside the VPC', to: 'a_nf' }, { l: 'Block a DNS lookup', to: 'a_df' }, { l: 'Deny one IP at the subnet', to: 'a_na' }, { l: 'Same policy in every account', to: 'a_fm' }] },
          a_wf: { answer: 'AWS WAF', why: 'CloudFront, ALB, API Gateway, AppSync, Cognito. Not NLB/EC2.' },
          a_sd: { answer: 'AWS Shield (Standard / Advanced)', why: 'Advanced adds L7, response team, cost protection. Protection must be added per resource.' },
          a_nf: { answer: 'AWS Network Firewall', why: 'Needs route-table changes to inspect.' },
          a_df: { answer: 'Route 53 Resolver DNS Firewall', why: 'Custom DNS servers bypass it.' },
          a_na: { answer: 'Network ACL (deny rule)', why: 'Security groups can\'t deny. NACL also cuts open connections immediately.' },
          a_fm: { answer: 'AWS Firewall Manager', why: 'Needs Organizations + Config.' },
        },
      },
      {
        t: 'compare', title: 'Worked example: protect a certificate from root users', cols: ['Answer', 'Verdict', 'Why'], rows: [
          ['Store in S3, copy to EC2 at boot, delete', '❌', 'On the instance and in memory while loaded; root can re-download with the instance role.'],
          ['Store on EC2 with IAM-group permissions', '❌', 'IAM groups don\'t control OS file permissions, and root ignores them anyway.'],
          ['ACM on the ALB, **HTTPS** to instances', '❌', 'HTTPS to instances means a cert + private key on the instance, where root reaches it.'],
          ['Import into ACM, ALB, **HTTP** to instances', '✅', 'TLS ends at the ALB. The private key never reaches an instance. Imported certs don\'t auto-renew.'],
        ],
      },
      { t: 'source', files: ['7.2 Exam Techniques.md'], sections: ['Exam Structure', 'Question technique', 'Worked examples'] },
    ],
  });

  /* ------------------------------------------------------------
     SERVICES (periodic table) page
     ------------------------------------------------------------ */
  SCS.registerPage('services', {
    title: 'Service Map', icon: '⚛️', order: 2,
    blurb: 'Every AWS security service as an element. Colour = exam domain. Hover for its single job and the tell-tale detail questions hinge on.',
    blocks: [{ t: 'periodic' }],
  });

  /* ------------------------------------------------------------
     LOOKALIKES page (Matching questions lean on these)
     ------------------------------------------------------------ */
  const LOOK_DETECT = [
    ['**GuardDuty**', 'Detects **active threats** (compromised instances, stolen credentials, crypto-mining). Detects only.'],
    ['**Inspector**', 'Finds **vulnerabilities (CVEs)** on EC2, ECR images and Lambda, plus network exposure of EC2.'],
    ['**Macie**', 'Finds **sensitive data** (PII) in **S3**.'],
    ['**Detective**', '**Investigates** a finding: root cause and blast radius.'],
    ['**Security Hub**', '**Aggregates findings** (ASFF) and scores posture.'],
    ['**Security Lake**', '**Stores** logs and findings in your own S3 lake (OCSF).'],
    ['**AWS Config**', 'Records **resource configuration** over time + compliance rules.'],
    ['**CloudTrail**', 'Records **API calls**: who, what, when, from where.'],
    ['**Trusted Advisor**', 'Account-wide **best-practice checks** (open ports, public snapshots, root MFA).'],
    ['**Artifact**', '**AWS\'s own** compliance reports (SOC, PCI) and HIPAA BAA.'],
    ['**Audit Manager**', 'Collects **evidence about your account** for audits.'],
  ];
  const LOOK_NET = [
    ['**WAF**', 'Blocks SQLi / XSS / bad IPs / countries and **rate-limits** per IP (CloudFront, ALB, API GW, AppSync, Cognito).'],
    ['**Shield Standard / Advanced**', 'DDoS protection. Standard = free, automatic L3/L4. Advanced = L7 (with WAF) + response team + cost protection.'],
    ['**Network Firewall**', '**Stateful** inspection, IPS signatures, domain allow-lists for VPC traffic.'],
    ['**DNS Firewall**', 'Blocks the **DNS lookup** of bad domains.'],
    ['**Firewall Manager**', 'Pushes WAF / Shield / NF / DNS FW / SG policies to **every account**.'],
    ['**Security group**', 'Allow rules at the instance (ENI): **stateful**.'],
    ['**NACL**', 'Deny a specific IP at the **subnet**: stateless.'],
  ];
  const LOOK_VIS = [
    ['**VPC Flow Logs**', 'Which connections were **accepted or rejected** (metadata).'],
    ['**Traffic Mirroring**', 'Actual **packet contents**, feed an IDS.'],
    ['**Reachability Analyzer**', '"**Why can\'t A reach B?**"'],
    ['**Network Access Analyzer**', '"**Prove** nothing in the DB subnet is reachable from the internet."'],
    ['**Inspector** (network reachability)', 'EC2 **ports open to the internet**.'],
  ];
  SCS.registerPage('lookalikes', {
    title: 'Lookalikes', icon: '👯', order: 3,
    blurb: 'Matching questions lean on these. Know each one\'s **single job**. Cover the right column and say it out loud.',
    blocks: [
      { t: 'scenarios', title: 'Detection and posture', rows: LOOK_DETECT },
      { t: 'scenarios', title: 'Network filtering', rows: LOOK_NET },
      { t: 'scenarios', title: 'Network visibility', rows: LOOK_VIS },
      { t: 'callout', kind: 'memo', title: 'Detect ≠ prevent ≠ remediate', md: '**Detect:** GuardDuty, Inspector, Macie, Config.\n**Prevent:** SCPs, WAF, NACLs, Service Catalog.\n**Remediate:** EventBridge + Lambda / SSM Automation.' },
    ],
  });
  SCS.registerExtra({
    matching: [
      { domain: 'd1', title: 'Detection and posture: one job each', pairs: LOOK_DETECT.slice(0, 8).map((r) => [r[0].replace(/\*/g, ''), r[1].replace(/\*/g, '')]) },
      { domain: 'd3', title: 'Network filtering: pick the control', pairs: LOOK_NET.map((r) => [r[0].replace(/\*/g, ''), r[1].replace(/\*/g, '')]) },
      { domain: 'd3', title: 'Network visibility: which tool?', pairs: LOOK_VIS.map((r) => [r[0].replace(/\*/g, ''), r[1].replace(/\*/g, '')]) },
    ],
    cards: [
      ...LOOK_DETECT.map((r) => ({ domain: r[0].match(/Config|Artifact|Audit|Trusted/) ? 'd6' : 'd1', q: 'Single job of ' + r[0].replace(/\*/g, '') + '?', a: r[1] })),
      ...LOOK_NET.map((r) => ({ domain: 'd3', q: 'Single job of ' + r[0].replace(/\*/g, '') + '?', a: r[1] })),
      ...LOOK_VIS.map((r) => ({ domain: 'd3', q: 'Which tool: ' + r[1].replace(/\*/g, ''), a: r[0].replace(/\*/g, '') })),
    ],
  });

  /* ------------------------------------------------------------
     TROUBLESHOOTING page: "Configured, but it doesn't work"
     [domain, symptom, cause]
     ------------------------------------------------------------ */
  const TS = [
    ['d5', 'IAM allows `kms:Decrypt`, still denied', '**Key policy** doesn\'t trust the account or principal'],
    ['d5', 'Has `s3:GetObject`, still denied', 'Missing **`kms:Decrypt`** on the SSE-KMS key'],
    ['d4', 'Cross-account access denied', 'One side missing: identity policy, resource policy, or **KMS key policy**'],
    ['d5', 'Sharing an encrypted snapshot / AMI / secret / object fails', 'Encrypted with an **AWS managed key** → use a CMK'],
    ['d6', 'IAM allows, denied in a member account', '**SCP**'],
    ['d4', 'Public bucket policy, still denied', '**Block Public Access**'],
    ['d1', 'S3 event notification never arrives', 'Destination **resource policy** missing (+ KMS key policy if encrypted)'],
    ['d1', 'CloudWatch alarm can\'t publish to an encrypted topic', 'Key policy must allow `cloudwatch.amazonaws.com`'],
    ['d3', 'Requests arrive, responses lost / Flow Logs show ACCEPT in, REJECT out', '**NACL** missing ephemeral ports'],
    ['d3', 'VPN tunnel up, no traffic', '**Route propagation** / on-prem return route / SG / NACL'],
    ['d3', 'VPC peering works one way only', '**Return route** missing'],
    ['d3', 'Client VPN connects, reaches nothing', '**Authorization rule** missing'],
    ['d3', 'Interface endpoint exists, traffic still goes to public IPs', '**Private DNS** off, or VPC DNS settings off'],
    ['d3', 'Endpoint policy bypassed', 'A **NAT/IGW path** still exists'],
    ['d3', 'Private instance can\'t get out via NAT instance', '**Source/destination check** still on'],
    ['d3', 'Instance not in Systems Manager', 'Agent / instance role / network to SSM endpoints'],
    ['d1', 'Security Hub checks empty / Firewall Manager not applying', '**AWS Config** isn\'t on'],
    ['d1', 'Athena Access Denied', 'Glue Data Catalog, results bucket or KMS permissions'],
    ['d5', 'Secrets rotation Lambda times out', 'No network path to the DB or the Secrets Manager endpoint'],
    ['d3', 'ACM certificate not listed', 'Wrong **region** (CloudFront needs us-east-1)'],
    ['d3', 'Lambda@Edge won\'t attach', 'Not in us-east-1, `$LATEST`/alias used, or missing `edgelambda` trust'],
    ['d3', 'CloudFront 502', 'Origin **TLS certificate** problem'],
    ['d4', 'Presigned URL fails early', 'Signed with **temporary credentials**, or the signer lost access'],
    ['d4', 'Session ends after 1 hour', '**Role chaining**'],
    ['d3', 'Network Firewall not inspecting', '**Route tables**'],
    ['d3', 'Stateful Network Firewall rules never run', 'Stateless **pass** instead of **forward**'],
    ['d3', 'Shield Advanced bought, resource unprotected', 'Protection **not added** to the resource'],
    ['d3', 'TGW inspection traffic dropped', '**Appliance mode** off'],
    ['d3', 'Instances in one AZ can\'t reach the TGW', 'No attachment **subnet in that AZ**'],
    ['d3', 'Domain broke right after enabling DNSSEC', 'DS record added **before TTLs expired**'],
    ['d3', 'New DHCP option set has no effect', 'Instances haven\'t **renewed their lease**'],
    ['d5', 'KMS key disabled but EBS still works', 'Fails on the **next stop/start or attach**'],
  ];
  SCS.registerPage('troubleshoot', {
    title: '"Configured, but it doesn\'t work"', icon: '🛠️', order: 4,
    blurb: 'Troubleshooting questions recycle the same causes. Check this list first, then cover the right column and quiz yourself.',
    blocks: [
      { t: 'scenarios', title: 'Symptom → usual cause', rows: TS.map((r) => [r[1], r[2]]) },
      { t: 'callout', kind: 'exam', title: 'Pattern', md: 'Most of these are **one missing layer**: a second policy that also has to allow (key policy, resource policy, SCP, NACL return path, route table). Ask: *which other control sits in this path?*' },
    ],
  });
  SCS.registerExtra({ cards: TS.map((r) => ({ domain: r[0], q: 'Troubleshoot: ' + r[1], a: r[2] })) });

  /* ------------------------------------------------------------
     NUMBERS page  [domain, group, label, value]
     ------------------------------------------------------------ */
  const NUM = [
    ['d1', 'Logging & detection', 'CloudTrail Event History', '90 days (management events only)'],
    ['d1', 'Logging & detection', 'CloudTrail delivery delay', '~5 minutes'],
    ['d1', 'Logging & detection', 'CloudTrail Lake retention', 'up to 10 years'],
    ['d2', 'Logging & detection', 'Detective data retention', '1 year (older material: GuardDuty on 48 h first; dropped 2024)'],
    ['d1', 'Logging & detection', 'CloudWatch 1-second data kept', '3 hours'],
    ['d1', 'Logging & detection', 'CloudWatch Logs export to S3 takes up to', '12 hours'],
    ['d1', 'Logging & detection', 'Subscription filters per log group', '2'],
    ['d1', 'Logging & detection', 'VPC Flow Logs aggregation interval', '1 or 10 minutes'],
    ['d1', 'Logging & detection', 'WAF body inspection on ALB / AppSync', '8 KB'],
    ['d1', 'Logging & detection', 'WAF body inspection default on CloudFront / API GW', '16 KB (up to 64 KB)'],
    ['d3', 'Network', 'VPC CIDR range', '/16 (largest) to /28 (smallest)', '/16 to /28', 'largest to smallest'],
    ['d3', 'Network', 'Reserved IPs per subnet', '5 (a /24 gives 251 usable)'],
    ['d3', 'Network', 'IPv6 subnet size', '/64'],
    ['d3', 'Network', 'Ephemeral port range', '1024–65535'],
    ['d3', 'Network', 'Security group rules', '60 inbound + 60 outbound; 5 SGs per ENI (max 16)', '60 + 60', 'inbound + outbound rules; 5 SGs per ENI (max 16)'],
    ['d3', 'Network', 'NACL rules', '20 (max 40)'],
    ['d3', 'Network', 'NAT Gateway bandwidth', '5 → 100 Gbps'],
    ['d3', 'Network', 'NAT Gateway connections per destination', '55,000'],
    ['d3', 'Network', 'NAT Gateway idle timeout', '350 seconds'],
    ['d3', 'Network', 'Site-to-Site VPN tunnel throughput', '~1.25 Gbps'],
    ['d3', 'Network', 'VGW default ASN', '64512'],
    ['d3', 'Network', 'VPC peering connections per VPC', '50 (max 125); request expires in 7 days', '50', 'max 125; request expires in 7 days'],
    ['d3', 'Network', 'Direct Connect dedicated speeds', '1 / 10 / 100 / 400 Gbps (hosted 50 Mbps–25 Gbps)'],
    ['d3', 'Network', 'Shield Advanced cost', '$3,000/month, 1-year commitment', '$3,000/mo', '1-year commitment'],
    ['d3', 'Network', 'CloudFront dedicated IP SSL', '~$600/month'],
    ['d3', 'Network', 'CloudFront default TTL', '24 hours'],
    ['d3', 'Network', 'Lambda@Edge viewer limits (memory / timeout / package size)', '128 MB / 5 s / 1 MB (origin: 30 s / 50 MB)'],
    ['d3', 'Network', 'Field-level encryption limits', 'up to 10 fields, POST only', '10 fields', 'POST only'],
    ['d3', 'Network', 'EC2 Instance Connect key lifetime', '~60 seconds'],
    ['d4', 'Identity', 'IAM users per account', '5,000 (default quota)'],
    ['d4', 'Identity', 'Groups per user', '10'],
    ['d4', 'Identity', 'STS session duration', '15 min – 12 h (default 1 h); role chaining max 1 h', '15 min – 12 h', 'default 1 h; role chaining max 1 h'],
    ['d4', 'Identity', 'Presigned URL maximum', '7 days (IAM user credentials only)'],
    ['d4', 'Identity', 'RDS IAM auth token lifetime', '15 minutes'],
    ['d5', 'Data protection', 'KMS direct encryption limit', '4 KB'],
    ['d5', 'Data protection', 'KMS key deletion wait', '7–30 days (default 30)'],
    ['d5', 'Data protection', 'KMS CMK automatic rotation', '90–2,560 days (default 365); AWS managed yearly', '90–2,560 days', 'default 365; AWS managed yearly'],
    ['d5', 'Data protection', 'KMS request quotas', '5,500 / 10,000 / 50,000 per second (by region)'],
    ['d5', 'Data protection', 'Secrets Manager deletion recovery window', '7–30 days'],
    ['d5', 'Data protection', 'DynamoDB CMK inaccessible', '7 days → table archived'],
    ['d6', 'Governance', 'OU nesting depth', '5 levels'],
  ];
  const groups = [...new Set(NUM.map((n) => n[1]))];
  SCS.registerPage('numbers', {
    title: 'Numbers to Memorise', icon: '🔢', order: 5,
    blurb: 'Pure recall facts that show up as distractors and tie-breakers. Each of these is also a flashcard.',
    blocks: groups.map((g) => ({ t: 'numbers', title: g, items: NUM.filter((n) => n[1] === g).map((n) => n.length > 4 ? [n[4], n[2] + ' · ' + n[5]] : [n[3].split(' (')[0].split(';')[0], n[2] + (n[3].includes(' (') || n[3].includes(';') ? ' · ' + n[3].replace(/^[^(;]*[(;]\s*/, '').replace(/\)$/, '') : '')]) })),
  });
  SCS.registerExtra({ cards: NUM.map((n) => ({ domain: n[0], q: n[2] + '?', a: n[3] })) });

  /* ------------------------------------------------------------
     GOLDEN RULES page
     ------------------------------------------------------------ */
  SCS.registerPage('rules', {
    title: 'Golden Rules', icon: '🏅', order: 6,
    blurb: 'When two answers both look right, these usually decide it.',
    blocks: [
      {
        t: 'layers', title: 'The 12 golden rules', layers: [
          { label: '**Explicit deny always wins.**', detail: 'SCPs, RCPs, permission boundaries and session policies only **limit**; they never grant.' },
          { label: '**Same account: identity OR resource policy. Cross-account: BOTH.**', detail: 'Plus the KMS key policy if the data is encrypted.' },
          { label: '**KMS key policy first.**', detail: 'AWS managed keys can\'t be shared cross-account: use a customer managed key.' },
          { label: '**Roles and temporary credentials** beat IAM users and long-term keys.', detail: '' },
          { label: '**Detect ≠ prevent ≠ remediate.**', detail: 'GuardDuty, Inspector, Macie, Config detect. SCPs, WAF, NACLs, Service Catalog prevent. EventBridge + Lambda / SSM Automation remediate.' },
          { label: '**Findings → EventBridge → SNS** (notify) or **Lambda** (fix).', detail: 'Security services don\'t email you directly.' },
          { label: '**Native feature over custom code**', detail: 'whenever the question says "least operational overhead".' },
          { label: '**Most security services are regional.**', detail: 'Enable in every region; run from a **delegated administrator** account.' },
          { label: '**SG = stateful, allow only. NACL = stateless, allow and deny.**', detail: '' },
          { label: '**Private isn\'t encrypted** (Direct Connect), and **base64 isn\'t encryption** (Kubernetes Secrets).', detail: '' },
          { label: '**Turning something on is rarely retroactive.**', detail: 'Default encryption, Bucket Keys, Security Hub, Object Lock bucket defaults, CloudWatch Logs data protection.' },
          { label: '**us-east-1 is special.**', detail: 'CloudFront ACM certificates, Lambda@Edge, the DNSSEC KMS key, and global service events (IAM, STS, CloudFront).' },
        ],
      },
    ],
  });
})();
