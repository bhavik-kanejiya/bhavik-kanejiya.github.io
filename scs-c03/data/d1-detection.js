/* ============================================================
   D1 — Detection (16%)
   Source: 2. Security Logging and Monitoring.md
           + 1. Threat Detection and Incident Response.md (GuardDuty, Security Hub)
           + 7.1 Exam Quick Recap.md (sections 1 and 2)
   ============================================================ */
(function () {
  'use strict';

  const SRC_LOG = '2. Security Logging and Monitoring.md';
  const SRC_TD = '1. Threat Detection and Incident Response.md';
  const SRC_RECAP = '7.1 Exam Quick Recap.md';

  /* ---------- shared widget bits ---------- */
  const pill = (h, txt, extra) => h('span', { style: Object.assign({ padding: '6px 10px', border: '1.5px solid var(--line)', borderRadius: '8px', background: 'var(--panel2)', fontWeight: 600, fontSize: '13px' }, extra || {}) }, txt);

  /* ============================================================
     Widget 1: log pipeline builder (CloudWatch Logs destinations)
     ============================================================ */
  SCS.registerWidget('d1-log-pipeline', function (box) {
    const { h } = SCS;
    const needs = [
      { k: 'Alarm / alert on a pattern in the logs', steps: ['Log group', 'Metric filter', 'Metric', 'Alarm', 'SNS topic'], key: 'Metric filter', speed: 'Minutes (metric evaluation periods).', tell: 'Alarms watch **metrics**, not log text, so turn the pattern into a metric first. Metric filters only see **new** events, not logs already stored.' },
      { k: 'Central archive in S3, many accounts, continuous', steps: ['Log group (source acct)', 'Subscription filter', 'Logs destination (central acct)', 'Firehose', 'Central S3 bucket'], key: 'Firehose', speed: 'Near real time (Firehose buffers).', tell: 'The **destination policy** in the central account must allow the source accounts. Firehose is **near** real time, not real time.' },
      { k: 'Real time with several consumers', steps: ['Log group', 'Subscription filter', 'Kinesis Data Streams', 'Consumer A + Consumer B'], key: 'Kinesis Data Streams', speed: 'Real time.', tell: 'Only **Data Streams** gives real time **and** multiple consumers (KCL apps).' },
      { k: 'Search and dashboards (security investigation)', steps: ['Log group', 'Subscription filter', 'OpenSearch Service'], key: 'OpenSearch Service', speed: 'Real time, through an AWS-managed Lambda function.', tell: 'Subscription filter straight to OpenSearch. Use it for dashboards and search, not interactive one-off queries.' },
      { k: 'Custom processing, or a target not supported natively', steps: ['Log group', 'Subscription filter', 'Your Lambda function', 'Any destination'], key: 'Your Lambda function', speed: 'Real time.', tell: '**Lambda** is the escape hatch for anything the other destinations cannot do.' },
      { k: 'Cheap one-off archive of old logs', steps: ['Log group', 'CreateExportTask', 'S3 bucket'], key: 'CreateExportTask', speed: 'NOT real time: can take up to 12 hours.', tell: 'Export is for archiving, not for streaming. For continuous delivery use a subscription to Firehose.' },
      { k: 'Ad-hoc investigation of what happened', steps: ['Log group', 'Logs Insights query'], key: 'Logs Insights query', speed: 'Interactive.', tell: '**Logs Insights** = interactive queries on log data. No pipeline to build.' },
    ];
    let sel = 0; let src = 'native';
    const chip = (label, on, fn) => h('button', { class: 'chip' + (on ? ' on' : ''), onclick: fn }, label);
    function draw() {
      const n = needs[sel];
      const steps = (src === 'agent' ? ['CloudWatch agent'] : []).concat(n.steps);
      SCS.clear(box).append(
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, h('span', { class: 'muted' }, 'Log source:'), chip('Native (Flow Logs, CloudTrail, Lambda…)', src === 'native', () => { src = 'native'; draw(); }), chip('EC2 / on-premises files', src === 'agent', () => { src = 'agent'; draw(); })),
        h('div', { class: 'btnrow wrap' }, h('span', { class: 'muted' }, 'Requirement:'), needs.map((x, i) => chip(x.k, i === sel, () => { sel = i; draw(); }))),
        h('div', { style: { display: 'flex', flexWrap: 'wrap', gap: '6px', alignItems: 'center', margin: '16px 0 10px' } }, steps.map((s, i) => [pill(h, s, s === n.key ? { borderColor: 'var(--accent)', background: 'color-mix(in srgb, var(--accent) 18%, var(--panel2))' } : (s === 'CloudWatch agent' ? { borderStyle: 'dashed' } : {})), i < steps.length - 1 ? h('span', { class: 'muted' }, '→') : null])),
        h('div', { class: 'sim-log', html: '<strong>Speed:</strong> ' + SCS.mdi(n.speed) + '<br>' + SCS.mdi(n.tell) + (src === 'agent' ? '<br>' + SCS.mdi('The **CloudWatch agent** (dashed) is only needed for files on EC2 or on-premises servers. Native AWS sources write to a log group without it.') : '') }));
    }
    draw();
  });

  /* ============================================================
     Widget 2: WAF web ACL evaluation tester
     ============================================================ */
  SCS.registerWidget('d1-waf-sim', function (box) {
    const { h } = SCS;
    let rules; let defAction; let oversize; let req;
    const reqs = [
      { k: 'Customer browsing', f: {} },
      { k: 'SQL injection from an unknown IP', f: { sqli: 1 } },
      { k: 'SQL injection from the allow-listed office IP', f: { office: 1, sqli: 1 } },
      { k: 'Brute force: 500 logins / 5 min from one IP', f: { rate: 1 } },
      { k: 'Normal request from a blocked country', f: { geo: 1 } },
      { k: 'SQLi payload after the first 8 KB (ALB)', f: { sqli: 1, deep: 1 } },
    ];
    const reset = () => {
      defAction = 'Allow'; oversize = 'Continue'; req = 2;
      rules = [
        { name: 'Allow office IP set', opts: ['Allow', 'Count'], cur: 0, test: (f) => f.office },
        { name: 'Rate-based: > 100 req / 5 min / IP', opts: ['Block', 'Count'], cur: 0, test: (f) => f.rate },
        { name: 'Managed rules: SQL database', opts: ['Block', 'Count'], cur: 0, test: (f) => f.sqli && (!f.deep || oversize === 'Match') },
        { name: 'Geo match: blocked country', opts: ['Block', 'Count'], cur: 0, test: (f) => f.geo },
      ];
      draw();
    };
    const move = (i, d) => { const j = i + d; if (j < 0 || j >= rules.length) return; [rules[i], rules[j]] = [rules[j], rules[i]]; draw(); };
    function draw() {
      const f = reqs[req].f; let verdict = null; let stoppedBy = null; let counted = 0;
      const rows = rules.map((r, i) => {
        const act = r.opts[r.cur];
        let st; let cls = '';
        if (verdict) st = 'not evaluated';
        else if (!r.test(f)) st = 'no match';
        else if (act === 'Count') { st = 'match → Count, keeps going'; counted++; cls = 'sim-ok'; } else { st = 'match → ' + act.toUpperCase() + ' (stops here)'; verdict = act; stoppedBy = r.name; cls = act === 'Allow' ? 'sim-ok' : 'sim-no'; }
        return h('tr', null,
          h('td', null, h('button', { class: 'btn sm ghost', onclick: () => move(i, -1) }, '↑'), ' ', h('button', { class: 'btn sm ghost', onclick: () => move(i, 1) }, '↓'), '  ' + (i + 1)),
          h('td', null, r.name),
          h('td', null, h('button', { class: 'btn sm', onclick: () => { r.cur = (r.cur + 1) % r.opts.length; draw(); } }, act + ' ⟳')),
          h('td', { class: cls }, st));
      });
      let lesson = '**Rules run in priority order. The first terminating action (Allow or Block) wins.** Count never stops evaluation. If nothing terminates, the web ACL **default action** applies.';
      if (!verdict) verdict = defAction;
      const finalTxt = stoppedBy ? verdict + ' by "' + stoppedBy + '"' : verdict + ' by the default action';
      if (f.office && f.sqli && stoppedBy === 'Allow office IP set') lesson = '😈 The **Allow** rule has a lower priority number, so it **ends evaluation**. The SQLi rule never runs. Move the allow rule **below** the block rules, or drop it.';
      else if (f.deep && !stoppedBy && !counted) lesson = '🕳️ WAF inspects only the **first 8 KB** of the body on an ALB (CloudFront / API Gateway: 16 KB default, up to 64 KB). The payload sits after that, so the rule sees nothing. Set **oversize handling = Match** to treat oversized bodies as a match.';
      else if (counted && !stoppedBy) lesson = '🧪 **Count** records the match but lets the request through. Use it to test a new rule safely, then read the WAF logs before switching to Block.';
      else if (counted) lesson = '🧪 One matching rule is in **Count** mode: it was recorded, but evaluation carried on to the next rule.';
      SCS.clear(box).append(
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, h('span', { class: 'muted' }, 'Request:'), reqs.map((x, i) => h('button', { class: 'chip' + (i === req ? ' on' : ''), onclick: () => { req = i; draw(); } }, x.k))),
        h('table', { class: 'sim-t' }, h('thead', null, h('tr', null, ['Priority (↑↓)', 'Rule', 'Action (click to toggle)', 'Result for this request'].map((x) => h('th', null, x)))), h('tbody', null, rows,
          h('tr', null, h('td', null, '—'), h('td', null, 'Web ACL default action'), h('td', null, h('button', { class: 'btn sm', onclick: () => { defAction = defAction === 'Allow' ? 'Block' : 'Allow'; draw(); } }, defAction + ' ⟳')), h('td', { class: stoppedBy ? 'muted' : (verdict === 'Allow' ? 'sim-ok' : 'sim-no') }, stoppedBy ? 'not reached' : 'applies')))),
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, h('span', { class: 'muted' }, 'Body over the inspection limit:'), h('button', { class: 'btn sm', onclick: () => { oversize = oversize === 'Continue' ? 'Match' : 'Continue'; draw(); } }, 'Oversize handling: ' + oversize + ' ⟳'), h('button', { class: 'btn sm ghost push', onclick: reset }, '↺ Reset')),
        h('div', { class: 'sim-log', style: { marginTop: '10px' }, html: '<strong>Outcome: <span class="' + (verdict === 'Allow' ? 'sim-ok' : 'sim-no') + '">' + SCS.esc(finalTxt) + '</span></strong><br>' + SCS.mdi(lesson) }));
    }
    reset();
  });

  /* ============================================================
     Widget 3: VPC Flow Log reader
     ============================================================ */
  SCS.registerWidget('d1-flowlog-reader', function (box) {
    const { h } = SCS;
    const FIELDS = 'version  account-id  interface-id  srcaddr  dstaddr  srcport  dstport  protocol  packets  bytes  start  end  action  log-status';
    const cases = [
      { title: 'Allowed in, rejected out', rec: ['2 123456789012 eni-0a1b 203.0.113.9 10.0.1.5 49152 443 6 12 840 1733300000 1733300060 ACCEPT OK', '2 123456789012 eni-0a1b 10.0.1.5 203.0.113.9 443 49152 6 10 720 1733300000 1733300060 REJECT OK'], q: 'A client reaches the web server but the page never loads. What do these two records point to?', opts: [['A **NACL** is blocking the return traffic.', true, 'Inbound ACCEPT + outbound REJECT of the reply = a **stateless NACL** with no outbound rule for the ephemeral port. Security groups are stateful: a reply to an allowed request is never rejected.'], ['The security group has no outbound rule.', false, 'Security groups are **stateful**: replies to allowed inbound traffic are automatically allowed, whatever the outbound rules say.'], ['VPC Flow Logs dropped the packet.', false, 'Flow Logs only **record** metadata. They never drop or block anything.']] },
      { title: 'The missing metadata calls', rec: ['(no records for 169.254.169.254, even though the instance reads its role credentials every few minutes)'], q: 'Why is there no flow log record for the instance\'s calls to the metadata service?', opts: [['The filter was set to REJECT only.', false, 'The traffic is not captured **at all**, regardless of the ACCEPT / REJECT / ALL filter.'], ['IMDS traffic is **never captured** by Flow Logs.', true, 'Never captured: IMDS (`169.254.169.254`), Time Sync (`169.254.169.123`), DHCP, the **Amazon-provided DNS server** and Windows licence activation.'], ['Flow Logs only record traffic that leaves the VPC.', false, 'Flow Logs record traffic to and from ENIs, inside the VPC too. IMDS is simply on the exclusion list.']] },
      { title: 'One ping', rec: ['2 123456789012 eni-0a1b 10.0.1.5 10.0.2.8 0 0 1 4 336 1733300000 1733300060 ACCEPT OK', '2 123456789012 eni-0a1b 10.0.2.8 10.0.1.5 0 0 1 4 336 1733300000 1733300060 ACCEPT OK'], q: 'Host A pinged host B once. Why are there two records, and what does `protocol 1` mean?', opts: [['A duplicate was written. Protocol 1 is TCP.', false, 'Protocol 6 is TCP. 1 is ICMP.'], ['Two records: **one per direction** (request A→B, reply B→A). Protocol 1 = **ICMP**.', true, 'Records are **one direction each**. Numbers: **ICMP = 1, TCP = 6, UDP = 17**.'], ['One record per ENI, and protocol 1 is UDP.', false, 'Records are per direction and flow, not per ENI. UDP is 17.']] },
      { title: 'Need the payload', rec: ['(security wants to see the HTTP body of suspicious requests to find a SQL injection string)'], q: 'Which feature gives them the packet contents?', opts: [['VPC Flow Logs with a custom format', false, 'A custom format adds fields (vpc-id, tcp-flags…) but is still **metadata only**.'], ['Athena over the Flow Logs bucket', false, 'Athena queries what Flow Logs recorded: no payloads.'], ['**VPC Traffic Mirroring**', true, 'Traffic Mirroring copies actual packets to an appliance. Flow Logs never capture contents.']] },
    ];
    let ci = 0; let picked = null;
    function draw() {
      const c = cases[ci];
      SCS.clear(box).append(
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, cases.map((x, i) => h('button', { class: 'chip' + (i === ci ? ' on' : ''), onclick: () => { ci = i; picked = null; draw(); } }, x.title))),
        h('pre', { class: 'code', style: { overflowX: 'auto', fontSize: '12px', margin: '12px 0 4px' } }, c.rec.join('\n')),
        h('div', { class: 'muted', style: { fontSize: '12px', marginBottom: '8px' }, html: SCS.inline('Field order: `' + FIELDS.replace(/\s+/g, ' ') + '`') }),
        h('div', { style: { fontWeight: 600, margin: '8px 0' }, html: SCS.mdi(c.q) }),
        h('div', { class: 'opts' }, c.opts.map((o, i) => h('button', { class: 'opt' + (picked != null ? (o[1] ? ' right' : (picked === i ? ' wrong' : '')) : ''), onclick: () => { if (picked == null) { picked = i; draw(); } } }, h('span', { class: 'opt-k' }, 'ABC'[i]), h('span', { html: SCS.mdi(o[0]) })))),
        picked != null ? h('div', { class: 'sim-log', style: { marginTop: '10px' }, html: SCS.mdi(c.opts[picked][2]) }) : null);
    }
    draw();
  });

  /* ============================================================
     Widget 4: CloudTrail event-type chooser
     ============================================================ */
  SCS.registerWidget('d1-trail-chooser', function (box) {
    const { h } = SCS;
    const TYPES = { mgmt: 'Management', data: 'Data', insights: 'Insights', net: 'Network activity' };
    const all = [
      { c: 'ec2:RunInstances', t: 'mgmt', w: 'Control-plane: it creates a resource. **On by default**; visible in Event History for 90 days.' },
      { c: 's3:GetObject on a customer bucket', t: 'data', w: 'Object-level S3 access is **data plane**. **Off by default** (volume + cost): enable data events on the trail **before** you need to answer "who downloaded this?".' },
      { c: 'cloudtrail:StopLogging', t: 'mgmt', w: 'A control-plane change to security settings. Alert on it with an **EventBridge** rule (instant) and block it with an **SCP**.' },
      { c: 'Root ConsoleLogin', t: 'mgmt', w: 'Sign-ins are management events. Metric filter on the CloudWatch Logs copy, or an EventBridge rule.' },
      { c: 'lambda:Invoke of a function', t: 'data', w: 'Lambda `Invoke` is a **data event**. Off by default.' },
      { c: 'dynamodb:PutItem', t: 'data', w: 'Item-level DynamoDB actions are **data events**. (CreateTable would be management.)' },
      { c: '900 TerminateInstances calls in 5 minutes, normally ~5', t: 'insights', w: '**Insights** compares API call volume / error rates with the normal baseline and flags the spike. Off by default.' },
      { c: 'An API call made through a VPC endpoint, denied by the endpoint policy', t: 'net', w: '**Network activity events** record API calls made **through VPC endpoints**, including the ones the endpoint policy denied.' },
      { c: 'iam:CreateUser', t: 'mgmt', w: 'IAM is a global service: logged as a management event in **us-east-1** (a global service event).' },
      { c: 's3:PutBucketPolicy', t: 'mgmt', w: 'Bucket-level APIs are **management** events. Only **object-level** APIs (Get / Put / DeleteObject) are data events.' },
      { c: 's3:ListAllMyBuckets', t: 'mgmt', w: 'Listing buckets is a bucket-level (management) call, not object-level.' },
    ];
    let order; let i; let score; let total; let picked;
    const reset = () => { order = SCS.shuffle(all); i = 0; score = 0; total = 0; picked = null; draw(); };
    function draw() {
      if (i >= order.length) {
        SCS.clear(box).append(h('div', { class: 'sim-log', html: SCS.mdi('**Done: ' + score + ' / ' + total + '.** Remember: object-level and item-level = **data**; everything that creates/changes/deletes a resource or setting = **management**; **Insights** = unusual volume; **network activity** = via VPC endpoints.') }), h('div', { class: 'btnrow' }, h('button', { class: 'btn primary', onclick: reset }, '↺ Go again')));
        return;
      }
      const e = order[i];
      SCS.clear(box).append(
        h('div', { class: 'muted', style: { fontSize: '12.5px' } }, 'Call ' + (i + 1) + ' / ' + order.length + ' · score ' + score + '/' + total),
        h('div', { style: { fontWeight: 700, fontSize: '16px', margin: '8px 0 12px' }, html: SCS.inline('`' + e.c + '`') }),
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, Object.entries(TYPES).map(([k, lab]) => h('button', { class: 'btn' + (picked ? (k === e.t ? ' good' : (k === picked ? ' bad' : '')) : ''), onclick: () => { if (picked) return; picked = k; total++; if (k === e.t) score++; draw(); } }, lab))),
        picked ? h('div', { class: 'sim-log', style: { marginTop: '10px' }, html: SCS.mdi((picked === e.t ? '✅ ' : '❌ It is **' + TYPES[e.t] + '**. ') + e.w) }) : null,
        picked ? h('div', { class: 'btnrow' }, h('button', { class: 'btn primary', onclick: () => { i++; picked = null; draw(); } }, i + 1 >= order.length ? 'Finish' : 'Next →')) : null);
    }
    reset();
  });

  /* ============================================================
     DOMAIN
     ============================================================ */
  SCS.registerDomain({
    id: 'd1',
    tagline: 'Collect it, store it, query it, then spot the threat. The exam asks which service sees what, how fast, and what you must switch on first.',

    overview: [
      {
        t: 'mindmap', title: 'Detection at a glance', center: 'Detection & logging', branches: [
          { label: 'Collect', children: [{ label: 'CloudTrail', note: 'API calls. Event History 90 days. **Data events off** by default. ~5 min delay.' }, { label: 'VPC Flow Logs', note: 'Metadata only, not real time. Never captures IMDS, DHCP or the Amazon DNS server.' }, { label: 'CloudWatch agent', note: 'Needed for **memory / disk** and log files on EC2 and on-prem.' }, 'WAF logs'] },
          { label: 'Store & query', children: [{ label: 'S3 + Athena', note: 'Serverless SQL, pay per data scanned. Parquet + partitions cut cost.' }, { label: 'Glue crawler', note: 'Builds the tables in the Data Catalog. Catalog = metadata only.' }, { label: 'Lake Formation', note: 'Row / column-level permissions. Not an Athena setting.' }, { label: 'CloudTrail Lake', note: 'SQL over events up to 10 years, no S3 / Athena to set up.' }, { label: 'Security Lake', note: 'OCSF + Parquet in **your** S3, all accounts and Regions.' }] },
          { label: 'Detect', children: [{ label: 'GuardDuty', note: 'Active threats. Reads its **own copy** of logs. Detects only.' }, { label: 'Inspector', note: 'CVEs + network reachability. EC2 needs SSM Agent (or agentless).' }, { label: 'Macie', note: 'Sensitive data in **S3 only**.' }, { label: 'Security Hub', note: 'Aggregates (ASFF) + posture score. Needs Config.' }] },
          { label: 'React', children: [{ label: 'EventBridge', note: 'Instant. The glue for every automated response.' }, 'SNS', { label: 'Metric filter → alarm', note: 'Logs → metric → alarm → SNS. New events only.' }, { label: 'Subscription filter', note: 'Stream logs onward: Firehose, Data Streams, OpenSearch, Lambda.' }] },
          { label: 'Filter (WAF)', children: [{ label: 'Web ACL', note: 'Rules in **priority order**, default action last.' }, { label: 'Rate-based rule', note: 'Per-IP flood / brute-force limit.' }, { label: 'Count mode', note: 'Test a rule without blocking anyone.' }, 'Managed rule groups'] },
          { label: 'Prove', children: [{ label: 'Integrity validation', note: 'Detective only: proves tampering, does not prevent it.' }, { label: 'Org trail + SCP', note: 'Members cannot stop the logging.' }, 'Object Lock', { label: 'Artifact', note: 'AWS\'s own audit reports + the HIPAA BAA.' }] },
        ],
      },
      {
        t: 'cards', title: 'Quick check: tap to flip', items: [
          { front: 'Alert **within seconds** when someone calls `StopLogging`?', back: '**EventBridge** rule on the CloudTrail API-call event → SNS. CloudTrail delivery itself takes ~5 minutes.' },
          { front: '"Who **downloaded** this S3 object last month?"', back: 'Only answerable if **data events** were already on. They are **off by default**.' },
          { front: 'GuardDuty needs **Flow Logs** and a **trail** turned on?', back: '**No.** It reads its own independent copy.' },
          { front: 'Analyst must see only **some columns / rows** in Athena?', back: '**Lake Formation**, not an Athena setting.' },
        ],
      },
    ],

    topics: [
      /* ============ 1. CloudWatch metrics + alarms ============ */
      {
        id: 'd1-cw-metrics', title: 'CloudWatch metrics and alarms', difficulty: 2,
        summary: 'What a metric is, why memory needs the agent, retention tiers, and how alarms evaluate and act.',
        tags: ['CloudWatch', 'alarms', 'agent'],
        blocks: [
          {
            t: 'overview',
            what: '**Amazon CloudWatch** is AWS\'s monitoring service. It **collects and stores metrics** (numbers over time, such as CPU use) from AWS services, your applications and on-premises servers, lets you graph them, and lets you set **alarms** that act when a metric crosses a threshold. It is a public service, reached through public AWS endpoints.',
            why: 'You need to know when something is unhealthy or unusual, and to react automatically (notify, scale, recover) instead of noticing by hand.',
            how: [
              'AWS services publish metrics on their own; the **CloudWatch agent** or the `PutMetricData` API adds OS-level and custom ones.',
              'A metric is a time-ordered series of datapoints, identified by namespace + name + dimensions.',
              'Fine data is rolled up automatically: high resolution is kept briefly, coarse data is kept longer.',
              'An **alarm** compares a metric with a threshold over several periods and sets its state: OK, ALARM or INSUFFICIENT_DATA.',
              'On a state change the alarm can notify through SNS, trigger Auto Scaling, run an EC2 action or open a Systems Manager OpsItem.',
            ],
            recall: 'CloudWatch ingests, stores, visualises and reacts to metrics; an alarm evaluates a metric against a threshold over time and changes state, optionally triggering actions.',
            terms: [['Namespace', 'container grouping a service\'s metrics, e.g. `AWS/EC2`'], ['Datapoint', 'one measurement: timestamp + value (+ unit)'], ['Dimension', 'name/value pair saying which resource, e.g. `InstanceId=i-1111`'], ['Period', 'length of one alarm evaluation window']],
            related: [['d1-cw-logs', 'metric filters turn log text into metrics'], ['d1-eventbridge', 'SNS carries alarm notifications']],
          },
          {
            t: 'diagram', title: 'Metrics in, alarm out', caption: 'Click nodes for the exam angle.', spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'svc', x: 0, y: 0, label: 'AWS services', sub: 'EC2 basic: every 5 min', kind: 'service', note: 'Built in, no setup. EC2 **basic monitoring = 5 min**; **detailed monitoring (paid) = 1 min**.' },
                { id: 'ag', x: 0, y: 1, label: 'CloudWatch agent', sub: 'memory · disk · OS', kind: 'warn', note: '**Memory and disk usage are not default EC2 metrics**: EC2 cannot see inside the OS. Install the agent (EC2 or on-prem).' },
                { id: 'app', x: 0, y: 2, label: 'Your application', sub: 'PutMetricData', kind: 'actor', note: 'Custom metrics via the `PutMetricData` API or the agent.' },
                { id: 'met', x: 2, y: 1, label: 'Metric', sub: 'namespace · name · dims', kind: 'd1', shape: 'pill', note: 'A metric is identified by **Namespace + MetricName + Dimensions**. Two instance IDs = two separate metrics.' },
                { id: 'al', x: 3, y: 1, label: 'Alarm', sub: 'threshold over periods', kind: 'gate', note: 'Not a single datapoint: **period**, **statistic**, **M of N datapoints**. States: OK, ALARM, INSUFFICIENT_DATA.' },
                { id: 'sns', x: 4, y: 0, label: 'SNS', sub: 'notify', kind: 'service' },
                { id: 'asg', x: 4, y: 1, label: 'Auto Scaling', sub: 'scale out / in', kind: 'service' },
                { id: 'ec2a', x: 4, y: 2, label: 'EC2 / Systems Manager', sub: 'stop · recover · OpsItem', kind: 'service', note: 'EC2 actions: stop, terminate, reboot, recover. Systems Manager: create an OpsItem or incident.' },
              ],
              edges: [{ from: 'svc', to: 'met' }, { from: 'ag', to: 'met' }, { from: 'app', to: 'met' }, { from: 'met', to: 'al' }, { from: 'al', to: 'sns' }, { from: 'al', to: 'asg' }, { from: 'al', to: 'ec2a' }],
            },
          },
          { t: 'callout', kind: 'memo', title: 'The three things that decide questions', md: '- **Memory / disk** → **CloudWatch agent**. **1-minute** EC2 metrics → **detailed monitoring**.\n- A metric = **Namespace + MetricName + Dimensions**. MetricName alone is not unique.\n- Alarms watch **metrics**. To alarm on log text, make a **metric filter** first.' },
          { t: 'numbers', title: 'Retention: fine data is kept briefly, then rolled up', items: [['< 60 s', 'high resolution: 3 hours'], ['60 s', '1 minute: 15 days'], ['5 min', '300 s: 63 days'], ['1 hour', '3600 s: 455 days (15 months)']] },
          { t: 'table', title: 'Alarm states and flavours', rowHead: true, cols: ['', 'Meaning'], rows: [['OK', 'Metric within the threshold'], ['ALARM', 'Threshold breached (stays here until it recovers; state-based)'], ['INSUFFICIENT_DATA', 'Just started, or the metric is not reporting'], ['Composite alarm', 'Combines alarms with AND / OR to cut noise'], ['Anomaly detection alarm', 'Fires when the metric leaves its **learned normal band**']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Monitor EC2 **memory or disk** usage', '**CloudWatch agent**', 'Not default EC2 metrics.'],
              ['1-minute EC2 metrics', '**Detailed monitoring** (paid)'],
              ['Send metrics from **on-premises** servers', '**CloudWatch agent** or the `PutMetricData` API'],
              ['Alert when someone signs in as root', 'CloudTrail → CloudWatch Logs → **metric filter** → alarm → SNS (or an EventBridge rule)'],
              ['A short spike should not trigger the alarm', 'Set **datapoints to alarm** (e.g. 3 of 5 periods)'],
              ['Averages hide latency spikes', 'Use a **percentile** statistic (p95)'],
              ['A CloudWatch alarm cannot publish to an encrypted SNS topic', 'Use a **customer managed KMS key** whose key policy allows **cloudwatch.amazonaws.com**; the `aws/sns` managed key cannot be used'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['EC2 reports memory out of the box', 'No: only **CPU, network, disk I/O, status checks**. Memory / disk-space need the agent.'], ['I can fetch last week\'s 1-second data', 'No: sub-minute data is kept **3 hours**, then rolled up.'], ['Metric name is enough to find one instance\'s CPU', 'You need the **dimension** (`InstanceId=…`).'], ['An alarm fires on one bad datapoint', 'Depends on period, statistic and datapoints-to-alarm.']] },
          { t: 'source', files: [SRC_LOG, SRC_RECAP], sections: ['CloudWatch - Architecture', 'CloudWatch - Data', 'CloudWatch Alarms'] },
        ],
      },

      /* ============ 2. CloudWatch Logs ============ */
      {
        id: 'd1-cw-logs', title: 'CloudWatch Logs: filters, subscriptions, Insights', difficulty: 3,
        summary: 'Log groups, metric filters, subscription destinations and the cross-account pattern. Which destination for which requirement.',
        tags: ['CloudWatch Logs', 'subscription', 'Firehose', 'Kinesis'],
        blocks: [
          {
            t: 'overview',
            what: '**CloudWatch Logs** is a public AWS service to **store, monitor and search log data** from AWS services, applications, on-premises servers and IoT devices in one place. Logs are organised as **log events** inside **log streams** inside **log groups**, and the group carries the settings: retention, KMS encryption, filters.',
            why: 'Logs scattered across servers and accounts cannot be searched or alerted on; centralising them lets you query, alarm and stream them onward.',
            how: [
              'Sources write in: native services (Flow Logs, Lambda, Route 53), the CloudWatch agent for log files on EC2 or on-premises, or the API.',
              'Each source writes its own **stream**; streams with the same settings sit in one **log group**.',
              'A **metric filter** turns matching new log lines into a metric you can alarm on.',
              'A **subscription filter** streams matching events onward (Kinesis, Firehose, OpenSearch, Lambda), including to another account.',
              'Search interactively with **Logs Insights**, or archive older logs with an export to S3.',
            ],
            recall: 'CloudWatch Logs centrally ingests, stores and accesses log data; subscription filters stream it as it arrives to Kinesis, Firehose (then S3), OpenSearch or Lambda.',
            terms: [['Log event', 'one log message with a timestamp'], ['Log stream', 'events from one source (one instance = one stream)'], ['Log group', 'streams sharing retention, KMS and filter settings'], ['Subscription filter', 'streams matching events to another service as they arrive']],
            related: [['d1-cw-metrics', 'metric filters feed alarms'], ['d1-cloudtrail', 'records API calls; Logs stores logs'], ['d1-flowlogs', 'Flow Logs can land here'], ['d1-athena-glue', 'SQL over logs kept in S3']],
          },
          {
            t: 'diagram', title: 'One log group, many ways out', caption: 'Click nodes for speed and gotchas.', spec: {
              cols: 5, rows: 4,
              nodes: [
                { id: 'ec2', x: 0, y: 1, label: 'EC2 / on-prem', sub: 'CloudWatch agent', kind: 'actor', note: 'Log **files** on servers need the agent.' },
                { id: 'nat', x: 0, y: 2, label: 'Native sources', sub: 'Flow Logs · Lambda · R53', kind: 'actor', note: 'Write straight to a log group, no agent. CloudTrail needs a **trail** configured to send here.' },
                { id: 'lg', x: 1, y: 1.5, label: 'Log group', sub: 'retention · KMS · filters', kind: 'd1', note: 'Settings live on the **group**: retention (1 day to 10 years), KMS, metric / subscription filters, data protection. Streams = one per source.' },
                { id: 'mf', x: 2, y: 0, label: 'Metric filter', sub: 'new events only', kind: 'gate', note: 'Counts matching lines into a **metric**. Does not process logs already stored.' },
                { id: 'al', x: 3, y: 0, label: 'Alarm', kind: 'service' },
                { id: 'sns', x: 4, y: 0, label: 'SNS', kind: 'service' },
                { id: 'sf', x: 2, y: 1.5, label: 'Subscription filter', sub: 'max 2 per log group', kind: 'gate', note: '**2 per log group** (plus an account-level filter). Streams matching events as they arrive.' },
                { id: 'kds', x: 3, y: 1, label: 'Kinesis Data Streams', sub: 'real time · many consumers', kind: 'd1' },
                { id: 'fh', x: 3, y: 2, label: 'Firehose', sub: 'near real time', kind: 'd1', note: 'Buffered, so **near** real time. Delivers to S3 and other Firehose destinations.' },
                { id: 's3', x: 4, y: 2, label: 'S3', kind: 'store', shape: 'cyl' },
                { id: 'osl', x: 3, y: 3, label: 'OpenSearch / Lambda', sub: 'real time', kind: 'd1', note: 'OpenSearch via an **AWS-managed Lambda**. Your own Lambda for custom processing or unsupported targets.' },
                { id: 'ex', x: 1, y: 3, label: 'Export to S3', sub: 'up to 12 h', kind: 'warn', note: '`CreateExportTask`: cheap archive, **not real time**.' },
                { id: 'ins', x: 2, y: 3, label: 'Logs Insights', sub: 'interactive queries', kind: 'ok' },
              ],
              edges: [{ from: 'ec2', to: 'lg' }, { from: 'nat', to: 'lg' }, { from: 'lg', to: 'mf' }, { from: 'mf', to: 'al' }, { from: 'al', to: 'sns' }, { from: 'lg', to: 'sf' }, { from: 'sf', to: 'kds' }, { from: 'sf', to: 'fh' }, { from: 'fh', to: 's3' }, { from: 'sf', to: 'osl' }, { from: 'lg', to: 'ex', style: 'dash' }, { from: 'lg', to: 'ins', style: 'dash' }],
            },
          },
          { t: 'widget', id: 'd1-log-pipeline', title: '🎮 Pipeline builder: pick the requirement' },
          {
            t: 'diagram', title: 'Cross-account log aggregation', caption: 'Use **▶ Step**.', spec: {
              cols: 5, rows: 2,
              groups: [{ x: 0, y: 0, w: 2, h: 2, kind: 'account', label: 'Source accounts' }, { x: 2, y: 0, w: 3, h: 2, kind: 'account', label: 'Central log archive account' }],
              nodes: [
                { id: 'lga', x: 0, y: 0, label: 'Log group', sub: 'account A', kind: 'd1' },
                { id: 'sfa', x: 1, y: 0, label: 'Subscription filter', kind: 'gate', note: 'Created **in each source account**, pointing at the central destination.' },
                { id: 'lgb', x: 0, y: 1, label: 'Log group', sub: 'account B', kind: 'd1' },
                { id: 'sfb', x: 1, y: 1, label: 'Subscription filter', kind: 'gate' },
                { id: 'dst', x: 2, y: 0.5, label: 'Logs destination', sub: 'destination policy', kind: 'key', note: 'Created **first**, in the central account. The **destination policy** allows the source accounts.' },
                { id: 'fh', x: 3, y: 0.5, label: 'Firehose', sub: 'or Data Streams', kind: 'd1' },
                { id: 'bkt', x: 4, y: 0.5, label: 'Central S3', kind: 'store', shape: 'cyl' },
              ],
              edges: [{ from: 'lga', to: 'sfa' }, { from: 'lgb', to: 'sfb' }, { from: 'sfa', to: 'dst', n: 1, say: 'Each **source account** adds a subscription filter that targets the central **Logs destination**.' }, { from: 'sfb', to: 'dst' }, { from: 'dst', to: 'fh', n: 2, say: 'The destination (allowed by its **destination policy**) hands events to **Firehose** (near real time) or **Data Streams** (real time).' }, { from: 'fh', to: 'bkt', n: 3, say: 'Firehose buffers and delivers everything into **one central S3 bucket**.' }],
            },
          },
          { t: 'facts', title: 'Must-knows', items: ['**Log event → stream → group.** One stream per source (3 instances = 3 streams).', 'Log groups are **encrypted by default**; to use your own KMS key, its key policy must allow the **CloudWatch Logs service principal**.', '**Firehose = near real time. Data Streams = real time + multiple consumers.**', '**2 subscription filters per log group**; an account-level filter can cover all groups.', '**Metric filters** only process **new** events.', 'CloudWatch Logs ≠ CloudTrail: CloudTrail records API calls; Logs stores and searches logs (including CloudTrail\'s, if you send them there).'] },
          { t: 'numbers', title: 'Limits to know', items: [['2', 'subscription filters per log group (+ 1 account-level filter)'], ['1 day-10 yrs', 'log group retention, or never expire'], ['up to 12 h', 'for an Export to S3 task: not real time']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Centralise logs from many accounts', '**Subscription filter** → cross-account Logs **destination**'],
              ['Real time, **several consumers**', 'Subscription → **Kinesis Data Streams**'],
              ['Near real time, delivered to **S3**', 'Subscription → **Firehose**'],
              ['Cheap archive of old logs', '**Export to S3** (up to 12 h, not real time)'],
              ['Interactive queries on log data', '**CloudWatch Logs Insights**'],
              ['Alarm on a log pattern (errors, root login)', '**Metric filter** → metric → alarm → SNS'],
              ['Custom processing / unsupported destination', 'Subscription → **Lambda**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Export to S3 is how you stream logs continuously', 'Export can take **up to 12 hours**. Streaming = subscription filter → Firehose.'], ['A metric filter back-fills history', '**New events only.**'], ['Firehose gives real-time delivery', '**Near** real time (buffered).'], ['Flow Logs in a log group are a packet capture', 'Metadata only.']] },
          {
            t: 'handson', title: 'Hands-on: ship log files to CloudWatch Logs with the agent', time: '~30 min',
            goal: 'Install the CloudWatch agent on an EC2 web server and watch three log files appear as log groups, one stream per instance.',
            prereq: ['An Amazon Linux 2023 EC2 instance running Apache (`httpd`) with HTTP (port 80) open, reachable over SSH or Session Manager', 'Permission to create an IAM role and attach it to the instance'],
            steps: [
              'Create an **IAM role** for EC2 (e.g. `CloudWatchRole`) with the managed policies `CloudWatchAgentServerPolicy` and `AmazonSSMFullAccess` (the lab uses the broad SSM policy so the agent can store its config in Parameter Store; real setups should scope it down). **Attach it to the instance.**',
              'Connect to the instance and **install the agent** with `dnf`.',
              'Run the **config wizard**. Accept the defaults until the metrics question, then choose the **advanced** metric set.',
              'When it asks for log files, add three: `/var/log/secure`, `/var/log/httpd/access_log`, `/var/log/httpd/error_log`. For each accept the default **log group name** (the file path), the default **stream name** (the instance ID) and the default **retention**.',
              'Answer **no** to more log files, then **save the config to SSM** (Parameter Store) under the default name.',
              'Apply the lab\'s **workaround** (create the empty collectd `types.db` file), otherwise the agent will not start.',
              '**Fetch the config from SSM and start the agent**, then browse to the web server\'s address a few times to generate access-log lines.',
              'Open **CloudWatch → Log groups** and the **Metrics** page to see what arrived.',
            ],
            commands: [
              { label: 'Install the agent', lang: 'bash', code: 'sudo dnf install amazon-cloudwatch-agent' },
              { label: 'Run the configuration wizard', lang: 'bash', code: 'sudo /opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-config-wizard' },
              { label: 'Workaround from the lab: the agent will not start without this file', lang: 'bash', code: 'sudo mkdir -p /usr/share/collectd/\nsudo touch /usr/share/collectd/types.db' },
              { label: 'Load the config from SSM and start the agent', lang: 'bash', code: 'sudo /opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl \\\n  -a fetch-config -m ec2 -c ssm:AmazonCloudWatch-linux -s' },
            ],
            verify: 'Three log groups named after the file paths appear, each with **one stream named after the instance ID** (log event → stream → group). The **memory and disk** metrics show up under a custom (agent) namespace in Metrics. **Exam lessons:** log **files** on a server need the **agent** (native services need none); **memory and disk usage are not default EC2 metrics**, so they also need the agent; the instance role must allow the agent to write.',
            cleanup: 'Terminate the instance (EC2 bills while it runs; if you used a CloudFormation stack, delete the stack), delete the three CloudWatch **log groups** (stored logs are billed), and delete the `CloudWatchRole` role (and its instance profile). The SSM parameter can stay.',
            source: '2.1 Lab - Logging and Metrics with CloudWatch Agent.md' },
          { t: 'source', files: [SRC_LOG, SRC_RECAP], sections: ['CloudWatch Logs Architecture', 'CloudWatch Logs - Subscriptions', 'CloudWatch - Summary'] },
        ],
      },

      /* ============ 3. EventBridge / S3 events / SNS ============ */
      {
        id: 'd1-eventbridge', title: 'EventBridge, S3 events and SNS', difficulty: 2,
        summary: 'The glue between detection and response. What reacts instantly, what needs a resource policy, and what SNS does.',
        tags: ['EventBridge', 'S3 events', 'SNS'],
        blocks: [
          {
            t: 'overview',
            what: '**Amazon EventBridge** (the successor to CloudWatch Events) routes **events**, JSON documents describing something that happened, from an **event bus** through **rules** to one or more **targets** such as Lambda or SNS. **S3 event notifications** announce object changes in a bucket, and **SNS** is a publish/subscribe service that pushes a message to every subscriber of a topic.',
            why: 'Detection services only produce findings; something has to notice them and act. These services are the glue that turns "X happened" into an alert or an automatic fix.',
            how: [
              'Something happens: an AWS service emits an event, CloudTrail records an API call, a schedule fires, or an S3 object changes.',
              'The event lands on an **event bus** (every account has a default one).',
              'A **rule** matches it with an event pattern (or runs on a schedule) and sends it to one or several **targets**.',
              'A target acts: Lambda fixes the problem, Step Functions or SSM Automation run a workflow, SQS buffers.',
              'SNS pushes a copy of a message to every subscriber of its topic (email, SQS, Lambda, HTTPS...).',
            ],
            recall: 'EventBridge uses event buses and rules to route events or schedules to targets; S3 notifications go to Lambda, SQS or SNS; SNS pushes messages from publishers to many subscribers.',
            terms: [['Event bus', 'the channel that receives events; the default bus always exists'], ['Rule', 'matches events (or a schedule) and picks the targets'], ['Target', 'what receives the event: Lambda, SNS, SQS, Step Functions...'], ['Topic', 'the SNS object that holds subscribers and the access policy']],
            needs: [['d1-cloudtrail', 'API-call events come from CloudTrail']],
            related: [['d1-guardduty', 'its findings arrive as events'], ['d1-securityhub', 'every finding is an event'], ['d2-automation', 'the full finding-to-fix pattern']],
          },
          {
            t: 'diagram', title: 'Event in, rule match, target out', caption: 'Security services never email you: they publish to EventBridge.', spec: {
              cols: 5, rows: 4,
              nodes: [
                { id: 'sec', x: 0, y: 0, label: 'Security services', sub: 'GuardDuty · Macie · Hub', kind: 'd1', note: 'GuardDuty, Security Hub, Macie, Inspector and Config all send findings to EventBridge.' },
                { id: 'ct', x: 0, y: 1, label: 'API call via CloudTrail', sub: 'StopLogging…', kind: 'd1', note: 'Rule on any API call (`StopLogging`, `DeleteTrail`, `AuthorizeSecurityGroupIngress`). **Needs a CloudTrail trail.** Reacts much sooner than CloudTrail\'s ~5 min delivery to S3.' },
                { id: 's3', x: 0, y: 2, label: 'S3 bucket', sub: 'EventBridge turned on', kind: 'store', shape: 'cyl' },
                { id: 'sch', x: 0, y: 3, label: 'Schedule', sub: 'rate / cron', kind: 'actor', note: 'Schedule rule = clock. Event pattern rule = reaction. New work: EventBridge Scheduler.' },
                { id: 'eb', x: 2, y: 1.5, label: 'EventBridge', sub: 'bus + rules', kind: 'd2', note: 'EventBridge = CloudWatch Events v2. Default bus always exists; custom and **partner** buses. A bus **resource policy** lets other accounts send events.' },
                { id: 'sns', x: 4, y: 0, label: 'SNS', sub: 'notify humans', kind: 'service' },
                { id: 'fn', x: 4, y: 1, label: 'Lambda', sub: 'auto-remediate', kind: 'service' },
                { id: 'sf', x: 4, y: 2, label: 'Step Functions / SSM', sub: 'multi-step fix', kind: 'service' },
                { id: 'sqs', x: 4, y: 3, label: 'SQS', sub: 'buffer', kind: 'service' },
              ],
              edges: [{ from: 'sec', to: 'eb' }, { from: 'ct', to: 'eb' }, { from: 's3', to: 'eb' }, { from: 'sch', to: 'eb' }, { from: 'eb', to: 'sns' }, { from: 'eb', to: 'fn' }, { from: 'eb', to: 'sf' }, { from: 'eb', to: 'sqs' }],
            },
          },
          { t: 'callout', kind: 'memo', title: 'Why "nothing arrives" is almost always a resource policy', md: 'The **destination** must allow the sender: Lambda **function policy**, SQS **queue policy**, SNS **topic policy** (principal `s3.amazonaws.com`). If the queue or topic is encrypted with **SSE-KMS**, the **KMS key policy** must also let S3 use the key.' },
          { t: 'compare', title: 'S3 event notifications vs S3 → EventBridge', cols: ['', 'Native S3 notifications', 'S3 → EventBridge'], hl: 2, rows: [['Targets', 'Lambda, SQS, SNS only', 'Many AWS services, several per rule'], ['Filtering', 'Prefix / suffix', 'Advanced, any event field'], ['Setup', 'Simple, direct', 'Turn EventBridge on for the bucket, write rules'], ['Best for', '"Object uploaded → Lambda"', 'Complex routing, many consumers']] },
          { t: 'facts', title: 'Must-knows', items: ['**Event pattern rule** reacts; **schedule rule** runs on a clock. A rule can have **several targets**.', 'S3 events are JSON: object created (Put/Post/Copy/CompleteMultipartUpload), deleted (incl. **DeleteMarkerCreated** in versioned buckets), restore, **replication** (health, not creation).', 'S3 events are **not an audit trail**: use CloudTrail **data events** for who accessed what.', '**SNS** = push, fan-out, **does not store** messages. Settings and access are on the **topic policy**. Classic max message **256 KB** (AWS has since added an opt-in 1 MiB topic setting).', 'SNS security: topic policy, **SSE-KMS**, HTTPS (`aws:SecureTransport`), interface endpoint, delivery status logging. Need durability → **SNS + SQS**.'] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Respond automatically to a GuardDuty finding', '**EventBridge** rule → Lambda (or SNS to notify)'],
              ['React the instant an API call happens', '**EventBridge** on the CloudTrail API-call event (CloudTrail itself ~5 min)'],
              ['S3 notifications configured, nothing arrives', 'Missing **resource policy** on the destination (and KMS key policy if SSE-KMS)'],
              ['Uploads must fan out to many consumers with advanced filtering', '**S3 → EventBridge**'],
              ['Simple "object uploaded → Lambda"', '**Native S3 event notification**'],
              ['Receive events from another account into a security account', '**Resource policy on the event bus**'],
              ['Durable fan-out to several consumers', '**SNS + SQS**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['S3 event notifications tell me who accessed the object', 'No. They announce **what happened**, not who: use CloudTrail data events.'], ['Macie / GuardDuty can email the team directly', 'Only through **EventBridge → SNS**.'], ['S3 replication events = new object events', 'Replication events report replication **health**.'], ['SNS stores messages for later', 'SNS pushes and forgets. Use SQS for buffering.']] },
          {
            t: 'handson', title: 'Hands-on: S3 upload triggers a Lambda function', time: '~30 min',
            goal: 'See an S3 event notification invoke a Lambda function, and see the JSON event it receives, by building the "image pixelator".',
            prereq: ['An AWS account where you may create S3 buckets, an IAM role and a Lambda function', 'A Python Lambda deployment package (function code + the Pillow image library) and a sample .jpg', 'AWS CLI configured (optional, for the commands)'],
            steps: [
              'Create **two buckets in the same Region**: `<SOURCE_BUCKET>` (uploads) and `<PROCESSED_BUCKET>` (results). Keep them separate: writing results back into the source bucket would trigger the function again.',
              'Create an **IAM role for Lambda**: read from the source bucket, write to the processed bucket, plus `logs:CreateLogGroup`, `logs:CreateLogStream` and `logs:PutLogEvents` so the function can write its own logs.',
              'Create the **Lambda function** (Python), upload the deployment package and attach the role. Add an environment variable `processed_bucket` = `<PROCESSED_BUCKET>`: the code reads it to know where to upload. Pick the Python runtime and architecture the package was built for, and raise the timeout (default 3 s) if the function times out.',
              'Make sure the function\'s **resource-based policy** (Configuration → Permissions) allows principal `s3.amazonaws.com` to invoke it. The console adds it for you when you create the notification; with the CLI or IaC add it **first** (command below), or S3 refuses to save the notification.',
              'On the source bucket open **Properties → Event notifications** and create a notification for **object created (Put)** events with the Lambda function as destination. Then look at the function\'s resource-based policy to see the statement for `s3.amazonaws.com`.',
              '**Upload a .jpg** to the source bucket.',
              'List the processed bucket: you should see **five pixelated copies** (8x8, 16x16, 32x32, 48x48, 64x64).',
              'Open the function\'s log group in **CloudWatch Logs** and read the printed event: find `Records[0].s3.bucket.name` and `object.key`.',
            ],
            commands: [
              { label: 'Allow S3 to invoke the function (needed with CLI / IaC)', lang: 'bash', code: 'aws lambda add-permission --function-name <FUNCTION_NAME> \\\n  --statement-id s3-invoke --action lambda:InvokeFunction \\\n  --principal s3.amazonaws.com \\\n  --source-arn arn:aws:s3:::<SOURCE_BUCKET> --source-account <ACCOUNT_ID>' },
              { label: 'Upload a test image, then list the results', lang: 'bash', code: 'aws s3 cp cupcake.jpg s3://<SOURCE_BUCKET>/\naws s3 ls s3://<PROCESSED_BUCKET>/' },
            ],
            verify: 'Five new objects appear in the processed bucket within seconds, and the log group shows the **JSON event** (bucket name + object key) S3 sent. **Exam lessons:** S3 notifications are near real time and go **directly** to Lambda, SQS or SNS; the **destination\'s resource policy** is what lets S3 deliver (a missing policy means S3 refuses to save the notification, or nothing arrives); the event says **what** happened, not **who** did it (that needs CloudTrail data events).',
            cleanup: 'Empty and delete both buckets, delete the Lambda function, its IAM role and its CloudWatch log group. Costs are tiny, but processed images and logs keep accruing storage.',
            source: '2. Security Logging and Monitoring.md (S3 Events - Lab) and 2.Labs Notes/1.S3-Events/' },
          { t: 'source', files: [SRC_LOG, SRC_RECAP], sections: ['CloudWatch Events and EventBridge', 'S3 Events', 'Simple Notification Service - SNS'] },
        ],
      },

      /* ============ 4. CloudTrail ============ */
      {
        id: 'd1-cloudtrail', title: 'CloudTrail: event types, trails, Lake, Insights', difficulty: 3,
        summary: 'What each event type records, what is on by default, org trails, global events and CloudTrail Lake.',
        tags: ['CloudTrail', 'data events', 'org trail', 'Lake'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS CloudTrail** records the **API calls made in your AWS account**: who made the call, what action, when, from where (source IP) and on which resource. Calls from the console, CLI, SDKs and other AWS services are all recorded. It is the **audit trail** of the account.',
            why: 'When something changes or goes wrong you must answer "who did what, and when?". Without a record there is no evidence for an investigation or an audit.',
            how: [
              'Every API call in the account becomes a **CloudTrail event**.',
              'By default the last 90 days of **management events** are kept in Event History: free, per Region, view and search only.',
              'A **trail** delivers events continuously to S3 and optionally to CloudWatch Logs; data events, Insights and network activity events are opt-in.',
              'An **organization trail** logs every account in the Organization to one central bucket.',
              '**CloudTrail Lake** stores events for SQL queries without setting up S3 and Athena.',
            ],
            recall: 'CloudTrail is the account\'s audit trail of API calls; only 90 days of management events are on by default, so anything longer or deeper needs a trail (or Lake).',
            terms: [['Management event', 'control-plane action: create, change or delete a resource, IAM, `ConsoleLogin`'], ['Data event', 'data-plane action such as S3 `GetObject`; off by default'], ['Trail', 'configuration that delivers events to S3 / CloudWatch Logs'], ['Event History', 'the free 90-day, view-only record']],
            related: [['d1-trail-integrity', 'prove the logs were not altered'], ['d1-athena-glue', 'query trail logs in S3'], ['d1-eventbridge', 'react within seconds, not minutes'], ['d1-lake-ocsf', 'long-term central security data']],
          },
          {
            t: 'diagram', title: 'From API call to evidence', caption: 'Click nodes. "On by default" only means Event History.', spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'api', x: 0, y: 1, label: 'API calls', sub: 'console · CLI · SDK', kind: 'actor', note: 'Who, what, when, from where (source IP), which resource.' },
                { id: 'ct', x: 1, y: 1, label: 'CloudTrail', sub: 'on by default', kind: 'd1', note: 'Records **API calls**: the audit trail. ~5 minutes to deliver, not guaranteed.' },
                { id: 'hist', x: 2, y: 0, label: 'Event History', sub: '90 days · mgmt only', kind: 'service', note: 'Free, per Region, **view and search only**. No S3, no CloudWatch Logs, **no data events**.' },
                { id: 'tr', x: 2, y: 1, label: 'Trail', sub: 'all Regions · org trail', kind: 'gate', note: 'Delivers to S3 (SSE-S3 or SSE-KMS) and optionally CloudWatch Logs. **All Regions** also covers new Regions. **Organization trail**: every account, members cannot change it.' },
                { id: 'lake', x: 2, y: 2, label: 'CloudTrail Lake', sub: 'SQL · up to 10 years', kind: 'd1', note: 'Event data store: SQL queries with no S3 bucket or Athena to set up. Can ingest events from outside AWS.' },
                { id: 'cwl', x: 3, y: 0, label: 'CloudWatch Logs', sub: 'metric filter → alarm', kind: 'service' },
                { id: 's3', x: 3, y: 1, label: 'S3 bucket', sub: 'long-term + Athena', kind: 'store', shape: 'cyl' },
                { id: 'eb', x: 3, y: 2, label: 'EventBridge', sub: 'react in seconds', kind: 'd2', note: 'Instant reaction to an API call. Needs a trail.' },
              ],
              edges: [{ from: 'api', to: 'ct' }, { from: 'ct', to: 'hist' }, { from: 'ct', to: 'tr' }, { from: 'ct', to: 'lake' }, { from: 'tr', to: 'cwl' }, { from: 'tr', to: 's3' }, { from: 'tr', to: 'eb' }],
            },
          },
          { t: 'widget', id: 'd1-trail-chooser', title: '🎮 Which CloudTrail event type is it?' },
          {
            t: 'compare', title: 'Event types', cols: ['Type', 'Records', 'On by default?'], hl: 2, rows: [
              ['**Management**', 'Control plane: create / change / delete resources, IAM, security settings, `ConsoleLogin`', '**Yes**'],
              ['**Data**', 'Data plane: S3 `GetObject` / `PutObject`, Lambda `Invoke`, DynamoDB item actions', '**No** (volume + cost; per trail)'],
              ['**Insights**', 'Unusual spikes in API call volume or error rate vs baseline', 'No'],
              ['**Network activity**', 'API calls made **through VPC endpoints**, including ones the endpoint policy denied', 'No'],
            ],
          },
          { t: 'callout', kind: 'memo', title: 'The rule', md: '**Event History = 90 days of management events, free, view-only.** Anything longer, in S3, in CloudWatch Logs, with data events or Insights needs a **trail** (or **CloudTrail Lake**). And **data events must already be on** to answer "who downloaded that object?".' },
          { t: 'facts', title: 'Must-knows', items: ['**IAM, STS, CloudFront** = global services. Their events are logged in **us-east-1**. A multi-Region trail includes them; with several single-Region trails include them in only one.', 'Trail log files: SSE-S3 by default, or **SSE-KMS** with your key.', '**Organization trail** is created in the management (or delegated admin) account. Add an **SCP** denying `cloudtrail:StopLogging` / `DeleteTrail`.', '**CloudTrail Lake**: retention up to **10 years** (a per-data-store setting; longer costs more), SQL, no Athena or S3 to manage.'] },
          { t: 'numbers', title: 'Limits to know', items: [['90 days', 'Event History: management events, free, per Region'], ['~5 min', 'usual delivery delay for events (not guaranteed)'], ['10 yrs', 'CloudTrail Lake: maximum retention (1 year costs less)'], ['us-east-1', 'where IAM, STS and CloudFront global events are logged']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['"Who downloaded this S3 object?"', 'CloudTrail **data events**, which must already be on'],
              ['Log every account centrally; members must not turn it off', '**Organization trail** + SCP denying `StopLogging` / `DeleteTrail`'],
              ['Detect unusual spikes in API activity', '**CloudTrail Insights**'],
              ['SQL over years of events with no S3 / Athena setup', '**CloudTrail Lake**'],
              ['React the instant an API call happens', '**EventBridge** (CloudTrail takes ~5 min)'],
              ['See last month\'s calls, nothing configured', '**Event History** (90 days, management events only)'],
              ['Audit API calls made through a VPC endpoint, even denied ones', '**Network activity events**'],
              ['Alert on root sign-in from logs', 'Trail → **CloudWatch Logs** → metric filter → alarm'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['CloudTrail is on by default, so I have a full audit log', 'Only **90 days, management events, view-only**. A trail is needed for S3 delivery and data events.'], ['CloudTrail is real time', '**~5 minutes**, not guaranteed. Use EventBridge for instant.'], ['S3 PutBucketPolicy is a data event', '**Bucket-level = management.** Object-level = data.'], ['Turn on data events after the incident to see the past', 'They only record **from then on**.']] },
          { t: 'source', files: [SRC_LOG, SRC_RECAP], sections: ['CloudTrail Essentials'] },
        ],
      },

      /* ============ 5. Trail integrity ============ */
      {
        id: 'd1-trail-integrity', title: 'Log integrity: prove it, then prevent tampering', difficulty: 2,
        summary: 'Digest files and the signed chain. A detective control: pair it with Object Lock, MFA Delete or a separate log archive account.',
        tags: ['integrity', 'Object Lock', 'org trail'],
        blocks: [
          {
            t: 'overview',
            what: '**CloudTrail log file integrity validation** lets you **prove whether log files were changed or deleted** after CloudTrail delivered them to S3. Log files are just S3 objects, so anyone with enough permissions could alter them; validation shows whether that happened. It is a **detective** control and does not prevent tampering.',
            why: 'Logs only count as evidence if you can show nobody tampered with them, for example to auditors after an incident.',
            how: [
              'Every hour CloudTrail writes a **digest file** listing the **SHA-256 hash** of each log file it delivered that hour.',
              'Each digest is **signed** with a CloudTrail private key; you verify it with the public key.',
              'Each digest also holds the previous digest\'s signature, forming a **chain**: editing or deleting one breaks it.',
              'Digests sit in the same bucket but in a separate folder (stricter permissions possible), one chain per Region.',
              'You run `aws cloudtrail validate-logs` (CLI only), which checks hashes and signatures and reports modified or missing files.',
            ],
            recall: 'Integrity validation proves CloudTrail logs were not changed after delivery; it is detective only: prevent deletion with Object Lock, MFA Delete or a separate log archive account.',
            terms: [['Digest file', 'hourly signed list of the hashes of the logs delivered'], ['SHA-256 hash', 'fingerprint of a file: any edit gives a different value'], ['Detective control', 'shows that something happened; does not stop it']],
            needs: [['d1-cloudtrail', 'validates what a trail delivers']],
            related: [['d4-s3-lock', 'Object Lock prevents deletion'], ['d6-scp', 'SCP stops trail deletion']],
          },
          {
            t: 'diagram', title: 'How the digest chain works', caption: 'Use **▶ Step**.', spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'ct', x: 0, y: 0, label: 'CloudTrail', kind: 'd1' },
                { id: 'logs', x: 1, y: 0, label: 'Log files', sub: 'in S3', kind: 'store', shape: 'cyl', note: 'Just S3 objects: anyone with enough permissions could edit or delete them.' },
                { id: 'd1', x: 1, y: 2, label: 'Digest 09:00', sub: 'SHA-256 of each log', kind: 'd1' },
                { id: 'd2', x: 2, y: 2, label: 'Digest 10:00', sub: '+ previous signature', kind: 'd1', note: 'Each digest holds the **previous digest\'s signature**, so deleting or editing one **breaks the chain**.' },
                { id: 'd3', x: 3, y: 2, label: 'Digest 11:00', sub: 'signed', kind: 'd1' },
                { id: 'key', x: 4, y: 2, label: 'CloudTrail key', sub: 'signs digests', kind: 'key', note: 'Digests are signed with a CloudTrail private key; you verify with the public key.' },
                { id: 'cli', x: 4, y: 0, label: 'validate-logs', sub: 'CLI only', kind: 'ok', note: '`aws cloudtrail validate-logs`. **No console option.**' },
              ],
              edges: [{ from: 'ct', to: 'logs', n: 1, label: 'deliver', say: 'CloudTrail delivers **log files** to S3.' }, { from: 'ct', to: 'd1', n: 2, say: 'Every **hour** it writes a **digest file** listing the **SHA-256 hash** of each log file delivered that hour. Digests live in the same bucket, in a **separate folder**.' }, { from: 'd1', to: 'd2', style: 'dash', label: 'prev sig' }, { from: 'd2', to: 'd3', n: 3, style: 'dash', label: 'prev sig', say: 'Each digest also embeds the **signature of the previous one**: a chain.' }, { from: 'key', to: 'd3', n: 4, style: 'key', label: 'signs', say: 'Each digest is **signed**.' }, { from: 'cli', to: 'logs', n: 5, style: 'ok', say: '`validate-logs` walks the chain, checks signatures and hashes, and reports **edited or missing** files.' }],
            },
          },
          { t: 'compare', title: 'What validation detects', cols: ['What happened', 'How it is detected'], rows: [['A log file was **edited**', 'Its hash no longer matches the digest'], ['A log file was **deleted**', 'The digest lists a hash with no file'], ['A **digest** was edited or deleted', 'Signature fails, or the next digest\'s chain link does not match']] },
          { t: 'compare', title: 'Detect vs prevent', cols: ['Goal', 'Control'], hl: 1, rows: [['**Prove** tampering happened', 'Integrity validation (detective)'], ['**Prevent** deletion / change', '**S3 Object Lock**, **MFA Delete**, tight bucket policy, **separate log archive account**'], ['**Prevent** turning logging off', '**Organization trail** + **SCP**'], ['**React** to StopLogging', 'EventBridge rule → SNS / Lambda']] },
          { t: 'code', title: 'SCP: protect the trail', lang: 'JSON', code: '{\n  "Version": "2012-10-17",\n  "Statement": [{\n    "Effect": "Deny",\n    "Action": [\n      "cloudtrail:StopLogging",\n      "cloudtrail:DeleteTrail"\n    ],\n    "Resource": "*"\n  }]\n}', caption: 'Attach to the OU or accounts. SCPs limit, they never grant (D6).' },
          { t: 'facts', title: 'Must-knows', items: ['**On by default for trails created in the console; off for the CLI / API.**', 'Digests: hourly, **SHA-256**, signed, chained, same bucket but a separate folder (stricter permissions possible). **One chain per Region.**', 'Only covers what CloudTrail **delivered**. It cannot prove every action was logged.'] },
          { t: 'numbers', title: 'Limits to know', items: [['1 hour', 'a signed digest file is written every hour'], ['SHA-256', 'hash of each log file, listed in the digest'], ['1 / Region', 'separate digest chain per Region']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Prove to auditors the logs were not changed', '**Log file integrity validation** (`validate-logs`)'],
              ['Stop logs from being deleted', '**S3 Object Lock**, MFA Delete, **separate log archive account**'],
              ['Which tool validates integrity?', '**CLI**: `aws cloudtrail validate-logs`. No console option.'],
              ['Does integrity validation prevent deletion?', '**No.** It is detective only.'],
              ['Trail created with the CLI: is validation on?', '**Off by default** (on for console-created trails)'],
            ],
          },
          { t: 'source', files: [SRC_LOG, SRC_RECAP], sections: ['CloudTrail log file integrity validation'] },
        ],
      },

      /* ============ 6. Flow Logs ============ */
      {
        id: 'd1-flowlogs', title: 'VPC Flow Logs', difficulty: 2,
        summary: 'Metadata, not packets. Scope, destinations, record fields, and the "ACCEPT in, REJECT out" tell.',
        tags: ['VPC Flow Logs', 'NACL', 'Athena'],
        blocks: [
          {
            t: 'overview',
            what: '**VPC Flow Logs** capture **metadata** about IP traffic going to and from network interfaces (ENIs) in a VPC: who talked to whom, on which port, and whether it was accepted or rejected. They **do not capture packet contents**. They are used for security analysis, for troubleshooting connectivity and for compliance.',
            why: 'When traffic is blocked or looks suspicious you need a record of the connections: to confirm which security group or NACL is dropping it, or to spot unusual flows.',
            how: [
              'Create a flow log on a VPC, a subnet or a single ENI; everything below that point is covered.',
              'Choose a filter: ACCEPT, REJECT or ALL.',
              'Traffic is aggregated over 1 or 10 minutes into records (addresses, ports, protocol, bytes, action).',
              'Records are delivered to CloudWatch Logs, S3 or Data Firehose.',
              'Analyse with metric filters and alarms, or query the S3 files with Athena.',
            ],
            recall: 'Flow Logs record who talked to whom on which port and whether it was allowed or rejected: metadata only, not real time, no packet contents.',
            terms: [['ENI', 'elastic network interface: the virtual network card of an instance'], ['ACCEPT / REJECT', 'whether the security group and NACL allowed the traffic'], ['Aggregation interval', 'the 1- or 10-minute window per record, so never real time']],
            related: [['d3-sg-nacl', 'REJECT records show who is blocking'], ['d1-athena-glue', 'query flow logs in S3'], ['d1-guardduty', 'reads its own copy of flow data'], ['d3-network-analysis', 'Traffic Mirroring for packet contents']],
          },
          {
            t: 'diagram', title: 'Attach at VPC, subnet or ENI', spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'vpc', x: 0, y: 0, label: 'VPC', sub: 'all ENIs inside', kind: 'd3', note: 'Capture applies to everything **from that point down**.' },
                { id: 'sub', x: 0, y: 1, label: 'Subnet', sub: 'all ENIs in it', kind: 'd3' },
                { id: 'eni', x: 0, y: 2, label: 'ENI', sub: 'one interface', kind: 'd3' },
                { id: 'fl', x: 2, y: 1, label: 'Flow log', sub: 'ACCEPT · REJECT · ALL', kind: 'gate', note: 'Aggregated over **1 or 10 minutes**, so **not real time**. Metadata only: **no packet contents** (use Traffic Mirroring).' },
                { id: 'cw', x: 4, y: 0, label: 'CloudWatch Logs', kind: 'service', note: 'Metric filters and alarms.' },
                { id: 's3', x: 4, y: 1, label: 'S3', sub: 'query with Athena', kind: 'store', shape: 'cyl' },
                { id: 'fh', x: 4, y: 2, label: 'Data Firehose', kind: 'service' },
              ],
              edges: [{ from: 'vpc', to: 'fl' }, { from: 'sub', to: 'fl' }, { from: 'eni', to: 'fl' }, { from: 'fl', to: 'cw' }, { from: 'fl', to: 's3' }, { from: 'fl', to: 'fh' }],
            },
          },
          { t: 'widget', id: 'd1-flowlog-reader', title: '🎮 Read the records' },
          { t: 'code', title: 'Default record (version 2)', lang: 'text', code: 'version account-id interface-id srcaddr dstaddr srcport dstport\nprotocol packets bytes start end action log-status\n\nprotocol: ICMP = 1 · TCP = 6 · UDP = 17\naction:   ACCEPT | REJECT\nlog-status: OK | NODATA | SKIPDATA', caption: 'A custom format can add `vpc-id`, `tcp-flags`, `pkt-srcaddr`…' },
          { t: 'callout', kind: 'memo', title: 'Never captured, whatever the filter', md: '- Instance metadata **169.254.169.254**\n- Amazon Time Sync **169.254.169.123**\n- **DHCP**\n- Traffic to the **Amazon-provided DNS server** (your own DNS server **is** logged)\n- Windows licence activation' },
          { t: 'numbers', title: 'Limits to know', items: [['1 or 10 min', 'aggregation interval before records are written (not real time)'], ['1 · 6 · 17', 'protocol numbers: ICMP · TCP · UDP'], ['2 records', 'for one ping: request A→B and reply B→A']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Inbound **ACCEPT** but outbound **REJECT** for the reply', 'A **NACL** (stateless) is blocking the return traffic'],
              ['Need the actual packet contents', '**VPC Traffic Mirroring**, not Flow Logs'],
              ['Query flow logs with SQL', 'Deliver to **S3** and use **Athena**'],
              ['Confirm a security group or NACL is blocking something', '**REJECT** records in Flow Logs'],
              ['Why two records for one ping?', 'One record **per direction**'],
              ['Alarm when REJECTs spike', 'Flow Logs → **CloudWatch Logs** → metric filter → alarm'],
              ['Flow Logs show instance calls to IMDS?', 'Never: IMDS is **not captured**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Flow Logs are real time', '**1- or 10-minute** aggregation plus delivery delay.'], ['Flow Logs capture packet payloads', 'Metadata only.'], ['Flow Logs block bad traffic', 'Observation only.'], ['Need Flow Logs on for GuardDuty', 'GuardDuty reads its **own copy**.']] },
          { t: 'source', files: [SRC_LOG, SRC_RECAP], sections: ['VPC Flow Logs'] },
        ],
      },

      /* ============ 7. WAF ============ */
      {
        id: 'd1-waf', title: 'AWS WAF: web ACLs, rules and the feedback loop', difficulty: 3,
        summary: 'Layer-7 filtering on CloudFront, ALB and API Gateway. Priority order, actions, Count mode, rate-based rules, body limits, logging.',
        tags: ['WAF', 'web ACL', 'rate-based', 'L7'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS WAF** is a **Layer 7 web application firewall**: it inspects **HTTP/HTTPS requests** and can **allow, block, count or challenge** them (CAPTCHA / Challenge) using rules. It protects CloudFront and regional resources such as ALB, API Gateway REST APIs, AppSync, Cognito user pools, App Runner and Verified Access. It does **not** protect NLBs or EC2 instances directly.',
            why: 'Attacks such as SQL injection, cross-site scripting and request floods are invisible to firewalls that only see IPs and ports; WAF reads the web request itself.',
            how: [
              'Create a **web ACL** and associate it with CloudFront, an ALB, API Gateway and so on.',
              'Add rules, or reusable **rule groups** (AWS managed, your own, Marketplace); each rule has a statement and an action.',
              'Each request is checked in **priority order**; the first rule that allows or blocks it ends evaluation.',
              'A request that matches nothing gets the web ACL\'s **default action** (Allow or Block).',
              'Requests are logged to CloudWatch Logs, S3 or Firehose; the logs can drive IP-set updates, a feedback loop.',
            ],
            recall: 'WAF is the Layer 7 firewall for CloudFront, ALB, API Gateway and similar: managed rules for SQLi and XSS, rate-based rules for floods, Count to test; not for NLB or EC2.',
            terms: [['Web ACL', 'the ordered set of rules attached to a protected resource'], ['Rule group', 'reusable bundle of rules; no default action of its own'], ['Rate-based rule', 'counts requests per IP in a window and acts above a limit'], ['WCU', 'web ACL capacity unit: the complexity budget of an ACL']],
            related: [['d3-firewall-manager', 'manages WAF rules across accounts'], ['d3-shield-ddos', 'Shield handles DDoS; WAF handles L7 rules'], ['d3-network-firewall', 'covers traffic WAF cannot see'], ['d3-cf-delivery-tls', 'CloudFront is a WAF target']],
          },
          {
            t: 'diagram', title: 'Web ACL in front of the resource, with the logging feedback loop', caption: 'Use **▶ Step** for the adaptive loop.', spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'usr', x: 0, y: 1, label: 'Users and bots', kind: 'actor', icon: '🌐' },
                { id: 'acl', x: 1, y: 1, label: 'Web ACL', sub: 'priority order · default', kind: 'gate', note: '**Scope**: CloudFront (global, us-east-1) or Regional. Rules run in **priority order**; **default action** (Allow / Block) for anything unmatched. Capacity in **WCU** (1,500 base, up to 5,000).' },
                { id: 'rg', x: 1, y: 0, label: 'Rule groups', sub: 'managed · yours · Marketplace', kind: 'gate', note: 'Reusable. **No default action of their own.** Can be shared by many web ACLs. WCU fixed at creation.' },
                { id: 'res', x: 2, y: 1, label: 'CloudFront · ALB', sub: 'API GW · AppSync · Cognito', kind: 'service', note: 'Also App Runner and Verified Access. **Not NLB, not EC2 directly.**' },
                { id: 'blk', x: 2, y: 0, label: 'Block: 403', kind: 'danger', note: 'Or a **custom response**.' },
                { id: 'nlb', x: 3, y: 1, label: 'NLB / EC2', sub: 'no WAF', kind: 'ghost', note: 'Use Network Firewall, security groups or NACLs.' },
                { id: 'logs', x: 1, y: 2, label: 'WAF logs', sub: 'aws-waf-logs-*', kind: 'store', note: 'CloudWatch Logs, S3 or Firehose. The name **must start with `aws-waf-logs-`**.' },
                { id: 'fn', x: 2, y: 2, label: 'Lambda', sub: 'analyse logs', kind: 'service' },
                { id: 'ips', x: 3, y: 2, label: 'IP set', sub: 'noisy IPs', kind: 'key', note: 'Lambda updates **IP sets**. An EventBridge schedule can also pull third-party threat-intel lists.' },
              ],
              edges: [{ from: 'usr', to: 'acl', n: 1, say: 'Requests hit the **web ACL** in front of CloudFront / ALB / API Gateway.' }, { from: 'rg', to: 'acl', n: 2, style: 'dash', say: 'It evaluates managed rule groups (SQLi, XSS, IP reputation, bot) and your rules **in priority order**.' }, { from: 'acl', to: 'blk', style: 'danger', label: 'block' }, { from: 'acl', to: 'res', n: 3, style: 'ok', label: 'allow', say: 'Allowed requests continue to the protected resource.' }, { from: 'acl', to: 'logs', n: 4, say: 'Every request is **logged** (name starts `aws-waf-logs-`).' }, { from: 'logs', to: 'fn', n: 5, say: 'A **Lambda** analyses the logs…' }, { from: 'fn', to: 'ips', n: 6, say: '…and updates an **IP set**, which the web ACL uses to **block the noisy IPs**: an adaptive firewall.' }],
            },
          },
          { t: 'widget', id: 'd1-waf-sim', title: '🎮 Evaluate a request through the web ACL' },
          {
            t: 'compare', title: 'Rule actions', cols: ['Action', 'Effect', 'Stops evaluation?'], rows: [['**Allow**', 'Request goes through', 'Yes'], ['**Block**', '403 or a custom response', 'Yes'], ['**Count**', 'Only counts it: test a rule safely', 'No'], ['**CAPTCHA / Challenge**', 'Prove human / real browser', 'Only continues if a valid token is present']],
          },
          { t: 'numbers', title: 'Body inspection limits', items: [['8 KB', 'ALB and AppSync (first part of the body)'], ['16 KB', 'CloudFront, API GW, Cognito, App Runner, Verified Access (default)'], ['64 KB', 'the maximum for those'], ['1,500 WCU', 'included in the base price (max 5,000)']] },
          { t: 'facts', title: 'Must-knows', items: ['**Layer 7**: sees HTTP headers, URI, query string, body, cookies, country, IP, labels, SQLi / XSS patterns. Combine statements with AND / OR / NOT.', '**Rate-based rule** = counts requests per IP (or other key) in a window and acts when exceeded: floods and brute-force.', 'Rules can add **labels**; later rules in the same web ACL can match on them.', '**Associating** a web ACL with a resource takes time to propagate; **editing** rules in an already-associated ACL is fast. **Emergency block → edit the existing ACL.**', 'L5 (session aware) ≠ L7 (application aware). To inspect HTTPS, an L7 firewall **terminates TLS** and opens a new connection to the backend.', 'Cost: a **rule group counts as a billable rule**; grouping does not make it cheaper. Web ACL $5/mo, rule $1/mo, $0.60 per million requests.'] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Block SQL injection / XSS / bad IPs on an ALB or CloudFront', '**WAF** with **AWS Managed Rules**'],
              ['Limit requests per IP / stop brute-force logins', '**Rate-based rule**'],
              ['Block a country', '**Geo match** statement'],
              ['Test a new rule without blocking anyone', 'Set the action to **Count**'],
              ['Protect an **NLB** or EC2 directly', '**Not WAF**: Network Firewall, SGs, NACLs'],
              ['Attack payload deep inside a large request body', 'Body inspection **limit**: configure **oversize handling**'],
              ['Manage WAF rules across all accounts', '**Firewall Manager**'],
              ['Block an attacking IP right now', '**Edit the existing** web ACL (fast), not re-associate'],
              ['Name for WAF log destination', 'Must start with `aws-waf-logs-`'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['An Allow rule for our office IP is harmless', 'If it has a **lower priority number** than the block rules, it **ends evaluation**: attacks from that IP pass.'], ['Rule groups have their own default action', '**No.** The web ACL default action applies.'], ['WAF inspects the whole body', 'Only the **first 8 KB / 16 KB (up to 64 KB)**.'], ['WAF protects NLBs', 'ALB, CloudFront, API GW REST, AppSync, Cognito, App Runner, Verified Access. **Not NLB.**'], ['Shield and WAF are the same', 'WAF = L7 rules. Shield = DDoS (D3).']] },
          { t: 'source', files: [SRC_LOG, SRC_RECAP], sections: ['Application Layer (7) Firewalls', 'Web Application Firewall (WAF), WEBACLs, Rule Groups and Rules'] },
        ],
      },

      /* ============ 8. Athena / Glue / Lake Formation ============ */
      {
        id: 'd1-athena-glue', title: 'Athena, Glue and Lake Formation', difficulty: 2,
        summary: 'Query logs in S3 with SQL. Who builds the tables, who restricts rows and columns, and why a query gets AccessDenied.',
        tags: ['Athena', 'Glue', 'Lake Formation'],
        blocks: [
          {
            t: 'overview',
            what: '**Amazon Athena** is a **serverless, interactive SQL query service for data in S3**: nothing to manage, and you pay per amount of data scanned. It reads AWS log formats (CloudTrail, ALB, VPC Flow Logs, CloudFront, WAF) directly. **AWS Glue** is a serverless ETL service whose crawlers fill the **Data Catalog** with table definitions, and **Lake Formation** adds row- and column-level permissions.',
            why: 'Security logs pile up in S3 as files nobody can read by eye. Athena lets you ask questions of them in SQL without loading them into a database first.',
            how: [
              'Logs sit in S3; the data is never changed or moved.',
              'A Glue **crawler** infers the schema and writes a table definition to the **Glue Data Catalog** (metadata only).',
              'You run SQL in Athena; the schema is applied when the query runs (**schema-on-read**).',
              'Results are written to an S3 results location; workgroups can enforce encryption and scan limits.',
              '**Lake Formation** can restrict which rows and columns an analyst may see.',
            ],
            recall: 'Athena queries S3 data with serverless SQL using the Glue Data Catalog; Glue catalogues and transforms data; Lake Formation restricts rows and columns.',
            terms: [['Schema-on-read', 'table structure is applied at query time; the files stay as they are'], ['Data Catalog', 'Glue\'s store of table definitions (metadata, never the data)'], ['ETL', 'extract, transform, load: reshape and move data'], ['Workgroup', 'per-team Athena settings: results location, limits, encryption']],
            related: [['d1-cloudtrail', 'trail logs are a main thing to query'], ['d1-flowlogs', 'flow logs in S3 are queried here'], ['d1-lake-ocsf', 'Athena queries Security Lake'], ['d5-kms-core', 'KMS-encrypted data needs kms:Decrypt']],
          },
          {
            t: 'diagram', title: 'Logs in S3 to SQL results', caption: 'Schema-on-read: the data in S3 never moves.', spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 's3', x: 0, y: 1, label: 'S3 log bucket', sub: 'CloudTrail · Flow · ALB · WAF', kind: 'store', shape: 'cyl', note: 'Athena reads CloudTrail, ELB/ALB, VPC Flow Logs, CloudFront, WAF logs directly. The data is **never changed or moved**.' },
                { id: 'cr', x: 1, y: 0, label: 'Glue crawler', sub: 'infers the schema', kind: 'd1', note: 'Makes S3 data queryable **without defining tables by hand**.' },
                { id: 'cat', x: 2, y: 0, label: 'Glue Data Catalog', sub: 'metadata only', kind: 'd1', note: 'Table definitions, not data. One per account per Region. Shared by Athena, Redshift Spectrum, EMR and Lake Formation.' },
                { id: 'lf', x: 2, y: 2, label: 'Lake Formation', sub: 'row / column access', kind: 'gate', note: 'Athena + S3 alone only control per table or bucket. **Row / column-level** needs Lake Formation.' },
                { id: 'at', x: 3, y: 1, label: 'Athena', sub: 'serverless SQL', kind: 'd1', note: '**Pay per amount of data scanned**. Use Parquet / ORC, compression, **partitioning**. Federated Query reaches RDS / DynamoDB via Lambda connectors.' },
                { id: 'res', x: 4, y: 1, label: 'Results bucket', sub: 'your account', kind: 'store', shape: 'cyl', note: 'Always written to an S3 results location. Encrypt with SSE-S3, SSE-KMS or CSE-KMS.' },
                { id: 'qs', x: 4, y: 2, label: 'QuickSight', sub: 'visualise', kind: 'service' },
              ],
              edges: [{ from: 's3', to: 'cr' }, { from: 'cr', to: 'cat' }, { from: 'cat', to: 'at', label: 'schema' }, { from: 's3', to: 'at', style: 'dash', label: 'reads data' }, { from: 'lf', to: 'at', style: 'ok', label: 'enforces' }, { from: 'at', to: 'res' }, { from: 'at', to: 'qs', style: 'dash' }],
            },
          },
          { t: 'compare', title: 'Three services, three jobs', cols: ['', 'Athena', 'Glue', 'Lake Formation'], rows: [['Job', 'Query S3 with SQL', 'Crawl + catalogue + ETL', 'Fine-grained data permissions'], ['Holds data?', 'No', 'Catalog = **metadata only**', 'No'], ['Billing', 'Per data scanned', 'Serverless jobs / crawlers', 'Free (pay for the services)'], ['Tell', '"query logs with SQL, serverless"', '"serverless ETL", "build the tables"', '"restrict rows / columns"']] },
          { t: 'facts', title: 'Permissions a query needs', items: ['`athena:*` actions', '**Glue Data Catalog** permissions (table definitions live there)', '`s3:GetObject` / `s3:ListBucket` on the **source data**, `s3:PutObject` on the **results bucket**', '`kms:Decrypt` if the data is KMS-encrypted', '**Workgroups**: separate results location, query history and settings per team; can **enforce result encryption** and **limit data scanned** per query'] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Query CloudTrail / VPC Flow / ALB logs in S3 with SQL, serverless', '**Athena**'],
              ['Make S3 data queryable by Athena without hand-writing tables', '**Glue crawler**'],
              ['Analyst may see only some columns / rows', '**Lake Formation**'],
              ['Athena **AccessDenied** but Athena permissions look fine', 'Missing **Glue catalog**, **results bucket** or **KMS** permissions'],
              ['Reduce Athena query cost', '**Parquet / ORC**, compression, **partitioning**'],
              ['Per-team query limits and encrypted results', '**Workgroups**'],
              ['"Serverless ETL"', '**Glue**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Athena changes or loads the data', 'Query-only; **schema-on-read**.'], ['Athena = Glue', 'Athena queries. Glue catalogues and transforms. Athena **uses** the Glue Data Catalog.'], ['The Data Catalog stores my logs', '**Metadata only.**'], ['Athena workgroup hides columns', 'That is **Lake Formation**.']] },
          { t: 'source', files: [SRC_LOG, SRC_RECAP], sections: ['AWS Athena 101', 'AWS Glue'] },
        ],
      },

      /* ============ 9. OCSF + Security Lake ============ */
      {
        id: 'd1-lake-ocsf', title: 'OCSF and Security Lake', difficulty: 3,
        summary: 'A schema (OCSF) versus the service that stores data in it (Security Lake). Sources, custom sources, subscribers.',
        tags: ['OCSF', 'Security Lake', 'ASFF'],
        blocks: [
          {
            t: 'overview',
            what: '**OCSF** (Open Cybersecurity Schema Framework) is an **open, vendor-neutral schema** for security data: one standard way to describe a security event whatever product produced it. **Amazon Security Lake** is the AWS service that **collects security data from AWS, SaaS, on-premises and other clouds into a data lake in your own account**, converts it to OCSF and stores it as **Parquet** in an S3 bucket you own.',
            why: 'Every tool logs in its own format (`sourceIPAddress`, `srcaddr`, `src_ip`...), so each query and detection rule must be rewritten per source. Normalising once lets one query work across all of them.',
            how: [
              'Turn on Security Lake in a **delegated administrator** account and pick the accounts, Regions and sources.',
              'Native AWS sources (CloudTrail, Flow Logs, Route 53 Resolver logs, Security Hub findings, WAF, EKS audit logs) are converted to OCSF for you.',
              'Custom sources (on-premises firewalls, SaaS) must already be OCSF in Parquet when you write them.',
              'The data lands in S3 in your account; Lake Formation and the Glue Data Catalog manage the tables and permissions.',
              '**Subscribers** read it: data access (direct S3 plus an SQS or HTTPS notice) or query access (Athena through Lake Formation).',
            ],
            recall: 'OCSF is the open schema; Security Lake stores AWS and third-party security data in OCSF Parquet in an S3 bucket you own. ASFF (Security Hub) is AWS-specific and findings-only.',
            terms: [['Event class', 'a specific OCSF event type with fixed fields, e.g. API Activity'], ['Parquet', 'compressed columnar file format that is cheap to query'], ['Subscriber', 'a SIEM or analyst account that reads data from the lake'], ['Rollup Region', 'a Region that collects other Regions\' data in one place']],
            needs: [['d1-athena-glue', 'Lake Formation and Glue manage tables']],
            related: [['d1-securityhub', 'ASFF findings; Hub aggregates, does not store'], ['d1-cloudtrail', 'a native source'], ['d1-flowlogs', 'a native source']],
          },
          {
            t: 'diagram', title: 'Security Lake: sources → your data lake → subscribers', spec: {
              cols: 5, rows: 4,
              nodes: [
                { id: 'nat', x: 0, y: 0, label: 'Native AWS sources', sub: 'CloudTrail · Flow · R53 · WAF', kind: 'd1', note: 'CloudTrail mgmt + data events, VPC Flow Logs, Route 53 Resolver logs, Security Hub findings, EKS audit logs, WAF logs. Security Lake **converts them to OCSF for you**.' },
                { id: 'cus', x: 0, y: 2, label: 'Custom sources', sub: 'on-prem · SaaS · clouds', kind: 'actor' },
                { id: 'cv', x: 1, y: 2, label: 'You convert', sub: 'to OCSF Parquet', kind: 'warn', note: 'Custom sources must already be **OCSF in Parquet** before you write them to the custom source location.' },
                { id: 'sl', x: 2, y: 1, label: 'Security Lake', sub: 'OCSF + Parquet', kind: 'd1', note: 'Turned on in a **delegated administrator** account for the Organization. Data lands in an S3 bucket **in your account** per Region. **Rollup Regions** combine Regions into one.' },
                { id: 'lf', x: 2, y: 3, label: 'Lake Formation + Glue', sub: 'tables & permissions', kind: 'gate' },
                { id: 'da', x: 4, y: 0, label: 'Data access subscriber', sub: 'SIEM · SQS / HTTPS', kind: 'ok', note: 'Reads the S3 objects directly; told about new data via **SQS** or an HTTPS endpoint.' },
                { id: 'qa', x: 4, y: 2, label: 'Query access subscriber', sub: 'Athena via Lake Formation', kind: 'ok', note: 'Tables shared through **Lake Formation**, queried in place, no copy.' },
              ],
              edges: [{ from: 'nat', to: 'sl', label: 'auto OCSF' }, { from: 'cus', to: 'cv' }, { from: 'cv', to: 'sl' }, { from: 'lf', to: 'sl', style: 'dash' }, { from: 'sl', to: 'da' }, { from: 'sl', to: 'qa' }],
            },
          },
          { t: 'callout', kind: 'memo', title: 'OCSF is a schema. Security Lake is the service.', md: '**OCSF** = open, vendor-neutral format for security **logs and findings** (normalise once, one query across all sources). **Security Lake** = AWS service that stores data **in OCSF**, as **Parquet**, in an S3 bucket **you own**. **ASFF** = Security Hub\'s AWS-specific format for **findings only**.' },
          { t: 'compare', title: 'ASFF vs OCSF', cols: ['', 'ASFF', 'OCSF'], hl: 2, rows: [['Owner', 'AWS', 'Open standard, many vendors'], ['Covers', '**Findings only**', 'Findings **and** raw activity logs'], ['Used by', 'Security Hub', 'Security Lake and many third-party tools']] },
          { t: 'table', title: 'OCSF building blocks and AWS mapping', rowHead: true, cols: ['Block / source', 'What / OCSF class'], rows: [['Category', 'Broad group: Identity & Access, Network Activity, Findings'], ['Event class', 'A specific event type with fixed fields'], ['Attribute / Profile / Extension', 'Named field · optional extra set (Cloud, Host) · vendor additions'], ['CloudTrail sign-in', 'Authentication'], ['CloudTrail API call', 'API Activity'], ['VPC Flow Logs', 'Network Activity'], ['Route 53 Resolver query logs', 'DNS Activity'], ['Security Hub findings', 'Detection Finding (finding classes)']] },
          { t: 'compare', title: 'Security Lake vs related services', cols: ['Service', 'Main job'], rows: [['**Security Lake**', 'Long-term central **storage** of raw logs + findings, normalised to OCSF'], ['**Security Hub**', '**Aggregate and prioritise** findings, posture score (ASFF)'], ['**CloudWatch Logs**', 'Operational logs, real-time search, metric filters, alarms'], ['**Athena**', 'SQL engine, often on top of Security Lake']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Normalise AWS + third-party security logs into one schema', '**OCSF**, via **Security Lake**'],
              ['Central security data lake we own, every account and Region', '**Security Lake**'],
              ['Add on-premises firewall logs', '**Custom source**: convert to **OCSF Parquet** first'],
              ['SIEM must receive new data as soon as it arrives', '**Data access subscriber** with SQS / HTTPS notification'],
              ['Analysts in another account query without copying', '**Query access subscriber** (Lake Formation) + Athena'],
              ['Keep every Region\'s data in one Region', '**Rollup Regions**'],
              ['Cut the cost of years of security data', 'Security Lake **retention + storage class** settings'],
              ['Prioritise findings, check CIS / FSBP compliance', '**Security Hub**, not Security Lake'],
              ['Manage Security Lake for the whole Organization', '**Delegated administrator**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['OCSF is an AWS service', 'It is a **schema**. Security Lake stores data in it.'], ['ASFF and OCSF are the same', 'ASFF = findings only, AWS. OCSF = logs + findings, open.'], ['Security Lake converts my on-prem logs', 'Only **native AWS sources**. Custom sources are **your** job.'], ['Security Lake holds data in an AWS-owned store', 'In **your** S3 bucket: you control retention, access, cost.']] },
          { t: 'source', files: [SRC_LOG, SRC_RECAP], sections: ['Open Cybersecurity Schema Framework (OCSF)', 'Amazon Security Lake'] },
        ],
      },

      /* ============ 10. GuardDuty ============ */
      {
        id: 'd1-guardduty', title: 'GuardDuty: sources, plans, findings', difficulty: 2,
        summary: 'Continuous threat detection from its own copy of CloudTrail, Flow Logs and DNS. Protection plans, tuning, multi-account.',
        tags: ['GuardDuty', 'findings', 'malware'],
        blocks: [
          {
            t: 'overview',
            what: '**Amazon GuardDuty** is a **managed, continuous threat detection service**. It analyses AWS logs and activity with **machine learning, anomaly detection and threat intelligence** (lists of known malicious IPs and domains) and raises **findings** for things such as a compromised EC2 instance, stolen IAM credentials, reconnaissance or malware. It **detects only**: it never blocks traffic or fixes anything itself.',
            why: 'Attackers behave in ways no single rule describes. GuardDuty watches the account around the clock and flags suspicious behaviour without you building or running any collectors.',
            how: [
              'Turn it on per Region; a delegated administrator can auto-enable it for every account.',
              'It reads its **own independent copy** of CloudTrail management events, VPC Flow Logs and Route 53 Resolver DNS logs; you do not have to enable them.',
              'Optional **protection plans** add S3, EKS, runtime, malware, RDS and Lambda coverage.',
              'ML and threat intelligence turn activity into **findings** with a severity.',
              'Findings go to EventBridge and Security Hub and can be exported to S3, where you notify or remediate.',
            ],
            recall: 'GuardDuty is a managed threat-detection service that continuously analyses AWS logs with ML and threat intelligence; it detects only, so remediate with EventBridge + Lambda.',
            terms: [['Finding', 'a report of suspicious activity, with a severity'], ['Protection plan', 'optional extra data source or workload to watch (S3, EKS, malware...)'], ['Suppression rule', 'automatically archives expected findings'], ['Trusted IP list', 'addresses GuardDuty should never alert on']],
            related: [['d1-securityhub', 'aggregates GuardDuty findings'], ['d2-detective', 'investigates a finding; needs GuardDuty on for 48 h first'], ['d1-eventbridge', 'routes findings to fixes'], ['d1-inspector-macie', 'vulnerabilities, not active threats']],
          },
          {
            t: 'diagram', title: 'What GuardDuty reads and where findings go', spec: {
              cols: 5, rows: 4,
              groups: [{ x: 0, y: 0, w: 1, h: 3, kind: 'aws', label: 'Foundational: always on' }],
              nodes: [
                { id: 'ct', x: 0, y: 0, label: 'CloudTrail', sub: 'mgmt events', kind: 'd1', note: 'Unusual API calls, IAM misuse, credential theft.' },
                { id: 'fl', x: 0, y: 1, label: 'VPC Flow Logs', kind: 'd1', note: 'Port scans, traffic to known bad IPs, command-and-control.' },
                { id: 'dns', x: 0, y: 2, label: 'R53 Resolver DNS', kind: 'd1', note: 'Malicious domains, beaconing, DNS exfiltration.' },
                { id: 'pl', x: 0, y: 3, label: 'Protection plans', sub: 'optional, per account', kind: 'ghost', note: 'S3, EKS, Runtime Monitoring, Malware (EC2, S3), RDS, Lambda.' },
                { id: 'gd', x: 2, y: 1.5, label: 'GuardDuty', sub: 'ML + threat intel · regional', kind: 'd1', note: '**Detects only.** Reads its **own independent copy** of the logs: do not enable Flow Logs or a trail for it. Enable in **every Region**.' },
                { id: 'eb', x: 4, y: 0, label: 'EventBridge', kind: 'd2' },
                { id: 'hub', x: 4, y: 1, label: 'Security Hub', kind: 'd1' },
                { id: 'exp', x: 4, y: 2, label: 'S3 export', sub: 'KMS-encrypted', kind: 'store', shape: 'cyl' },
                { id: 'dt', x: 4, y: 3, label: 'Detective', sub: 'investigate', kind: 'd2' },
              ],
              edges: [{ from: 'ct', to: 'gd' }, { from: 'fl', to: 'gd' }, { from: 'dns', to: 'gd' }, { from: 'pl', to: 'gd', style: 'dash' }, { from: 'gd', to: 'eb' }, { from: 'gd', to: 'hub' }, { from: 'gd', to: 'exp' }, { from: 'gd', to: 'dt', style: 'dash' }],
            },
          },
          { t: 'table', title: 'Protection plans: what each watches', rowHead: true, cols: ['Plan', 'Watches'], rows: [['S3 Protection', 'CloudTrail **S3 data events**: suspicious object access, exfiltration'], ['EKS Protection', 'EKS audit logs: suspicious Kubernetes API activity'], ['Runtime Monitoring', 'OS-level activity on EC2, ECS (incl. Fargate), EKS via a GuardDuty agent'], ['Malware Protection for EC2', 'Scans EBS volumes (**agentless**, via snapshots) when behaviour looks suspicious'], ['Malware Protection for S3', 'Scans **newly uploaded** S3 objects'], ['RDS Protection', 'Suspicious logins to Aurora / RDS'], ['Lambda Protection', 'Network activity from Lambda (e.g. crypto-mining)']] },
          { t: 'facts', title: 'Must-knows', items: ['**Extended Threat Detection** links related findings into one **attack sequence** finding.', 'Finding name: `ThreatPurpose:ResourceType/ThreatFamily`; severity low / medium / high / critical.', '**Trusted IP list** = never alert. **Threat list** = always alert. **Suppression rule** = auto-archive expected findings.', '**Delegated administrator** manages every account and can **auto-enable** new members. Regional: enable everywhere, including unused Regions.', 'Findings → **EventBridge** and **Security Hub**; export to **S3** (KMS) for retention.'] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Continuously detect compromised instances / credentials, crypto-mining', '**GuardDuty**'],
              ['Do we need Flow Logs or a trail on for GuardDuty?', '**No**: its own copy'],
              ['Malware on EC2, no agent', '**Malware Protection for EC2**'],
              ['Malware in new S3 uploads', '**Malware Protection for S3**'],
              ['Stop findings from our approved vulnerability scanner', '**Suppression rule** or **trusted IP list**'],
              ['Always alert on a known-bad IP list', '**Threat list**'],
              ['Multi-step attack as one alert', '**Extended Threat Detection**'],
              ['Manage GuardDuty for 200 accounts', '**Delegated administrator** + auto-enable'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['GuardDuty blocks the malicious traffic', '**Detects only.** Remediate with EventBridge + Lambda, WAF, NACLs.'], ['GuardDuty = Inspector', 'Active **threats** vs **vulnerabilities**. Also not WAF, not Config.'], ['One Region is enough', 'Regional: enable in **all** Regions.'], ['GuardDuty emails the team', 'Via **EventBridge → SNS**.']] },
          { t: 'source', files: [SRC_TD, SRC_RECAP], sections: ['AWS GuardDuty'] },
        ],
      },

      /* ============ 11. Security Hub ============ */
      {
        id: 'd1-securityhub', title: 'Security Hub', difficulty: 2,
        summary: 'Aggregate findings (ASFF), score posture, automate. Needs Config; regional and not retroactive.',
        tags: ['Security Hub', 'ASFF', 'Config'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS Security Hub** gathers security findings from many services (GuardDuty, Inspector, Macie, IAM Access Analyzer, Config, partner tools) into **one place** so you can see, prioritise and act on them. It normalises them into the **AWS Security Finding Format (ASFF)**, runs **continuous compliance checks** against security standards, shows a **security score**, and triggers automation through EventBridge. It aggregates and scores; it is not a threat detector.',
            why: 'Findings are spread across many services, accounts and Regions. One normalised view with a posture score tells you what to fix first.',
            how: [
              'Enable Security Hub in each Region; a delegated administrator manages all accounts.',
              'Services and partners send findings, which Hub normalises to ASFF.',
              'Compliance checks run as **AWS Config rules** against standards (FSBP, CIS, PCI DSS, NIST SP 800-53).',
              'Results roll up into a **security score** per standard and control; cross-Region aggregation brings every Region into one home Region.',
              '**Automation rules** edit findings on arrival, and every finding is an EventBridge event (**custom actions** send chosen ones by hand).',
            ],
            recall: 'Security Hub is a regional service that centralises security findings and compliance status from AWS services and partners into one posture view; it needs Config and is not retroactive.',
            terms: [['ASFF', 'AWS Security Finding Format: Hub\'s standard shape for findings'], ['FSBP', 'AWS Foundational Security Best Practices, AWS\'s own standard'], ['Custom action', 'an analyst manually sends a chosen finding to EventBridge'], ['Delegated administrator', 'member account chosen to manage a service for the whole Organization']],
            needs: [['d6-config', 'compliance checks are Config rules']],
            related: [['d1-guardduty', 'feeds findings in'], ['d1-inspector-macie', 'feeds findings in'], ['d1-lake-ocsf', 'stores raw logs; Hub does not'], ['d1-eventbridge', 'automates on findings']],
          },
          {
            t: 'diagram', title: 'Findings in, score and automation out', spec: {
              cols: 5, rows: 4,
              nodes: [
                { id: 'gd', x: 0, y: 0, label: 'GuardDuty', kind: 'd1' },
                { id: 'in', x: 0, y: 1, label: 'Inspector', kind: 'd1' },
                { id: 'mc', x: 0, y: 2, label: 'Macie', kind: 'd1' },
                { id: 'ot', x: 0, y: 3, label: 'Access Analyzer', sub: 'Config · partners', kind: 'service' },
                { id: 'agg', x: 2, y: 0, label: 'Home Region', sub: 'cross-Region aggregation', kind: 'ghost', note: '**Regional** service: enable per Region. Aggregate every Region\'s findings into one home Region.' },
                { id: 'hub', x: 2, y: 1.5, label: 'Security Hub', sub: 'ASFF · single pane', kind: 'd1', note: 'Collects and **normalises to ASFF**. **Not retroactive**: only findings from when it is enabled. Does not prevent, collect logs or analyse past data.' },
                { id: 'cfg', x: 2, y: 3, label: 'AWS Config', sub: 'must be recording', kind: 'warn', note: 'Control checks run as **Config rules**. No Config recording = **compliance checks show no data**.' },
                { id: 'sc', x: 4, y: 0, label: 'Security score', sub: 'FSBP · CIS · PCI · NIST', kind: 'ok' },
                { id: 'ar', x: 4, y: 1, label: 'Automation rules', sub: 'edit findings on arrival', kind: 'gate', note: 'e.g. raise severity, or suppress findings for test accounts.' },
                { id: 'eb', x: 4, y: 2, label: 'EventBridge', sub: 'finding / custom action', kind: 'd2', note: 'Every new or updated finding is an event. **Custom actions**: analyst sends a chosen finding by hand.' },
                { id: 'fx', x: 4, y: 3, label: 'Lambda / SSM Automation', kind: 'service' },
              ],
              edges: [{ from: 'gd', to: 'hub' }, { from: 'in', to: 'hub' }, { from: 'mc', to: 'hub' }, { from: 'ot', to: 'hub' }, { from: 'agg', to: 'hub', style: 'dash' }, { from: 'cfg', to: 'hub', label: 'control checks' }, { from: 'hub', to: 'sc' }, { from: 'hub', to: 'ar' }, { from: 'hub', to: 'eb' }, { from: 'eb', to: 'fx' }],
            },
          },
          { t: 'callout', kind: 'memo', title: 'Aggregator, not detector', md: 'Security Hub **consumes** findings from GuardDuty, Inspector, Macie, Access Analyzer, Config and partners. Apart from its own **Config-based compliance checks**, it detects nothing. In 2025 the original was renamed **Security Hub CSPM**; a new Security Hub correlates findings into prioritised exposures. Questions may use either name.' },
          { t: 'table', title: 'Key characteristics', rowHead: true, cols: ['', 'What it means'], rows: [['Single pane of glass', 'Findings, compliance status and score in one dashboard'], ['Regional', 'Enable per Region; **cross-Region aggregation** to one home Region'], ['Not retroactive', 'No backfill of history'], ['Needs AWS Config', 'Compliance checks are Config rules'], ['Multi-account', '**Delegated administrator**, central configuration of standards / controls'], ['Standards', '**FSBP**, **CIS AWS Foundations**, **PCI DSS**, **NIST SP 800-53**']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['One view of findings plus a compliance score', '**Security Hub**'],
              ['Findings from every Region in one place', '**Cross-Region aggregation**'],
              ['Compliance checks show no data', '**AWS Config** is not recording'],
              ['Auto-change severity / suppress findings for test accounts', '**Automation rules**'],
              ['Analyst manually sends a finding to a workflow', '**Custom action** → EventBridge'],
              ['High-severity finding must trigger a fix', 'EventBridge → **Lambda / SSM Automation**'],
              ['History from before Security Hub was enabled?', '**Not retroactive**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Security Hub detects threats like GuardDuty', 'It **aggregates** their findings.'], ['Security Hub stores raw logs for years', 'That is **Security Lake**.'], ['Compliance checks work without Config', 'They are Config rules.'], ['ASFF is an open standard', 'AWS-specific, **findings only**. OCSF is the open one.']] },
          { t: 'source', files: [SRC_TD, SRC_RECAP], sections: ['AWS Security Hub'] },
        ],
      },

      /* ============ 12. Inspector + Macie ============ */
      {
        id: 'd1-inspector-macie', title: 'Inspector and Macie', difficulty: 2,
        summary: 'Inspector finds vulnerabilities and exposure; Macie finds sensitive data in S3. Both report through EventBridge.',
        tags: ['Inspector', 'Macie', 'findings'],
        blocks: [
          {
            t: 'overview',
            what: '**Amazon Inspector** is an automated **vulnerability management** service: it continuously scans EC2 instances, ECR container images, Lambda functions and code repositories for **software vulnerabilities (CVEs)** and unintended network exposure, and gives each finding a risk score. **Amazon Macie** discovers **sensitive data in S3** (PII, financial data, credentials) using machine learning and pattern matching, and checks bucket security. Both only find and report.',
            why: 'Unpatched software and sensitive data in a public or unencrypted bucket are risks you cannot fix if you do not know they exist.',
            how: [
              'Inspector is switched on once (a delegated administrator can do it for the Organization) and scans EC2 via the **SSM Agent** or agentless snapshots, plus ECR images and Lambda.',
              'It rescans automatically when a new CVE is published or a package changes.',
              'Macie samples your buckets (**automated discovery**) and runs full **discovery jobs** on chosen buckets, using managed and custom data identifiers.',
              'Each produces findings: Inspector gives risk-scored vulnerabilities and reachability; Macie gives policy and sensitive data findings.',
              'Findings go to Security Hub and EventBridge, then SNS to notify or Lambda / SSM Patch Manager to fix.',
            ],
            recall: 'Inspector continuously scans EC2, container images and Lambda for CVEs and network exposure; Macie finds sensitive data in S3. Neither notifies you directly: finding → EventBridge → SNS.',
            terms: [['CVE', 'a publicly listed software vulnerability'], ['PII', 'personally identifiable information, e.g. names or passport numbers'], ['Data identifier', 'Macie rule for what counts as sensitive: managed, or your own regex'], ['Network reachability', 'Inspector check for ports reachable from outside the VPC']],
            needs: [['d1-eventbridge', 'findings reach you through it']],
            related: [['d1-guardduty', 'active threats, not vulnerabilities'], ['d1-securityhub', 'collects both services\' findings'], ['d3-ec2-patching', 'Patch Manager fixes the CVEs']],
          },
          {
            t: 'diagram', title: 'Two scanners, one reporting path', spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'wl', x: 0, y: 0, label: 'EC2 · ECR · Lambda', sub: 'and code repositories', kind: 'service', note: 'EC2 via **SSM Agent** or **agentless** (EBS snapshot) scanning. ECR scanned on push and continuously. Lambda: dependencies + code.' },
                { id: 'in', x: 1, y: 0, label: 'Inspector', sub: 'CVEs + reachability', kind: 'd1', note: 'Continuous, one-click, **SSM Agent** (not the old Inspector Classic agent / templates). Finding gets an **Inspector risk score** (CVSS adjusted by context). Delegated admin for the Org.' },
                { id: 's3', x: 0, y: 2, label: 'S3 buckets', kind: 'store', shape: 'cyl' },
                { id: 'mc', x: 1, y: 2, label: 'Macie', sub: 'sensitive data + posture', kind: 'd1', note: '**S3 only.** Not RDS, DynamoDB or EBS. Automated discovery (sampling) + discovery jobs (full scans). Managed + custom data identifiers.' },
                { id: 'hub', x: 3, y: 0, label: 'Security Hub', kind: 'd1' },
                { id: 'eb', x: 3, y: 1, label: 'EventBridge', kind: 'd2', note: 'Neither service notifies you directly: **finding → EventBridge → SNS** (notify) or Lambda (fix).' },
                { id: 'sns', x: 4, y: 1, label: 'SNS / Lambda', kind: 'service' },
              ],
              edges: [{ from: 'wl', to: 'in' }, { from: 's3', to: 'mc' }, { from: 'in', to: 'hub' }, { from: 'in', to: 'eb' }, { from: 'mc', to: 'eb' }, { from: 'eb', to: 'sns' }],
            },
          },
          {
            t: 'compare', title: 'Inspector vs Macie', cols: ['', 'Inspector', 'Macie'], rows: [
              ['Looks for', 'Software **CVEs**, network exposure, code issues', '**Sensitive data** (PII, financial, credentials) + risky bucket settings'],
              ['Scope', 'EC2, ECR images, Lambda, code repos', '**S3 only**'],
              ['Needs', 'SSM Agent for EC2 (or agentless)', 'Nothing to install'],
              ['Findings', 'Risk-scored vulnerabilities, **network reachability**', '**Policy** findings and **sensitive data** findings'],
              ['Tuning', 'Suppression rules', '**Findings filter** saved as a **suppression rule**; **allow lists**'],
            ],
          },
          { t: 'compare', title: 'Macie data identifiers and findings', cols: ['Item', 'Detail'], rows: [['**Managed** identifiers', 'AWS-maintained: credentials, credit cards, bank, passport, health…'], ['**Custom** identifiers', 'Your **regex** + keywords, maximum match distance, ignore words (e.g. employee ID `[A-Z]-\\d{8}`)'], ['**Policy findings**', 'Risky **bucket settings**, even if empty: `S3BucketPublic`, `S3BlockPublicAccessDisabled`, `S3BucketEncryptionDisabled`, `S3BucketSharedExternally`'], ['**Sensitive data findings**', 'Content found: `Credentials`, `Financial`, `Personal`, `CustomIdentifier`, `Multiple`']] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['CVEs on EC2, container images or Lambda', '**Inspector**'],
              ['Which instances have ports reachable from the internet?', 'Inspector **network reachability** (no agent)'],
              ['EC2 instances are not being scanned', '**SSM Agent** not running / instance not managed (or use agentless)'],
              ['Scan images when pushed to ECR', 'Inspector enhanced scanning'],
              ['Find PII in S3', '**Macie**'],
              ['Detect our own employee ID format', 'Macie **custom data identifier**'],
              ['Email the team when Macie finds credentials', 'Finding → **EventBridge** → **SNS** (no direct link)'],
              ['Stop findings for a test bucket', 'Findings filter saved as a **suppression rule**'],
              ['A public bucket with nothing sensitive: does Macie flag it?', 'Yes: a **policy finding**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Inspector = GuardDuty', '**Vulnerabilities** vs **active threats**.'], ['Inspector patches or blocks', 'It only **finds**. Patch with SSM Patch Manager via EventBridge.'], ['Macie scans RDS and DynamoDB', '**S3 only.**'], ['Custom data identifiers = findings filters', 'Identifiers decide **what is sensitive**; filters act on **findings that already exist**.'], ['Inspector uses the old agent and templates', 'That is **Inspector Classic**.']] },
          { t: 'source', files: [SRC_LOG, SRC_RECAP], sections: ['AWS Inspector', 'Amazon Macie 101'] },
        ],
      },

      /* ============ 13. Artifact ============ */
      {
        id: 'd1-artifact', title: 'AWS Artifact: whose evidence is it?', difficulty: 1,
        summary: 'A document library for AWS\'s own audit reports and agreements. Not a monitoring tool.',
        tags: ['Artifact', 'compliance', 'BAA'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS Artifact** is a **self-service portal for AWS\'s own compliance documents**. It is a document library, not a monitoring or configuration service, used to show auditors what AWS\'s infrastructure is certified for. It offers **reports** (third-party audits such as SOC 1/2/3, ISO 27001, PCI DSS, FedRAMP) and **agreements** you can accept, such as the HIPAA Business Associate Addendum (BAA).',
            why: 'Auditors and customers ask for proof that the cloud platform itself is compliant. Artifact lets you download that evidence on demand instead of requesting it from AWS.',
            how: [
              'Open Artifact in the console.',
              'Browse or search **Reports** and download the one the auditor needs (some under NDA terms).',
              'Share it with auditors or your own customers where the terms allow.',
              'Under **Agreements**, review and accept (e.g. the BAA) for one account or the whole Organization.',
              'For evidence about your own resources, use Config, Security Hub or Audit Manager instead.',
            ],
            recall: 'Artifact holds AWS\'s own audit reports and agreements (security of the cloud); it never checks your workloads. Config and Security Hub check yours, Audit Manager gathers your evidence.',
            terms: [['SOC / ISO / PCI report', 'third-party audit of AWS\'s own infrastructure'], ['BAA', 'Business Associate Addendum: the agreement HIPAA workloads need'], ['Shared responsibility', 'AWS secures the cloud; you secure what you put in it']],
            related: [['d6-config', 'continuous compliance of your resources'], ['d1-securityhub', 'standards and score for your account']],
          },
          {
            t: 'decision', title: 'I need compliance evidence: which service?', start: 'q1', nodes: {
              q1: { q: 'Whose compliance are you proving?', opts: [{ l: 'AWS\'s infrastructure (SOC, ISO 27001, PCI, FedRAMP reports)', to: 'art' }, { l: 'Accept an agreement with AWS (HIPAA BAA)', to: 'art' }, { l: 'My own resources, continuously', to: 'q2' }, { l: 'Evidence about my account for an audit', to: 'am' }] },
              q2: { q: 'What do you need on your own resources?', opts: [{ l: 'Configuration compliance rules', to: 'cfg' }, { l: 'Security standards + score', to: 'hub' }, { l: 'Who changed what', to: 'ct' }] },
              art: { answer: 'AWS Artifact', why: 'Self-service portal of AWS\'s **own** third-party audit reports and agreements. Security **of** the cloud.' },
              am: { answer: 'AWS Audit Manager', why: 'Collects **evidence about your account** over time. Not Artifact.' },
              cfg: { answer: 'AWS Config', why: 'Continuous configuration compliance of **your** resources.' },
              hub: { answer: 'Security Hub', why: 'Standards (FSBP, CIS, PCI, NIST) and a security score for **your** environment.' },
              ct: { answer: 'CloudTrail', why: 'Who made which API call, when, from where.' },
            },
          },
          { t: 'facts', title: 'Must-knows', items: ['**Reports**: SOC 1/2/3, ISO 27001, PCI DSS, FedRAMP… downloaded on demand; usually shareable with your customers (some under NDA).', '**Agreements**: review and accept, e.g. the **HIPAA Business Associate Addendum (BAA)**, for one account or the whole organisation.', 'Covers **AWS\'s side** of shared responsibility, **not your workloads**. Read-only documents.'] },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Need AWS\'s PCI DSS or SOC report for an auditor', '**AWS Artifact**'],
              ['Accept the HIPAA BAA', '**AWS Artifact** (Agreements)'],
              ['Continuously check my resources against a standard', '**Config** / **Security Hub**'],
              ['Gather evidence about my own account for an audit', '**Audit Manager**'],
            ],
          },
          { t: 'traps', title: 'Exam traps', items: [['Artifact checks my workloads\' compliance', 'No: it holds **AWS\'s** reports only.'], ['Artifact = Audit Manager', 'Artifact: AWS\'s reports. Audit Manager: **your** evidence.']] },
          { t: 'source', files: [SRC_LOG, SRC_RECAP], sections: ['AWS Artifact'] },
        ],
      },
    ],

    /* ---------- practice ---------- */
    quiz: [
      { q: 'A company runs a fleet of EC2 instances and wants to alarm when **memory utilisation** exceeds 85%. Which approach is correct?', opts: ['Create a CloudWatch alarm on the `MemoryUtilization` metric in the `AWS/EC2` namespace', 'Enable detailed monitoring on the instances', 'Install the CloudWatch agent to publish memory metrics, then alarm on the custom metric', 'Enable VPC Flow Logs and filter on instance memory'], ans: [2], explain: 'Memory and disk usage are **not** default EC2 metrics: EC2 cannot see inside the OS. The **CloudWatch agent** publishes them. Detailed monitoring only changes the interval of existing metrics to 1 minute. Flow Logs are network metadata.', topic: 'd1-cw-metrics' },
      { q: 'A security team must be notified **within seconds** if anyone calls `cloudtrail:StopLogging`. A trail already delivers logs to S3 and CloudWatch Logs. Which solution reacts fastest with the least effort?', opts: ['An EventBridge rule matching the CloudTrail API-call event for `StopLogging`, targeting an SNS topic', 'An Athena query scheduled every hour over the S3 logs', 'Enable CloudTrail log file integrity validation', 'Check Event History daily'], ans: [0], explain: 'EventBridge receives the "AWS API Call via CloudTrail" event and reacts in seconds. CloudTrail delivery to S3 / CloudWatch Logs takes about 5 minutes. Integrity validation is detective and only about log files; Event History is passive and view-only.', topic: 'd1-cloudtrail' },
      { q: 'A company wants logs from **40 accounts** delivered **continuously** to one central S3 bucket in a log archive account, with the least custom code. What should they use?', opts: ['CreateExportTask in each account, run daily', 'A Lambda function in each account that copies log events to S3', 'CloudTrail Lake with an event data store', 'A subscription filter in each account sending to a CloudWatch Logs destination in the central account that feeds Firehose'], ans: [3], explain: 'Cross-account pattern: central **Logs destination** (with a destination policy allowing the source accounts) → **Firehose** → S3; each source account adds a **subscription filter**. Export tasks are not real time (up to 12 h) and manual; Lambda copy is custom code; CloudTrail Lake only stores CloudTrail events.', topic: 'd1-cw-logs' },
      { q: 'An S3 bucket is configured to send object-created notifications to an **SQS queue encrypted with a customer managed KMS key**, but no messages arrive. Which **TWO** actions fix this?', opts: ['Enable CloudTrail data events on the bucket', 'Add a queue policy that allows `s3.amazonaws.com` to send messages', 'Enable S3 versioning', 'Update the KMS key policy so S3 can use the key', 'Turn on VPC Flow Logs for the queue'], ans: [1, 3], explain: 'The destination must allow S3 through its **resource policy** (queue policy), and because the queue is SSE-KMS encrypted the **key policy** must also let S3 use the key. Data events audit access; versioning and Flow Logs are unrelated.', topic: 'd1-eventbridge' },
      { q: 'VPC Flow Logs show an **ACCEPT** for inbound TCP/443 to a web server, followed by a **REJECT** for the reply going out on an ephemeral port. What is the most likely cause?', opts: ['The security group is missing an outbound rule', 'A network ACL does not allow the outbound ephemeral ports', 'The instance\'s IAM role lacks permission', 'Flow Logs dropped the packet'], ans: [1], explain: 'Security groups are stateful, so the reply to an allowed request is allowed automatically. **NACLs are stateless**: the return traffic needs its own outbound rule for the ephemeral ports. Flow Logs never drop traffic.', topic: 'd1-flowlogs' },
      { q: 'Which **TWO** kinds of traffic are **never** recorded by VPC Flow Logs?', opts: ['Traffic to the instance metadata service (169.254.169.254)', 'Traffic between two instances in the same subnet', 'Traffic to your own custom DNS server', 'Traffic to the Amazon-provided DNS server', 'Rejected inbound SSH attempts'], ans: [0, 3], explain: 'Never captured: IMDS, Amazon Time Sync, DHCP, the **Amazon-provided** DNS server, and Windows licence activation. Traffic to **your own** DNS server is logged; intra-subnet traffic and REJECTs are logged.', topic: 'd1-flowlogs' },
      { q: 'A web ACL has Rule 1 (priority 0): **Allow** requests from the corporate IP set, and Rule 2 (priority 1): **Block** SQL injection using a managed rule group. A SQL injection attempt from a corporate IP succeeds. Why?', opts: ['Managed rule groups do not support blocking', 'Rule groups need their own default action', 'The Allow rule matched first and ended evaluation, so the SQLi rule never ran', 'WAF only inspects the first 8 KB of the body'], ans: [2], explain: 'Rules run in **priority order**; Allow and Block are terminating actions. Move the allow rule below the block rule, or remove it. Rule groups have no default action; the 8 KB limit is a different failure mode.', topic: 'd1-waf' },
      { q: 'An application is exposed through a public **Network Load Balancer**. Security wants to inspect HTTP requests for SQL injection and XSS. What should they do?', opts: ['Associate a WAF web ACL directly with the NLB', 'Place an Application Load Balancer or CloudFront in front of the application and attach a web ACL there', 'Enable GuardDuty to block the requests', 'Add a rate-based rule to the NLB security group'], ans: [1], explain: 'WAF protects CloudFront, ALB, API Gateway REST, AppSync, Cognito, App Runner and Verified Access, **not NLBs or EC2**. GuardDuty only detects, and security groups are not L7.', topic: 'd1-waf' },
      { q: 'A web ACL is already associated with an ALB and the site is being hit by a flood from a known IP range. The team needs the block to take effect **as quickly as possible**. What should they do?', opts: ['Create a new web ACL with the block rule and re-associate it with the ALB', 'Wait for GuardDuty to raise a finding', 'Add the rule to a new rule group and attach it to a different Region', 'Edit the existing web ACL to add a block rule for the IP set'], ans: [3], explain: 'Editing rules in an **already-associated** web ACL takes effect much faster than associating a new ACL, which takes time to propagate.', topic: 'd1-waf' },
      { q: 'An incident review needs to know **who downloaded** specific objects from an S3 bucket last month. The account only has the default CloudTrail setup. What is the situation?', opts: ['Search Event History for `GetObject`: it keeps 90 days of all events', 'Use CloudTrail Insights to replay last month', 'The events were never recorded: S3 object-level (data) events are off by default and must be enabled in advance', 'Query the Glue Data Catalog'], ans: [2], explain: 'Event History holds **management** events only. `GetObject` is a **data event**, off by default, and only recorded after you enable it on a trail. Enable data events going forward.', topic: 'd1-cloudtrail' },
      { q: 'A company wants to log every account in its AWS Organization centrally and make sure **member account administrators cannot disable the logging**. Which **TWO** steps achieve this?', opts: ['Create an organization trail from the management account', 'Create a single-Region trail in every member account', 'Enable CloudTrail log file integrity validation', 'Attach an SCP denying `cloudtrail:StopLogging` and `cloudtrail:DeleteTrail`', 'Enable CloudTrail Insights'], ans: [0, 3], explain: 'An **organization trail** applies to every account and members cannot modify it; an **SCP** adds protection against stopping or deleting trails. Integrity validation only detects tampering with logs; Insights detects unusual activity.', topic: 'd1-trail-integrity' },
      { q: 'Compliance requires that **no one**, including account administrators, can delete or alter CloudTrail log files for 7 years. Which solution **prevents** this?', opts: ['Deliver logs to a separate log archive account\'s S3 bucket with Object Lock in compliance mode', 'Enable log file integrity validation', 'Create a CloudWatch alarm on `DeleteObject`', 'Turn on CloudTrail Insights'], ans: [0], explain: 'Integrity validation, alarms and Insights are **detective**. Prevention = **S3 Object Lock** (plus a separate log archive account, MFA Delete, tight bucket policy).', topic: 'd1-trail-integrity' },
      { q: 'A data analyst can run Athena queries over a VPC Flow Logs table but must see **only rows for their own business unit** and must not see two sensitive columns. What provides this?', opts: ['An Athena workgroup with a data scanned limit', 'S3 bucket policy on the log bucket', 'AWS Lake Formation row and column-level permissions', 'A Glue crawler with a security configuration'], ans: [2], explain: 'Athena and S3 alone control access per table or bucket. **Row- and column-level** control is **Lake Formation**. Workgroups control cost and result settings; a crawler builds tables.', topic: 'd1-athena-glue' },
      { q: 'A security team wants an **email** whenever Macie finds credentials stored in an S3 bucket, with the least effort. What should they configure?', opts: ['A Macie setting to send email to the team', 'A CloudWatch metric filter on the S3 bucket', 'An S3 event notification on the bucket to SNS', 'An EventBridge rule on Macie findings that targets an SNS topic'], ans: [3], explain: 'Macie publishes findings to **EventBridge** (and Security Hub); there is no direct Macie → SNS link. S3 event notifications do not know what is in the object.', topic: 'd1-inspector-macie' },
      { q: 'A company uses Amazon Security Lake and wants to add logs from an **on-premises firewall**. What must they do?', opts: ['Enable the firewall as a native source in the console', 'Convert the logs to OCSF in Parquet format and write them to a Security Lake custom source', 'Send the logs to CloudTrail Lake', 'Convert the logs to ASFF and send them to Security Hub'], ans: [1], explain: 'Security Lake converts only **native AWS sources**. A **custom source** must already be **OCSF + Parquet**. ASFF is Security Hub\'s findings format, not for raw logs.', topic: 'd1-lake-ocsf' },
      { q: 'Analysts in another AWS account must query Security Lake data with Athena **without copying it**. Which Security Lake feature fits?', opts: ['A data access subscriber with SQS notifications', 'Rollup Regions', 'A query access subscriber using Lake Formation sharing', 'An S3 replication rule'], ans: [2], explain: '**Query access** subscribers get tables shared through **Lake Formation** and query in place. Data access subscribers read the S3 objects (a SIEM); rollup Regions merge Regions.', topic: 'd1-lake-ocsf' },
      { q: 'Which **TWO** statements about Amazon GuardDuty are correct?', opts: ['It requires VPC Flow Logs to be enabled in each VPC', 'It is regional and should be enabled in every Region', 'It blocks malicious traffic automatically', 'A delegated administrator can auto-enable it for new organization members', 'It needs an agent on every EC2 instance'], ans: [1, 3], explain: 'GuardDuty reads its **own copy** of CloudTrail, Flow Logs and DNS, so you need not enable them. It **detects only**; the foundational sources need no agent (Runtime Monitoring is optional).', topic: 'd1-guardduty' },
      { q: 'Amazon Inspector shows **no findings** for several EC2 instances that should be scanned. What is the most likely cause?', opts: ['GuardDuty is disabled', 'The Inspector assessment template is missing', 'CloudTrail data events are off', 'The instances are not managed by Systems Manager (SSM Agent not running)'], ans: [3], explain: 'Current Inspector uses the **SSM Agent** (or agentless EBS-snapshot scanning). Assessment templates belong to **Inspector Classic**. GuardDuty and CloudTrail are unrelated.', topic: 'd1-inspector-macie' },
      { q: 'An auditor asks for AWS\'s **PCI DSS compliance report** for the underlying infrastructure. Where does the company get it?', opts: ['AWS Config conformance packs', 'AWS Audit Manager', 'AWS Artifact', 'Security Hub PCI DSS standard'], ans: [2], explain: '**Artifact** holds AWS\'s own audit reports and agreements. Config and Security Hub assess **your** resources; Audit Manager collects evidence about **your** account.', topic: 'd1-artifact' },
      { q: 'A security team wants CloudWatch Logs data processed in **real time** by **several independent consumer applications**. Which destination should a subscription filter use?', opts: ['Kinesis Data Streams', 'Amazon Data Firehose', 'Export to S3', 'CloudWatch Logs Insights'], ans: [0], explain: '**Data Streams** is real time and supports multiple consumers. Firehose is near real time (buffered); export tasks can take up to 12 hours; Insights is for interactive queries.', topic: 'd1-cw-logs' },
    ],

    ordering: [
      { title: 'Alert on a root console sign-in (logs route)', prompt: 'Build the chain that emails the team when the root user signs in, using CloudWatch Logs.', steps: ['Create a trail that delivers to CloudWatch Logs', 'Create a metric filter on the log group matching the root ConsoleLogin event', 'Create an alarm on the metric the filter produces', 'Set the alarm action to publish to an SNS topic', 'Subscribers on the topic receive the notification'], why: 'Logs → **metric filter** → metric → **alarm** → SNS. Alarms watch metrics, not log text.' },
      { title: 'Cross-account log aggregation', prompt: 'Centralise CloudWatch Logs from many accounts into one S3 bucket.', steps: ['In the central account create the Firehose delivery stream and S3 bucket', 'Create a CloudWatch Logs destination with a destination policy allowing the source accounts', 'In each source account add a subscription filter targeting the destination', 'Events stream to the destination as they arrive', 'Firehose buffers and writes to the central S3 bucket'], why: 'Build the **receiving side first** (destination + policy), then subscribe each source account.' },
      { title: 'WAF adaptive feedback loop', prompt: 'Order the loop that automatically blocks noisy IPs.', steps: ['Requests reach the web ACL', 'The web ACL evaluates rules in priority order', 'Requests are logged to an aws-waf-logs-* destination', 'A Lambda function analyses the logs', 'Lambda updates the IP set used by a block rule', 'The web ACL now blocks those IPs'], why: 'Logs → **Lambda** → **IP set** → the web ACL\'s own rule. Log destination names must start with `aws-waf-logs-`.' },
      { title: 'S3 upload triggers Lambda', prompt: 'Wire an S3 event notification to a Lambda function.', steps: ['Create the Lambda function with a role allowed to read the bucket and write logs', 'Add a resource policy letting s3.amazonaws.com invoke the function', 'Configure the bucket event notification for object-created events', 'An object is uploaded', 'S3 sends a JSON event and the function runs'], why: 'No **resource policy** on the destination = nothing arrives.' },
    ],

    matching: [
      { title: 'Service → what it finds or does', pairs: [['GuardDuty', 'Active threats from CloudTrail, Flow Logs and DNS'], ['Inspector', 'CVEs and network reachability on EC2, ECR, Lambda'], ['Macie', 'Sensitive data and risky settings in S3'], ['Security Hub', 'Aggregates findings (ASFF) and scores posture'], ['Security Lake', 'OCSF data lake in your own S3 bucket'], ['Artifact', 'AWS\'s own audit reports and the HIPAA BAA']] },
      { title: 'CloudWatch Logs need → mechanism', pairs: [['Real time, several consumers', 'Kinesis Data Streams subscription'], ['Near real time into S3', 'Firehose subscription'], ['Cheap archive, up to 12 h', 'Export to S3'], ['Interactive queries', 'Logs Insights'], ['Alarm on a log pattern', 'Metric filter'], ['Custom or unsupported target', 'Lambda subscription']] },
      { title: 'CloudTrail event type → example', pairs: [['Management', 'RunInstances, CreateUser, ConsoleLogin'], ['Data', 'S3 GetObject, Lambda Invoke'], ['Insights', 'Sudden spike in API call volume'], ['Network activity', 'API call through a VPC endpoint, even if denied'], ['Event History', '90 days of management events, free, view-only']] },
      { title: 'Source → OCSF event class', pairs: [['CloudTrail console sign-in', 'Authentication'], ['CloudTrail API call', 'API Activity'], ['VPC Flow Logs', 'Network Activity'], ['Route 53 Resolver query logs', 'DNS Activity'], ['Security Hub finding', 'Detection Finding']] },
    ],

    flashcards: [
      { q: 'CloudWatch retention tiers?', a: '**< 60 s: 3 hours · 1 min: 15 days · 5 min: 63 days · 1 hour: 455 days.**', topic: 'd1-cw-metrics' },
      { q: 'What uniquely identifies a CloudWatch metric?', a: '**Namespace + MetricName + Dimensions.**', topic: 'd1-cw-metrics' },
      { q: 'How many subscription filters per log group?', a: '**2** (plus an account-level filter).', topic: 'd1-cw-logs' },
      { q: 'How long can a CloudWatch Logs export task take?', a: 'Up to **12 hours**: not real time.', topic: 'd1-cw-logs' },
      { q: 'CloudTrail Event History: what and how long?', a: '**90 days** of **management** events, free, view-only, per Region.', topic: 'd1-cloudtrail' },
      { q: 'In which Region are IAM, STS and CloudFront events logged?', a: '**us-east-1** (global service events).', topic: 'd1-cloudtrail' },
      { q: 'How often are CloudTrail digest files written, and what do they contain?', a: '**Hourly**; **SHA-256** hashes of each log file, signed, with the previous digest\'s signature.', topic: 'd1-trail-integrity' },
      { q: 'Flow Log protocol numbers?', a: '**ICMP = 1, TCP = 6, UDP = 17.**', topic: 'd1-flowlogs' },
      { q: 'Flow Logs aggregation interval?', a: '**1 or 10 minutes**: not real time.', topic: 'd1-flowlogs' },
      { q: 'WAF body inspection limits?', a: '**8 KB** ALB / AppSync; **16 KB** default (up to **64 KB**) CloudFront, API GW, Cognito, App Runner, Verified Access.', topic: 'd1-waf' },
      { q: 'Required prefix for WAF log destination names?', a: '`aws-waf-logs-`', topic: 'd1-waf' },
      { q: 'WAF capacity unit: base and max?', a: '**1,500 WCU** included, up to **5,000**.', topic: 'd1-waf' },
      { q: 'Athena vs Glue vs Lake Formation in one line each?', a: 'Athena = **query**. Glue = **catalogue + ETL**. Lake Formation = **row / column permissions**.', topic: 'd1-athena-glue' },
      { q: 'OCSF vs ASFF?', a: 'OCSF = open schema for logs **and** findings (Security Lake). ASFF = AWS finding-only format (Security Hub).', topic: 'd1-lake-ocsf' },
      { q: 'GuardDuty foundational data sources?', a: '**CloudTrail management events, VPC Flow Logs, Route 53 Resolver DNS logs**: always on, its own copy.', topic: 'd1-guardduty' },
      { q: 'GuardDuty list types?', a: '**Trusted IP list** = never alert. **Threat list** = always alert. Suppression rule = auto-archive.', topic: 'd1-guardduty' },
      { q: 'Security Hub standards?', a: '**FSBP, CIS AWS Foundations, PCI DSS, NIST SP 800-53.**', topic: 'd1-securityhub' },
      { q: 'Macie finding types?', a: '**Policy findings** (risky bucket settings) and **sensitive data findings** (content).', topic: 'd1-inspector-macie' },
      { q: 'Inspector EC2 scanning methods?', a: '**SSM Agent** or **agentless** (EBS snapshots). Network reachability needs no agent.', topic: 'd1-inspector-macie' },
      { q: 'S3 event notification native destinations?', a: '**Lambda, SQS, SNS.** EventBridge for anything more.', topic: 'd1-eventbridge' },
    ],
  });
})();
