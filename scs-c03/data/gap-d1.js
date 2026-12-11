/* ============================================================
   D1 gap topics (exam guide skills 1.1.2, 1.1.5, 1.2.5, 1.2.6, 1.3.1, 1.3.2) — NOT in the owner's notes:
   OpenSearch Service + Managed Grafana, troubleshooting missing logs and alerts,
   network log sources (transit gateway flow logs, Route 53 Resolver query logs),
   health checks and scheduled assessments (Route 53, Synthetics, State Manager,
   conformance packs, User Notifications).
   Written from the SCS-C03 exam guide and AWS documentation; kept conservative.
   Extends the domain registered by d1-detection.js (extendDomain only).
   ============================================================ */
(function () {
  'use strict';

  SCS.extendDomain({
    id: 'd1',
    topics: [
      /* ------------------------------------------------------------ OPENSEARCH + GRAFANA */
      {
        id: 'd1-opensearch-grafana', title: 'OpenSearch Service and Managed Grafana: search, correlate, visualise', difficulty: 2, gap: true,
        summary: 'Load logs into OpenSearch to search and correlate them; use Managed Grafana to put metrics, logs and traces on one dashboard.',
        tags: ['OpenSearch', 'Grafana', 'log analytics', 'SIEM', 'fine-grained access control'],
        blocks: [
          {
            t: 'overview',
            what: '**Amazon OpenSearch Service** is a managed **search and analytics engine**: you load log and event data into it and can search, filter and **correlate** it quickly, with **OpenSearch Dashboards** for charts. **Amazon Managed Grafana** is a managed **dashboard** service that pulls from many data sources (CloudWatch, X-Ray, OpenSearch, Athena and more) and shows them side by side. Both help you **analyse, normalise and correlate logs** (exam skill 1.2.5).',
            why: 'Raw logs in S3 or CloudWatch are hard to search across sources during an investigation. OpenSearch indexes them for fast queries and correlation, and Grafana gives one place to view metrics, logs and traces without building a visualisation tool yourself.',
            how: [
              'Logs are **ingested**: from **CloudWatch Logs** with a subscription filter, from **Kinesis Data Firehose**, or through an **OpenSearch Ingestion** pipeline.',
              'OpenSearch **indexes** the documents in a **domain** (a cluster you size and secure).',
              'You query with OpenSearch **Dashboards** or the API to search and correlate events across sources.',
              'In **Managed Grafana** you create a **workspace**, add data sources and build dashboards and alerts.',
              'People sign in to Grafana through **IAM Identity Center or SAML**, and get **Admin, Editor or Viewer** roles.',
            ],
            recall: 'OpenSearch indexes logs for fast search and correlation (secure it with VPC access, fine-grained access control and encryption); Managed Grafana visualises many data sources and signs users in with Identity Center or SAML.',
            terms: [
              ['Domain', 'An OpenSearch cluster with its settings, nodes and access policy'],
              ['Fine-grained access control (FGAC)', 'Role-based access down to index, document and field level inside OpenSearch'],
              ['Workspace', 'A Managed Grafana instance with its own users, data sources and dashboards'],
              ['Data source', 'A system Grafana reads from, such as CloudWatch or OpenSearch'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 1.2.5) and AWS documentation, kept conservative. Check current ingestion options in the **OpenSearch Service developer guide** (zero-ETL integrations are newer).' },
          {
            t: 'diagram', title: 'Logs to dashboards', caption: 'OpenSearch is the **searchable store**; Grafana and Dashboards are the **views**. Secure both the store and the sign-in.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'cwl', x: 0, y: 0, label: 'CloudWatch Logs', sub: 'subscription filter', kind: 'd1', note: 'A **subscription filter** streams log events out of a log group to the next stage.' },
                { id: 'oth', x: 0, y: 2, label: 'Other log sources', sub: 'S3 · apps · Firehose', kind: 'store', note: 'Application logs, VPC Flow Logs, CloudTrail copies in S3, and so on.' },
                { id: 'pipe', x: 1, y: 1, label: 'Firehose or\nIngestion pipeline', kind: 'service', note: '**Kinesis Data Firehose** or an **OpenSearch Ingestion** pipeline can parse, transform and deliver to the domain.' },
                { id: 'os', x: 2, y: 1, label: 'OpenSearch domain', sub: 'FGAC · KMS · VPC', kind: 'd1', note: 'Secure it: **VPC access** (or a restrictive access policy), **fine-grained access control**, **encryption at rest (KMS)**, **node-to-node encryption** and **HTTPS only**.' },
                { id: 'dash', x: 3, y: 0, label: 'OpenSearch\nDashboards', kind: 'service', note: 'Built-in visualisation and search UI. Access is controlled by FGAC and your sign-in setup.' },
                { id: 'gf', x: 3, y: 2, label: 'Managed Grafana', sub: 'workspace', kind: 'd1', note: 'Add OpenSearch, **CloudWatch**, X-Ray, Athena and others as data sources. Users sign in with **IAM Identity Center or SAML**.' },
                { id: 'usr', x: 4, y: 1, label: 'Analyst', kind: 'actor', icon: '🧑‍💻', note: 'Uses dashboards to correlate events during an investigation.' },
              ],
              edges: [
                { from: 'cwl', to: 'pipe', n: 1, label: 'stream logs', say: 'Logs are **streamed out of CloudWatch Logs** (and other sources) into an ingestion path.' },
                { from: 'oth', to: 'pipe', style: 'dash', label: 'also ingest' },
                { from: 'pipe', to: 'os', n: 2, label: 'index', say: 'The pipeline **delivers** documents and OpenSearch **indexes** them.' },
                { from: 'os', to: 'dash', n: 3, label: 'search', say: '**Dashboards** query the index for search and charts.' },
                { from: 'os', to: 'gf', n: 4, label: 'data source', say: '**Grafana** reads the same index as one of several data sources.' },
                { from: 'dash', to: 'usr', style: 'dash', label: 'view' },
                { from: 'gf', to: 'usr', style: 'dash', label: 'view' },
              ],
            },
          },
          {
            t: 'compare', title: 'Which analysis tool?', cols: ['Tool', 'Best for', 'Cost / ops shape'], hl: 0, rows: [
              ['**CloudWatch Logs Insights**', 'Quick ad hoc queries on log groups', 'Pay per data scanned, nothing to run'],
              ['**Athena**', 'SQL over logs stored in **S3** (CloudTrail, Flow Logs, ALB)', 'Serverless, pay per query'],
              ['**OpenSearch Service**', 'Fast **search and correlation** across many sources, SIEM-style, dashboards', 'You size and run a **domain** (always-on cost)'],
              ['**Managed Grafana**', 'One dashboard across **metrics, logs and traces** from many sources', 'Per active user; no servers to run'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'OpenSearch domain access: **VPC (private)** or **public endpoint** with a resource-based access policy. You cannot switch a domain between the two after creation.',
              '**Fine-grained access control** adds roles, **index/document/field-level** security and an audit trail, and needs **HTTPS and encryption at rest**.',
              'Encrypt at rest with **KMS**, enable **node-to-node encryption** and require **TLS**.',
              'CloudWatch Logs to OpenSearch uses a **subscription filter**; Firehose and OpenSearch Ingestion are the other common paths.',
              'Managed Grafana authenticates users with **IAM Identity Center or SAML** (no IAM users) and uses a **workspace IAM role** to read data sources.',
              'Grafana is a **view layer**: it does not store your logs.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Search and correlate logs from many services quickly during an investigation, with dashboards', '**Amazon OpenSearch Service** domain fed by CloudWatch Logs or Firehose.'],
              ['Give analysts access to only certain indexes and hide sensitive fields', 'OpenSearch **fine-grained access control** (index, document and field-level security).'],
              ['Keep the OpenSearch domain off the internet', 'Create it with **VPC access** and security groups.'],
              ['One dashboard combining CloudWatch metrics, X-Ray traces and OpenSearch logs with SSO sign-in', '**Amazon Managed Grafana** with Identity Center or SAML.'],
              ['Occasional SQL queries over CloudTrail logs in S3, no servers', '**Amazon Athena**, not OpenSearch.'],
              ['Stream CloudWatch Logs into OpenSearch continuously', 'A **subscription filter** delivering to the domain (directly or via Firehose).'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Grafana stores and indexes my logs', 'It **visualises** data from sources. OpenSearch or CloudWatch stores them.'],
              ['A public OpenSearch domain is secure if the Dashboards need a password', 'Prefer **VPC access** plus FGAC; a public domain needs a tight access policy.'],
              ['Athena and OpenSearch are interchangeable', 'Athena = serverless SQL over S3; OpenSearch = always-on indexed search and dashboards.'],
              ['Grafana users are IAM users', 'They sign in through **Identity Center or SAML**.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "Amazon OpenSearch Service" and "Amazon Managed Grafana"'], sections: ['Domain access control', 'Ingesting data', 'Workspaces, data sources and authentication'] },
        ],
      },

      /* ------------------------------------------------------------ TROUBLESHOOT LOGS */
      {
        id: 'd1-troubleshoot-logs', title: 'Troubleshooting missing logs and alerts', difficulty: 3, gap: true,
        summary: 'When the log, metric or alert you expected never appears: the usual culprits for the agent, Lambda, API Gateway, CloudFront, CloudTrail, EventBridge and alarms.',
        tags: ['troubleshooting', 'CloudWatch agent', 'Lambda logs', 'API Gateway logs', 'CloudFront logs', 'alarms'],
        blocks: [
          {
            t: 'overview',
            what: 'Exam task 1.3 asks you to **find out why monitoring is not working**: a log group stays empty, an alarm never fires, a trail misses events. The answer is nearly always one of four things: **permissions** (the role or bucket policy that lets the service write), **configuration** (logging not turned on, wrong Region, wrong pattern), **network path** (the agent cannot reach the endpoint), or **delay and scope** (the data type is not captured at all).',
            why: 'Silent failures are the worst: you believe you are monitored but are not. Knowing the short checklist for each source lets you diagnose in minutes and is a frequent scenario on the exam.',
            how: [
              'Start at the **source**: is logging enabled, and is it the right type (execution vs access, data vs management)?',
              'Check the **identity that writes**: the role or service principal needs permission to the destination.',
              'Check the **destination**: log group or bucket exists, correct Region, bucket policy and encryption key policy allow the writer.',
              'Check the **path**: agent running, network route or VPC endpoint to the service.',
              'Check **scope and timing**: some traffic or events are never recorded, and some logs are delivered with a delay.',
            ],
            recall: 'Missing logs = permissions, configuration, network path or scope: check who writes, where it writes, whether the path is open, and whether that data is captured at all.',
            terms: [
              ['Execution role', 'The IAM role a Lambda function runs with, including permission to write its logs'],
              ['Access logging vs execution logging', 'API Gateway: who called the API vs what happened inside the request'],
              ['Treat missing data', 'The setting that says how an alarm treats periods with no data points'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skills 1.3.1 and 1.3.2) and AWS documentation, kept conservative. The VPC Flow Logs not-captured list is also in the Flow Logs topic.' },
          {
            t: 'decision', title: 'Which log is missing? First thing to check', start: 'q', nodes: {
              q: { q: 'What is missing?', opts: [{ l: 'Logs or metrics from an EC2 instance (CloudWatch agent)', to: 'agent' }, { l: 'Lambda function logs', to: 'lam' }, { l: 'API Gateway logs', to: 'apigw' }, { l: 'CloudFront logs', to: 'cf' }, { l: 'CloudTrail events', to: 'ct' }, { l: 'An alarm or EventBridge rule that never notifies', to: 'alert' }] },
              agent: { answer: 'Agent role, config, process, network', why: 'Instance profile with **CloudWatchAgentServerPolicy**; the agent **config file** lists the right files and log group; the **agent service is running** (check its own log); a path to the CloudWatch endpoint (NAT, internet gateway or an **interface VPC endpoint** for logs/monitoring).' },
              lam: { answer: 'Execution role permissions', why: 'The function execution role needs **logs:CreateLogGroup, CreateLogStream, PutLogEvents** (the AWSLambdaBasicExecutionRole managed policy). Without it, **no logs appear** and no error is shown to the caller.' },
              apigw: { answer: 'Account-level CloudWatch role, then stage logging', why: 'REST APIs need the **CloudWatch Logs role ARN set in API Gateway account settings**. Then enable **execution logging** and/or **access logging** (needs a log group and format) on the **stage**. HTTP APIs support access logs.' },
              cf: { answer: 'Is the right log type enabled and delivered?', why: '**Standard logs** go to S3 (the bucket must permit delivery) or newer CloudWatch/Firehose delivery; they arrive **with delay**. For near real time use **real-time logs** to **Kinesis Data Streams**. Check the sampling rate and the distribution that has logging on.' },
              ct: { answer: 'Event type, Region, bucket policy', why: '**Data events** (S3 objects, Lambda invokes) are **off by default**. Check the trail covers the **Region** (or is multi-Region), the **S3 bucket policy** allows CloudTrail, and remember **Event history** shows only 90 days of management events.' },
              alert: { answer: 'Data, targets and permissions', why: 'Alarm in **INSUFFICIENT_DATA**? Fix the metric or the **treat-missing-data** setting. SNS: **subscription confirmed**, topic policy allows CloudWatch/EventBridge, and a **KMS-encrypted topic** needs a key policy for the service. EventBridge: right **bus**, exact **event pattern**, target permission or role; check FailedInvocations.' },
            },
          },
          {
            t: 'table', title: 'Symptom → most likely cause', cols: ['Symptom', 'Most likely cause', 'Fix'], rows: [
              ['New EC2 instance sends no CloudWatch metrics or logs', 'No instance profile, agent not running, or no route to the endpoint', 'Attach a role with the agent policy, start the agent, add NAT or an interface VPC endpoint'],
              ['Lambda runs but the log group is empty', 'Execution role lacks the CloudWatch Logs actions', 'Add **AWSLambdaBasicExecutionRole** permissions'],
              ['API Gateway stage has logging ticked but nothing appears', 'Account-level CloudWatch role not configured', 'Set the CloudWatch Logs role ARN in API Gateway settings'],
              ['S3 data-event activity is not in CloudTrail', 'Data events were never enabled for that bucket', 'Add S3 data event selectors to the trail'],
              ['Alarm stuck in INSUFFICIENT_DATA', 'Metric not being published or wrong dimensions', 'Fix the source, or set treat-missing-data'],
              ['Alarm fires but no email', 'SNS subscription unconfirmed, or encrypted topic key policy blocks the service', 'Confirm the subscription, update the topic or key policy'],
              ['EventBridge rule never triggers', 'Pattern does not match, wrong bus or Region', 'Test the pattern with a sample event; check the bus and Region'],
              ['Flow Logs show no DNS or metadata traffic', 'That traffic is **not captured** by Flow Logs by design', 'Use **Route 53 Resolver query logs** for DNS'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Every writer needs **permission to the destination**: instance profile (agent), execution role (Lambda), the API Gateway CloudWatch role, bucket policy (CloudTrail, CloudFront, Flow Logs).',
              'The CloudWatch agent logs its own problems in its **agent log file**; check it first. Its config can come from an **SSM parameter**.',
              'Interface **VPC endpoints** for CloudWatch Logs and Monitoring let private instances send data without internet access.',
              'CloudTrail **data events are off by default**; Event history is **90 days of management events** only.',
              'An encrypted **SNS topic** (customer managed key) needs a **key policy** that lets the publishing service use the key.',
              'Logs from managed services often arrive with **minutes of delay**; do not assume loss too early.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['A new Lambda function writes no logs and has a minimal custom execution role', 'Add the **CloudWatch Logs permissions** (CreateLogGroup, CreateLogStream, PutLogEvents) to the execution role.'],
              ['Instances in a private subnet with no internet show no agent metrics', 'Add **interface VPC endpoints** for CloudWatch (and Logs) or a NAT path.'],
              ['API Gateway access logs are enabled on the stage but the log group has nothing', 'Set the **account-level CloudWatch Logs role** for API Gateway.'],
              ['Auditors cannot find S3 GetObject calls in CloudTrail', 'Enable **S3 data events** on the trail.'],
              ['An alarm triggered but the security team received nothing', 'Check the **SNS subscription is confirmed**, the topic policy and any **KMS key policy**.'],
              ['CloudFront logs for the last few minutes are missing', 'Standard logs are **delayed**; use **real-time logs** to Kinesis for immediate data.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['If logging is enabled the logs must be arriving', 'Logging also needs **permission**, the right **destination** and a working **path**.'],
              ['Lambda errors tell you the logging permission is missing', 'The function can run **fine** with no logs and no error.'],
              ['CloudTrail captures all S3 activity by default', 'Object-level activity needs **data events**.'],
              ['Flow Logs show every packet', 'They record **metadata** and skip some traffic (DNS to Amazon DNS, metadata service, DHCP).'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "Troubleshooting the CloudWatch agent", "Lambda logging", "API Gateway CloudWatch logging", "CloudFront logging", "CloudTrail data events"'], sections: ['Agent configuration and permissions', 'Execution roles', 'Account-level logging role', 'Standard vs real-time logs'] },
        ],
      },

      /* ------------------------------------------------------------ NETWORK LOG SOURCES */
      {
        id: 'd1-network-log-sources', title: 'Network log sources: Flow Logs, transit gateway flow logs, Resolver query logs', difficulty: 2, gap: true,
        summary: 'Which log tells you what: packets between interfaces, traffic crossing a transit gateway, or DNS lookups.',
        tags: ['transit gateway flow logs', 'Route 53 Resolver query logs', 'VPC Flow Logs', 'DNS logging'],
        blocks: [
          {
            t: 'overview',
            what: 'Three AWS logs describe network behaviour at different layers. **VPC Flow Logs** record **IP traffic metadata** (source, destination, ports, accepted or rejected) for network interfaces. **Transit gateway flow logs** record the same kind of metadata for traffic **passing through a Transit Gateway**. **Route 53 Resolver query logs** record the **DNS lookups** made by resources in your VPCs. Choosing the right one is exam skill 1.2.6.',
            why: 'Attacks leave different traces: a port scan shows in flow logs, malware reaching a command-and-control domain shows in DNS logs, and lateral movement between VPCs or to on-premises shows at the transit gateway. You can only investigate what you chose to log.',
            how: [
              'Pick the **layer** you need: packets between interfaces, traffic across a hub, or name lookups.',
              'Enable the log at the right **scope**: VPC, subnet or ENI for Flow Logs; the **transit gateway or one attachment** for TGW flow logs; the **VPC association** for Resolver query logging.',
              'Choose a **destination**: CloudWatch Logs, S3 or Kinesis Data Firehose.',
              'Give the service **permission** to write (log delivery role or bucket policy).',
              'Analyse with **Athena**, **CloudWatch Logs Insights** or send findings onward to **Security Lake** or a SIEM.',
            ],
            recall: 'Flow Logs = who talked to whom on an interface; TGW flow logs = traffic crossing the transit gateway; Resolver query logs = which DNS names were looked up. GuardDuty reads DNS itself without you enabling query logs.',
            terms: [
              ['Flow log record', 'One line of metadata: source, destination, ports, protocol, bytes, action'],
              ['Transit gateway attachment', 'A VPC, VPN or Direct Connect link attached to the transit gateway'],
              ['Resolver query log', 'A record of a DNS query and its response made from a VPC'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 1.2.6) and AWS documentation, kept conservative. The existing **VPC Flow Logs** topic covers record fields and the not-captured list in more depth.' },
          {
            t: 'diagram', title: 'Three logs, three vantage points', caption: 'Each log sees a different layer. DNS exfiltration or malware beaconing is invisible to Flow Logs when it goes through the Amazon DNS resolver.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'ec2', x: 0, y: 1, label: 'Workload', sub: 'instances in a VPC', kind: 'service', note: 'Generates DNS lookups and network traffic.' },
                { id: 'dns', x: 1, y: 0, label: 'Resolver query logs', sub: 'DNS names asked', kind: 'd1', note: 'Records the **name, type, response code** and which resource asked. Enabled per VPC association; shareable across accounts with **RAM**. Great for spotting **C2 domains and DNS tunnelling**.' },
                { id: 'fl', x: 1, y: 2, label: 'VPC Flow Logs', sub: 'ENI traffic metadata', kind: 'd1', note: 'Metadata only (no payload). Records **accepted and rejected** flows. Does **not** capture traffic to the Amazon DNS server, instance metadata or DHCP.' },
                { id: 'tgw', x: 2, y: 1, label: 'Transit Gateway', sub: 'hub', kind: 'gate', note: 'Hub connecting VPCs, VPNs and Direct Connect.' },
                { id: 'tfl', x: 3, y: 0, label: 'TGW flow logs', sub: 'traffic through the hub', kind: 'd1', note: 'Enabled on the **transit gateway or an attachment**. Shows **cross-VPC and hybrid** flows with TGW fields (attachment IDs and more) that VPC Flow Logs alone do not show.' },
                { id: 'onp', x: 4, y: 1, label: 'Other VPC / on-premises', kind: 'actor', icon: '🏢', note: 'The far side of the hub.' },
              ],
              edges: [
                { from: 'ec2', to: 'dns', n: 1, label: 'DNS lookup', say: 'A workload resolves a name. **Resolver query logs** capture the question and answer.' },
                { from: 'ec2', to: 'fl', n: 2, label: 'ENI traffic', say: 'Traffic on the network interface is summarised by **VPC Flow Logs**.' },
                { from: 'ec2', to: 'tgw', n: 3, label: 'to other network', say: 'Traffic to another VPC or on-premises goes through the **transit gateway**.' },
                { from: 'tgw', to: 'tfl', style: 'dash', label: 'records' },
                { from: 'tgw', to: 'onp', n: 4, label: 'forwarded', say: '**TGW flow logs** show the flow crossing the hub.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Which log answers which question?', cols: ['Log', 'Answers', 'Scope you enable it on', 'Destinations'], hl: 0, rows: [
              ['**VPC Flow Logs**', 'Which IPs and ports talked, and was it accepted?', 'VPC, subnet or ENI', 'CloudWatch Logs, S3, Firehose'],
              ['**Transit gateway flow logs**', 'What flowed across the hub between VPCs and on-premises?', 'Transit gateway or attachment', 'CloudWatch Logs, S3, Firehose'],
              ['**Route 53 Resolver query logs**', 'Which domain names did a resource look up?', 'VPC association', 'CloudWatch Logs, S3, Firehose'],
              ['**Network Firewall logs**', 'Alert and flow records for traffic through the firewall', 'The firewall', 'CloudWatch Logs, S3, Firehose'],
              ['**ALB / CloudFront / WAF logs**', 'Application-layer requests', 'The resource', 'S3, CloudWatch Logs, Firehose'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Flow logs and TGW flow logs hold **metadata**, never packet payloads; analysing packets is out of scope for the exam.',
              '**Resolver query logs** capture DNS from resources in the VPC, including queries to and from **Resolver endpoints**.',
              '**GuardDuty analyses DNS logs on its own**: you do **not** need to enable query logging for GuardDuty to work.',
              'Share one query logging configuration with many VPCs and accounts using **AWS RAM**.',
              'All three can deliver to **S3**, **CloudWatch Logs** or **Firehose**; use Athena on S3 for cheap long-term analysis.',
              '**DNS Firewall** blocks bad domains; **query logs** show what was asked. They complement each other.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['See which domains an instance resolved, to find malware beaconing', '**Route 53 Resolver query logging** on the VPC.'],
              ['Investigate traffic between two VPCs connected through a transit gateway', '**Transit gateway flow logs**.'],
              ['Check whether a security group rule rejected a connection to port 22', '**VPC Flow Logs** (REJECT records).'],
              ['Query logs for all VPCs across the organization with one configuration', 'Create the **query logging configuration** and share it with **AWS RAM**.'],
              ['Is turning on Resolver query logging required for GuardDuty DNS findings?', 'No. GuardDuty reads DNS logs by itself.'],
              ['Cheap, long-term, SQL-searchable network logs', 'Deliver to **S3** and query with **Athena**.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Flow Logs show DNS lookups to the Amazon resolver', 'That traffic is **not recorded**. Use Resolver query logs.'],
              ['Flow Logs show what was in the packets', 'They are **metadata only**.'],
              ['Query logs block malicious domains', 'They only **record**. Use **DNS Firewall** to block.'],
              ['VPC Flow Logs on each VPC give full visibility of cross-VPC hub traffic', 'Add **TGW flow logs** to see the flow across the hub itself.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "Logging IP traffic with VPC Flow Logs", "Transit gateway flow logs", "Resolver query logging"'], sections: ['Flow log records', 'Transit gateway flow logs', 'Resolver query logging'] },
        ],
      },

      /* ------------------------------------------------------------ HEALTH + ASSESSMENTS */
      {
        id: 'd1-health-assessments', title: 'Health checks and scheduled assessments', difficulty: 2, gap: true,
        summary: 'Route 53 and load balancer health checks, Synthetics canaries, State Manager, conformance packs and User Notifications.',
        tags: ['health checks', 'Synthetics', 'State Manager', 'conformance packs', 'User Notifications'],
        blocks: [
          {
            t: 'overview',
            what: 'Detection is not only reading logs: it is also **continuously checking that things are healthy and configured correctly**. This topic covers **health checks** (Route 53, load balancer, CloudWatch Synthetics canaries) that tell you a workload stopped responding, and **recurring assessments** that tell you a configuration drifted: **Systems Manager State Manager**, **AWS Config conformance packs**, and **Security Hub** standards, with **AWS User Notifications** delivering the alerts.',
            why: 'A workload that is down, or a server whose agent was removed, is a security and availability event. Automated, scheduled checks find it without waiting for a person, and notifications make sure the right people hear about it.',
            how: [
              '**Health checks** probe an endpoint (or watch a CloudWatch alarm) and mark it healthy or unhealthy.',
              '**Synthetics canaries** run a script on a schedule that behaves like a user and report failures as metrics and alarms.',
              '**State Manager** applies a Systems Manager document to targets on a schedule (an **association**) to keep a desired state, such as the agent installed.',
              '**Config conformance packs** deploy a bundle of Config rules (and remediation) and report compliance; **Security Hub** adds standards and a score.',
              '**User Notifications** routes selected events to email, chat or the console notification centre.',
            ],
            recall: 'Health checks and canaries show a workload failing; State Manager keeps desired state; conformance packs and Security Hub score compliance on a schedule; use alarm-based Route 53 health checks for private endpoints.',
            terms: [
              ['Association', 'A State Manager rule: which document runs on which targets and how often'],
              ['Canary', 'A scheduled script (Synthetics) that tests an endpoint like a user would'],
              ['Conformance pack', 'A packaged set of Config rules and remediation actions deployed together'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skills 1.1.2 and 1.1.5) and AWS documentation, kept conservative. Config rules and conformance packs are covered in more depth in the D6 Config topic.' },
          {
            t: 'mindmap', title: 'Ways to keep checking', center: 'Continuous checks', branches: [
              {
                label: 'Health checks', children: [
                  { label: 'Route 53 endpoint check', note: 'Probes an **HTTP, HTTPS or TCP** endpoint from outside, with optional **string matching**. Drives DNS failover.' },
                  { label: 'Alarm-based check', note: 'For **private** resources: Route 53 health checkers **cannot reach private IPs**, so tie the check to a **CloudWatch alarm** instead.' },
                  { label: 'Calculated check', note: 'Combines the results of other health checks (and/or/threshold).' },
                  { label: 'ELB target health', note: 'Load balancers probe targets and stop sending traffic to unhealthy ones.' },
                ],
              },
              {
                label: 'CloudWatch Synthetics', children: [
                  { label: 'Canaries', note: 'Scripts run on a **schedule** to test URLs, APIs and workflows from outside. Results become **metrics and alarms**, with screenshots and logs in S3.' },
                ],
              },
              {
                label: 'Systems Manager State Manager', children: [
                  { label: 'Associations', note: 'Run a document on **targets** (by tag) at a **schedule**, and when new instances appear. Reports **compliance** of each association.' },
                  { label: 'Typical uses', note: 'Keep the **SSM and CloudWatch agents** installed, apply baselines, run inventory.' },
                ],
              },
              {
                label: 'Compliance scoring', children: [
                  { label: 'Config conformance packs', note: 'Deploy a **pack of rules and remediations** to an account or an organization and view compliance.' },
                  { label: 'Security Hub standards', note: '**FSBP, CIS, PCI** checks produce findings and a security score.' },
                ],
              },
              {
                label: 'AWS User Notifications', children: [
                  { label: 'Delivery', note: 'One place to configure **email, chat and mobile** delivery of selected AWS events, plus a console notification centre.' },
                ],
              },
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Route 53 health checks run from **public** health checker locations: for **private** endpoints use an **alarm-based** health check.',
              'A Route 53 health check can be tied to **DNS failover** records so traffic leaves an unhealthy endpoint.',
              '**Synthetics canaries** test the user journey, not just the port: use them to catch broken logins or APIs.',
              '**State Manager** re-applies the association on its schedule, so drift (a removed agent) is corrected.',
              '**Conformance packs** can be deployed to a whole **organization** from the management or a delegated administrator account.',
              'Detecting failure is separate from **responding**: connect alarms to EventBridge, SNS or runbooks.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Detect that the login page returns errors even though the load balancer still shows healthy targets', 'A **CloudWatch Synthetics canary** that performs the login flow.'],
              ['Fail DNS over to a standby when an internal (private) application stops responding', 'A Route 53 **health check based on a CloudWatch alarm** (private endpoints are not reachable by checkers).'],
              ['Make sure the CloudWatch agent is always installed on tagged instances, re-applied if removed', 'A **State Manager association** targeting those tags.'],
              ['Deploy the same set of compliance rules and remediations to every account in the organization', 'An **organization conformance pack** (AWS Config).'],
              ['Send a chat message when specific AWS events occur, without writing code', '**AWS User Notifications**.'],
              ['A single high-level security score across accounts', '**Security Hub** security standards and score.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Route 53 health checks can probe any resource in a VPC', 'Checkers are **outside** your VPC. Use an **alarm-based** check for private resources.'],
              ['A healthy load balancer target means the app works for users', 'Use a **canary** to test the real user path.'],
              ['State Manager runs once at launch', 'Associations run on a **schedule** and keep re-applying.'],
              ['Conformance packs fix problems automatically by default', 'They **evaluate**; remediation actions must be included and configured.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "Route 53 health checks", "CloudWatch Synthetics", "Systems Manager State Manager", "AWS Config conformance packs", "AWS User Notifications"'], sections: ['Health check types', 'Canaries', 'Associations', 'Conformance packs'] },
        ],
      },
    ],

    quiz: [
      {
        q: 'A security team stores application logs from several accounts and wants analysts to search and correlate events across services quickly, with dashboards, while limiting some analysts to specific indexes and hiding sensitive fields. The domain must not be reachable from the internet. Which design fits?',
        opts: ['An OpenSearch Service domain with VPC access and fine-grained access control', 'A public OpenSearch domain with an IP-based access policy', 'An S3 bucket with Athena only', 'A CloudWatch dashboard'],
        ans: [0],
        explain: 'OpenSearch with VPC access keeps it private, and fine-grained access control provides index, document and field-level restrictions. A public domain is reachable from the internet. Athena is serverless SQL over S3 and does not provide that indexed correlation model. CloudWatch dashboards do not restrict by index or field.',
        topic: 'd1-opensearch-grafana',
      },
      {
        q: 'A company wants one dashboard that combines CloudWatch metrics, X-Ray traces and OpenSearch logs. Staff must sign in with the corporate identity provider and there should be no servers to manage. What should they use?',
        opts: ['Self-managed Grafana on EC2', 'Amazon Managed Grafana with IAM Identity Center or SAML sign-in', 'IAM users with console access', 'AWS Artifact'],
        ans: [1],
        explain: 'Managed Grafana is a serverless-for-you dashboard service that supports those data sources and signs users in through Identity Center or SAML. A self-managed Grafana needs servers. IAM users are not how Grafana authenticates. Artifact holds compliance reports.',
        topic: 'd1-opensearch-grafana',
      },
      {
        q: 'Which TWO statements about Amazon OpenSearch Service security are correct?',
        opts: ['You can later switch a VPC domain to a public endpoint at will', 'Fine-grained access control can restrict access at index, document and field level', 'CloudWatch Logs can be streamed to a domain with a subscription filter', 'Encryption at rest is not available', 'Grafana stores the OpenSearch data'],
        ans: [1, 2],
        explain: 'FGAC provides index, document and field-level controls, and a subscription filter is a supported way to ingest from CloudWatch Logs. A domain cannot be switched between VPC and public access after creation, encryption at rest with KMS is available, and Grafana only visualises.',
        topic: 'd1-opensearch-grafana',
      },
      {
        q: 'A Lambda function runs successfully but its log group is empty. The function uses a custom execution role created with only access to a DynamoDB table. What is the most likely cause and fix?',
        opts: ['The function needs a VPC endpoint', 'The execution role lacks CloudWatch Logs permissions; add logs:CreateLogGroup, CreateLogStream and PutLogEvents', 'Lambda does not support logging', 'CloudTrail data events must be enabled'],
        ans: [1],
        explain: 'Lambda writes logs using its execution role; without the CloudWatch Logs actions the function still runs but no logs appear. The other options are unrelated to function log delivery.',
        topic: 'd1-troubleshoot-logs',
      },
      {
        q: 'Execution and access logging are enabled on an API Gateway REST API stage, but no logs appear in CloudWatch Logs. Which setting is most likely missing?',
        opts: ['An Amazon S3 bucket policy', 'The account-level CloudWatch Logs role ARN in API Gateway settings', 'An RDS parameter group', 'A Route 53 health check'],
        ans: [1],
        explain: 'API Gateway needs an IAM role (set in the account-level settings) that allows it to write to CloudWatch Logs before stage logging works. The other items are unrelated.',
        topic: 'd1-troubleshoot-logs',
      },
      {
        q: 'Which TWO are common reasons that a CloudWatch alarm fires but the security team receives no notification?',
        opts: ['The SNS subscription was never confirmed', 'The SNS topic is encrypted with a customer managed KMS key whose policy does not allow the publishing service', 'The alarm uses a statistic', 'The alarm name contains a hyphen', 'The Region has more than one VPC'],
        ans: [0, 1],
        explain: 'An unconfirmed subscription receives nothing, and an encrypted topic needs a key policy that lets the service use the key. Statistics, hyphens in names and the number of VPCs do not prevent notification.',
        topic: 'd1-troubleshoot-logs',
      },
      {
        q: 'Security wants to investigate traffic between two VPCs and an on-premises network that all connect through a transit gateway, including which attachment each flow used. Which log source is best?',
        opts: ['Route 53 Resolver query logs', 'Transit gateway flow logs', 'S3 server access logs', 'CloudFront standard logs'],
        ans: [1],
        explain: 'Transit gateway flow logs record flows crossing the hub with attachment information. Resolver query logs capture DNS lookups, and S3 and CloudFront logs record requests to those services.',
        topic: 'd1-network-log-sources',
      },
      {
        q: 'An instance is suspected of contacting a command-and-control domain. VPC Flow Logs show nothing useful because the instance uses the default VPC DNS resolver. What should the team enable to see the domain names?',
        opts: ['Route 53 Resolver query logging for the VPC', 'S3 data events in CloudTrail', 'Transit gateway flow logs', 'ELB access logs'],
        ans: [0],
        explain: 'Flow Logs do not capture traffic to the Amazon DNS resolver; Resolver query logs record the queries and names. The others log different services.',
        topic: 'd1-network-log-sources',
      },
      {
        q: 'Which TWO statements are correct about Route 53 Resolver query logging?',
        opts: ['One query logging configuration can be shared with other accounts using AWS RAM', 'It blocks traffic to malicious domains', 'GuardDuty requires you to enable it before DNS findings work', 'Logs can be delivered to CloudWatch Logs, S3 or Firehose', 'It records full packet payloads'],
        ans: [0, 3],
        explain: 'Query logging configurations can be shared with RAM and delivered to CloudWatch Logs, S3 or Firehose. It only logs (DNS Firewall blocks), GuardDuty reads DNS itself, and payloads are not recorded.',
        topic: 'd1-network-log-sources',
      },
      {
        q: 'An internal application in a private subnet has no public IP. The team wants Route 53 to fail over DNS to a standby when it stops responding. Which Route 53 health check design works?',
        opts: ['An HTTP endpoint health check against the private IP', 'A health check based on a CloudWatch alarm that monitors the application', 'A calculated check of the private IP', 'No health check is possible'],
        ans: [1],
        explain: 'Route 53 health checkers are outside your VPC and cannot reach private endpoints. An alarm-based health check uses a CloudWatch alarm for a metric that reflects application health.',
        topic: 'd1-health-assessments',
      },
      {
        q: 'A company wants to confirm every instance tagged env=prod always has the CloudWatch agent installed, re-applying the installation if someone removes it. Which feature is designed for this?',
        opts: ['Systems Manager State Manager association targeting the tag on a schedule', 'AWS Artifact', 'A Route 53 health check', 'Amazon Macie'],
        ans: [0],
        explain: 'State Manager associations apply a document to tagged targets on a schedule and keep re-applying it, correcting drift. Artifact, health checks and Macie do not manage instance configuration.',
        topic: 'd1-health-assessments',
      },
      {
        q: 'An ALB shows all targets healthy, yet customers report that logging in fails after a deployment. What would have detected this earlier?',
        opts: ['A CloudWatch Synthetics canary that performs the login workflow on a schedule', 'More ALB target group health check retries', 'A larger instance type', 'S3 versioning'],
        ans: [0],
        explain: 'Target health checks only test a simple endpoint. A canary behaves like a user and exercises the login path, so a broken workflow shows as a failing metric and alarm.',
        topic: 'd1-health-assessments',
      },
    ],

    flashcards: [
      { q: 'OpenSearch domain access: what can you not change after creation?', a: 'Switching between **VPC access** and **public endpoint** access.', topic: 'd1-opensearch-grafana' },
      { q: 'OpenSearch: which feature restricts access by index, document and field?', a: '**Fine-grained access control** (FGAC).', topic: 'd1-opensearch-grafana' },
      { q: 'Managed Grafana: how do users sign in?', a: '**IAM Identity Center or SAML**. No IAM users.', topic: 'd1-opensearch-grafana' },
      { q: 'Athena vs OpenSearch vs Insights?', a: 'Athena = serverless SQL over S3. OpenSearch = always-on indexed search and dashboards. Logs Insights = quick ad hoc queries on log groups.', topic: 'd1-opensearch-grafana' },
      { q: 'Lambda runs but writes no logs. First check?', a: 'The **execution role** has CloudWatch Logs permissions (CreateLogGroup, CreateLogStream, PutLogEvents).', topic: 'd1-troubleshoot-logs' },
      { q: 'API Gateway logging enabled but empty. First check?', a: 'The **account-level CloudWatch Logs role** in API Gateway settings.', topic: 'd1-troubleshoot-logs' },
      { q: 'CloudTrail missing S3 object-level calls?', a: '**Data events** are off by default: enable them on the trail.', topic: 'd1-troubleshoot-logs' },
      { q: 'Alarm fires, nobody notified. Two checks?', a: 'SNS **subscription confirmed**, and the **KMS key policy** for an encrypted topic.', topic: 'd1-troubleshoot-logs' },
      { q: 'Private EC2 sends no CloudWatch data. Fix?', a: 'Give the instance an **agent role**, make sure the agent runs, and add an **interface VPC endpoint** or NAT path.', topic: 'd1-troubleshoot-logs' },
      { q: 'Which log shows DNS lookups from a VPC?', a: '**Route 53 Resolver query logs** (VPC Flow Logs do not capture traffic to the Amazon DNS server).', topic: 'd1-network-log-sources' },
      { q: 'Which log shows traffic crossing a transit gateway?', a: '**Transit gateway flow logs** (enabled on the TGW or an attachment).', topic: 'd1-network-log-sources' },
      { q: 'Do you have to enable Resolver query logging for GuardDuty DNS detection?', a: 'No. GuardDuty analyses DNS logs independently.', topic: 'd1-network-log-sources' },
      { q: 'Route 53 health check for a private endpoint?', a: 'An **alarm-based** health check using a CloudWatch alarm.', topic: 'd1-health-assessments' },
      { q: 'State Manager association: what is it?', a: 'A rule that runs a Systems Manager document on tagged targets on a **schedule**, keeping a desired state.', topic: 'd1-health-assessments' },
      { q: 'Synthetics canary vs load balancer health check?', a: 'A canary tests the **real user workflow**; an ELB check only tests a simple target endpoint.', topic: 'd1-health-assessments' },
    ],
  });
})();
