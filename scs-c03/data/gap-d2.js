/* ============================================================
   D2 gap topics (exam guide skills 2.1.1, 2.1.3, 2.1.4) — NOT in the owner's notes:
   AWS Fault Injection Service + Resilience Hub, Amazon Application Recovery Controller,
   Automated Forensics Orchestrator for Amazon EC2, Systems Manager OpsCenter + runbooks.
   Written from the SCS-C03 exam guide and AWS documentation; kept conservative.
   Extends the domain registered by d2-incident-response.js (extendDomain only).
   ============================================================ */
(function () {
  'use strict';

  SCS.extendDomain({
    id: 'd2',
    topics: [
      /* ------------------------------------------------------------ FIS + RESILIENCE HUB */
      {
        id: 'd2-fis-resilience', title: 'Testing your response: Fault Injection Service and Resilience Hub', difficulty: 2, gap: true,
        summary: 'Break things on purpose, safely, to prove detection, alarms and recovery really work. Resilience Hub scores the design against RTO and RPO.',
        tags: ['FIS', 'Resilience Hub', 'RTO', 'RPO', 'game day', 'stop condition'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS Fault Injection Service (FIS)** runs controlled **chaos experiments**: it injects faults such as stopping instances, disrupting network connectivity or throttling APIs into your own resources. **AWS Resilience Hub** looks at an application, compares its design to the **RTO and RPO targets** you set, and recommends fixes. Together they let you **test and validate** an incident response and recovery plan before a real incident.',
            why: 'A response plan that has never been exercised usually fails at the worst moment: alarms that do not fire, runbooks that assume a missing permission, failover that was never tested. FIS creates the failure on your terms, and Resilience Hub tells you whether the design can meet its recovery goals.',
            how: [
              'In Resilience Hub you define the **application** (from a CloudFormation stack, Terraform state, AppRegistry or resource groups) and a **resilience policy** with target RTO and RPO.',
              'Run an **assessment**: it reports whether the design can meet the policy and lists recommendations (architecture changes, alarms, recovery procedures, and tests).',
              'In FIS you build an **experiment template**: actions, targets (picked by tag or ARN), **stop conditions** and an **IAM role** FIS assumes.',
              'You **start the experiment**. FIS injects the fault while your alarms, detection and runbooks react.',
              'If a **stop condition** alarm fires, FIS halts the experiment. Review what worked and fix the gaps.',
            ],
            recall: 'FIS injects faults safely (template, targets, stop conditions, IAM role) to prove your response works; Resilience Hub scores the design against RTO/RPO and recommends tests.',
            terms: [
              ['Experiment template', 'The saved definition of what to break, where, and when to stop'],
              ['Stop condition', 'A CloudWatch alarm that ends the experiment automatically if things get worse than planned'],
              ['RTO / RPO', 'Recovery time objective (how long you may be down) and recovery point objective (how much data you may lose)'],
              ['Game day', 'A planned exercise where a team practises responding to a failure'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 2.1.3) and AWS documentation, kept conservative. Check the current list of FIS **actions** and the Resilience Hub supported sources in the AWS documentation.' },
          {
            t: 'diagram', title: 'An FIS experiment with a safety net', caption: 'The **stop condition** and the **tag-scoped targets** are what make it safe to run against real systems.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'tpl', x: 0, y: 1, label: 'Experiment template', sub: 'actions · targets · role', kind: 'd2', note: 'Holds the **actions** (for example stop instances, disrupt network, fail over a database), the **targets** and the **IAM role** FIS assumes. The person starting it needs **iam:PassRole** for that role.' },
                { id: 'fis', x: 1, y: 1, label: 'FIS experiment', sub: 'running', kind: 'gate', note: 'Runs the actions in order. Can run in a **non-production** account first. Every action is logged in CloudTrail and the experiment log.' },
                { id: 'tgt', x: 2, y: 1, label: 'Targets', sub: 'selected by tag or ARN', kind: 'service', note: 'Limit the **blast radius**: choose by tag, resource ARN, filters, and a selection mode such as a **count or percentage**.' },
                { id: 'alm', x: 3, y: 0, label: 'CloudWatch alarm', sub: 'stop condition', kind: 'warn', note: 'If the alarm goes to ALARM (for example error rate too high) FIS **stops the experiment** and, where possible, restores the state.' },
                { id: 'det', x: 3, y: 2, label: 'Detection + runbooks', sub: 'what you are testing', kind: 'ok', note: 'The point of the exercise: do alarms fire, does GuardDuty or Security Hub notice, does the automation run, did failover work?' },
              ],
              edges: [
                { from: 'tpl', to: 'fis', n: 1, label: 'start', say: 'Someone starts the experiment from the **template**.' },
                { from: 'fis', to: 'tgt', n: 2, label: 'inject fault', say: 'FIS injects the fault **only into the selected targets**.' },
                { from: 'tgt', to: 'det', n: 3, label: 'system reacts', say: 'Your **detection, alarms and recovery automation** should react. This is what you are verifying.' },
                { from: 'alm', to: 'fis', style: 'danger dash', n: 4, label: 'stop if breached', say: 'If the **stop condition** alarm fires, FIS **halts** the experiment.' },
              ],
            },
          },
          {
            t: 'flow', title: 'Resilience Hub: from design to validated recovery', steps: [
              { label: 'Describe the application', detail: 'Import from a **CloudFormation stack**, Terraform state file, AppRegistry or resource groups.' },
              { label: 'Set a resilience policy', detail: 'Target **RTO and RPO** for disruptions to the **application, infrastructure, an Availability Zone, and a Region**.' },
              { label: 'Run an assessment', detail: 'Resilience Hub compares the design to the policy and says whether it **meets or breaches** it.' },
              { label: 'Apply recommendations', detail: 'Suggested architecture changes, **CloudWatch alarms**, **recovery SOPs** and **FIS experiments** to test them.' },
              { label: 'Validate with FIS', detail: 'Run the suggested experiments to prove the design really recovers inside the RTO and RPO.' },
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'FIS acts on **your** resources through an **IAM role**; the principal starting an experiment needs **iam:PassRole**.',
              '**Stop conditions** are CloudWatch alarms. Always add them.',
              'Choose targets by **tag** and limit them with a count or percentage to keep the **blast radius** small.',
              'Test in a **non-production** account first, then carefully in production during a planned **game day**.',
              'Resilience Hub works from **RTO and RPO** policies and four disruption types: application, infrastructure, AZ and Region.',
              'Resilience Hub **recommends** FIS experiments; FIS **runs** them.',
              'Security link: use FIS to confirm that **alarms, GuardDuty/Security Hub detection and automated remediation** actually trigger.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Prove that the automated failover and the alerting actually work by terminating instances on purpose', '**AWS Fault Injection Service** experiment.'],
              ['Make sure a chaos experiment cannot take down production if error rates spike', 'Add a **stop condition** (CloudWatch alarm) to the experiment template.'],
              ['Check whether an application design can meet a 15-minute RTO and a 5-minute RPO', '**AWS Resilience Hub** assessment against a resilience policy.'],
              ['Limit an experiment to a small slice of instances', 'Select targets by **tag** and use a **count or percentage** selection mode.'],
              ['A team member cannot start an FIS experiment even though they can edit the template', 'They are missing **iam:PassRole** for the experiment role (or the role lacks the action permissions).'],
              ['Get recommended tests and alarms for resilience gaps', 'Resilience Hub **recommendations** (including FIS experiments), then run them in FIS.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['FIS is a load-testing or penetration-testing tool', 'It injects **faults** (stop, disrupt, throttle) to test resilience and response, not to exploit.'],
              ['Resilience Hub injects the failures', 'It **assesses and recommends**. **FIS** runs the experiments.'],
              ['An experiment runs with the permissions of the person who started it', 'It uses the **IAM role** in the template.'],
              ['Experiments need no safeguards if the team is careful', 'Use **stop conditions** and tag-scoped targets, always.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "AWS Fault Injection Service" and "AWS Resilience Hub"'], sections: ['Experiment templates and stop conditions', 'Resilience policies and assessments'] },
        ],
      },

      /* ------------------------------------------------------------ ARC */
      {
        id: 'd2-arc', title: 'Application Recovery Controller: shift traffic away from failure', difficulty: 3, gap: true,
        summary: 'Zonal shift and autoshift move traffic out of a bad Availability Zone; routing controls fail over between Regions.',
        tags: ['ARC', 'zonal shift', 'zonal autoshift', 'routing control', 'Route 53', 'failover'],
        blocks: [
          {
            t: 'overview',
            what: '**Amazon Application Recovery Controller (ARC)** helps you **recover applications** from an impaired Availability Zone or Region. It has three main parts: **zonal shift and zonal autoshift** (move load balancer traffic out of one AZ), **routing controls** (simple on/off switches that drive **Route 53 health checks** to fail over between Regions) and **readiness checks** (verify the recovery environment matches production). A newer **Region switch** plan can orchestrate a multi-Region recovery.',
            why: 'In an outage, the control planes you normally use may be impaired, and manual DNS or scripts under pressure are error-prone. ARC gives a small, highly available **data plane** and safe switches (with safety rules) so failover is quick and cannot be flipped the wrong way by accident.',
            how: [
              '**Zonal shift**: you (or AWS, with **autoshift**) tell ARC to stop sending traffic from a load balancer to one AZ. Healthy AZs absorb the load. A manual shift expires after a time you set (up to three days, extendable).',
              '**Routing controls** live in a **cluster** of five Regional endpoints. Each control is **On or Off** and is tied to a **Route 53 health check**.',
              'To fail over you **turn off** the primary control and **turn on** the standby control; the health checks change and DNS failover records send users to the other Region.',
              '**Safety rules** (assertion and gating) stop you from, for example, turning every control off at once.',
              '**Readiness checks** compare resources and capacity between Regions so the standby is ready before you need it.',
            ],
            recall: 'ARC: zonal shift for a bad AZ, routing controls plus safety rules for Region failover through Route 53 health checks, readiness checks to prove the standby is ready.',
            terms: [
              ['Zonal shift', 'Temporarily stop sending a load balancer\'s traffic to one Availability Zone'],
              ['Zonal autoshift', 'AWS shifts traffic away from an AZ for you when it sees an AZ-level issue'],
              ['Routing control', 'An on/off switch that controls a Route 53 health check'],
              ['Safety rule', 'A guardrail that prevents unsafe combinations of routing control states'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 2.1.4) and AWS documentation, kept conservative. ARC features have changed over time (readiness checks and the new **Region switch**): check the **ARC developer guide** for what is currently offered before relying on feature names.' },
          {
            t: 'diagram', title: 'Region failover with a routing control', caption: 'Operators flip a **routing control**; Route 53 health checks follow it, and the failover DNS records do the rest.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'op', x: 0, y: 1, label: 'Operator', sub: 'or automation', kind: 'actor', icon: '🧑‍🔧', note: 'Calls the **ARC cluster data plane** (five Regional endpoints). It is built to keep working when other control planes are impaired.' },
                { id: 'rc', x: 1, y: 1, label: 'Routing controls', sub: 'On / Off in a cluster', kind: 'd2', note: 'One control per Region or cell. **Primary On, standby Off** in normal times.' },
                { id: 'sr', x: 1, y: 0, label: 'Safety rules', sub: 'assertion · gating', kind: 'gate', note: 'Example: **at least one control must stay On**. Prevents accidentally turning everything off.' },
                { id: 'hc', x: 2, y: 1, label: 'Route 53 health checks', sub: 'follow the controls', kind: 'service', note: 'Each routing control is associated with a health check. **Off = unhealthy**, **On = healthy**.' },
                { id: 'dns', x: 3, y: 1, label: 'Failover DNS records', sub: 'primary / secondary', kind: 'service', note: 'Route 53 failover records answer with the healthy side only.' },
                { id: 'ra', x: 4, y: 0, label: 'Region A', sub: 'primary', kind: 'ok', note: 'Receives traffic while its control is On.' },
                { id: 'rb', x: 4, y: 2, label: 'Region B', sub: 'standby', kind: 'ghost', note: 'Takes over when you turn **A Off** and **B On**.' },
              ],
              edges: [
                { from: 'op', to: 'rc', n: 1, label: 'flip control', say: 'The operator **turns the primary control Off and the standby On** in the ARC cluster.' },
                { from: 'sr', to: 'rc', style: 'dash', label: 'validates' },
                { from: 'rc', to: 'hc', n: 2, label: 'health changes', say: 'The **health checks** tied to the controls change state.' },
                { from: 'hc', to: 'dns', n: 3, label: 'DNS failover', say: 'The **failover records** now return the standby Region.' },
                { from: 'dns', to: 'ra', style: 'dash', label: 'was primary' },
                { from: 'dns', to: 'rb', n: 4, style: 'ok', label: 'now serves', say: 'New connections go to **Region B**.' },
              ],
            },
          },
          {
            t: 'compare', title: 'The ARC pieces side by side', cols: ['Feature', 'Moves traffic between', 'How', 'Typical trigger'], hl: 0, rows: [
              ['**Zonal shift**', 'Availability Zones', 'Load balancer stops using one AZ', 'One AZ is impaired'],
              ['**Zonal autoshift**', 'Availability Zones', 'AWS starts and ends the shift for you', 'AWS detects an AZ issue (plus practice runs)'],
              ['**Routing controls**', 'Regions (or cells)', 'On/Off switches drive Route 53 health checks', 'Disaster recovery failover'],
              ['**Readiness check**', 'Nothing: it audits', 'Compares standby configuration and capacity', 'Before you need to fail over'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Zonal shift applies to supported **load balancers** (ALB, NLB) and other supported resources; a manual shift **expires** (up to three days, can be extended).',
              '**Autoshift** can also run **practice runs** and needs your application to cope with losing an AZ, so capacity must be sufficient.',
              'Routing controls are **not** DNS records themselves: they drive **Route 53 health checks**, which drive the DNS failover records.',
              'The routing control **cluster has five Regional endpoints**; use more than one when you call it.',
              '**Safety rules** guard against unsafe states.',
              'ARC is a **recovery** tool: it does not detect threats. Pair it with detection and with IR runbooks.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['One Availability Zone is degraded; move traffic from the ALB away from it immediately', 'ARC **zonal shift** on the load balancer.'],
              ['Have AWS move traffic out of an impaired AZ automatically', 'ARC **zonal autoshift**.'],
              ['Fail over from the primary Region to a standby Region with a simple, safe switch that works when other control planes are impaired', 'ARC **routing controls** with **safety rules**, tied to Route 53 health checks.'],
              ['Prevent operators from turning off both Regions at the same time', 'A **safety rule** (assertion) on the routing controls.'],
              ['Confirm the standby Region has the same resources and enough capacity before an outage', 'ARC **readiness checks**.'],
              ['Orchestrate the ordered steps of a multi-Region application recovery', 'ARC **Region switch** plan.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Routing controls change DNS records directly', 'They toggle **Route 53 health checks**; the failover records react to the health.'],
              ['A zonal shift is permanent', 'It **expires** (maximum three days, extendable).'],
              ['ARC detects the failure for you in all cases', 'Routing controls are **manual or your automation**. Only **autoshift** is AWS-initiated, for AZ events.'],
              ['Zonal shift moves traffic between Regions', 'Only between **Availability Zones**. Regions use routing controls.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "Amazon Application Recovery Controller (ARC)"'], sections: ['Zonal shift and zonal autoshift', 'Routing control', 'Safety rules', 'Readiness check'] },
        ],
      },

      /* ------------------------------------------------------------ FORENSICS ORCHESTRATOR */
      {
        id: 'd2-forensics-orchestrator', title: 'Automated Forensics Orchestrator for Amazon EC2', difficulty: 2, gap: true,
        summary: 'A deployable AWS solution that collects evidence from a suspect instance automatically and keeps it in an isolated forensics account.',
        tags: ['forensics', 'Step Functions', 'EBS snapshot', 'memory', 'GuardDuty', 'forensics account'],
        blocks: [
          {
            t: 'overview',
            what: '**Automated Forensics Orchestrator for Amazon EC2** is an **AWS Solution** (you deploy it from a template) that automates **evidence collection** from a possibly compromised EC2 instance. A **Step Functions** workflow, started by a **GuardDuty finding** or manually, isolates the instance, takes **EBS snapshots** (and can capture memory) and moves the evidence into a separate, locked-down **forensics account** for analysis.',
            why: 'Evidence on a running instance is fragile, and doing the collection by hand is slow and inconsistent. Automating it preserves evidence the same way every time, minutes after detection, and keeps it away from the account an attacker may control.',
            how: [
              'A **GuardDuty finding** (or a manual trigger) starts the workflow in the **security account**.',
              'The workflow **protects the instance**: it records the metadata and isolates it (for example with a restrictive security group) so the attacker loses access but the evidence stays.',
              'It acquires **disk evidence** by creating **EBS snapshots**, and optionally **memory** evidence using Systems Manager.',
              'The evidence is **copied and shared to the forensics account**, with the right KMS key access when it is encrypted.',
              'Analysts investigate in the forensics environment; the original instance is left untouched for later.',
            ],
            recall: 'Automated Forensics Orchestrator: finding triggers a Step Functions workflow that isolates the instance, snapshots disk (and memory) and stores evidence in a separate forensics account.',
            terms: [
              ['Forensics account', 'A separate, tightly controlled account that holds the evidence and the analysis tools'],
              ['Evidence acquisition', 'Collecting disk snapshots, memory and logs in a way that preserves them'],
              ['Containment', 'Cutting off the attacker (isolation) without destroying evidence'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 2.1.4) and AWS documentation, kept conservative. The details of the deployed workflow (steps, tags, optional memory capture) are in the **AWS Solutions Library implementation guide**: read it for exact behaviour.' },
          {
            t: 'diagram', title: 'From finding to evidence', caption: 'Detection and orchestration run in the **security account**; evidence ends up in a **separate forensics account**.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 3, y: 0, w: 2, h: 3, kind: 'secure', label: 'Forensics account' }],
              nodes: [
                { id: 'gd', x: 0, y: 1, label: 'GuardDuty finding', sub: 'or manual trigger', kind: 'd1', note: 'For example a **Backdoor** or **crypto mining** finding on an instance. The finding starts the process.' },
                { id: 'sf', x: 1, y: 1, label: 'Step Functions', sub: 'forensics workflow', kind: 'gate', note: 'Orchestrates the steps. Deployed by the solution, driven by **EventBridge**.' },
                { id: 'ec2', x: 2, y: 0, label: 'Suspect instance', sub: 'isolated, kept running', kind: 'danger', note: 'Isolated with a **restrictive security group** so the attacker is cut off. **Not terminated**: that would destroy volatile evidence.' },
                { id: 'ebs', x: 2, y: 2, label: 'Snapshots + memory', sub: 'evidence', kind: 'store', note: '**EBS snapshots** of attached volumes. Memory capture is optional and needs the instance managed by **Systems Manager**.' },
                { id: 'fa', x: 3, y: 1, label: 'Evidence copy', sub: 'encrypted, locked down', kind: 'store', note: 'Snapshots are **shared and copied** to the forensics account. Encrypted snapshots need **KMS key access** for that account.' },
                { id: 'an', x: 4, y: 1, label: 'Analyst', sub: 'investigation tools', kind: 'actor', icon: '🔬', note: 'Works on **copies** in an isolated forensics environment.' },
              ],
              edges: [
                { from: 'gd', to: 'sf', n: 1, label: 'start workflow', say: 'The **finding** triggers the Step Functions workflow.' },
                { from: 'sf', to: 'ec2', n: 2, label: 'isolate', say: 'The instance is **isolated** and its metadata recorded.' },
                { from: 'sf', to: 'ebs', n: 3, label: 'acquire', say: '**Disk snapshots** (and optional memory) are collected.' },
                { from: 'ebs', to: 'fa', n: 4, label: 'copy + share', say: 'Evidence moves to the **forensics account**, with KMS access arranged.' },
                { from: 'fa', to: 'an', n: 5, label: 'investigate', say: 'Analysts work on the **copies** only.' },
              ],
            },
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'It is a **deployable AWS Solution**, not a built-in console service; it uses **Step Functions**, **EventBridge**, **EBS snapshots**, **KMS** and **Systems Manager**.',
              'Trigger is typically a **GuardDuty finding**; it can also be started manually.',
              '**Isolate, do not terminate**: terminating loses memory and other volatile evidence.',
              'Evidence is kept in a **separate forensics account** so an attacker in the application account cannot tamper with it.',
              'Encrypted snapshots need the **KMS key shared** with the forensics account.',
              'Analysis works on **copies**; the original is preserved.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Automatically collect disk and memory evidence from an EC2 instance as soon as GuardDuty flags it', '**Automated Forensics Orchestrator for Amazon EC2**.'],
              ['Evidence from a compromised instance must be stored where the application account owner cannot tamper with it', 'Copy snapshots to a separate **forensics account**.'],
              ['A snapshot of an encrypted volume cannot be restored in the forensics account', 'Share the **KMS key** (key policy or grant) with the forensics account and re-encrypt if needed.'],
              ['Stop the attacker but keep volatile data', '**Isolate** the instance with a restrictive security group; do **not** stop or terminate it yet.'],
              ['Orchestrate a custom multi-step response that calls Lambda and SSM', '**AWS Step Functions** state machine (the engine inside this solution).'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Terminate the instance first so the attack stops', 'That destroys **memory and local evidence**. Isolate, snapshot, then decide.'],
              ['Do the analysis on the production volume', 'Work on **copies** in a forensics account.'],
              ['The solution detects the threat', 'It **responds** to a finding that **GuardDuty** raised.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS Solutions Library "Automated Forensics Orchestrator for Amazon EC2"; see also the existing topic on compromised EC2 containment'], sections: ['Architecture', 'Evidence acquisition', 'Forensics account'] },
        ],
      },

      /* ------------------------------------------------------------ OPSCENTER */
      {
        id: 'd2-opscenter-runbooks', title: 'Runbooks and Systems Manager OpsCenter', difficulty: 2, gap: true,
        summary: 'Turn alerts into tracked work items (OpsItems) with the related resources attached and a runbook ready to run.',
        tags: ['OpsCenter', 'OpsItem', 'runbook', 'Systems Manager Automation', 'response plan'],
        blocks: [
          {
            t: 'overview',
            what: 'A **runbook** is a written (or automated) set of steps for handling a known situation. **AWS Systems Manager OpsCenter** is the place where operational and security issues are **tracked as OpsItems**, with the affected resources, related items and **runbooks** (Systems Manager **Automation** documents) attached so a responder can investigate and fix them in one place. It supports **response planning**; it does not detect threats itself.',
            why: 'During an incident people lose time hunting for what broke, who owns it and what to do. OpsCenter puts the issue, the evidence and the approved fix side by side, and makes the response auditable.',
            how: [
              'An **OpsItem** is created from an event: an **EventBridge rule**, a **CloudWatch alarm**, an AWS Config or Health event, or by hand.',
              'OpsCenter attaches **related resources** and similar OpsItems, and **deduplicates** repeats using a deduplication string.',
              'The responder picks a **runbook**: a Systems Manager **Automation** document (AWS-provided or your own).',
              'The runbook runs under an **assume role** with the permissions it needs and records the result on the OpsItem.',
              'The OpsItem is set to **Resolved**, leaving an audit trail of what was done.',
            ],
            recall: 'OpsCenter tracks the work (OpsItems) and links Automation runbooks to fix it; it does not detect: detection comes from GuardDuty, Config, CloudWatch and EventBridge.',
            terms: [
              ['OpsItem', 'A record of one operational or security issue, with related resources and notes'],
              ['Runbook', 'A set of steps to handle a situation; in Systems Manager an Automation document'],
              ['Deduplication string', 'Text that stops repeat events creating many identical OpsItems'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 2.1.1) and AWS documentation, kept conservative. The guide also lists **Amazon SageMaker AI notebooks** as a way to build executable response playbooks: treat that as "notebooks that run investigation steps", and read the AWS documentation for specifics.' },
          {
            t: 'diagram', title: 'Alert to resolved OpsItem', caption: 'Detection happens upstream. OpsCenter gives the **response** a home and a repeatable fix.',
            spec: {
              cols: 4, rows: 3,
              nodes: [
                { id: 'src', x: 0, y: 1, label: 'Alarm / finding', sub: 'EventBridge rule', kind: 'd1', note: 'A **CloudWatch alarm**, a **GuardDuty or Security Hub finding** routed by **EventBridge**, an AWS Health or Config event. The rule target can **create an OpsItem**.' },
                { id: 'ops', x: 1, y: 1, label: 'OpsItem', sub: 'OpsCenter', kind: 'd2', note: 'The tracked issue: severity, category, **related resources**, notes. Repeats are merged by the **deduplication string**.' },
                { id: 'rel', x: 2, y: 0, label: 'Related resources', sub: 'and similar OpsItems', kind: 'service', note: 'Helps scope the problem: which instances, which stack, which other items look alike.' },
                { id: 'rb', x: 2, y: 2, label: 'Automation runbook', sub: 'assume role', kind: 'gate', note: 'A Systems Manager **Automation document**. Runs with an **assume role** (least privilege) and can include approval steps.' },
                { id: 'res', x: 3, y: 1, label: 'Resolved', sub: 'audited', kind: 'ok', note: 'Actions are logged in CloudTrail and on the OpsItem.' },
              ],
              edges: [
                { from: 'src', to: 'ops', n: 1, label: 'create OpsItem', say: 'An **EventBridge rule or alarm action** creates the OpsItem.' },
                { from: 'ops', to: 'rel', n: 2, label: 'enrich', say: 'OpsCenter shows **related resources** and similar items.' },
                { from: 'ops', to: 'rb', n: 3, label: 'run runbook', say: 'The responder runs an **Automation runbook** to fix it.' },
                { from: 'rb', to: 'res', n: 4, label: 'result', say: 'The outcome is recorded and the item is **resolved**.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Where each tool fits in response', cols: ['Tool', 'Job', 'Not its job'], hl: 0, rows: [
              ['**OpsCenter**', 'Track issues as OpsItems and link runbooks', 'Detecting threats'],
              ['**SSM Automation runbook**', 'Run the fix steps with approvals and a role', 'Deciding when to start'],
              ['**EventBridge**', 'Route events and start automation', 'Storing a case history'],
              ['**Step Functions**', 'Orchestrate longer, branching workflows across services', 'Operational work tracking'],
              ['**Detective**', 'Investigate relationships and root cause', 'Running the fix'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'OpsCenter organises **OpsItems**; fixes are **Automation runbooks** (SSM documents).',
              'EventBridge rules and CloudWatch alarms can **create OpsItems** automatically.',
              'Runbooks run under an **assume role**: give it only the permissions the steps need.',
              'Runbooks can include **manual approval** steps, so risky actions are gated.',
              'OpsCenter can be used **across accounts** with a delegated administrator in an organization.',
              'Good runbooks are **tested** (see Fault Injection Service) and kept in version control.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Track every security alert as a work item with related resources and a documented fix, in one console', '**Systems Manager OpsCenter** (OpsItems).'],
              ['Automatically open a ticket-like record when a GuardDuty finding appears', 'An **EventBridge rule** with an **OpsCenter** target.'],
              ['Run a standard remediation with a manual approval before it acts', 'A Systems Manager **Automation runbook** with an approval step.'],
              ['Stop thousands of duplicate items for the same recurring alarm', 'A **deduplication string** on the OpsItem.'],
              ['Limit what a remediation runbook can change', 'Run it with a **least-privilege assume role**.'],
              ['Investigate how an alert relates to other activity (who, which role, which resources)', '**Amazon Detective**, then record findings on the OpsItem.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['OpsCenter detects incidents', 'It **tracks and organises** them. Detection comes from other services.'],
              ['A runbook runs with the caller\'s permissions', 'It runs with the **assume role** configured for the automation.'],
              ['Runbooks should be untested documents', 'Test them. A runbook that fails during an incident is worse than none.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "AWS Systems Manager OpsCenter" and "Systems Manager Automation runbooks"'], sections: ['OpsItems and deduplication', 'Automation runbooks', 'EventBridge integration'] },
        ],
      },
    ],

    quiz: [
      {
        q: 'A security team wants to verify that a failover runbook and its CloudWatch alarms really work by terminating a random subset of tagged instances in a pre-production account. The experiment must stop automatically if the error rate rises above a threshold. Which solution is best?',
        opts: ['A Lambda function that calls TerminateInstances', 'An AWS Fault Injection Service experiment template with a CloudWatch alarm as a stop condition', 'AWS Resilience Hub assessment only', 'An AWS Config conformance pack'],
        ans: [1],
        explain: 'FIS runs controlled experiments with tag-scoped targets and stop conditions that halt the experiment when an alarm fires. A custom Lambda has no built-in safeguards. Resilience Hub assesses design but does not inject faults. Config evaluates configuration.',
        topic: 'd2-fis-resilience',
      },
      {
        q: 'A user can edit an FIS experiment template but starting the experiment fails with an access error. What is the most likely missing permission?',
        opts: ['s3:GetObject', 'iam:PassRole for the experiment role', 'kms:Decrypt on the AWS managed key', 'ec2:DescribeVpcs'],
        ans: [1],
        explain: 'An experiment runs under an IAM role that FIS assumes, and the principal who starts it needs iam:PassRole for that role. The other permissions are not what gates starting an experiment.',
        topic: 'd2-fis-resilience',
      },
      {
        q: 'Which TWO statements about AWS Resilience Hub are correct?',
        opts: ['It injects faults into running resources', 'It assesses an application against RTO and RPO targets defined in a resilience policy', 'It recommends actions, including tests you can run with FIS', 'It replaces CloudWatch alarms', 'It blocks DDoS traffic at the edge'],
        ans: [1, 2],
        explain: 'Resilience Hub assesses against a resilience policy and recommends changes and tests. FIS injects faults. It does not replace alarms or stop DDoS traffic.',
        topic: 'd2-fis-resilience',
      },
      {
        q: 'An Availability Zone has degraded networking. The application runs behind an Application Load Balancer in three AZs with enough spare capacity. The team needs to stop sending traffic to the bad AZ right now. What should they do?',
        opts: ['Create an ARC routing control cluster', 'Start an ARC zonal shift for the load balancer away from that AZ', 'Run an ARC readiness check', 'Delete the subnets in the AZ'],
        ans: [1],
        explain: 'A zonal shift moves load balancer traffic away from one AZ quickly and expires on its own. Routing controls are for Region failover, readiness checks only audit, and deleting subnets is destructive.',
        topic: 'd2-arc',
      },
      {
        q: 'A company needs a disaster recovery failover between two Regions that stays usable when other control planes are impaired. Operators must not be able to turn both Regions off at once. Which design fits?',
        opts: ['Edit Route 53 records by hand during the event', 'ARC routing controls with a safety rule, tied to Route 53 health checks and failover records', 'A Lambda function that updates the load balancer', 'An S3 bucket with a status file'],
        ans: [1],
        explain: 'Routing controls in a highly available cluster drive Route 53 health checks, and safety rules prevent unsafe states. Hand-editing DNS is error-prone and the other options are not designed for failover control.',
        topic: 'd2-arc',
      },
      {
        q: 'Which TWO statements about Amazon Application Recovery Controller are correct?',
        opts: ['Routing controls toggle Route 53 health checks that drive failover records', 'A manual zonal shift is permanent until you delete it', 'Zonal autoshift can have AWS move traffic away from an impaired AZ', 'ARC detects and blocks malware on instances', 'Zonal shift moves traffic between Regions'],
        ans: [0, 2],
        explain: 'Routing controls work through health checks, and autoshift lets AWS shift away from an AZ. A manual zonal shift expires, ARC is not a malware tool, and zonal shift is between AZs not Regions.',
        topic: 'd2-arc',
      },
      {
        q: 'GuardDuty reports a backdoor finding on a production EC2 instance. The team wants evidence collected the same way every time, within minutes, and stored where the application account administrators cannot alter it. Which solution fits?',
        opts: ['Terminate the instance and review CloudTrail', 'Deploy Automated Forensics Orchestrator for Amazon EC2 so the finding triggers isolation, snapshots and copies to a separate forensics account', 'Stop the instance and email the snapshot ID', 'Enable VPC Flow Logs'],
        ans: [1],
        explain: 'The orchestrator automates isolation and evidence acquisition and stores it in a separate forensics account. Terminating destroys volatile evidence, a manual stop and email is slow and inconsistent, and Flow Logs only add network metadata.',
        topic: 'd2-forensics-orchestrator',
      },
      {
        q: 'Encrypted EBS snapshots from a compromised instance were shared to the forensics account but cannot be used there. What is the most likely cause?',
        opts: ['Snapshots cannot be shared across accounts', 'The KMS key used to encrypt the snapshots was not made available to the forensics account', 'The instance must be terminated first', 'The forensics account needs a larger EBS quota'],
        ans: [1],
        explain: 'Using an encrypted snapshot needs access to its KMS key. Share the key (policy or grant) with the forensics account or re-encrypt with a key it can use. Snapshots can be shared, termination is not required, and quota is not the cause.',
        topic: 'd2-forensics-orchestrator',
      },
      {
        q: 'A security operations team wants each GuardDuty finding to create a tracked work item that lists affected resources and links an approved remediation runbook, without creating duplicates for the same recurring finding. Which combination meets this?',
        opts: ['An EventBridge rule that creates a Systems Manager OpsCenter OpsItem with a deduplication string, and an Automation runbook', 'A CloudWatch dashboard', 'An SNS email to the whole team', 'AWS Artifact reports'],
        ans: [0],
        explain: 'EventBridge can create OpsItems, the deduplication string prevents duplicates, and an Automation runbook performs the approved fix. A dashboard, email or Artifact do not track or remediate.',
        topic: 'd2-opscenter-runbooks',
      },
      {
        q: 'Which TWO are true of Systems Manager Automation runbooks used in incident response?',
        opts: ['They run with an assume role, so grant only the permissions the steps need', 'They cannot include approval steps', 'They can include a manual approval step before a risky action', 'They automatically detect threats', 'They always run with the permissions of the console user'],
        ans: [0, 2],
        explain: 'Automation runs under a configured assume role and can include approval steps. They do not detect threats and are not tied to the caller permissions by default.',
        topic: 'd2-opscenter-runbooks',
      },
    ],

    flashcards: [
      { q: 'FIS: the three safety rules of thumb?', a: '**Stop conditions** (CloudWatch alarms), **tag-scoped targets** with a count/percentage, and run in **non-production first**.', topic: 'd2-fis-resilience' },
      { q: 'FIS: whose permissions does an experiment use?', a: 'The **IAM role in the template**. The person starting it needs **iam:PassRole**.', topic: 'd2-fis-resilience' },
      { q: 'Resilience Hub vs FIS?', a: 'Resilience Hub **assesses and recommends** against RTO/RPO. FIS **injects faults** to prove it.', topic: 'd2-fis-resilience' },
      { q: 'What do RTO and RPO measure?', a: '**RTO** = how long you may be down. **RPO** = how much data you may lose.', topic: 'd2-fis-resilience' },
      { q: 'ARC: zonal shift vs routing control?', a: 'Zonal shift moves load balancer traffic between **AZs**. Routing controls fail over between **Regions** via Route 53 health checks.', topic: 'd2-arc' },
      { q: 'ARC: how long does a manual zonal shift last?', a: 'It **expires** after the time you set, up to **three days**, and can be extended.', topic: 'd2-arc' },
      { q: 'ARC: what is a safety rule for?', a: 'To block unsafe routing control states, for example turning **every** control Off.', topic: 'd2-arc' },
      { q: 'ARC: what does a readiness check do?', a: '**Audits** that the standby resources and capacity match production. It does not move traffic.', topic: 'd2-arc' },
      { q: 'Forensics Orchestrator: what triggers it and what does it produce?', a: 'A **GuardDuty finding** (or manual start). It **isolates** the instance and collects **snapshots (and optional memory)** into a **forensics account**.', topic: 'd2-forensics-orchestrator' },
      { q: 'Why keep evidence in a separate forensics account?', a: 'So an attacker or admin in the **application account** cannot tamper with it.', topic: 'd2-forensics-orchestrator' },
      { q: 'Why isolate rather than terminate a suspect instance?', a: 'Terminating loses **memory and volatile evidence**. Isolate first, snapshot, then decide.', topic: 'd2-forensics-orchestrator' },
      { q: 'OpsCenter: what is an OpsItem and what fixes it?', a: 'A tracked issue with related resources. It is fixed by a Systems Manager **Automation runbook**.', topic: 'd2-opscenter-runbooks' },
      { q: 'OpsCenter: how do you stop duplicate OpsItems?', a: 'Set a **deduplication string**.', topic: 'd2-opscenter-runbooks' },
      { q: 'What does OpsCenter NOT do?', a: '**Detect threats.** GuardDuty, Config, CloudWatch and EventBridge detect; OpsCenter tracks the response.', topic: 'd2-opscenter-runbooks' },
    ],
  });
})();
