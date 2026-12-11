/* ============================================================
   D6 gap topics (exam guide skills 6.1.5, 6.2.1, 6.2.2, 6.3.2, 6.3.3) — NOT in the owner's notes:
   AWS Audit Manager, Well-Architected Tool, IaC guardrails (CloudFormation Guard, cfn-lint, Hooks),
   StackSets and tagging, root user management (centralized root access, break-glass).
   Written from the SCS-C03 exam guide and AWS documentation; kept conservative.
   Extends the domain registered by d6-governance.js (extendDomain only).
   ============================================================ */
(function () {
  'use strict';

  SCS.extendDomain({
    id: 'd6',
    topics: [
      /* ------------------------------------------------------------ AUDIT MANAGER */
      {
        id: 'd6-audit-manager', title: 'AWS Audit Manager: collect audit evidence continuously', difficulty: 2, gap: true,
        summary: 'Map your AWS usage to a compliance framework and gather evidence automatically, then produce an assessment report for auditors.',
        tags: ['Audit Manager', 'evidence', 'framework', 'assessment', 'compliance'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS Audit Manager** helps you **prepare for audits** by continuously collecting **evidence** from **your own AWS environment** and organising it against a **framework** such as PCI DSS, HIPAA, SOC 2 or NIST. You run an **assessment**; it gathers evidence automatically, lets reviewers add manual evidence, and generates an **assessment report** for the auditor.',
            why: 'Audits normally mean weeks of screenshots and spreadsheets. Audit Manager automates evidence collection from sources you already have (CloudTrail, Config, Security Hub) so proof of controls is current, organised and ready when auditors ask.',
            how: [
              'Pick a **framework**: a **prebuilt** one (PCI DSS, HIPAA, SOC 2, NIST 800-53, GDPR and others) or a **custom** framework of your own controls.',
              'Create an **assessment** that scopes the **accounts** (and the Organization, with a delegated administrator).',
              'Audit Manager **collects evidence** automatically from **CloudTrail, AWS Config, Security Hub** and API calls, and you can upload **manual evidence**.',
              'You **delegate** control sets to subject-matter experts to review and add comments.',
              'You generate an **assessment report** (stored in an S3 bucket you choose) to hand to the auditor.',
            ],
            recall: 'Audit Manager = continuous evidence collection for your own resources against a framework, with a report for auditors; Artifact is AWS\'s own compliance reports.',
            terms: [
              ['Framework', 'A set of controls that map to a standard such as PCI DSS'],
              ['Assessment', 'A running evaluation of chosen accounts against a framework'],
              ['Evidence', 'A record that a control is met, collected automatically or uploaded'],
              ['Assessment report', 'The export you give to the auditor, with evidence organised by control'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 6.3.2) and AWS documentation, kept conservative. Audit Manager **helps** with audits; it does not itself make you compliant or replace an auditor.' },
          {
            t: 'diagram', title: 'Framework to auditor report', caption: 'Evidence comes from services you already run. The assessment organises it by control.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'fw', x: 0, y: 1, label: 'Framework', sub: 'prebuilt or custom', kind: 'd6', note: 'Prebuilt frameworks map controls to standards such as **PCI DSS, HIPAA, SOC 2, NIST 800-53, GDPR**. You can also build a **custom framework** and custom controls.' },
                { id: 'as', x: 1, y: 1, label: 'Assessment', sub: 'scoped accounts', kind: 'gate', note: 'Scope: one or many **accounts**. In an organization use a **delegated administrator** for multi-account assessments.' },
                { id: 'del', x: 1, y: 0, label: 'Delegates', sub: 'review control sets', kind: 'actor', icon: '🧑‍💼', note: 'Subject-matter experts review controls, comment and add **manual evidence**.' },
                { id: 'src', x: 2, y: 2, label: 'Evidence sources', sub: 'CloudTrail · Config · Security Hub', kind: 'service', note: 'Data sources for **automated evidence**: compliance checks (Config, Security Hub), user activity (CloudTrail), configuration data and API calls.' },
                { id: 'ev', x: 2, y: 1, label: 'Evidence', sub: 'automated + manual', kind: 'store', note: 'Stored per control. Can be encrypted with a **customer managed KMS key**.' },
                { id: 'rep', x: 3, y: 1, label: 'Assessment report', sub: 'in your S3 bucket', kind: 'store', note: 'A packaged report with evidence organised by control, delivered to the **S3 bucket** you choose.' },
                { id: 'aud', x: 4, y: 1, label: 'Auditor', kind: 'actor', icon: '🔍', note: 'Receives the report. Audit Manager supports the audit but does **not** certify compliance.' },
              ],
              edges: [
                { from: 'fw', to: 'as', n: 1, label: 'choose controls', say: 'You choose a **framework** and create an **assessment**.' },
                { from: 'del', to: 'as', style: 'dash', label: 'review' },
                { from: 'as', to: 'ev', n: 2, label: 'collect', say: 'The assessment **collects evidence** per control.' },
                { from: 'src', to: 'ev', style: 'dash', label: 'automatic' },
                { from: 'ev', to: 'rep', n: 3, label: 'generate', say: 'You generate an **assessment report** into S3.' },
                { from: 'rep', to: 'aud', n: 4, label: 'hand over', say: 'The auditor receives the organised evidence.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Audit Manager vs Artifact vs Config vs Security Hub', cols: ['Service', 'About', 'Gives you'], hl: 0, rows: [
              ['**Audit Manager**', '**Your** resources and controls', 'Evidence collection and reports against a framework'],
              ['**AWS Artifact**', '**AWS\'s own** compliance', 'AWS audit reports (SOC, ISO, PCI) and agreements to download'],
              ['**AWS Config**', 'Configuration compliance of your resources', 'Rule evaluations and history (also an Audit Manager evidence source)'],
              ['**Security Hub**', 'Security posture and findings', 'Standards checks and a score (also an evidence source)'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              '**Prebuilt frameworks** include PCI DSS, HIPAA, SOC 2, NIST 800-53, GDPR and a Control Tower framework; you can **build custom** ones.',
              'Evidence types: **compliance checks**, **configuration data**, **user activity**, and **manual** evidence.',
              'Automatic evidence comes from **CloudTrail, Config, Security Hub** and supported API calls, so those services should be **enabled** first.',
              'Works **multi-account** with AWS Organizations and a **delegated administrator**.',
              'Assessment **reports go to an S3 bucket** you choose; use KMS encryption for evidence.',
              'It collects evidence **for audits**; it does not remediate or block anything.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Continuously gather evidence that production accounts meet PCI DSS controls and produce a report for the auditor', '**AWS Audit Manager** assessment with the PCI DSS framework.'],
              ['Download AWS\'s own SOC 2 report to show a customer', '**AWS Artifact**, not Audit Manager.'],
              ['Build a custom set of internal controls and collect evidence against them', 'A **custom framework** in Audit Manager.'],
              ['Evidence collection across all accounts in the organization', 'Audit Manager with a **delegated administrator** and Organizations integration.'],
              ['Evidence for one control is missing because Config was never enabled', 'Enable **AWS Config** (and the other source services); automated evidence depends on them.'],
              ['Experts in other teams must review specific controls', '**Delegate** control sets to reviewers in the assessment.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Audit Manager makes you compliant', 'It **collects evidence** and organises it. You still implement the controls.'],
              ['Audit Manager gives you AWS\'s own audit reports', 'That is **Artifact**.'],
              ['Evidence appears without any other service enabled', 'Automated evidence relies on **CloudTrail, Config, Security Hub** and similar sources.'],
              ['It enforces or remediates', 'It is **evidence and reporting** only. Config remediates.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "AWS Audit Manager"'], sections: ['Frameworks and controls', 'Assessments and evidence', 'Assessment reports'] },
        ],
      },

      /* ------------------------------------------------------------ WELL-ARCHITECTED */
      {
        id: 'd6-well-architected', title: 'Well-Architected Tool and the Security Pillar', difficulty: 1, gap: true,
        summary: 'A guided review of a workload against best practices, with a list of risks and an improvement plan.',
        tags: ['Well-Architected', 'Security Pillar', 'lens', 'improvement plan', 'architecture review'],
        blocks: [
          {
            t: 'overview',
            what: 'The **AWS Well-Architected Framework** is a set of **best practices** organised in **six pillars**: Operational Excellence, **Security**, Reliability, Performance Efficiency, Cost Optimization and Sustainability. The **AWS Well-Architected Tool** is a free console service where you **review a workload** by answering questions for each pillar, then get a list of **risks** and an **improvement plan**. The Security pillar has its own design principles.',
            why: 'Security gaps often come from architecture decisions, not from one misconfigured resource. A structured review finds weak areas early and gives a prioritised plan, and repeating it over time shows progress.',
            how: [
              'You **define a workload** (its account, Regions and environment).',
              'You choose **lenses**: the Well-Architected Framework lens, plus specialised ones (for example Serverless or SaaS) or **custom lenses**.',
              'You **answer the questions** for each pillar; the tool flags **high and medium risk issues**.',
              'You get an **improvement plan** with prioritised actions and links to guidance.',
              'You save **milestones** to track how the workload improves over time, and can **share** the review with other accounts.',
            ],
            recall: 'The Well-Architected Tool is a questionnaire-style review of a workload against the pillars that yields risks and an improvement plan; Trusted Advisor, by contrast, runs automated checks on your account.',
            terms: [
              ['Pillar', 'One of the six areas of the framework (Security is one)'],
              ['Lens', 'A set of questions for a type of workload or industry'],
              ['Milestone', 'A saved snapshot of a review used to measure progress'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 6.3.3) and AWS documentation, kept conservative.' },
          {
            t: 'diagram', title: 'A Well-Architected review cycle', caption: 'It is a **review by people**, with optional data from Trusted Advisor. The output is a plan, not an automatic fix.',
            spec: {
              cols: 5, rows: 2,
              nodes: [
                { id: 'wl', x: 0, y: 0, label: 'Define workload', sub: 'account · Regions', kind: 'd6', note: 'Describe what you are reviewing: environment, Regions, accounts.' },
                { id: 'ln', x: 1, y: 0, label: 'Choose lenses', sub: 'framework + others', kind: 'service', note: 'The **Well-Architected Framework lens** plus others such as **Serverless** or **SaaS**, or a **custom lens**.' },
                { id: 'qa', x: 2, y: 0, label: 'Answer questions', sub: 'per pillar', kind: 'gate', note: 'Questions cover each pillar. For Security: identity, detection, infrastructure protection, data protection, incident response, application security.' },
                { id: 'ta', x: 2, y: 1, label: 'Trusted Advisor', sub: 'optional data', kind: 'd1', note: 'Can feed **automated check data** into answers, but the tool is still a **review**.' },
                { id: 'rk', x: 3, y: 0, label: 'Risks found', sub: 'high · medium', kind: 'warn', note: 'Each answer that departs from best practice raises a **risk**.' },
                { id: 'ip', x: 4, y: 0, label: 'Improvement plan', sub: 'milestones', kind: 'ok', note: 'Prioritised actions. Save a **milestone** and repeat later to show progress.' },
              ],
              edges: [
                { from: 'wl', to: 'ln', n: 1, label: 'pick lenses', say: 'Define the **workload** and pick the **lenses**.' },
                { from: 'ln', to: 'qa', n: 2, label: 'review', say: 'Work through the **questions** for each pillar.' },
                { from: 'ta', to: 'qa', style: 'dash', label: 'checks' },
                { from: 'qa', to: 'rk', n: 3, label: 'gaps found', say: 'Answers that deviate from best practice become **risks**.' },
                { from: 'rk', to: 'ip', n: 4, label: 'prioritise', say: 'You get an **improvement plan** and save a **milestone**.' },
              ],
            },
          },
          {
            t: 'mindmap', title: 'The Security pillar', center: 'Security pillar', branches: [
              {
                label: 'Design principles', children: [
                  { label: 'Strong identity foundation', note: 'Least privilege, centralised identity, no long-lived credentials.' },
                  { label: 'Enable traceability', note: 'Log, monitor and alert on actions and changes.' },
                  { label: 'Security at all layers', note: 'Defence in depth: edge, VPC, compute, application, data.' },
                  { label: 'Automate best practices', note: 'Security as code, repeatable and version controlled.' },
                  { label: 'Protect data', note: 'Classify; encrypt in transit and at rest.' },
                  { label: 'Keep people away from data', note: 'Reduce direct access; use tools and automation.' },
                  { label: 'Prepare for events', note: 'Incident response plans, runbooks, practice.' },
                ],
              },
              {
                label: 'Best-practice areas', children: [
                  { label: 'Security foundations', note: 'Shared responsibility, account separation, governance.' },
                  { label: 'Identity and access', note: 'Authentication and authorisation.' },
                  { label: 'Detection', note: 'Logging and monitoring.' },
                  { label: 'Infrastructure protection', note: 'Network and compute controls.' },
                  { label: 'Data protection', note: 'Classification, encryption, key management.' },
                  { label: 'Incident response', note: 'Prepare, respond, learn.' },
                  { label: 'Application security', note: 'Secure development lifecycle.' },
                ],
              },
            ],
          },
          {
            t: 'compare', title: 'Which tool reviews what?', cols: ['Tool', 'How it works', 'Looks at'], hl: 0, rows: [
              ['**Well-Architected Tool**', 'Questionnaire review by your team', 'Workload architecture against the pillars'],
              ['**Trusted Advisor**', 'Automated checks', 'Your account configuration (security, cost, limits)'],
              ['**Security Hub**', 'Automated standards and findings', 'Resource-level security posture'],
              ['**Audit Manager**', 'Evidence collection', 'Controls against a compliance framework'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Six pillars: **Operational Excellence, Security, Reliability, Performance Efficiency, Cost Optimization, Sustainability**.',
              'The Security pillar has **seven design principles** (identity foundation, traceability, security at all layers, automation, protect data, keep people away from data, prepare for events).',
              'The Well-Architected Tool is **free** and gives **risks and an improvement plan**; it does not change your resources.',
              '**Lenses** add workload-specific questions; **custom lenses** let you add your own standards.',
              'Reviews can be **shared** across accounts and the organization, and **milestones** track progress.',
              'Used for **architecture review for security gaps**; the exam names it for evaluating architecture against best practices.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Review a workload against AWS best practices and get a prioritised plan of improvements', '**AWS Well-Architected Tool** review with the framework lens.'],
              ['Check an application built on serverless against specific best practices', 'Add the **Serverless lens**.'],
              ['Enforce internal architecture standards in reviews', 'A **custom lens**.'],
              ['Automated checks of account settings such as MFA on root and open security groups', '**Trusted Advisor** (not the Well-Architected Tool).'],
              ['Show leadership that risk reduced over two quarters', 'Compare saved **milestones**.'],
              ['Which Security pillar principle says to reduce direct access to data?', '**Keep people away from data**.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['The Well-Architected Tool scans resources automatically', 'It is a **guided review**. Trusted Advisor and Security Hub run automated checks.'],
              ['It fixes the issues it finds', 'It produces an **improvement plan**; you make the changes.'],
              ['It only covers security', 'Security is **one of six pillars**.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "AWS Well-Architected Tool" and "Security Pillar"'], sections: ['Pillars and lenses', 'Workloads, milestones and improvement plans', 'Security pillar design principles'] },
        ],
      },

      /* ------------------------------------------------------------ IAC GUARDRAILS */
      {
        id: 'd6-iac-guardrails', title: 'IaC guardrails: CloudFormation Guard, cfn-lint and Hooks', difficulty: 2, gap: true,
        summary: 'Check templates before and during deployment so insecure resources never reach an account.',
        tags: ['CloudFormation Guard', 'cfn-lint', 'Hooks', 'policy as code', 'shift left'],
        blocks: [
          {
            t: 'overview',
            what: 'Infrastructure as code lets you **inspect a template before anything is built**. **cfn-lint** is a **linter**: it checks a CloudFormation template for syntax mistakes, invalid properties and best-practice issues. **AWS CloudFormation Guard (cfn-guard)** is a **policy-as-code** tool: you write rules (for example "every S3 bucket must be encrypted") and it checks templates against them. **CloudFormation Hooks** can run such checks **during deployment** and stop a non-compliant resource from being created.',
            why: 'Finding an unencrypted bucket after it exists means exposure and clean-up. Checking the template in the pipeline, and again at deploy time, **prevents** the problem and gives developers fast feedback. This is "shift left" for security.',
            how: [
              'A developer writes a CloudFormation template (or a Terraform plan, which Guard can also read).',
              '**cfn-lint** runs in the editor or pipeline and flags **errors and warnings** in the template itself.',
              '**cfn-guard validate** evaluates the template against your **rules** and reports pass or fail; a failure **fails the build**.',
              'At deployment **CloudFormation Hooks** (including Guard-based hooks) evaluate resources **before provisioning** and can block the stack operation.',
              'After deployment, **AWS Config** rules detect any drift or resources created outside the pipeline.',
            ],
            recall: 'cfn-lint checks the template is valid; Guard checks it follows your policy; Hooks enforce it at deploy time; Config detects after the fact.',
            terms: [
              ['Policy as code', 'Security rules written as code so tools can check them automatically'],
              ['Linter', 'A tool that checks code for mistakes and style before it runs'],
              ['CloudFormation Hook', 'A check that runs at deployment time and can allow or block the operation'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 6.2.1) and AWS documentation, kept conservative. Your existing CloudFormation topics cover stack roles, change sets, DeletionPolicy and stacks; this adds the **guardrail tools**.' },
          {
            t: 'diagram', title: 'Layers of IaC checking', caption: 'Earlier layers are **preventive and cheap**. The last layer is **detective**, for anything that slipped through or was created by hand.',
            spec: {
              cols: 5, rows: 2,
              nodes: [
                { id: 'dev', x: 0, y: 0, label: 'Template', sub: 'CloudFormation / Terraform plan', kind: 'actor', icon: '📄', note: 'Written by a developer and stored in source control.' },
                { id: 'lint', x: 1, y: 0, label: 'cfn-lint', sub: 'valid and sensible?', kind: 'd6', note: 'Linter: **syntax, resource property validity, best practices**. It does not know your company policy.' },
                { id: 'gd', x: 2, y: 0, label: 'cfn-guard', sub: 'follows our rules?', kind: 'gate', note: '**Policy as code.** Rules in the Guard DSL (for example encryption required, no public ACLs). Runs locally or in **CI/CD** and fails the build on violations.' },
                { id: 'hk', x: 3, y: 0, label: 'CloudFormation Hooks', sub: 'at deploy time', kind: 'gate', note: 'Evaluate resources **before provisioning** and can **fail** the stack operation. Guard rules can be used in hooks. Control Tower proactive controls use hooks.' },
                { id: 'cfg', x: 4, y: 0, label: 'AWS Config', sub: 'detective', kind: 'd1', note: 'Evaluates **deployed** resources continuously and flags non-compliance or drift.' },
                { id: 'acc', x: 3, y: 1, label: 'Account', sub: 'resources created', kind: 'store', note: 'Only compliant resources should get here.' },
              ],
              edges: [
                { from: 'dev', to: 'lint', n: 1, label: 'lint', say: '**cfn-lint** checks the template is valid and follows best practices.' },
                { from: 'lint', to: 'gd', n: 2, label: 'policy check', say: '**cfn-guard** checks it against **your security rules** in the pipeline.' },
                { from: 'gd', to: 'hk', n: 3, label: 'deploy', say: 'On deployment, **Hooks** evaluate each resource before it is created.' },
                { from: 'hk', to: 'acc', n: 4, style: 'ok', label: 'only if passes', say: 'Only compliant resources are provisioned.' },
                { from: 'acc', to: 'cfg', style: 'dash', label: 'then detect' },
              ],
            },
          },
          {
            t: 'compare', title: 'Which control for which moment?', cols: ['Control', 'Type', 'When', 'Checks'], hl: 0, rows: [
              ['**cfn-lint**', 'Linter', 'Edit / CI', 'Template validity and best practice'],
              ['**CloudFormation Guard**', 'Preventive (pipeline)', 'CI/CD', 'Your **custom policy rules** on templates or plans'],
              ['**CloudFormation Hooks**', 'Preventive (deploy)', 'During stack operations', 'Resource configuration before it is provisioned'],
              ['**AWS Config rules**', 'Detective', 'After deployment', 'Resources that exist'],
              ['**SCPs**', 'Preventive (API)', 'Every API call', 'What principals may do at all'],
            ],
          },
          {
            t: 'code', title: 'A Guard rule', lang: 'Guard', caption: 'Every S3 bucket in the template must define server-side encryption. A bucket without it fails the check.',
            code: 'let buckets = Resources.*[ Type == "AWS::S3::Bucket" ]\n\nrule s3_bucket_encrypted when %buckets !empty {\n  %buckets.Properties.BucketEncryption exists\n  <<Buckets must have server-side encryption>>\n}',
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              '**cfn-lint** = validity and best practice. **Guard** = your own policy rules. They solve different problems.',
              'Guard can read **CloudFormation templates, Terraform plan JSON** and other structured configuration.',
              '**Hooks** run during stack operations and can **block** non-compliant resources.',
              'Run the checks in **CI/CD** so failing templates never reach deployment.',
              'Tools that only check templates cannot see resources created **outside** IaC: pair them with **AWS Config** and **SCPs**.',
              'Guard rules are text files kept in source control and reviewed like code.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Fail the pipeline if any template creates an unencrypted S3 bucket', '**CloudFormation Guard** rule run in CI/CD.'],
              ['Catch typos and invalid resource properties in templates before deployment', '**cfn-lint**.'],
              ['Block a stack operation at deploy time if a resource violates policy', '**CloudFormation Hooks**.'],
              ['Detect resources someone created by hand that break the encryption standard', '**AWS Config** rules (detective), not template checking.'],
              ['Check Terraform plans against the same policy as CloudFormation templates', '**cfn-guard** can evaluate Terraform plan output.'],
              ['Stop principals from creating public buckets at all, regardless of tooling', 'A **service control policy** or S3 Block Public Access.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['cfn-lint enforces company security policy', 'It validates templates. Policy rules are **Guard**.'],
              ['Guard rules protect resources created in the console', 'It only checks **templates and plans**. Use Config or SCPs for the rest.'],
              ['Hooks are the same as Config rules', 'Hooks act **before** provisioning; Config evaluates **after**.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "AWS CloudFormation Guard", "cfn-lint", "CloudFormation Hooks"'], sections: ['Writing Guard rules', 'Validating templates in CI', 'Hooks'] },
        ],
      },

      /* ------------------------------------------------------------ STACKSETS + TAGS */
      {
        id: 'd6-stacksets-tags', title: 'StackSets, tags and tag policies: consistent multi-account deployment', difficulty: 2, gap: true,
        summary: 'Push one template to many accounts and Regions, and use tags and tag policies to organise, govern and control access.',
        tags: ['StackSets', 'tag policies', 'tagging', 'service-managed', 'auto-deployment'],
        blocks: [
          {
            t: 'overview',
            what: '**CloudFormation StackSets** let you deploy **one template to many accounts and Regions** from a single place, which is how security baselines (roles, Config rules, logging) are rolled out consistently. **Tags** are key-value labels on resources used to **group, track cost and control access**, and **tag policies** in AWS Organizations **standardise** which tag keys and values are allowed.',
            why: 'Doing the same setup by hand in 100 accounts leads to drift and gaps. StackSets keep deployments identical and automatic for new accounts. Without consistent tags you cannot allocate cost, find owners or use attribute-based access control.',
            how: [
              'You create a **StackSet** in the administrator account from a template.',
              'You choose **permissions**: **service-managed** (uses AWS Organizations and deploys to OUs, including **new accounts automatically**) or **self-managed** (you create the administration and execution roles).',
              'You pick **targets** (accounts or OUs) and **Regions**, and **operation preferences** such as concurrency and failure tolerance.',
              'CloudFormation creates **stack instances** in each target; you can run **drift detection** across them.',
              'Separately, you define a **tag policy** in Organizations so tag keys and value formats are consistent and report non-compliance.',
            ],
            recall: 'StackSets = one template to many accounts and Regions (service-managed auto-deploys to new accounts in an OU); tag policies standardise tags, SCPs and IAM conditions enforce them.',
            terms: [
              ['StackSet', 'A template plus the list of accounts and Regions it is deployed to'],
              ['Stack instance', 'The stack created in one account in one Region by a StackSet'],
              ['Tag policy', 'An Organizations policy that defines allowed tag keys and values'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skills 6.2.1 and 6.2.2) and AWS documentation, kept conservative. Single-stack CloudFormation topics already in D6 cover stack roles, change sets and nested stacks.' },
          {
            t: 'diagram', title: 'A StackSet rolling out a baseline', caption: 'With **service-managed** permissions, a new account joining the OU gets the baseline automatically.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'tpl', x: 0, y: 1, label: 'Baseline template', sub: 'roles · Config · logging', kind: 'actor', icon: '📄', note: 'The security baseline you want everywhere: for example IAM roles, Config rules, log delivery.' },
                { id: 'ss', x: 1, y: 1, label: 'StackSet', sub: 'service-managed', kind: 'd6', note: '**Service-managed**: uses **Organizations trusted access** and service-linked roles, targets **OUs**, supports **automatic deployment** to new accounts. **Self-managed**: you create the **administration and execution roles**.' },
                { id: 'ou', x: 2, y: 1, label: 'Target OU', sub: 'Organizations', kind: 'gate', note: 'Choose an **OU** (and Regions). Use a **delegated administrator** to run StackSets without the management account.' },
                { id: 'a1', x: 3, y: 0, label: 'Account A', sub: 'Region 1', kind: 'store', note: 'A **stack instance** is created here.' },
                { id: 'a2', x: 3, y: 2, label: 'Account B', sub: 'Region 2', kind: 'store', note: 'Another stack instance. Operation preferences control **concurrency and failure tolerance**.' },
                { id: 'nw', x: 4, y: 1, label: 'New account', sub: 'joins the OU', kind: 'ok', note: '**Automatic deployment** applies the StackSet when an account is added to the OU.' },
              ],
              edges: [
                { from: 'tpl', to: 'ss', n: 1, label: 'create', say: 'The **template** becomes a StackSet.' },
                { from: 'ss', to: 'ou', n: 2, label: 'target OU', say: 'You target an **OU** and chosen Regions.' },
                { from: 'ou', to: 'a1', n: 3, label: 'stack instance', say: 'A **stack instance** is created in each target account and Region.' },
                { from: 'ou', to: 'a2', style: 'dash', label: 'stack instance' },
                { from: 'ou', to: 'nw', n: 4, style: 'ok', label: 'auto-deploy', say: 'A **new account** joining the OU gets it automatically.' },
              ],
            },
          },
          {
            t: 'compare', title: 'StackSet permission models', cols: ['', 'Service-managed', 'Self-managed'], hl: 1, rows: [
              ['Needs', 'Organizations with trusted access', 'IAM roles you create in admin and target accounts'],
              ['Targets', 'OUs or accounts in the organization', 'Specific accounts (any, even outside the organization)'],
              ['New accounts', '**Automatic deployment** supported', 'Manual'],
              ['Who runs it', 'Management or **delegated administrator** account', 'Administrator account'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Service-managed StackSets need **trusted access** enabled between CloudFormation and Organizations.',
              '**Operation preferences**: maximum concurrent accounts, failure tolerance and Region order protect against a bad template rolling out everywhere at once.',
              'Use **drift detection** on StackSets to find manual changes to the baseline.',
              '**Tag policies** define allowed keys, value formats and (for supported resource types) enforcement; they report non-compliant resources.',
              'To **require** tags when creating resources, combine **IAM or SCP conditions** (`aws:RequestTag`, `aws:TagKeys`) and **Config** (`required-tags`).',
              'Tags drive **cost allocation** (activate them in billing) and **ABAC** access control.',
              'Tag the baseline so you can **find owners** and group resources by department, cost centre or environment.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Deploy the same IAM roles and Config rules to every account and Region, including accounts created later', '**StackSets** with **service-managed** permissions and **automatic deployment** on the OU.'],
              ['Deploy to a small set of accounts outside the organization', '**Self-managed** StackSet with administration and execution roles.'],
              ['Stop a faulty template from hitting every account at once', 'StackSet **operation preferences** (low concurrency, failure tolerance).'],
              ['Make sure the CostCenter tag always uses the allowed values and capitalisation', 'An Organizations **tag policy**.'],
              ['Prevent creating resources without a required tag', 'An **SCP or IAM policy** with an **aws:RequestTag** condition (tag policies alone report, they do not always block).'],
              ['Find resources that already lack a required tag', '**AWS Config required-tags** rule (and tag policy compliance reports).'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Tag policies always block untagged resource creation', 'They define and report standards. **Enforcement** needs supported-resource settings or **SCP/IAM conditions**.'],
              ['StackSets need an IAM user in each account', 'Service-managed uses **service-linked roles**; self-managed uses **roles**.'],
              ['StackSets run in only one Region', 'They deploy to **multiple accounts and Regions**.'],
              ['Tags are encrypted or secret', 'Tags are **visible metadata**. Never put secrets in them.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "CloudFormation StackSets", "Tag policies (AWS Organizations)"'], sections: ['Service-managed and self-managed permissions', 'Operation preferences', 'Tag policies and enforcement'] },
        ],
      },

      /* ------------------------------------------------------------ ROOT ACCESS */
      {
        id: 'd6-root-access', title: 'Root user management: centralized root access and break-glass', difficulty: 3, gap: true,
        summary: 'Remove standing root credentials from member accounts, use short-lived root sessions for the rare root-only task, and plan emergency access.',
        tags: ['root user', 'centralized root access', 'AssumeRoot', 'break-glass', 'MFA'],
        blocks: [
          {
            t: 'overview',
            what: 'The **root user** of an AWS account has unrestricted access that IAM cannot limit. **Root user management** is the set of practices that keep it safe: strong **MFA**, **no access keys**, and rarely using it. In an organization, **centralized root access** lets you **remove root passwords, keys and MFA from member accounts** and perform the few tasks that truly need root through **short-lived root sessions** requested by the management or a delegated administrator account. A **break-glass** procedure covers emergencies.',
            why: 'Every account has a root login that is a prime target. With hundreds of accounts, each with a root password and MFA device, it is impossible to keep them all safe. Removing the standing credentials removes the target, and short root sessions reduce exposure when root is needed.',
            how: [
              'In Organizations, enable **centralized root access management** (root credentials management and root sessions) and **trusted access for IAM**.',
              '**Delete the root credentials** of member accounts (password, access keys, signing certificates, MFA) so no one can sign in or recover them as root.',
              'When a root-only task arises, an authorised principal in the management or delegated administrator account calls **sts:AssumeRoot** with a specific **task policy**.',
              'AWS returns a **short-lived root session** limited to that task.',
              'The task is done (for example unlock a bucket policy) and the session **expires**; the action is in **CloudTrail**.',
            ],
            recall: 'Centralized root access = delete member-account root credentials, then use sts:AssumeRoot with a task policy for a short-lived, task-scoped root session; the management account root still needs strong MFA.',
            terms: [
              ['Root user', 'The original account identity with full, unrestricted permissions'],
              ['Root session', 'A short-lived, task-limited session in a member account, obtained with sts:AssumeRoot'],
              ['Task policy', 'An AWS-managed policy that limits a root session to one privileged task'],
              ['Break-glass', 'A pre-planned, monitored emergency way to get high privilege when normal access fails'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 6.1.5) and AWS documentation, kept conservative. Your **Foundations** page already holds the list of tasks that need root; verify task-policy names and the session duration in the **IAM user guide**.' },
          {
            t: 'diagram', title: 'A short-lived root session', caption: 'No standing root credentials exist in the member account. The session is **temporary, scoped and logged**.',
            spec: {
              cols: 5, rows: 2,
              nodes: [
                { id: 'adm', x: 0, y: 0, label: 'Management or\ndelegated admin', sub: 'authorised principal', kind: 'actor', icon: '🧑‍💼', note: 'Only the **management account** or a **delegated administrator** can request root sessions for member accounts.' },
                { id: 'sts', x: 1, y: 0, label: 'sts:AssumeRoot', sub: '+ task policy', kind: 'gate', note: 'You choose a **task policy** such as one to **unlock an S3 bucket policy**, **unlock an SQS queue policy**, **delete root credentials**, or **audit root credentials**. Nothing broader is possible.' },
                { id: 'ses', x: 2, y: 0, label: 'Root session', sub: 'short-lived', kind: 'warn', note: 'Valid for **minutes** (up to 15). Cannot be extended: request a new one if needed.' },
                { id: 'tsk', x: 3, y: 0, label: 'Privileged task', sub: 'in the member account', kind: 'service', note: 'Example: remove a bucket policy that denies everyone, so you can regain access.' },
                { id: 'ct', x: 4, y: 0, label: 'CloudTrail', sub: 'audit trail', kind: 'd1', note: 'AssumeRoot and the actions taken appear in CloudTrail. Alarm on them.' },
                { id: 'nc', x: 1, y: 1, label: 'Member root\ncredentials deleted', sub: 'nothing to steal', kind: 'ok', note: 'With credentials deleted, an attacker has no root password, key or MFA to attack, and recovery by email is blocked.' },
              ],
              edges: [
                { from: 'adm', to: 'sts', n: 1, label: 'request', say: 'An authorised principal requests a **root session** and picks a **task policy**.' },
                { from: 'sts', to: 'ses', n: 2, label: 'temporary creds', say: 'AWS issues a **short-lived** root session limited to that task.' },
                { from: 'ses', to: 'tsk', n: 3, label: 'perform task', say: 'The privileged task is done, and only that task.' },
                { from: 'tsk', to: 'ct', n: 4, label: 'logged', say: 'Everything is recorded in **CloudTrail**.' },
                { from: 'nc', to: 'sts', style: 'dash', label: 'no standing root' },
              ],
            },
          },
          {
            t: 'layers', title: 'Protecting root, strongest first', layers: [
              { label: '1. No root credentials in member accounts', detail: 'Centralised root access: delete passwords, keys and MFA; use AssumeRoot sessions for the rare task.' },
              { label: '2. Management account root is locked down', detail: 'Strong unique password, MFA (hardware or passkey, more than one device), shared mailbox, no access keys.' },
              { label: '3. SCPs deny root actions in member accounts', detail: 'SCPs apply to the root user of member accounts, but not to the management account.' },
              { label: '4. Alarm on any root use', detail: 'CloudTrail and EventBridge alert on root sign-in and AssumeRole/AssumeRoot activity.' },
              { label: '5. Break-glass for emergencies', detail: 'A documented, tested, monitored emergency path with split custody of credentials.' },
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Centralized root access applies to **member accounts**. The **management account** root user still has credentials and **must be protected by MFA**.',
              'Root sessions are **short-lived** and limited by a **task policy**: for example unlock an S3 bucket policy, unlock an SQS queue policy, delete root credentials, audit root credentials.',
              'New member accounts can be created **without root credentials** once the feature is on.',
              '**SCPs affect the root user of member accounts**, never the management account.',
              'Best practices for any root user: **MFA** (FIDO2 or hardware preferred), **no access keys**, a **shared email alias**, use only for root-only tasks.',
              'You can register **multiple MFA devices** for the root user to avoid a single lost device locking you out.',
              '**Break-glass** access must be pre-created, tested, monitored (alarm on use) and subject to dual control.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['A member account has a bucket policy denying all principals, locking everyone out of the bucket', 'Use a **root session** (AssumeRoot with the **S3 unlock task policy**) to remove it.'],
              ['Reduce the risk of 300 member-account root passwords and MFA devices', '**Centralized root access**: delete member root credentials and use root sessions.'],
              ['Which account\'s root user still needs MFA after enabling centralized root access?', 'The **management account**.'],
              ['Prevent the root user of member accounts from taking certain actions', 'An **SCP** (does not apply to the management account).'],
              ['The only MFA device for root was lost', 'Register **multiple MFA devices** in advance; otherwise use the account recovery process.'],
              ['Be alerted whenever root credentials are used', 'CloudTrail + **EventBridge** rule on root activity, notifying through SNS.'],
              ['Design emergency access when federation (IdP) is down', 'A **break-glass** IAM role or user, tightly monitored, with credentials under dual control.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Centralized root access removes root from the management account too', 'It covers **member accounts**. Secure the management root separately.'],
              ['A root session is an ordinary admin role', 'It is **short-lived and task-limited** (a task policy).'],
              ['SCPs restrict the management account root user', 'SCPs **do not apply to the management account**.'],
              ['Create root access keys for automation', 'Never. Use roles and temporary credentials.'],
              ['Break-glass users can be left unmonitored since they are rarely used', 'Any use must **alarm**, because misuse is the risk.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "Centralize root access for member accounts", "Root user best practices"', 'Your notes: Foundations page (root-only tasks)'], sections: ['Root credentials management', 'Privileged root sessions and task policies', 'Break-glass access'] },
        ],
      },
    ],

    quiz: [
      {
        q: 'A company must prove to auditors that its production accounts meet PCI DSS controls, with evidence collected continuously from CloudTrail, Config and Security Hub, and delivered as a report. Which service should they use?',
        opts: ['AWS Artifact', 'AWS Audit Manager with the PCI DSS framework', 'AWS Trusted Advisor', 'Amazon Macie'],
        ans: [1],
        explain: 'Audit Manager automates evidence collection against a framework and produces assessment reports. Artifact provides AWS compliance reports about AWS itself, Trusted Advisor runs best-practice checks, and Macie discovers sensitive data.',
        topic: 'd6-audit-manager',
      },
      {
        q: 'Which TWO statements about AWS Audit Manager are correct?',
        opts: ['It can collect evidence automatically from services such as CloudTrail, Config and Security Hub', 'It remediates non-compliant resources', 'You can create custom frameworks and controls', 'It issues AWS\'s own SOC 2 report', 'It replaces the need for any auditor'],
        ans: [0, 2],
        explain: 'Automated evidence comes from sources such as CloudTrail, Config and Security Hub, and custom frameworks are supported. It does not remediate (Config does), AWS reports come from Artifact, and it supports rather than replaces auditors.',
        topic: 'd6-audit-manager',
      },
      {
        q: 'A team wants a guided review of a new workload against AWS best practices across security, reliability and cost, ending with a prioritised list of improvements. Which service fits?',
        opts: ['AWS Well-Architected Tool', 'AWS Config', 'Amazon GuardDuty', 'AWS Shield'],
        ans: [0],
        explain: 'The Well-Architected Tool is a questionnaire-style review that outputs risks and an improvement plan. Config evaluates resource configuration, GuardDuty detects threats and Shield protects against DDoS.',
        topic: 'd6-well-architected',
      },
      {
        q: 'Which statement correctly contrasts the Well-Architected Tool with Trusted Advisor?',
        opts: ['The Well-Architected Tool runs automated checks; Trusted Advisor is a questionnaire', 'The Well-Architected Tool is a guided review of a workload; Trusted Advisor runs automated checks on the account', 'They are the same service', 'Trusted Advisor only reviews cost'],
        ans: [1],
        explain: 'The Well-Architected Tool is a guided review; Trusted Advisor performs automated checks against your account. They are different, and Trusted Advisor covers more than cost.',
        topic: 'd6-well-architected',
      },
      {
        q: 'A security team wants the CI/CD pipeline to fail whenever a CloudFormation template creates an S3 bucket without encryption, using company-defined rules. Which tool is designed for this?',
        opts: ['cfn-lint', 'AWS CloudFormation Guard', 'AWS Config managed rule only', 'Amazon Inspector'],
        ans: [1],
        explain: 'Guard is a policy-as-code tool that evaluates templates against your rules in CI/CD. cfn-lint checks validity and best practices but not your custom policy. Config evaluates deployed resources and Inspector scans compute.',
        topic: 'd6-iac-guardrails',
      },
      {
        q: 'Which TWO describe CloudFormation Hooks correctly?',
        opts: ['They can evaluate resources before provisioning and block non-compliant ones', 'They only detect issues after deployment', 'They can use Guard rules for evaluation', 'They replace IAM policies', 'They run only in the console editor'],
        ans: [0, 2],
        explain: 'Hooks act during stack operations, before provisioning, and can use Guard rules. Detecting after deployment is Config. Hooks do not replace IAM policies.',
        topic: 'd6-iac-guardrails',
      },
      {
        q: 'A company wants one security baseline template deployed to every account in an OU and every Region, including accounts created in the future, with the lowest administrative effort. What should they use?',
        opts: ['Self-managed StackSets with manually created roles', 'StackSets with service-managed permissions and automatic deployment to the OU', 'Run the template manually in each account', 'AWS Backup'],
        ans: [1],
        explain: 'Service-managed StackSets target OUs and can deploy automatically to new accounts. Self-managed and manual approaches need more setup and do not auto-deploy.',
        topic: 'd6-stacksets-tags',
      },
      {
        q: 'An organization wants to ensure the CostCenter tag key is always spelled the same way and only uses approved values across all accounts, and to see non-compliant resources. What should they use?',
        opts: ['An Organizations tag policy', 'A security group rule', 'A Route 53 health check', 'An S3 lifecycle rule'],
        ans: [0],
        explain: 'Tag policies standardise tag keys and values and report non-compliance. The other features are unrelated. To force tags at creation, combine with SCP or IAM conditions.',
        topic: 'd6-stacksets-tags',
      },
      {
        q: 'A bucket policy in a member account denies access to all principals, so nobody can use the bucket. The organization has centralized root access enabled. What is the correct way to fix it?',
        opts: ['Reset the member account root password by email', 'Use sts:AssumeRoot from the management or delegated administrator account with the S3 unlock task policy', 'Delete the bucket', 'Create IAM access keys for the root user'],
        ans: [1],
        explain: 'Centralized root access lets an authorised principal in the management or delegated admin account obtain a short-lived root session limited to a task policy, here unlocking the bucket policy. Member root credentials have been removed, and creating root keys is bad practice.',
        topic: 'd6-root-access',
      },
      {
        q: 'Which TWO statements about root user protection in an AWS Organization are correct?',
        opts: ['SCPs apply to the root user of member accounts but not to the management account', 'Centralized root access removes the need to protect the management account root user', 'Root sessions obtained with sts:AssumeRoot are short-lived and limited by a task policy', 'Root access keys are recommended for automation', 'MFA is unnecessary once root credentials exist'],
        ans: [0, 2],
        explain: 'SCPs affect member-account roots but never the management account, and AssumeRoot sessions are short-lived and task-limited. The management account root must still be protected, access keys should not be used, and MFA is essential.',
        topic: 'd6-root-access',
      },
    ],

    flashcards: [
      { q: 'Audit Manager vs Artifact?', a: 'Audit Manager = evidence about **your** resources against a framework. Artifact = **AWS\'s own** compliance reports and agreements.', topic: 'd6-audit-manager' },
      { q: 'Where does Audit Manager get automated evidence?', a: '**CloudTrail, AWS Config, Security Hub** and supported API calls (so enable them).', topic: 'd6-audit-manager' },
      { q: 'Audit Manager multi-account setup?', a: 'AWS Organizations with a **delegated administrator**.', topic: 'd6-audit-manager' },
      { q: 'Name the six Well-Architected pillars.', a: 'Operational Excellence, **Security**, Reliability, Performance Efficiency, Cost Optimization, Sustainability.', topic: 'd6-well-architected' },
      { q: 'Well-Architected Tool vs Trusted Advisor?', a: 'WAT = guided **questionnaire review** of a workload. Trusted Advisor = **automated checks** on the account.', topic: 'd6-well-architected' },
      { q: 'Security pillar principle about reducing direct access?', a: '**Keep people away from data.**', topic: 'd6-well-architected' },
      { q: 'cfn-lint vs cfn-guard?', a: 'cfn-lint = template **validity and best practice**. cfn-guard = **your policy rules** (policy as code).', topic: 'd6-iac-guardrails' },
      { q: 'CloudFormation Hooks: when do they run?', a: '**During deployment, before provisioning**, and can block the operation.', topic: 'd6-iac-guardrails' },
      { q: 'Template checking only covers what?', a: 'Templates and plans. Resources created by hand need **Config** and **SCPs**.', topic: 'd6-iac-guardrails' },
      { q: 'StackSets: service-managed vs self-managed?', a: 'Service-managed uses **Organizations**, targets OUs and **auto-deploys to new accounts**. Self-managed uses roles you create.', topic: 'd6-stacksets-tags' },
      { q: 'How do you protect against a bad StackSet rolling out everywhere at once?', a: '**Operation preferences**: low concurrency and failure tolerance.', topic: 'd6-stacksets-tags' },
      { q: 'Tag policy vs SCP for tags?', a: 'Tag policy **standardises and reports**; SCP/IAM conditions (`aws:RequestTag`) **require tags** at creation.', topic: 'd6-stacksets-tags' },
      { q: 'What does centralized root access let you do?', a: '**Delete member-account root credentials** and use **sts:AssumeRoot** for short-lived, task-scoped root sessions.', topic: 'd6-root-access' },
      { q: 'Which root user still needs full protection after enabling centralized root access?', a: 'The **management account** root user (MFA, no keys).', topic: 'd6-root-access' },
      { q: 'Do SCPs restrict the root user?', a: 'Yes for **member accounts**; never for the **management account**.', topic: 'd6-root-access' },
    ],
  });
})();
