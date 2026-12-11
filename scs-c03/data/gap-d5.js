/* ============================================================
   D5 gap topics (exam guide skills 5.2.3, 5.2.4, 5.3.5) — NOT in the owner's notes:
   AWS Backup + Data Lifecycle Manager + DataSync, data lifecycle and retention
   (S3 / EFS / FSx for Lustre), AWS Private Certificate Authority.
   Written from the SCS-C03 exam guide and AWS documentation; kept conservative.
   Extends the domain registered by d5-data-protection.js (extendDomain only).
   ============================================================ */
(function () {
  'use strict';

  SCS.extendDomain({
    id: 'd5',
    topics: [
      /* ------------------------------------------------------------ BACKUP */
      {
        id: 'd5-backup-dlm', title: 'AWS Backup, Data Lifecycle Manager and DataSync: protected copies', difficulty: 3, gap: true,
        summary: 'Back up on a schedule, lock the vault so ransomware cannot delete it, copy to another account or Region, and move data securely.',
        tags: ['AWS Backup', 'Vault Lock', 'air-gapped vault', 'DLM', 'DataSync', 'ransomware'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS Backup** is a central service that **schedules and stores backups** of many AWS resources (EBS, RDS, DynamoDB, EFS, S3 and more) in **backup vaults**. **Data Lifecycle Manager (DLM)** automates **EBS snapshots and AMIs**. **AWS DataSync** securely **copies data** between on-premises, other clouds and AWS storage. For security the key ideas are **immutability** (Vault Lock), **isolation** (copies in another account or Region, air-gapped vaults) and **encryption**.',
            why: 'Ransomware and malicious insiders try to delete or encrypt backups first. A backup that the same admin or attacker can delete is not a defence. Locked, copied, encrypted backups survive account compromise and meet retention rules.',
            how: [
              'A **backup plan** has **rules**: schedule, lifecycle (when to move to cold storage and when to expire) and a **target vault**. Resources are assigned by **tag** or ARN.',
              'Backups become **recovery points** stored in a **vault**, encrypted with a **KMS key**.',
              '**Vault Lock** makes retention rules immutable. **Governance mode** can still be removed by privileged users; **compliance mode** cannot be changed after the cooling-off period.',
              'A rule can **copy** recovery points to another **Region** or **account**, or into a **logically air-gapped vault**, so one compromised account cannot delete everything.',
              '**DLM** handles EBS snapshot and AMI schedules with **tag-based** policies. **DataSync** moves data with TLS and checks integrity.',
            ],
            recall: 'Ransomware-proof backups = encrypted, retained under Vault Lock (compliance mode), copied cross-account or into an air-gapped vault; DLM schedules EBS snapshots, DataSync moves data securely.',
            terms: [
              ['Recovery point', 'One stored backup of one resource'],
              ['Backup vault', 'The container that stores recovery points, with its own KMS key and access policy'],
              ['Vault Lock', 'A setting that enforces minimum and maximum retention and prevents deletion'],
              ['Logically air-gapped vault', 'A special vault for isolated copies that can be shared for restore without being exposed to the source account'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 5.2.4) and AWS documentation, kept conservative. Check minimum retention and the cooling-off period for **Vault Lock compliance mode** in the **AWS Backup developer guide**.' },
          {
            t: 'diagram', title: 'A backup that survives a compromised account', caption: 'The copy in a **separate account** (or an air-gapped vault) is the safety net: deleting the source vault does not touch it.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 3, h: 3, kind: 'account', label: 'Workload account' }, { x: 3, y: 0, w: 2, h: 3, kind: 'secure', label: 'Backup / isolated account' }],
              nodes: [
                { id: 'plan', x: 0, y: 1, label: 'Backup plan', sub: 'schedule · lifecycle · tags', kind: 'd5', note: 'Rules: **schedule**, lifecycle, target vault and **copy actions**. Resources are picked by **tag**. In an organization, **backup policies** can deploy plans to many accounts.' },
                { id: 'res', x: 1, y: 0, label: 'Resources', sub: 'EBS · RDS · DynamoDB · EFS', kind: 'store', note: 'Each supported service needs the **service-linked or backup role** permissions to be backed up.' },
                { id: 'vault', x: 2, y: 1, label: 'Backup vault', sub: 'KMS-encrypted', kind: 'store', note: 'Holds the recovery points. The **vault access policy** can deny deletion. The vault KMS key must stay usable or restores fail.' },
                { id: 'lock', x: 2, y: 2, label: 'Vault Lock', sub: 'compliance mode', kind: 'gate', note: '**Compliance mode** cannot be undone after the **cooling-off period**, not even by the root user or AWS. **Governance mode** can be removed by privileged IAM principals.' },
                { id: 'copy', x: 3, y: 1, label: 'Cross-account copy', sub: 'other Region too', kind: 'service', note: 'Needs the **destination vault access policy** to allow the source account, and a **KMS key** the destination can use.' },
                { id: 'air', x: 4, y: 1, label: 'Air-gapped vault', sub: 'isolated, lockable', kind: 'ok', note: 'A **logically air-gapped vault** keeps copies isolated; recovery points can be **shared (via RAM)** to another account for restore.' },
              ],
              edges: [
                { from: 'plan', to: 'res', style: 'dash', label: 'select by tag' },
                { from: 'plan', to: 'vault', n: 1, label: 'run rule', say: 'On schedule, the plan backs the resources up into the **vault** as recovery points.' },
                { from: 'lock', to: 'vault', style: 'dash', label: 'enforces retention' },
                { from: 'vault', to: 'copy', n: 2, label: 'copy action', say: 'A **copy rule** sends the recovery point to another **account or Region**.' },
                { from: 'copy', to: 'air', n: 3, style: 'ok', label: 'isolated copy', say: 'The copy lives in an isolated account or **air-gapped vault** that the workload account cannot delete.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Vault Lock modes', cols: ['', 'Governance mode', 'Compliance mode'], hl: 2, rows: [
              ['Who can remove the lock', 'Principals with the right IAM permission', '**Nobody** after the cooling-off period'],
              ['Who can delete recovery points early', 'Privileged users', '**No one** (even root)'],
              ['Typical use', 'Testing and internal policy', 'Regulatory and ransomware protection'],
              ['Cooling-off period', 'Not applicable', '**Yes** (a grace window before it becomes permanent)'],
            ],
          },
          {
            t: 'compare', title: 'Which service for which job', cols: ['Service', 'Does', 'Remember'], hl: 0, rows: [
              ['**AWS Backup**', 'Central backups for many services, vaults, Vault Lock, cross-account copy, audit', 'The default answer for backup compliance'],
              ['**Data Lifecycle Manager**', 'Schedules **EBS snapshots and EBS-backed AMIs** with tag-based policies', 'EBS only; can copy across Regions and accounts'],
              ['**AWS DataSync**', 'Transfers data (on-premises, other clouds, S3, EFS, FSx) with TLS and integrity checks', 'Not a backup tool; use a **VPC endpoint** for private transfer'],
              ['**S3 Replication**', 'Copies S3 objects to another bucket or Region', 'Not versioned backup by itself; deletes may need separate handling'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Backups are encrypted with the **vault KMS key**. Losing access to that key makes **restores fail**: protect it too.',
              '**Cross-account backup** needs the destination vault policy to allow it and a **KMS key** that the destination can use (the AWS managed key does not work for this).',
              'AWS Backup can apply **organization backup policies** to every account and uses **Backup Audit Manager** frameworks to report compliance.',
              '**Point-in-time restore** (continuous backup) is available for supported services such as RDS, Aurora and S3.',
              '**DLM** policies target **tags**, run on a schedule and keep snapshots by count or age; it needs an IAM role.',
              '**EBS Snapshot Lock** can make snapshots immutable, similar in spirit to Vault Lock.',
              '**DataSync** encrypts in transit with TLS, can use a **VPC endpoint**, verifies data integrity and uses an **IAM role** for AWS locations.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Backups must be immutable for 7 years so even administrators and the root user cannot delete them', '**AWS Backup Vault Lock in compliance mode**.'],
              ['Protect backups from ransomware if the production account is compromised', '**Cross-account copy** to an isolated account or a **logically air-gapped vault**, plus Vault Lock.'],
              ['Apply one backup schedule to every account in the organization', 'An **AWS Organizations backup policy**.'],
              ['Take EBS snapshots every 12 hours for volumes tagged env=prod and keep the last 14', '**Data Lifecycle Manager** policy targeting the tag.'],
              ['Report that all resources are covered by backup rules, for auditors', '**AWS Backup Audit Manager** framework.'],
              ['Move files from an on-premises NAS to S3 over an encrypted private path', '**AWS DataSync** (agent) with a **VPC endpoint**.'],
              ['A cross-account copy of an encrypted backup fails', 'The destination vault policy or the **KMS key access** for the destination account is missing.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Governance mode gives the same protection as compliance mode', 'Governance can be removed by privileged users. Only **compliance** is truly immutable.'],
              ['S3 replication is a backup against deletion and ransomware', 'It copies changes (including bad ones). Use **versioning, Object Lock, and AWS Backup** copies.'],
              ['DataSync is for scheduling backups', 'It **transfers** data. Backups are **AWS Backup** or DLM.'],
              ['A backup in the same account is enough', 'A compromised account can delete it: add a **separate-account** or **air-gapped** copy.'],
              ['DLM can manage RDS backups', 'DLM covers **EBS snapshots and AMIs** only.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "AWS Backup", "Amazon Data Lifecycle Manager", "AWS DataSync"'], sections: ['Backup vaults and Vault Lock', 'Cross-account and cross-Region backup', 'Backup policies in Organizations', 'DataSync security'] },
        ],
      },

      /* ------------------------------------------------------------ LIFECYCLE */
      {
        id: 'd5-data-lifecycle', title: 'Data lifecycle and retention: S3, EFS and FSx for Lustre', difficulty: 2, gap: true,
        summary: 'Automate tiering and deletion so data is kept as long as required and no longer, and keep backups for Lustre.',
        tags: ['S3 Lifecycle', 'EFS lifecycle', 'FSx for Lustre', 'retention', 'Object Lock'],
        blocks: [
          {
            t: 'overview',
            what: '**Data lifecycle management** means automatically **moving data to cheaper storage as it ages and deleting it when retention ends**. On S3 you use **Lifecycle rules**; on **Amazon EFS** you use **EFS lifecycle management**; for **Amazon FSx for Lustre** you configure **backup policies**. Retention that must not be changed is enforced with **S3 Object Lock**. This is exam skill 5.2.3.',
            why: 'Keeping data forever raises cost and risk (more to leak, regulators may require deletion); deleting too early breaks legal retention. Automating the rules removes human error and proves the policy is applied.',
            how: [
              'Decide the **retention and access pattern**: how long to keep, how soon it goes cold, whether deletion is forbidden for a period.',
              'On **S3**, write a lifecycle rule for a prefix or tag: **transition** to colder storage classes and **expire** objects (and old versions).',
              'On **EFS**, set lifecycle management to move files **not accessed for N days** to **Infrequent Access** (and Archive) and optionally back on access.',
              'On **FSx for Lustre** (persistent), set **automatic daily backups** with a retention period, and take manual backups when needed.',
              'Where deletion must be blocked, add **S3 Object Lock** retention or legal hold: a lifecycle expiration cannot remove a locked object until its retention ends.',
            ],
            recall: 'Lifecycle rules tier and expire automatically (S3 Lifecycle, EFS lifecycle); Object Lock overrides deletion until retention ends; FSx for Lustre protects with backups on persistent file systems only.',
            terms: [
              ['Transition', 'Move an object or file to a colder, cheaper storage class'],
              ['Expiration', 'Delete an object (or noncurrent version) after a set time'],
              ['Legal hold', 'An indefinite lock on an object until someone removes it'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 5.2.3) and AWS documentation, kept conservative. Minimum storage durations and defaults change occasionally: confirm in the **S3, EFS and FSx user guides**. Object Lock itself is covered in the existing D5 S3 Object Lock topic.' },
          {
            t: 'diagram', title: 'S3 Lifecycle ladder', caption: 'Each step is a **rule** you define. Colder classes cost less to store but have **retrieval and minimum-duration** trade-offs.',
            spec: {
              cols: 5, rows: 2,
              nodes: [
                { id: 'std', x: 0, y: 0, label: 'S3 Standard', sub: 'hot data', kind: 'store', note: 'Frequently accessed. Newly written objects start here.' },
                { id: 'ia', x: 1, y: 0, label: 'Standard-IA', sub: 'infrequent', kind: 'store', note: 'Cheaper storage, **retrieval fee**, **30-day minimum** storage charge, and a minimum object size for lifecycle transition.' },
                { id: 'gl', x: 2, y: 0, label: 'Glacier classes', sub: 'archive', kind: 'store', note: 'Instant Retrieval, Flexible Retrieval and **Deep Archive**: lower cost, longer retrieval, **longer minimum storage durations**.' },
                { id: 'da', x: 3, y: 0, label: 'Deep Archive', sub: 'coldest', kind: 'store', note: 'Cheapest. Retrieval takes **hours**. Good for compliance archives.' },
                { id: 'ex', x: 4, y: 0, label: 'Expire', sub: 'delete after retention', kind: 'danger', note: 'Expiration deletes the object (and can remove **noncurrent versions**). **Object Lock** blocks deletion until retention ends.' },
                { id: 'ol', x: 4, y: 1, label: 'Object Lock', sub: 'retention / legal hold', kind: 'gate', note: 'Blocks delete and overwrite for the retention period (or until a legal hold is removed). Lifecycle rules **cannot** override it.' },
              ],
              edges: [
                { from: 'std', to: 'ia', n: 1, label: 'after N days', say: 'A **transition rule** moves objects after N days (Standard to Standard-IA needs at least 30 days).' },
                { from: 'ia', to: 'gl', n: 2, label: 'after N days', say: 'A later rule moves colder data to a **Glacier** class.' },
                { from: 'gl', to: 'da', n: 3, label: 'archive', say: 'Long-term archives go to **Deep Archive**.' },
                { from: 'da', to: 'ex', n: 4, label: 'expiration', say: 'An **expiration rule** deletes data when retention ends.' },
                { from: 'ol', to: 'ex', style: 'danger dash', label: 'blocks delete' },
              ],
            },
          },
          {
            t: 'compare', title: 'Lifecycle features by service', cols: ['Service', 'Mechanism', 'What it does', 'Key detail'], hl: 0, rows: [
              ['**S3**', 'Lifecycle rules (prefix or tag filters)', 'Transition classes, expire objects and old versions, abort incomplete uploads', 'Object Lock retention beats expiration'],
              ['**EFS**', 'EFS lifecycle management', 'Moves files not accessed for N days to **IA / Archive**; optional move back on access', 'Reduces cost; same file system, files stay accessible'],
              ['**FSx for Lustre**', 'Backup policies', 'Daily automatic backups with configurable retention; manual backups', '**Persistent** file systems only; scratch has no backups'],
              ['**EBS**', 'Data Lifecycle Manager', 'Snapshot and AMI schedules and retention', 'See the Backup topic'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'S3 lifecycle rules apply by **prefix, tag or object size** and can act on **noncurrent versions** in versioned buckets.',
              'Include a rule to **abort incomplete multipart uploads** so orphaned parts do not accumulate.',
              '**Object Lock** retention or legal hold stops a lifecycle expiration from deleting the object.',
              'Colder S3 classes have **minimum storage durations** and, for IA classes, a retrieval fee.',
              'EFS lifecycle uses **time since last access** and can send files to **Infrequent Access or Archive**.',
              'FSx for Lustre automatic backups work on **persistent** file systems, are **incremental**, and have a retention period you set.',
              'To protect against loss of retention policy itself, apply **Object Lock** and restrict who can change lifecycle configuration.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Move logs to Glacier after 90 days and delete after 7 years automatically', 'An **S3 Lifecycle rule** with transition and expiration actions.'],
              ['Files in a shared file system untouched for 30 days should cost less but stay available', '**EFS lifecycle management** to Infrequent Access.'],
              ['Records must not be deleted for 6 years even by lifecycle or admins', '**S3 Object Lock** retention (compliance mode if needed); lifecycle cannot delete them early.'],
              ['A versioned bucket keeps growing from overwritten objects', 'A lifecycle rule to expire **noncurrent versions**.'],
              ['Protect an HPC Lustre file system against accidental deletion', '**FSx for Lustre** automatic daily backups (persistent file system) or AWS Backup.'],
              ['A scratch Lustre file system needs backups', 'Not supported: scratch is for temporary data. Use a **persistent** file system.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['A lifecycle expiration always deletes the object on time', '**Object Lock** retention or legal hold prevents it.'],
              ['Glacier classes have no minimum charge', 'They have **minimum storage durations**; early deletion is still charged.'],
              ['Scratch FSx for Lustre supports automatic backups', 'Only **persistent** file systems do.'],
              ['EFS lifecycle moves files to another file system', 'It changes the **storage class** within the same file system.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "Managing your storage lifecycle (S3)", "EFS lifecycle management", "Working with backups (FSx for Lustre)"'], sections: ['S3 Lifecycle configuration', 'EFS lifecycle management', 'FSx for Lustre backups'] },
        ],
      },

      /* ------------------------------------------------------------ PRIVATE CA */
      {
        id: 'd5-private-ca', title: 'AWS Private CA: your own certificate authority', difficulty: 2, gap: true,
        summary: 'Issue certificates for internal services, mutual TLS and devices, with revocation, renewal through ACM and cross-account sharing.',
        tags: ['Private CA', 'ACM', 'mTLS', 'CRL', 'OCSP', 'certificate hierarchy'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS Private Certificate Authority (Private CA)** is a managed service for running **your own certificate authority**. You create a **CA hierarchy** (a **root CA** and **subordinate CAs**) and issue **private X.509 certificates** to internal servers, containers, devices and users. These certificates are trusted only by clients you configure, not by public browsers.',
            why: 'Internal services still need TLS and mutual TLS, but public certificates are the wrong tool for private names and cost per certificate. Running a CA yourself is hard to secure. Private CA keeps the CA keys in AWS-managed hardware and integrates with ACM so renewal is automatic.',
            how: [
              'You create a **root CA**, kept for signing subordinate CAs only, and one or more **subordinate CAs** that issue day-to-day certificates.',
              'You **issue certificates** directly, or request **private certificates in ACM**, which are issued by the CA and can be **renewed automatically**.',
              'Certificates are deployed to **load balancers, API Gateway, containers, EC2, devices** or used for **mutual TLS**.',
              'You **revoke** certificates with a **CRL** (published to S3) or **OCSP**, or use **short-lived certificates** that simply expire.',
              'You can **share** a CA with other accounts using **AWS RAM** so they issue from it without owning a CA.',
            ],
            recall: 'Private CA = your own managed CA hierarchy for internal TLS and mTLS: root signs subordinates, subordinates issue, ACM renews, revoke with CRL or OCSP, share with RAM.',
            terms: [
              ['Root CA', 'The top of the hierarchy; its certificate is the trust anchor and it should rarely issue end-entity certificates'],
              ['Subordinate CA', 'A CA signed by a parent CA that issues the certificates workloads use'],
              ['CRL / OCSP', 'Two ways clients check whether a certificate has been revoked'],
              ['Mutual TLS (mTLS)', 'Both client and server present certificates'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 5.3.5) and AWS documentation, kept conservative. Check current CA modes and revocation options in the **AWS Private CA user guide**. Public certificates from **ACM** are covered in the existing CloudFront and TLS topics.' },
          {
            t: 'diagram', title: 'From root CA to a certificate on a workload', caption: 'The root stays quiet; a **subordinate** issues. ACM handles renewal, and revocation data is published for clients to check.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'root', x: 0, y: 1, label: 'Root CA', sub: 'trust anchor', kind: 'key', note: 'Top of the hierarchy. Keep it for **signing subordinate CAs only**; many organisations put it in a separate, tightly controlled account.' },
                { id: 'sub', x: 1, y: 1, label: 'Subordinate CA', sub: 'issues certificates', kind: 'd5', note: 'Does the daily issuing. Its key is protected in AWS-managed **HSMs**. Can be shared to other accounts with **RAM**.' },
                { id: 'ram', x: 1, y: 0, label: 'AWS RAM share', sub: 'cross-account issue', kind: 'service', note: 'Lets other accounts **issue from** the CA without owning it.' },
                { id: 'acm', x: 2, y: 1, label: 'ACM private cert', sub: 'auto-renewed', kind: 'service', note: 'Request a **private certificate** in ACM from the CA. ACM can **renew it automatically** for integrated services.' },
                { id: 'ws', x: 3, y: 1, label: 'Workload', sub: 'ALB · mTLS · devices', kind: 'ok', note: 'Uses the certificate. Clients must **trust the root CA** certificate.' },
                { id: 'rev', x: 2, y: 2, label: 'CRL (S3) / OCSP', sub: 'revocation', kind: 'warn', note: 'Publish a **CRL** to S3 (bucket policy lets Private CA write) or use **OCSP**. **Short-lived certificates** may not need revocation at all.' },
              ],
              edges: [
                { from: 'root', to: 'sub', n: 1, label: 'signs CA cert', say: 'The **root CA signs the subordinate CA certificate**.' },
                { from: 'ram', to: 'sub', style: 'dash', label: 'shared via RAM' },
                { from: 'sub', to: 'acm', n: 2, label: 'issues', say: 'The subordinate **issues** a certificate requested in ACM (or directly).' },
                { from: 'acm', to: 'ws', n: 3, label: 'deploy + renew', say: 'The certificate is deployed to the workload and **renewed automatically** where ACM supports it.' },
                { from: 'sub', to: 'rev', style: 'dash', label: 'revocation info' },
              ],
            },
          },
          {
            t: 'compare', title: 'Public ACM certificate vs Private CA certificate', cols: ['', 'Public ACM certificate', 'Private CA certificate'], hl: 2, rows: [
              ['Trusted by', 'Browsers and public clients', 'Only clients that trust your **root CA**'],
              ['Use for', 'Internet-facing sites on CloudFront, ALB, API Gateway', 'Internal services, **mTLS**, devices, VPN client certificates'],
              ['Who runs the CA', 'Amazon', '**You** (managed hierarchy)'],
              ['Cost shape', 'No charge for public ACM certificates on integrated services', 'Monthly charge per CA plus per certificate'],
              ['Names', 'Public domain names you control', 'Any internal names'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Use a **two-tier hierarchy**: root CA (rarely used) and subordinate CA (issues).',
              '**Revocation**: a **CRL** in an S3 bucket (with a bucket policy allowing Private CA) or **OCSP**. Short-lived certificates reduce the need.',
              'Private certificates from ACM Private CA **renew automatically** for integrated services (ALB, API Gateway and others).',
              'Share a CA with other accounts using **AWS RAM** and enable **audit reports** to S3 to track issuance.',
              'Private CA is the usual **trust anchor** source for **IAM Roles Anywhere** and **Client VPN mutual authentication**.',
              'Clients must **trust the root CA certificate** to accept private certificates.',
              'CA private keys are protected in **AWS-managed hardware security modules**.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Internal microservices need TLS and mutual TLS using certificates that are not publicly trusted', '**AWS Private CA** issuing private certificates.'],
              ['Certificates for internal load balancers must renew automatically', 'Request **private certificates through ACM** from Private CA.'],
              ['Let workload accounts issue certificates without creating their own CAs', 'Share the CA with **AWS RAM**.'],
              ['A device certificate is stolen and must stop being trusted immediately', '**Revoke** it and publish via **CRL or OCSP**.'],
              ['Keep the root CA offline from daily issuing risk', 'Use a **root CA only to sign subordinate CAs**, and issue from the subordinate.'],
              ['Servers outside AWS must get temporary AWS credentials using certificates from your own CA', '**IAM Roles Anywhere** with a trust anchor referencing Private CA.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Private CA certificates work on public websites', 'Browsers do not trust them. Use a **public ACM certificate** for public sites.'],
              ['Issue everything from the root CA', 'Use **subordinate CAs** for issuing and keep the root quiet.'],
              ['Revocation works automatically', 'You must **configure CRL or OCSP**, and clients must check it.'],
              ['Private CA stores keys in software on EC2', 'Keys are protected in **AWS-managed HSMs**.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "AWS Private Certificate Authority"'], sections: ['CA hierarchy', 'Certificate revocation (CRL, OCSP)', 'Sharing a CA with AWS RAM', 'Private certificates in ACM'] },
        ],
      },
    ],

    quiz: [
      {
        q: 'A company wants backups of production databases and volumes to be impossible to delete before 7 years, even by administrators and the root user, to satisfy regulation. Which feature should they use?',
        opts: ['AWS Backup Vault Lock in governance mode', 'AWS Backup Vault Lock in compliance mode', 'An IAM policy denying backup:DeleteRecoveryPoint', 'S3 versioning on the backup bucket'],
        ans: [1],
        explain: 'Compliance mode cannot be removed after the cooling-off period, even by root. Governance mode can be removed by privileged principals, and an IAM deny can be changed by an administrator. S3 versioning is not the Backup vault feature.',
        topic: 'd5-backup-dlm',
      },
      {
        q: 'A security team fears ransomware could delete all backups if an attacker compromises the production account. Which TWO measures best reduce that risk?',
        opts: ['Copy recovery points to a separate, isolated account', 'Store backups only in the same vault with a longer retention', 'Use a logically air-gapped vault for isolated copies', 'Rely on S3 replication of the source bucket', 'Disable KMS encryption to simplify restores'],
        ans: [0, 2],
        explain: 'A separate account and an air-gapped vault keep copies out of reach of a compromised production account. Same-account backups can still be deleted, replication also copies malicious changes, and disabling encryption lowers security.',
        topic: 'd5-backup-dlm',
      },
      {
        q: 'A cross-account AWS Backup copy of an encrypted recovery point keeps failing. The destination vault policy allows the source account. What is the most likely missing piece?',
        opts: ['A public IP on the vault', 'A KMS key that the destination account can use for the copy', 'An internet gateway', 'More EBS throughput'],
        ans: [1],
        explain: 'Cross-account copies of encrypted backups need a KMS key accessible to the destination (the AWS managed key does not work for this). Networking and throughput are not involved.',
        topic: 'd5-backup-dlm',
      },
      {
        q: 'A team needs snapshots of all EBS volumes tagged env=prod every 12 hours, keeping the most recent 14, with minimal operational effort. Which is the simplest fit?',
        opts: ['A cron job on an EC2 instance', 'Amazon Data Lifecycle Manager policy targeting the tag', 'AWS DataSync', 'S3 Lifecycle rule'],
        ans: [1],
        explain: 'DLM creates and retains EBS snapshots on a schedule using tag targeting. Cron on EC2 is unmanaged, DataSync transfers data, and S3 Lifecycle works on S3 objects.',
        topic: 'd5-backup-dlm',
      },
      {
        q: 'Compliance requires that log objects in S3 are moved to Glacier after 90 days, deleted after 7 years, and cannot be deleted by anyone in the first year. Which combination meets this?',
        opts: ['S3 Lifecycle transition and expiration rules plus S3 Object Lock retention for one year', 'Only an S3 Lifecycle expiration rule', 'Only bucket versioning', 'An EFS lifecycle policy'],
        ans: [0],
        explain: 'Lifecycle handles transitions and expiration; Object Lock retention blocks deletion during the first year. Expiration alone does not prevent early deletion, versioning alone does not enforce retention, and EFS is a different service.',
        topic: 'd5-data-lifecycle',
      },
      {
        q: 'A shared NFS file system on Amazon EFS holds files that are rarely read after 30 days. The team wants lower cost without changing applications. What should they use?',
        opts: ['EFS lifecycle management to Infrequent Access', 'Copy files to S3 manually', 'A new EBS volume', 'AWS Snowball'],
        ans: [0],
        explain: 'EFS lifecycle management moves files not accessed for a period into lower-cost classes within the same file system, so applications are unaffected.',
        topic: 'd5-data-lifecycle',
      },
      {
        q: 'Which TWO statements about Amazon FSx for Lustre backups are correct?',
        opts: ['Automatic daily backups are supported on persistent file systems', 'Scratch file systems support automatic backups', 'Backups can be taken manually as well', 'Backups are not encrypted', 'Backups are only possible with Snowball'],
        ans: [0, 2],
        explain: 'Persistent file systems support automatic daily backups and manual backups. Scratch file systems are for temporary data and do not support backups. Backups are encrypted.',
        topic: 'd5-data-lifecycle',
      },
      {
        q: 'A company needs certificates for internal microservices to use mutual TLS inside its VPCs. The certificates must not be publicly trusted and should renew automatically on load balancers. Which solution fits?',
        opts: ['Public ACM certificates', 'AWS Private CA with private certificates requested through ACM', 'Self-signed certificates created by each developer', 'AWS KMS keys'],
        ans: [1],
        explain: 'Private CA issues private certificates for internal use and ACM can renew them automatically for integrated services. Public certificates are for public names, self-signed certificates are unmanaged, and KMS manages encryption keys not certificates.',
        topic: 'd5-private-ca',
      },
      {
        q: 'Which TWO are recommended practices when operating AWS Private CA?',
        opts: ['Use a root CA only to sign subordinate CAs and issue from subordinates', 'Issue every certificate from the root CA for simplicity', 'Share the CA with other accounts using AWS RAM so they can issue without owning a CA', 'Disable revocation because certificates never need revoking', 'Store CA private keys on an EC2 instance'],
        ans: [0, 2],
        explain: 'A two-tier hierarchy limits root exposure, and RAM sharing lets accounts issue from a central CA. Issuing from the root, ignoring revocation, or keeping keys on EC2 are poor practice; Private CA protects keys in HSMs.',
        topic: 'd5-private-ca',
      },
      {
        q: 'A device certificate issued by AWS Private CA is stolen. Clients must stop trusting it right away. What should the team do?',
        opts: ['Delete the ACM certificate and nothing else', 'Revoke the certificate and publish revocation through a CRL or OCSP that clients check', 'Rotate the KMS key', 'Remove the root CA from the account'],
        ans: [1],
        explain: 'Revocation with CRL or OCSP tells clients the certificate is no longer valid. Deleting copies or rotating a KMS key does not revoke a certificate, and removing the root CA would break every certificate.',
        topic: 'd5-private-ca',
      },
    ],

    flashcards: [
      { q: 'Vault Lock: governance vs compliance mode?', a: '**Governance**: privileged users can remove it. **Compliance**: immutable after the **cooling-off period**, even for root.', topic: 'd5-backup-dlm' },
      { q: 'Best ransomware defence for backups?', a: '**Vault Lock (compliance)** plus a **cross-account copy** or **logically air-gapped vault**, encrypted with KMS.', topic: 'd5-backup-dlm' },
      { q: 'Cross-account backup copy of an encrypted recovery point needs what?', a: 'A **destination vault policy** allowing the source and a **KMS key** the destination can use.', topic: 'd5-backup-dlm' },
      { q: 'DLM vs AWS Backup?', a: 'DLM = **EBS snapshots and AMIs** by tag schedule. AWS Backup = **central backups for many services**, Vault Lock, audit.', topic: 'd5-backup-dlm' },
      { q: 'DataSync: how is data protected?', a: '**TLS in transit**, integrity verification, optional **VPC endpoint**, IAM role for AWS locations.', topic: 'd5-backup-dlm' },
      { q: 'How do you deploy one backup plan across an organization?', a: 'An **AWS Organizations backup policy**.', topic: 'd5-backup-dlm' },
      { q: 'Does a lifecycle expiration delete an Object Lock-protected object?', a: 'No. **Retention or legal hold** blocks deletion until it ends.', topic: 'd5-data-lifecycle' },
      { q: 'Which S3 lifecycle action cleans up leftovers of failed uploads?', a: 'Abort **incomplete multipart uploads**.', topic: 'd5-data-lifecycle' },
      { q: 'EFS lifecycle management moves files based on what?', a: 'The **time since last access**, to Infrequent Access or Archive within the same file system.', topic: 'd5-data-lifecycle' },
      { q: 'FSx for Lustre: which type supports automatic backups?', a: '**Persistent** file systems (daily, incremental, retention you set). Scratch does not.', topic: 'd5-data-lifecycle' },
      { q: 'Private CA: root vs subordinate roles?', a: '**Root** signs subordinates only; **subordinate** issues certificates to workloads.', topic: 'd5-private-ca' },
      { q: 'Private CA: how do you revoke certificates?', a: '**CRL** (published to S3) or **OCSP**; short-lived certificates may avoid revocation.', topic: 'd5-private-ca' },
      { q: 'Private certificate renewal on a load balancer?', a: 'Request the certificate through **ACM** from the Private CA; ACM renews it automatically.', topic: 'd5-private-ca' },
      { q: 'How does another account issue from your CA without owning one?', a: 'Share the CA with **AWS RAM**.', topic: 'd5-private-ca' },
    ],
  });
})();
