/* ============================================================
   D4 gap topics (exam guide skills 4.2.1 and 4.2.2) — NOT in the owner's notes:
   IAM Roles Anywhere, Amazon Verified Permissions (Cedar), ABAC with tags.
   Written from the SCS-C03 exam guide and AWS documentation; kept conservative.
   Extends the domain registered by d4-iam.js (extendDomain only).
   ============================================================ */
(function () {
  'use strict';

  SCS.extendDomain({
    id: 'd4',
    topics: [
      /* ------------------------------------------------------------ ROLES ANYWHERE */
      {
        id: 'd4-roles-anywhere', title: 'IAM Roles Anywhere: roles for workloads outside AWS', difficulty: 2, gap: true,
        summary: 'Servers and apps on-premises or in other clouds swap an X.509 certificate for short-lived role credentials. No access keys.',
        tags: ['Roles Anywhere', 'trust anchor', 'profile', 'X.509', 'hybrid'],
        blocks: [
          {
            t: 'overview',
            what: '**IAM Roles Anywhere** lets a workload that runs **outside AWS** (an on-premises server, a container in another cloud, a CI runner) get **temporary AWS credentials** by proving its identity with an **X.509 certificate**, instead of holding a long-lived **IAM user access key**. It is an **identity / authentication** feature that ends in a normal IAM role session.',
            why: 'Inside AWS a workload gets a role from its instance profile or execution role. Outside AWS there is nothing like that, so teams used access keys that never expire and leak. Roles Anywhere gives non-AWS workloads the same short-lived, role-based credentials, using the certificates they often already have.',
            how: [
              'You create a **trust anchor** that points at the certificate authority (CA) that signs your workload certificates: AWS Private CA or your own external CA.',
              'You create an IAM **role** whose trust policy lets the Roles Anywhere service principal assume it, and a **profile** that lists which roles may be used (plus an optional session policy and duration).',
              'The workload runs the **credential helper**, which signs a request with its **private key** and sends it with its certificate.',
              'Roles Anywhere checks that the certificate chains to the trust anchor, is valid and not revoked, and matches the role conditions.',
              'It returns **temporary credentials** (an STS session). The workload uses them like any role session, and they expire.',
            ],
            recall: 'Roles Anywhere = certificate in, temporary role credentials out: trust anchor (who signs certs) + profile (which roles) + role trust policy; it replaces access keys on servers outside AWS.',
            terms: [
              ['Trust anchor', 'The CA (or certificate) Roles Anywhere trusts to vouch for workload certificates'],
              ['Profile', 'Says which roles can be assumed and adds limits such as a session policy and duration'],
              ['Credential helper', 'A small tool that signs the request with the private key and returns credentials to the SDK/CLI'],
              ['Certificate revocation list (CRL)', 'A list of certificates that must no longer be trusted, imported into Roles Anywhere'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 4.2.1) and AWS documentation, kept conservative. Check numbers such as the maximum session duration in the **IAM Roles Anywhere user guide** before relying on them.' },
          {
            t: 'diagram', title: 'Certificate in, temporary credentials out', caption: 'The private key never leaves the workload: it only **signs** the request. The role trust policy still decides who may assume the role.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 1, h: 3, kind: 'onprem', label: 'Outside AWS' }, { x: 1, y: 0, w: 4, h: 3, kind: 'aws', label: 'AWS' }],
              nodes: [
                { id: 'wl', x: 0, y: 1, label: 'Workload', sub: 'cert + private key', kind: 'actor', icon: '🖥️', note: 'An on-premises server, a container elsewhere, a build runner. It holds an **end-entity X.509 certificate** and its **private key**. No IAM user, no access key.' },
                { id: 'ra', x: 1.5, y: 1, label: 'Roles Anywhere', sub: 'trust anchor + profile', kind: 'd4', note: 'Validates the certificate chain against the **trust anchor**, checks it is not expired or revoked (CRL), then looks at the **profile** and the role trust policy.' },
                { id: 'ca', x: 1.5, y: 2.1, label: 'CA', sub: 'Private CA or external', kind: 'key', note: 'The trust anchor references this CA. **AWS Private CA** is the easy path; an external CA works too if you upload its certificate.' },
                { id: 'role', x: 3, y: 1, label: 'IAM role', sub: 'trust policy', kind: 'gate', note: 'The trust policy must allow the **rolesanywhere.amazonaws.com** service principal to assume the role (with tag-session and source-identity actions). Add a condition on the **trust anchor ARN** so only your anchor can use it.' },
                { id: 'sts', x: 4, y: 1, label: 'Temporary\ncredentials', sub: 'STS session', kind: 'ok', note: 'Short-lived. The workload calls AWS services with them and asks again when they expire.' },
              ],
              edges: [
                { from: 'wl', to: 'ra', n: 1, label: 'signed request', say: 'The **credential helper** signs the request with the **private key** and sends it together with the **certificate**.' },
                { from: 'ra.b', to: 'ca.t', style: 'dash', n: 2, label: 'chain check', say: 'Roles Anywhere checks the certificate **chains to the trust anchor** and is not expired or revoked.' },
                { from: 'ra', to: 'role', n: 3, label: 'assume role', say: 'The **profile** names the allowed role, and the role **trust policy** must permit the Roles Anywhere service principal.' },
                { from: 'role', to: 'sts', n: 4, label: 'session', say: 'A **temporary credential set** comes back to the workload. It expires, so there is nothing long-lived to leak.' },
              ],
            },
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'It is for workloads **outside AWS**. Inside AWS use instance profiles, execution roles or task roles.',
              'Three pieces: **trust anchor** (the CA), **profile** (which roles, session limits) and the **role trust policy**.',
              'The workload proves itself with a **certificate and private key**; the result is a normal **STS role session**.',
              'Certificate fields become **principal tags** you can use in conditions, for example the subject common name (`aws:PrincipalTag/x509Subject/CN`).',
              'Revoke a workload by **revoking its certificate** (import a **CRL**) or by disabling the profile or trust anchor.',
              'Session credentials are short-lived: the default is **1 hour**, and the **profile** sets the duration.',
            ],
          },
          {
            t: 'code', title: 'Role trust policy for Roles Anywhere', lang: 'JSON', caption: 'Without the **SourceArn** condition, any trust anchor in any account that can reach this role could try to use it. Replace the placeholders.',
            code: '{\n  "Effect": "Allow",\n  "Principal": { "Service": "rolesanywhere.amazonaws.com" },\n  "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],\n  "Condition": { "ArnEquals": {\n    "aws:SourceArn": "arn:aws:rolesanywhere:us-east-1:111122223333:trust-anchor/<TRUST_ANCHOR_ID>"\n  } }\n}',
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['On-premises servers call S3 with an IAM user access key that never rotates. Remove the long-lived key.', '**IAM Roles Anywhere** with a certificate from your CA, so servers get temporary role credentials.'],
              ['A company already runs a private CA and wants its data-center servers to get AWS credentials', 'Create a Roles Anywhere **trust anchor** that references that CA (AWS Private CA or an external CA).'],
              ['Limit which on-premises servers can use a role to those with a specific certificate subject', 'A role trust policy **condition on the certificate attributes** (principal tags such as the subject CN).'],
              ['A server is decommissioned or its private key is stolen', '**Revoke the certificate** and import the **CRL** into Roles Anywhere (or disable the profile).'],
              ['An EC2 instance needs credentials for DynamoDB', 'An **instance profile role**, not Roles Anywhere. It is only for workloads outside AWS.'],
              ['Cap what a Roles Anywhere session can do even if the role is broad', 'A **session policy** (and managed policies) on the **profile** narrows the session.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Roles Anywhere needs an IAM user for each server', 'No users at all. The certificate **is** the identity; the result is a role session.'],
              ['It only works with AWS Private CA', 'An **external CA** works too, as long as the trust anchor holds its certificate.'],
              ['The private key is sent to AWS', 'The key **signs** the request locally and never leaves the workload.'],
              ['Use Roles Anywhere for EC2 or Lambda', 'Those already get roles natively. Roles Anywhere is for **non-AWS** compute.'],
              ['Leaving the role trust policy open to any trust anchor is fine', 'Pin the role to your trust anchor with an **aws:SourceArn** condition.'],
            ],
          },
          {
            t: 'compare', title: 'Which way do workloads outside AWS authenticate?', cols: ['Option', 'Credential type', 'Verdict'], hl: 1, rows: [
              ['IAM user access key', 'Long-lived secret', 'Avoid: leaks and needs rotation'],
              ['**IAM Roles Anywhere**', '**Certificate, temporary session**', '**Best for servers and apps outside AWS**'],
              ['IAM Identity Center / federation', 'Human sign-in, temporary', 'For **people**, not unattended workloads'],
              ['Instance profile / execution role', 'Temporary, automatic', 'Only for compute **inside** AWS'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "IAM Roles Anywhere"'], sections: ['Trust anchors', 'Profiles', 'Credential helper', 'Certificate revocation'] },
        ],
      },

      /* ------------------------------------------------------------ VERIFIED PERMISSIONS */
      {
        id: 'd4-verified-permissions', title: 'Amazon Verified Permissions and Cedar', difficulty: 3, gap: true,
        summary: 'Fine-grained authorization for your own application, written as Cedar policies and evaluated by a managed service.',
        tags: ['Verified Permissions', 'Cedar', 'policy store', 'application authorization'],
        blocks: [
          {
            t: 'overview',
            what: '**Amazon Verified Permissions** is a managed **authorization** service for **your own applications**. You write rules in the open-source **Cedar** policy language and store them in a **policy store**. Your app asks "can this user do this action on this resource?" and the service answers **ALLOW** or **DENY**. It is about what **app users** may do inside an application, not about calling AWS APIs.',
            why: 'Hard-coding permission checks into application code is error-prone and hard to audit. Verified Permissions pulls the rules out into policies that can be reviewed, versioned and changed without redeploying the app, and it scales to attribute-based and relationship-based rules.',
            how: [
              'You define a **schema** (the entity types, actions and attributes your app uses) and write **Cedar policies** in a **policy store**.',
              'You connect an **identity source**, usually an Amazon Cognito user pool or another OpenID Connect provider, so tokens identify the user.',
              'At runtime the app calls **IsAuthorized** (or **IsAuthorizedWithToken** with the user token), passing principal, action, resource and context.',
              'Cedar evaluates the policies: **default deny**, any matching **permit** allows, and any matching **forbid** overrides.',
              'The app enforces the returned decision. Verified Permissions decides; it does not block anything by itself.',
            ],
            recall: 'Verified Permissions = managed Cedar policy decision point for your own app: default deny, forbid beats permit, app calls IsAuthorized and enforces the answer.',
            terms: [
              ['Cedar', 'The policy language: permit and forbid rules over principal, action, resource and conditions'],
              ['Policy store', 'The container that holds policies, schema, templates and identity sources'],
              ['Policy template', 'A parameterised policy you link to different users or resources (for example, share a document with one person)'],
              ['Identity source', 'The user directory whose tokens identify the principal (Cognito or OIDC)'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 4.2.1) and AWS documentation, kept conservative. Check current quotas and the multi-tenant guidance in the **Amazon Verified Permissions user guide**.' },
          {
            t: 'diagram', title: 'Where the decision happens', caption: 'The service **decides**; your application is the **enforcement point**. If the app ignores the answer, nothing is protected.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'u', x: 0, y: 1, label: 'App user', sub: 'signs in', kind: 'actor', icon: '👤', note: 'Signs in to your app through the identity source and gets an **ID or access token**.' },
                { id: 'idp', x: 1, y: 0, label: 'Cognito / OIDC', sub: 'identity source', kind: 'd4', note: 'Authentication. It proves **who** the user is and supplies group and attribute claims. It does **not** decide what they may do in your app.' },
                { id: 'app', x: 2, y: 1, label: 'Your application', sub: 'enforcement point', kind: 'service', note: 'Before doing the work it asks Verified Permissions. **It must enforce the answer.**' },
                { id: 'avp', x: 3, y: 1, label: 'Verified Permissions', sub: 'policy store (Cedar)', kind: 'gate', note: 'Evaluates Cedar policies. **Default deny; an explicit forbid always wins** over any permit.' },
                { id: 'res', x: 2, y: 2, label: 'Data / resource', sub: 'documents, orders...', kind: 'store', note: 'Your application resource. Cedar sees it as an entity with attributes such as an owner.' },
              ],
              edges: [
                { from: 'u', to: 'idp', n: 1, label: 'sign in', say: 'The user **authenticates** with the identity source and receives a token.' },
                { from: 'u', to: 'app', n: 2, label: 'request + token', say: 'The user calls your application with the token.' },
                { from: 'app', to: 'avp', n: 3, label: 'IsAuthorized', say: 'The app sends **principal, action, resource and context** to Verified Permissions.' },
                { from: 'avp.t', to: 'app.t', style: 'ok', n: 4, label: 'ALLOW / DENY', mid: -52, say: 'Cedar evaluates the policies and returns a **decision**.' },
                { from: 'app', to: 'res', style: 'dash', n: 5, label: 'if allowed', say: 'Only on **ALLOW** does the app touch the data.' },
              ],
            },
          },
          {
            t: 'code', title: 'Two Cedar policies', lang: 'Cedar', caption: 'The first lets owners view their own documents. The second **forbids** everything when MFA was not used. Forbid always wins.',
            code: 'permit (\n  principal,\n  action == Action::"ViewDocument",\n  resource\n) when { resource.owner == principal };\n\nforbid (principal, action, resource)\nunless { context.mfaUsed == true };',
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'It is for **application-level** authorization. **IAM** controls access to AWS APIs and resources; Verified Permissions controls what users do **inside your app**.',
              'Cedar evaluation: **default deny**, a matching **permit** allows, a matching **forbid** overrides every permit.',
              'It supports **RBAC** (groups and roles) **and ABAC** (attributes) in the same policies.',
              '**Policy templates** let you grant per-user or per-resource access (for example, share one document) without writing a new policy by hand each time.',
              'An **identity source** (Cognito user pool or OIDC) lets you pass the token and authorize with **IsAuthorizedWithToken**.',
              'Multi-tenant apps: one **shared policy store** with a tenant attribute is simpler; a **policy store per tenant** gives stronger isolation and per-tenant policies but more to manage.',
              'AWS Verified Access also uses **Cedar** for its access policies.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['A SaaS app needs per-tenant, per-document permission rules that auditors can read, outside the code', '**Amazon Verified Permissions** with Cedar policies.'],
              ['Users sign in with Cognito and the app must check what each user may do with each record', 'Cognito for **authentication**, Verified Permissions (**IsAuthorizedWithToken**) for **authorization**.'],
              ['A document owner shares one file with one colleague without editing the policy set', 'A **policy template** linked to that user and that document.'],
              ['One rule must always block access when the request did not use MFA, whatever other rules say', 'A Cedar **forbid** policy: forbid overrides every permit.'],
              ['Control who can call s3:GetObject in the AWS account', '**IAM** policies. Verified Permissions is not for AWS API access.'],
              ['Strong isolation of authorization policies between customers in a multi-tenant app', 'A **separate policy store per tenant** (at the price of more administration).'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Verified Permissions authenticates users', 'It only **authorizes**. Cognito or another identity source authenticates.'],
              ['It blocks requests by itself', 'It returns a decision. Your **application enforces** it.'],
              ['It replaces IAM policies for AWS resources', 'IAM still governs AWS API access. This is for **your app**.'],
              ['Any permit wins over a forbid', '**Forbid always wins**, and no matching policy means **deny**.'],
              ['Cognito groups are enough for fine-grained, resource-level rules', 'Groups and scopes are coarse. Per-resource and attribute rules need a policy engine such as Cedar.'],
            ],
          },
          {
            t: 'compare', title: 'IAM vs Verified Permissions', cols: ['', 'IAM policies', 'Verified Permissions (Cedar)'], hl: 2, rows: [
              ['Protects', 'AWS APIs and AWS resources', '**Your application** and its data'],
              ['Principals', 'IAM users, roles, federated sessions', 'Your **app users** (from Cognito/OIDC)'],
              ['Language', 'IAM JSON policy', '**Cedar**'],
              ['Who enforces', 'AWS service', '**Your application** (calls IsAuthorized)'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "Amazon Verified Permissions"'], sections: ['Policy stores and schema', 'Cedar policy language', 'Identity sources', 'IsAuthorized and IsAuthorizedWithToken'] },
        ],
      },

      /* ------------------------------------------------------------ ABAC */
      {
        id: 'd4-abac', title: 'ABAC: access control with tags (and RBAC compared)', difficulty: 3, gap: true,
        summary: 'Match tags on the person to tags on the resource, so one policy covers every project and new resources need no policy edits.',
        tags: ['ABAC', 'RBAC', 'tags', 'session tags', 'aws:PrincipalTag', 'aws:ResourceTag'],
        blocks: [
          {
            t: 'overview',
            what: '**Attribute-based access control (ABAC)** grants access by comparing **tags** (attributes) on the **principal** with tags on the **resource**. Instead of one policy per team or project, you write one policy that says "you may act on a resource whose `project` tag equals your own `project` tag". **Role-based access control (RBAC)** is the older style: one role or policy set per job function.',
            why: 'With RBAC, every new project needs new roles and policy edits, and policies hit size limits. With ABAC the policy stays the same; you just tag new people and resources correctly, so it scales and keeps least privilege.',
            how: [
              'Decide the tag keys that express ownership (for example `project` or `team`) and apply them to **resources** and **principals**.',
              'Principal tags come from the **IAM user or role tags**, or from **session tags** passed when someone federates or assumes a role.',
              'Write a policy with a **condition** comparing `aws:ResourceTag/key` to `${aws:PrincipalTag/key}`.',
              'On create, require the right tag using `aws:RequestTag/key` and control which tag keys may be set with `aws:TagKeys`.',
              'Lock down **who may change tags**, because whoever can edit a tag can change access.',
            ],
            recall: 'ABAC = tags on people matched to tags on things: aws:PrincipalTag equals aws:ResourceTag, enforce tags at creation with RequestTag, and protect the tags themselves.',
            terms: [
              ['Principal tag', 'A tag on the user or role (or a session tag) that identifies the caller'],
              ['Session tag', 'A tag passed at sign-in or AssumeRole that lasts for that session only'],
              ['Resource tag', 'A tag on the thing being accessed, such as an EC2 instance or an S3 bucket'],
              ['Request tag', 'A tag included in the create or tag call itself (`aws:RequestTag`)'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 4.2.2) and AWS documentation. Not every service or action supports tag-based conditions: check the **Authorization based on tags** column in the service authorization reference.' },
          {
            t: 'diagram', title: 'One policy, any project', caption: 'The same policy lets Alice reach only the instances tagged with **her** project. No policy change when a new project appears.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'idp', x: 0, y: 1, label: 'Identity provider', sub: 'sends project=blue', kind: 'actor', icon: '🪪', note: 'With SAML or OIDC the IdP can send an attribute that becomes a **session tag**. With IAM Identity Center, use **attributes for access control**.' },
                { id: 'role', x: 1.5, y: 1, label: 'Role session', sub: 'PrincipalTag project=blue', kind: 'd4', note: 'The trust policy must allow **sts:TagSession**, otherwise passing session tags fails.' },
                { id: 'pol', x: 3, y: 1, label: 'ABAC policy', sub: 'ResourceTag = PrincipalTag', kind: 'gate', note: 'Condition: `aws:ResourceTag/project` equals `${aws:PrincipalTag/project}`. **One policy** for every project.' },
                { id: 'ok', x: 4, y: 0, label: 'EC2 project=blue', sub: 'allowed', kind: 'ok', note: 'Tags match, so the action is allowed.' },
                { id: 'no', x: 4, y: 2, label: 'EC2 project=red', sub: 'implicit deny', kind: 'danger', note: 'Tags differ, so no Allow applies: **implicit deny**.' },
              ],
              edges: [
                { from: 'idp', to: 'role', n: 1, label: 'session tag', say: 'The sign-in carries a **tag** such as `project=blue`.' },
                { from: 'role', to: 'pol', n: 2, label: 'calls an API', say: 'The session calls an API; IAM evaluates the policy **condition**.' },
                { from: 'pol', to: 'ok', n: 3, style: 'ok', label: 'tags match', say: 'The resource tag equals the principal tag, so the **Allow applies**.' },
                { from: 'pol', to: 'no', style: 'danger dash', label: 'tags differ', say: 'A different project tag means the Allow does not match: **implicit deny**.' },
              ],
            },
          },
          {
            t: 'code', title: 'The core ABAC policy', lang: 'JSON', caption: 'Start and stop only instances whose `project` tag equals your own `project` tag.',
            code: '{\n  "Effect": "Allow",\n  "Action": ["ec2:StartInstances", "ec2:StopInstances"],\n  "Resource": "arn:aws:ec2:*:*:instance/*",\n  "Condition": { "StringEquals": {\n    "aws:ResourceTag/project": "${aws:PrincipalTag/project}"\n  } }\n}',
          },
          {
            t: 'compare', title: 'The tag condition keys', cols: ['Key', 'Looks at', 'Use it to'], hl: 0, rows: [
              ['`aws:PrincipalTag/key`', 'Tag on the **caller** (user, role or session)', 'Say who the caller belongs to'],
              ['`aws:ResourceTag/key`', 'Tag on the **existing resource**', 'Protect or allow existing resources'],
              ['`aws:RequestTag/key`', 'Tag **sent in the request**', 'Force tags when resources are created or tagged'],
              ['`aws:TagKeys`', 'The **list of tag keys** in the request', 'Restrict which tag keys may be set'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              '**RBAC** scales by adding roles and policies; **ABAC** scales by adding **tags**.',
              'Passing **session tags** (AssumeRole, SAML, OIDC) needs **sts:TagSession** in the role trust policy.',
              '**Transitive** session tags carry through role chaining; other session tags do not.',
              'Combine `ResourceTag` with `RequestTag` so people can only create resources tagged with their own project.',
              'Deny changes to the tags that control access (`ec2:CreateTags`, `ec2:DeleteTags`, `tag:TagResources`) for everyone who should not edit them, or users can **re-tag their way** into access.',
              'Not all services support tag-based conditions, and some actions cannot be restricted by resource tag.',
              'IAM Identity Center can map **IdP attributes** to session tags for ABAC.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Developers on many projects should touch only their own project resources, without a new policy per project', '**ABAC**: one policy comparing `aws:ResourceTag/project` with `${aws:PrincipalTag/project}`.'],
              ['Pass the employee department from the corporate IdP into AWS permissions', 'A **session tag** from SAML or OIDC attributes (needs **sts:TagSession**), or Identity Center attributes for access control.'],
              ['Make sure new EC2 instances are always created with the creator\'s project tag', 'Allow create only when `aws:RequestTag/project` equals `${aws:PrincipalTag/project}`.'],
              ['Users must not be able to change a tag to gain access', 'Deny tag edit actions on the access-controlling tag keys, and limit `aws:TagKeys`.'],
              ['A role is assumed through a chain and the tag must survive each hop', 'Mark the session tag as **transitive**.'],
              ['The team grows to hundreds of projects and policies hit the size limit', 'Move from per-project role policies (RBAC) to **ABAC**.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['ABAC works the same for every AWS service', 'Only services and actions that support **tag condition keys**. Check each one.'],
              ['Anyone can safely edit tags', 'Whoever can edit the tag controls the access. **Protect tag-change permissions**.'],
              ['Session tags need no extra permission', 'The trust policy must allow **sts:TagSession**.'],
              ['`aws:ResourceTag` works on a create call', 'The resource does not exist yet. Use **`aws:RequestTag`** for creation.'],
              ['ABAC removes the need for least privilege thinking', 'The actions allowed still need to be minimal; tags only scope **which resources**.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "What is ABAC for AWS?" and "Passing session tags in AWS STS"'], sections: ['Tag condition keys', 'Session tags', 'ABAC with IAM Identity Center'] },
        ],
      },
    ],

    quiz: [
      {
        q: 'An analytics server in a company data center must read objects from an S3 bucket. The security team will not allow long-lived access keys. The company already operates its own internal certificate authority. Which solution meets this with the **least** long-term credential exposure?',
        opts: ['Create an IAM user for the server and rotate its access key every 90 days', 'Configure IAM Roles Anywhere with a trust anchor for the internal CA and use the credential helper on the server', 'Create an IAM role and copy its temporary credentials onto the server each morning', 'Use an EC2 instance profile on the server'],
        ans: [1],
        explain: 'Roles Anywhere exchanges a certificate signed by a trusted CA for temporary role credentials, and works with an external CA via the trust anchor. An IAM user key is still long-lived and needs rotation. Copying temporary credentials by hand is fragile and unsafe. Instance profiles only exist on EC2.',
        topic: 'd4-roles-anywhere',
      },
      {
        q: 'Which TWO statements about IAM Roles Anywhere are correct?',
        opts: ['The workload private key is uploaded to AWS so the service can sign requests', 'The role trust policy must allow the Roles Anywhere service principal to assume the role', 'It issues long-lived access keys that are stored on the server', 'A profile selects which roles can be assumed and can add a session policy', 'It is the recommended way to give an EC2 instance access to S3'],
        ans: [1, 3],
        explain: 'The role trust policy must permit the Roles Anywhere service principal, and the profile lists allowed roles and can narrow the session. The private key never leaves the workload. The credentials are temporary. EC2 should use an instance profile.',
        topic: 'd4-roles-anywhere',
      },
      {
        q: 'A server that used Roles Anywhere was stolen from a data center. The security team wants to stop it getting credentials immediately without touching other servers. What should they do?',
        opts: ['Delete the trust anchor', 'Revoke the server certificate and import the updated certificate revocation list', 'Rotate the root account password', 'Remove all roles from the profile'],
        ans: [1],
        explain: 'Revoking only that certificate (and importing the CRL) blocks that workload. Deleting the trust anchor or emptying the profile would cut off every server that uses them. The root password is unrelated.',
        topic: 'd4-roles-anywhere',
      },
      {
        q: 'A web application authenticates users with an Amazon Cognito user pool. Each user may edit only documents they own, and administrators may edit any document. The company wants the rules stored as readable policies outside application code. What should the architect use?',
        opts: ['IAM policies attached to the Cognito user pool', 'Amazon Verified Permissions with Cedar policies, called by the application with the user token', 'Cognito app client scopes only', 'AWS WAF rules that inspect the document owner header'],
        ans: [1],
        explain: 'Verified Permissions evaluates Cedar policies for application-level, attribute-based rules, and the app calls it with the token. IAM policies protect AWS APIs, not app records. Scopes are too coarse for per-document rules. WAF is not an authorization engine.',
        topic: 'd4-verified-permissions',
      },
      {
        q: 'In Amazon Verified Permissions, one Cedar policy permits an action for a user and another policy forbids the same action in the same request. What is the result?',
        opts: ['ALLOW, because permit is evaluated first', 'DENY, because a matching forbid overrides any permit', 'It depends on the policy creation date', 'An error is returned because policies conflict'],
        ans: [1],
        explain: 'Cedar is default deny and an explicit forbid always wins over permit policies, much like an explicit Deny in IAM. Order and creation date do not matter, and conflicts are not an error.',
        topic: 'd4-verified-permissions',
      },
      {
        q: 'A company runs a multi-tenant application using Verified Permissions. Some customers contractually require that their authorization policies are strongly isolated from other customers. Which design fits best?',
        opts: ['One shared policy store with a tenant attribute for every customer', 'A separate policy store for each tenant', 'Store tenant policies in an S3 bucket and read them in code', 'Use a single IAM role per tenant'],
        ans: [1],
        explain: 'A policy store per tenant gives the strongest isolation and tenant-specific policies, at the cost of more administration. A shared store is simpler but shares one policy space. S3 and IAM roles are not the policy engine.',
        topic: 'd4-verified-permissions',
      },
      {
        q: 'A company has 200 project teams. Developers must only manage EC2 instances that belong to their own project. New projects appear weekly and the team wants to avoid editing policies each time. Which approach is best?',
        opts: ['One IAM role and policy per project listing instance IDs', 'ABAC: tag instances and principals with a project tag and allow actions when aws:ResourceTag/project equals ${aws:PrincipalTag/project}', 'Put all developers in one group with ec2:* on all resources', 'Use a permissions boundary that lists every instance ARN'],
        ans: [1],
        explain: 'ABAC scales with tags: one policy matches the principal project tag to the resource project tag, so new projects need only correct tagging. Per-project roles and ARN lists need constant edits. A broad ec2:* grant breaks least privilege.',
        topic: 'd4-abac',
      },
      {
        q: 'Federated users sign in through a SAML identity provider that sends a Department attribute. The company wants to use it as a principal tag in IAM policies. Which TWO things are required?',
        opts: ['The role trust policy must allow sts:TagSession', 'The attribute is sent as a PrincipalTag attribute in the SAML assertion', 'An IAM user must be created per employee', 'The Department tag must be added to the root account', 'Transitive tags must be disabled'],
        ans: [0, 1],
        explain: 'Session tags from SAML are passed as PrincipalTag attributes and the role trust policy must permit sts:TagSession. No IAM users are needed, root account tags are irrelevant, and transitive tags only matter for role chaining.',
        topic: 'd4-abac',
      },
      {
        q: 'An ABAC policy lets developers act on resources whose project tag equals their own project tag. A developer discovers they also have permission to change tags on any resource and starts re-tagging resources from another project. What is the underlying problem?',
        opts: ['ABAC does not work with EC2', 'The permission to edit the access-controlling tags was not restricted', 'Session tags expired', 'The role trust policy was too strict'],
        ans: [1],
        explain: 'Whoever can edit the tag that controls access can change who has access. Tag-editing permissions on those keys must be denied or tightly scoped. ABAC works with EC2, and the other options do not cause this.',
        topic: 'd4-abac',
      },
    ],

    flashcards: [
      { q: 'Roles Anywhere: what are the three configuration pieces?', a: 'A **trust anchor** (the CA that signs workload certificates), a **profile** (which roles, session policy, duration) and the IAM **role** with a trust policy for the Roles Anywhere service principal.', topic: 'd4-roles-anywhere' },
      { q: 'Roles Anywhere: what does the credential helper do?', a: 'It **signs** the request with the workload private key, sends it with the certificate and returns temporary credentials. The key never leaves the workload.', topic: 'd4-roles-anywhere' },
      { q: 'Roles Anywhere: how do you cut off one compromised workload?', a: '**Revoke its certificate** and import the CRL (or disable the profile or trust anchor if you want to stop everyone).', topic: 'd4-roles-anywhere' },
      { q: 'Roles Anywhere: which condition keeps a role usable only by your trust anchor?', a: 'An **aws:SourceArn** condition set to the trust anchor ARN in the role trust policy.', topic: 'd4-roles-anywhere' },
      { q: 'Verified Permissions: what language and what default?', a: '**Cedar**. **Default deny**; a matching **permit** allows; a matching **forbid** overrides.', topic: 'd4-verified-permissions' },
      { q: 'Verified Permissions vs IAM: what does each protect?', a: 'IAM protects **AWS APIs and resources**. Verified Permissions protects **your application** and its data for app users.', topic: 'd4-verified-permissions' },
      { q: 'Verified Permissions: which API call does the app make, and who enforces the answer?', a: '**IsAuthorized** (or **IsAuthorizedWithToken**). The **application** enforces the ALLOW or DENY.', topic: 'd4-verified-permissions' },
      { q: 'Verified Permissions: what is a policy template for?', a: 'A parameterised policy linked to specific principals and resources, for example sharing one document with one user.', topic: 'd4-verified-permissions' },
      { q: 'ABAC: the core IAM condition?', a: '`aws:ResourceTag/key` equals `${aws:PrincipalTag/key}`.', topic: 'd4-abac' },
      { q: 'ABAC: which key enforces tags at creation time?', a: '**aws:RequestTag/key** (with **aws:TagKeys** to limit which keys may be set).', topic: 'd4-abac' },
      { q: 'ABAC: what permission must a trust policy contain to accept session tags?', a: '**sts:TagSession**.', topic: 'd4-abac' },
      { q: 'ABAC: what is the biggest security risk?', a: 'Users who can **edit the access-controlling tags** can change their own access. Restrict tag-edit permissions.', topic: 'd4-abac' },
    ],
  });
})();
