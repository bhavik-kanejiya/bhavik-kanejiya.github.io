/* ============================================================
   D3 gap topics (exam guide skills 3.1.2, 3.2.1, 3.2.3, 3.2.6, 3.3.3) — NOT in the owner's notes:
   AWS Verified Access, EC2 Image Builder, container security (ECR/ECS/EKS),
   Amazon Q Developer + CodeGuru Security, and app-layer edge extras (S3 CORS,
   CloudFront response headers, WAF Bot Control / ATP, AWS IoT Core policies).
   Written from the SCS-C03 exam guide and AWS documentation; kept conservative.
   Extends the domain registered by d3-infrastructure.js (extendDomain only).
   ============================================================ */
(function () {
  'use strict';

  SCS.extendDomain({
    id: 'd3',
    topics: [
      /* ------------------------------------------------------------ VERIFIED ACCESS */
      {
        id: 'd3-verified-access', title: 'AWS Verified Access: zero-trust access without a VPN', difficulty: 2, gap: true,
        summary: 'Per-request access to private web apps using the user identity and device health, instead of putting people on the network.',
        tags: ['Verified Access', 'zero trust', 'Cedar', 'trust provider', 'no VPN'],
        blocks: [
          {
            t: 'overview',
            what: '**AWS Verified Access** gives employees and contractors access to **private applications** without a VPN. Every request is checked against **who the user is** (an identity provider) and **how healthy the device is** (a device trust provider) using **Cedar access policies**. The application stays private; users never join the network.',
            why: 'A VPN gives a signed-in user a path to a whole network, so one stolen laptop can reach a lot. Verified Access follows **zero trust**: nothing is trusted because of where it connects from, and each request to each application is evaluated on its own.',
            how: [
              'You create a **Verified Access instance** and attach one or more **trust providers**: an identity provider (IAM Identity Center or any OIDC provider) and optionally a device provider.',
              'You group applications into **groups** and create **endpoints** that point at a load balancer or a network interface in your VPC.',
              'You write **Cedar access policies** at group level, endpoint level, or both, using identity claims and device posture.',
              'A user opens the application URL; Verified Access authenticates them and collects the device context.',
              'It evaluates the policies for that request and forwards it to the private application only on **allow**. Access logs record every decision.',
            ],
            recall: 'Verified Access = VPN-less, per-request zero-trust access to private web apps using identity plus device posture and Cedar policies; Client VPN is network-level, Verified Access is application-level.',
            terms: [
              ['Trust provider', 'The source of identity or device-health data that policies use'],
              ['Endpoint', 'The entry point for one application, pointing at an ALB, NLB or network interface'],
              ['Access policy', 'A Cedar policy that decides allow or deny for each request'],
              ['Zero trust', 'No implicit trust from network location; verify every request'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skills 3.3.3 and 5.1.2) and AWS documentation, kept conservative. Newer endpoint types for non-HTTP resources exist: check the **Verified Access user guide** for the current list.' },
          {
            t: 'diagram', title: 'One request, checked on identity and device', caption: 'Nothing joins the network. The application only receives the request after the policy says **allow**.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 2, y: 0, w: 3, h: 3, kind: 'vpc', label: 'Your VPC' }],
              nodes: [
                { id: 'user', x: 0, y: 1, label: 'User + device', sub: 'browser, no VPN', kind: 'actor', icon: '💻', note: 'The user needs only a **browser**. No VPN client, no network route into the VPC.' },
                { id: 'idp', x: 1, y: 0, label: 'Identity provider', sub: 'Identity Center / OIDC', kind: 'd4', note: 'The **identity trust provider**. Supplies user claims such as group and email.' },
                { id: 'dev', x: 1, y: 2, label: 'Device trust', sub: 'CrowdStrike / Jamf...', kind: 'd4', note: 'The optional **device trust provider** reports posture (managed, patched, disk encrypted).' },
                { id: 'va', x: 2, y: 1, label: 'Verified Access', sub: 'endpoint + Cedar policy', kind: 'gate', note: 'Evaluates the **access policy** for **each request**. Policies can sit on the **group** and on the **endpoint**; both must allow.' },
                { id: 'app', x: 4, y: 1, label: 'Private app', sub: 'behind ALB / ENI', kind: 'service', note: 'No public IP needed. The endpoint points at an **internal load balancer or network interface**.' },
              ],
              edges: [
                { from: 'user', to: 'va', n: 1, label: 'HTTPS request', say: 'The user opens the application name in a browser.' },
                { from: 'idp', to: 'va', n: 2, label: 'who is this?', say: 'The **identity provider** authenticates the user and supplies **claims**.' },
                { from: 'dev', to: 'va', n: 3, label: 'device health', say: 'The **device provider** reports the posture of the device.' },
                { from: 'va', to: 'app', n: 4, style: 'ok', label: 'allow only', say: 'The **Cedar policy** is evaluated. Only on **allow** is the request forwarded to the private application.' },
              ],
            },
          },
          {
            t: 'compare', title: 'Verified Access vs Client VPN vs bastion', cols: ['', 'Verified Access', 'Client VPN', 'Bastion host'], hl: 1, rows: [
              ['Level', '**Application** (per request)', 'Network (subnets)', 'Host (SSH/RDP)'],
              ['Uses device posture', '**Yes**, via device trust provider', 'No (certificate or user only)', 'No'],
              ['User needs a client', '**Browser only** (for web apps)', 'VPN client', 'SSH client'],
              ['Typical use', 'Internal web apps for remote workforce', 'Broad network access', 'Admin access to servers'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Policies are written in **Cedar** (the same language as Verified Permissions).',
              'Identity trust providers: **IAM Identity Center** or an **OIDC** provider. Device trust providers are third-party (for example CrowdStrike, Jamf, JumpCloud).',
              '**AWS WAF** can be associated with a Verified Access instance for application-layer filtering.',
              'Access **logs** can go to CloudWatch Logs, S3 or Kinesis Data Firehose, and include the identity and device context for each decision.',
              'A custom domain for an endpoint needs an **ACM certificate**.',
              'Verified Access also appears in the guide under finding **unnecessary network access** (3.3.5) and **secure private access** (5.1.2).',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Remote employees need internal web apps; the company wants no VPN and checks of device health on every request', '**AWS Verified Access** with identity and device trust providers.'],
              ['Contractors may use one internal application only when signed in through the corporate IdP', 'A Verified Access **endpoint** with a Cedar policy on identity claims.'],
              ['Every access decision must be logged with user and device context', 'Verified Access **access logs** to CloudWatch Logs, S3 or Firehose.'],
              ['Remote staff need broad access to many subnets and non-web protocols', '**Client VPN** (network-level), not Verified Access.'],
              ['Filter SQL injection on traffic reaching a Verified Access application', 'Associate **AWS WAF** with the Verified Access instance.'],
              ['The internal application must not have a public IP address', 'Point the Verified Access **endpoint** at an **internal** load balancer or network interface.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Verified Access is a VPN replacement for all traffic', 'It is **application-level** access (mainly web apps). For network-wide access use Client VPN or Site-to-Site VPN.'],
              ['Authentication alone is enough', 'The **policy** decides. A signed-in user can still be denied by device or claim rules.'],
              ['The application must be exposed to the internet', 'The app stays **private**; only the Verified Access endpoint is reachable.'],
              ['Policies are IAM JSON', 'They are **Cedar** policies.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "AWS Verified Access"'], sections: ['Trust providers', 'Endpoints and groups', 'Access policies (Cedar)', 'Logging'] },
        ],
      },

      /* ------------------------------------------------------------ IMAGE BUILDER */
      {
        id: 'd3-image-builder', title: 'EC2 Image Builder: hardened golden images on a pipeline', difficulty: 2, gap: true,
        summary: 'Automate building, hardening, testing and distributing AMIs and container images, so you replace instances instead of patching them by hand.',
        tags: ['Image Builder', 'golden AMI', 'STIG', 'pipeline', 'hardening'],
        blocks: [
          {
            t: 'overview',
            what: '**EC2 Image Builder** is a managed service that **builds, tests and distributes** machine images (**AMIs**) and **container images** on a schedule or trigger. A pipeline starts from a base image, applies **components** (hardening, agents, patches), runs **tests**, and publishes the result to the Regions and accounts you choose. It is a **prevent / hardening** tool for compute.',
            why: 'Hand-built servers drift and miss patches. A pipeline produces the same **hardened golden image** every time, with security settings and agents baked in, so new instances start secure and old ones are replaced rather than repaired.',
            how: [
              'An **image recipe** names the **base image** and the ordered **components** to apply (OS updates, hardening such as STIG, your agents).',
              'An **infrastructure configuration** says where the temporary build instance runs: instance type, subnet, security group and an **instance profile** role.',
              'The pipeline launches the build instance, runs the components with **Systems Manager**, then runs **test** components on a test instance.',
              'It can scan the result with **Amazon Inspector** before release.',
              'A **distribution configuration** copies the AMI to chosen Regions and accounts, encrypts it with a **KMS key** and sets launch permissions.',
            ],
            recall: 'Image Builder = pipeline that builds, hardens (hardening components such as STIG), tests and distributes encrypted golden AMIs; patch by rebuilding the image, not by logging in.',
            terms: [
              ['Golden image', 'An approved, hardened machine image that every instance is launched from'],
              ['Component', 'A reusable YAML document with build or test steps'],
              ['Recipe', 'Base image plus the list of components'],
              ['Infrastructure configuration', 'The VPC settings and role used by the temporary build instance'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 3.2.1) and AWS documentation, kept conservative. Check the exact names of the AWS-managed hardening components in the **EC2 Image Builder user guide**.' },
          {
            t: 'diagram', title: 'From base image to distributed golden AMI', caption: 'The temporary build and test instances are created and **terminated by the service**. Only the final image remains.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'rec', x: 0, y: 1, label: 'Recipe', sub: 'base image + components', kind: 'd3', note: 'The recipe holds the **base image** and the **ordered components**: for example OS updates, hardening components such as STIG, the CloudWatch agent.' },
                { id: 'inf', x: 1, y: 0, label: 'Infrastructure config', sub: 'subnet · SG · role', kind: 'gate', note: 'Controls the **build instance**: instance type, subnet, security group and the **instance profile**. The role needs the Image Builder and **Systems Manager** managed policies.' },
                { id: 'bld', x: 1, y: 1, label: 'Build', sub: 'components via SSM', kind: 'service', note: 'Components run on the temporary instance through **Systems Manager**, so the SSM agent and role must work.' },
                { id: 'tst', x: 2, y: 1, label: 'Test', sub: 'validate the image', kind: 'service', note: 'Test components check that the hardening and the application work before the image is released.' },
                { id: 'scn', x: 3, y: 1, label: 'Inspector scan', sub: 'optional', kind: 'warn', note: 'Scan the output image for known vulnerabilities before you distribute it.' },
                { id: 'ami', x: 4, y: 1, label: 'Encrypted AMI', sub: 'Regions + accounts', kind: 'store', note: 'The **distribution configuration** copies to Regions, **encrypts with a KMS key** and sets launch permissions. Cross-account use needs the key shared too.' },
              ],
              edges: [
                { from: 'rec', to: 'bld', n: 1, label: 'start build', say: 'The pipeline starts from the **recipe**: base image plus components.' },
                { from: 'inf', to: 'bld', style: 'dash', label: 'where to run' },
                { from: 'bld', to: 'tst', n: 2, label: 'then test', say: 'After the build components, the **test** components validate the image.' },
                { from: 'tst', to: 'scn', n: 3, label: 'scan', say: 'An **Inspector** scan can gate the release.' },
                { from: 'scn', to: 'ami', n: 4, label: 'distribute', say: 'The **distribution configuration** publishes the encrypted AMI to the chosen Regions and accounts.' },
              ],
            },
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'Output is an **AMI** or a **container image** (pushed to ECR).',
              'Hardening comes from **components**; AWS provides managed ones (including **STIG** hardening) and you can write your own in YAML, for example to apply CIS benchmark settings.',
              'The build instance is managed through **Systems Manager**: no SSH, no inbound ports needed.',
              'A pipeline can run on a **schedule**, manually, or when the **base image is updated**.',
              'Encrypt the output AMI with a **customer managed KMS key** and share the key to accounts that launch it.',
              '**Lifecycle policies** can deprecate and delete old images so stale, unpatched AMIs are not launched.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Every instance must launch from an approved, CIS-hardened image that is rebuilt monthly with the latest patches', '**EC2 Image Builder** pipeline on a schedule with hardening components.'],
              ['A new patched base AMI is published and dependent images should be rebuilt automatically', 'An Image Builder pipeline set to run when the **base image updates**.'],
              ['Share a hardened AMI with other accounts in the organization, encrypted', '**Distribution configuration** with a KMS key and launch permissions; share the key too.'],
              ['Scan the image for vulnerabilities before it is released', 'Enable **Amazon Inspector** scanning on the Image Builder pipeline.'],
              ['Patch running instances in place vs rebuild the image', 'Prefer **rebuild and replace** with Image Builder; use **Patch Manager** for in-place patching of long-lived fleets.'],
              ['Build fails because commands never run on the build instance', 'Check the **instance profile** and **SSM agent** connectivity of the infrastructure configuration.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Image Builder patches running instances', 'It builds **new images**. Patching running instances is **Patch Manager**.'],
              ['A golden image is built once', 'Rebuild on a schedule or trigger or it goes stale and unpatched.'],
              ['The build instance needs open SSH', 'It is driven through **Systems Manager**; no inbound access.'],
              ['Sharing an encrypted AMI only needs launch permission', 'The **KMS key** must be shared with the target account as well.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "EC2 Image Builder"'], sections: ['Image pipelines and recipes', 'Components', 'Distribution settings', 'Image scanning'] },
        ],
      },

      /* ------------------------------------------------------------ CONTAINERS */
      {
        id: 'd3-containers', title: 'Container security: ECR, ECS and EKS', difficulty: 3, gap: true,
        summary: 'Scan images, give each workload its own role, keep secrets out of the image, and watch the cluster.',
        tags: ['ECR', 'ECS', 'EKS', 'Fargate', 'IRSA', 'Pod Identity', 'task role'],
        blocks: [
          {
            t: 'overview',
            what: 'Container workloads on AWS run on **Amazon ECS** or **Amazon EKS** (Kubernetes), on EC2 or **Fargate**, and pull images from **Amazon ECR**. Securing them means: **scanning images**, giving each workload a **least-privilege role** (not the node role), handling **secrets** properly, **limiting who can reach the cluster API**, and **logging and monitoring** runtime behaviour.',
            why: 'A container image can ship known vulnerabilities, and a compromised container that inherits the host or node role could reach everything that role can. Per-workload roles and image scanning keep a single bad container from becoming an account-wide problem.',
            how: [
              'Build the image and push it to **ECR**. Turn on **scanning** (enhanced scanning uses Amazon Inspector) and **tag immutability**.',
              'Run it on ECS or EKS. On ECS give the task a **task role**; on EKS give the service account a role with **IRSA** or **EKS Pod Identity**.',
              'Keep secrets in **Secrets Manager** or **Parameter Store** and inject them at runtime; never bake them into the image.',
              'Restrict the **cluster endpoint** and use security groups or network policies to limit pod and task traffic.',
              'Turn on logs and detection: **EKS control plane logs**, **GuardDuty** EKS audit and runtime monitoring, and CloudTrail.',
            ],
            recall: 'Scan the image in ECR, give each task or pod its own role (task role, IRSA or Pod Identity), keep secrets out of images, lock the API endpoint, and watch with control-plane logs plus GuardDuty.',
            terms: [
              ['Task role (ECS)', 'The role the application code inside the container uses'],
              ['Task execution role (ECS)', 'The role ECS itself uses to pull the image, write logs and fetch secrets'],
              ['IRSA / Pod Identity (EKS)', 'Ways to give a Kubernetes service account its own IAM role'],
              ['Fargate', 'Serverless compute for containers: no nodes to patch or harden'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skills 3.2.1 to 3.2.3) and AWS documentation, kept conservative. EKS **encryption** of secrets and in-transit options are already covered in the D5 topic on DynamoDB, EMR, EKS and SageMaker.' },
          {
            t: 'diagram', title: 'A container from build to running safely', caption: 'Each arrow is a control: scan, pull with the **execution** role, call AWS with the **task/pod** role, fetch secrets at runtime.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'ci', x: 0, y: 1, label: 'CI build', sub: 'image', kind: 'actor', icon: '🔨', note: 'Build pipeline. Add image and code scanning here too (see the Q Developer and CodeGuru topic).' },
                { id: 'ecr', x: 1, y: 1, label: 'Amazon ECR', sub: 'immutable tags + scan', kind: 'store', note: '**Repository policy**, **tag immutability**, **lifecycle policies**, encryption (KMS optional) and **scanning**: basic, or **enhanced** (Amazon Inspector, continuous).' },
                { id: 'insp', x: 1, y: 0, label: 'Inspector', sub: 'enhanced scanning', kind: 'd1', note: '**Continuous** vulnerability scanning of OS and language packages in images, and re-scan when new CVEs are published.' },
                { id: 'run', x: 2, y: 1, label: 'ECS / EKS workload', sub: 'task or pod', kind: 'service', note: 'Runs on EC2 or **Fargate**. On Fargate each task has its own isolation boundary and you manage no hosts.' },
                { id: 'role', x: 3, y: 0, label: 'Workload role', sub: 'task role / IRSA / Pod Identity', kind: 'key', note: '**Per workload**. Do not rely on the node or container-instance role for application permissions.' },
                { id: 'sec', x: 3, y: 2, label: 'Secrets Manager', sub: 'injected at runtime', kind: 'key', note: 'ECS task definitions can reference secrets; EKS can use the Secrets Store CSI driver. **Never** bake secrets into the image or plain environment variables in the task definition.' },
                { id: 'gd', x: 4, y: 1, label: 'GuardDuty', sub: 'audit + runtime', kind: 'd1', note: '**EKS audit log monitoring** and **runtime monitoring** (also ECS and Fargate) detect suspicious container behaviour.' },
              ],
              edges: [
                { from: 'ci', to: 'ecr', n: 1, label: 'push image', say: 'The pipeline pushes the image. **Immutable tags** stop a tag being silently replaced.' },
                { from: 'ecr', to: 'insp', n: 2, label: 'scan', say: '**Enhanced scanning** with Inspector reports vulnerabilities, continuously.' },
                { from: 'ecr', to: 'run', n: 3, label: 'pull image', say: 'ECS uses the **task execution role** to pull the image; on EKS the **node role** pulls it. Either way the repository policy and IAM permissions must allow the pull.' },
                { from: 'role', to: 'run', n: 4, label: 'AWS API calls', say: 'The application gets credentials from its **own** role, scoped to what that one workload needs.' },
                { from: 'sec', to: 'run', n: 5, label: 'secret at run', say: '**Secrets** are fetched at runtime, not stored in the image.' },
                { from: 'gd', to: 'run', style: 'dash', label: 'watches' },
              ],
            },
          },
          {
            t: 'compare', title: 'Who gets which role', cols: ['Platform', 'App permissions', 'Infrastructure permissions'], hl: 1, rows: [
              ['**ECS**', '**Task role** (code in the container)', '**Task execution role** (pull image, logs, secrets); container instance role for EC2 hosts'],
              ['**EKS**', '**IRSA** or **EKS Pod Identity** per service account', 'Node role (kubelet, image pull); cluster role for the control plane'],
              ['**Fargate**', 'Same task role or pod role', 'Execution role; no host to manage'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              '**ECR scanning**: *basic* scans on push or manually; *enhanced* uses **Amazon Inspector** for continuous scanning. Inspector also scans **Lambda** functions.',
              'ECR **cross-account pull** needs the **repository policy** to allow it, and the caller needs IAM permission to ECR.',
              '**Tag immutability** prevents overwriting a tag; use image **digests** to pin exactly what runs.',
              '**EKS control plane logging** has five types: API, audit, authenticator, controller manager and scheduler. They go to CloudWatch Logs and are **off by default**.',
              '**EKS cluster endpoint** can be public, public with restricted CIDRs, or **private only**.',
              '**Fargate** removes node patching and hardening; you still own the image and the roles.',
              'EKS **Kubernetes secrets** can be envelope-encrypted with a **KMS key**.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Find known CVEs in images in the registry, continuously, as new CVEs appear', '**ECR enhanced scanning** (Amazon Inspector).'],
              ['Each pod needs different AWS permissions and must not share the node role', '**IRSA** or **EKS Pod Identity**, one role per service account.'],
              ['An ECS container app needs to read one DynamoDB table', 'A **task role** with only that permission (not the execution or instance role).'],
              ['The ECS agent must pull the image and fetch a secret to start the task', 'The **task execution role** needs ECR pull and secret read permissions.'],
              ['Detect a reverse shell or crypto-miner inside a container', '**GuardDuty runtime monitoring** (EKS, ECS, Fargate).'],
              ['Audit who called the Kubernetes API and when', 'Enable **EKS control plane audit logs** to CloudWatch Logs.'],
              ['Reduce the chance of tampering with the Kubernetes API from the internet', 'Make the **cluster endpoint private** (or restrict public CIDRs).'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['The container instance or node role is fine for application permissions', 'That role is shared by **everything** on the host. Use a **task role / IRSA / Pod Identity**.'],
              ['Task role and task execution role are the same thing', 'The **execution** role is for ECS itself (pull, logs, secrets); the **task** role is for your code.'],
              ['Scanning an image once at build is enough', 'New CVEs appear later: use **continuous (enhanced) scanning**.'],
              ['Secrets belong in environment variables of the task definition in plain text', 'Reference **Secrets Manager or Parameter Store** instead.'],
              ['EKS audit logging is on by default', 'Control plane logs are **disabled by default**.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "Amazon ECR image scanning", "IAM roles for tasks (ECS)", "IAM roles for service accounts and EKS Pod Identity", "EKS control plane logging"'], sections: ['ECR scanning and repository policies', 'ECS task roles', 'EKS IRSA and Pod Identity', 'GuardDuty for containers'] },
        ],
      },

      /* ------------------------------------------------------------ CODE SECURITY */
      {
        id: 'd3-code-security', title: 'Amazon Q Developer and CodeGuru Security: scan code before it ships', difficulty: 2, gap: true,
        summary: 'Shift left: find vulnerabilities, hard-coded secrets and risky infrastructure code in the IDE and the pipeline.',
        tags: ['Q Developer', 'CodeGuru Security', 'SAST', 'secrets detection', 'shift left'],
        blocks: [
          {
            t: 'overview',
            what: '**Amazon CodeGuru Security** is a **static application security testing (SAST)** service: it scans source code for vulnerabilities (injection, weak crypto, path traversal) and **hard-coded secrets** and suggests fixes. **Amazon Q Developer** is an AI coding assistant that also runs **security scans** in the IDE and can propose code fixes. Both find problems **before** the code is deployed.',
            why: 'Fixing a flaw in code review costs far less than after release. Scanning in the editor and the CI/CD pipeline catches insecure code and leaked credentials early, which complements runtime tools such as Inspector and GuardDuty.',
            how: [
              'A developer writes code; **Q Developer** can scan the open project in the IDE and suggest fixes.',
              'The code is pushed to the repository and the **pipeline** runs a scan step (CodeGuru Security or Inspector code security).',
              'Findings list the **location, severity and a suggested fix**; the pipeline can fail the build on high severity.',
              'The developer fixes the code and re-scans.',
              'After release, **Inspector** and **GuardDuty** watch the running workloads.',
            ],
            recall: 'Q Developer and CodeGuru Security scan source code (SAST and secrets) in the IDE and pipeline to shift security left; Inspector scans deployed resources, GuardDuty watches runtime.',
            terms: [
              ['SAST', 'Static application security testing: analysing source code without running it'],
              ['Shift left', 'Move security checks earlier in the development process'],
              ['Hard-coded secret', 'A password or key written into code or config, which leaks when the repository is shared'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 3.2.6) and AWS documentation, kept conservative. AWS has been moving code scanning toward **Amazon Inspector code security**: check the current status of **CodeGuru Security** in the AWS documentation before relying on product details. The exam concept (shift-left code scanning) is stable.' },
          {
            t: 'diagram', title: 'Where code scanning sits', caption: 'Code scanners look at **source**; Inspector looks at **deployed** compute; GuardDuty looks at **behaviour**.',
            spec: {
              cols: 5, rows: 2,
              nodes: [
                { id: 'ide', x: 0, y: 0, label: 'IDE', sub: 'Q Developer scan', kind: 'd3', icon: '⌨️', note: 'Security scan of the project in the editor, with suggested fixes. Earliest, cheapest place to catch a flaw.' },
                { id: 'repo', x: 1, y: 0, label: 'Repository', sub: 'pull request', kind: 'store', note: 'Q Developer can also review code changes. Keep secrets out of the repository altogether.' },
                { id: 'ci', x: 2, y: 0, label: 'CI/CD scan', sub: 'CodeGuru Security', kind: 'gate', note: 'Runs SAST and **secrets detection** in the pipeline and can **fail the build** on high-severity findings.' },
                { id: 'dep', x: 3, y: 0, label: 'Deploy', sub: 'EC2 · ECR · Lambda', kind: 'service', note: 'The artifact runs on compute.' },
                { id: 'ins', x: 4, y: 0, label: 'Inspector', sub: 'deployed resources', kind: 'd1', note: 'Scans **running** EC2, ECR images and Lambda for CVEs. Not a source-code scanner (though newer Inspector features add code security).' },
                { id: 'gd', x: 4, y: 1, label: 'GuardDuty', sub: 'runtime threats', kind: 'd1', note: 'Detects suspicious **behaviour** at runtime.' },
              ],
              edges: [
                { from: 'ide', to: 'repo', n: 1, label: 'commit', say: 'The developer scans in the IDE, then commits.' },
                { from: 'repo', to: 'ci', n: 2, label: 'pipeline runs', say: 'The pipeline starts a **code scan** step.' },
                { from: 'ci', to: 'dep', n: 3, style: 'ok', label: 'passes', say: 'The build only proceeds when the scan **passes** your severity gate.' },
                { from: 'dep', to: 'ins', n: 4, label: 'scan running', say: 'After deployment **Inspector** keeps checking the running workload for CVEs.' },
                { from: 'ins', to: 'gd', style: 'dash', label: 'then behaviour' },
              ],
            },
          },
          {
            t: 'compare', title: 'Which tool finds what', cols: ['Tool', 'Looks at', 'Finds', 'When'], hl: 0, rows: [
              ['**CodeGuru Security / Q Developer scan**', 'Source code, IaC', 'Code flaws, hard-coded secrets', 'Before deploy (IDE, CI/CD)'],
              ['**Amazon Inspector**', 'EC2, ECR images, Lambda', 'Known CVEs, network reachability', 'After deploy, continuous'],
              ['**GuardDuty**', 'Logs and runtime activity', 'Active threats and anomalies', 'At runtime'],
              ['**CloudFormation Guard / cfn-lint**', 'IaC templates', 'Policy and syntax violations', 'Before deploy'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Catch SQL injection and hard-coded credentials in application source before release', 'A **code scan** with **CodeGuru Security** (or Q Developer security scan) in the IDE and pipeline.'],
              ['Fail the build when a high-severity vulnerability is found in new code', 'Add the **scan step to CI/CD** with a severity threshold.'],
              ['Developers want in-editor suggestions that fix the flaw', '**Amazon Q Developer** security scan and fix suggestions.'],
              ['Find known CVEs in the OS packages of running instances and images', '**Amazon Inspector**, not a code scanner.'],
              ['A scan finds an access key written in a source file', 'Remove it, **rotate/revoke** the key, and move the secret to **Secrets Manager**.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Inspector reviews my source code for logic flaws', 'Inspector finds **known vulnerabilities in deployed resources**. Source flaws are the job of a **SAST** tool.'],
              ['Code scanning replaces runtime monitoring', 'They are layers: scanning before release, **Inspector** and **GuardDuty** after.'],
              ['Removing a leaked key from the latest commit is enough', 'It stays in git history. **Revoke the key** and rotate it.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "Amazon CodeGuru Security" and "Amazon Q Developer security scanning"'], sections: ['Code scans and findings', 'Secrets detection', 'CI/CD integration'] },
        ],
      },

      /* ------------------------------------------------------------ EDGE EXTRAS */
      {
        id: 'd3-edge-extras', title: 'Edge extras: S3 CORS, response headers, Bot Control and IoT policies', difficulty: 2, gap: true,
        summary: 'Four small edge and application-layer topics the exam guide names: CORS, security headers, WAF bot and fraud rules, AWS IoT Core policies.',
        tags: ['CORS', 'response headers', 'Bot Control', 'ATP', 'JA3', 'IoT Core'],
        blocks: [
          {
            t: 'overview',
            what: 'This topic gathers four **edge and application-layer controls** from exam skill 3.1.2: **CORS** (browser rules about cross-origin requests, set on S3 or CloudFront), **security response headers** (added by CloudFront), **AWS WAF Bot Control and fraud rules** (bots, account takeover, fake sign-ups, rate limits, fingerprints) and **AWS IoT Core policies** (what each connected device may do).',
            why: 'Web attacks target the browser, the login page and the devices, not only the network. These controls tighten what browsers will allow, block automated abuse at the edge, and keep each IoT device to its own topics.',
            how: [
              '**CORS**: a browser asks the server whether a page from another origin may read the response; the server answers with allowed origins, methods and headers.',
              '**Response headers**: CloudFront adds headers such as HSTS and CSP to every response so browsers enforce safer behaviour.',
              '**WAF**: managed rule groups (Core rule set, SQL, Known bad inputs, Bot Control, ATP) and rate-based rules inspect requests before they reach the origin.',
              '**IoT Core**: each device connects with an **X.509 certificate**; an **IoT policy** on that certificate allows only specific connect, publish and subscribe actions.',
            ],
            recall: 'CORS is enforced by browsers and set on the bucket or CloudFront; headers come from a response headers policy; WAF Bot Control and ATP stop automation and credential stuffing; IoT policies scope each device certificate.',
            terms: [
              ['Origin', 'Scheme + host + port of a web page; CORS decides if one origin may read another'],
              ['HSTS', 'A header telling browsers to use HTTPS only for a site'],
              ['ATP', 'Account Takeover Prevention: WAF managed rule group for login pages'],
              ['JA3 fingerprint', 'A hash of how a client starts a TLS connection, used to recognise client software'],
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Not in your notes yet', md: 'Written from the exam guide (skill 3.1.2 and 3.1.3) and AWS documentation, kept conservative. WAF is covered in more depth in the D3 WAF topic; this adds the **bot, fraud and fingerprint** parts.' },
          {
            t: 'mindmap', title: 'The four edge extras', center: 'Edge extras', branches: [
              {
                label: 'S3 / CloudFront CORS', children: [
                  { label: 'Set on the bucket', note: 'A **CORS configuration** on the S3 bucket lists AllowedOrigins, AllowedMethods and AllowedHeaders. It tells **browsers** what is permitted.' },
                  { label: 'Browser-enforced', note: 'CORS is **not access control**. curl and servers ignore it. Bucket policy and IAM still decide who can read the object.' },
                  { label: 'With CloudFront', note: 'Forward the **Origin** header (cache and origin request policies) or add CORS headers with a **response headers policy**, or the wrong cached answer is served.' },
                ],
              },
              {
                label: 'Response headers policy', children: [
                  { label: 'HSTS', note: '**Strict-Transport-Security** makes browsers use HTTPS only.' },
                  { label: 'CSP / X-Frame', note: '**Content-Security-Policy**, **X-Frame-Options**, **X-Content-Type-Options**, **Referrer-Policy** reduce XSS and clickjacking.' },
                  { label: 'Managed policies', note: 'CloudFront offers managed policies (for example a **security headers** policy and CORS ones) or you create a **custom** one.' },
                ],
              },
              {
                label: 'WAF bot and fraud', children: [
                  { label: 'Bot Control', note: 'Managed rule group with **common** and **targeted** levels; actions include Block, **CAPTCHA** and **Challenge**. Costs extra.' },
                  { label: 'ATP / ACFP', note: '**Account Takeover Prevention** protects login endpoints from credential stuffing; **Account Creation Fraud Prevention** protects sign-up.' },
                  { label: 'Rate-based rules', note: 'Block a source that sends too many requests in a time window. Can aggregate by IP or other keys.' },
                  { label: 'JA3 fingerprint', note: 'A rule statement that matches the **TLS client fingerprint**, to block known bad client tooling even when IPs change.' },
                  { label: 'OWASP Top 10', note: 'AWS managed rule groups (Core rule set, SQL database, Known bad inputs) cover common OWASP risks.' },
                ],
              },
              {
                label: 'AWS IoT Core policies', children: [
                  { label: 'Certificate per device', note: 'Devices connect with **X.509 client certificates** (mutual TLS).' },
                  { label: 'Policy on the cert', note: 'An **IoT policy** attached to the certificate allows **iot:Connect, Publish, Subscribe, Receive** on specific topics and client IDs.' },
                  { label: 'Policy variables', note: 'Variables such as the thing name in the policy let **one policy** give every device access to **only its own topics**.' },
                ],
              },
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['A single-page app on one domain loads fonts from an S3 bucket and the browser blocks it with a cross-origin error', 'Add a **CORS configuration** to the S3 bucket that allows the app origin.'],
              ['Add HSTS and CSP headers to every response from a CloudFront distribution without changing the origin', 'A CloudFront **response headers policy**.'],
              ['Stop credential-stuffing on the login page', 'AWS WAF **Account Takeover Prevention (ATP)** managed rule group on the login path.'],
              ['Stop scrapers and scripted clients while allowing legitimate crawlers', 'AWS WAF **Bot Control** (use CAPTCHA/Challenge for ambiguous clients).'],
              ['Block a malicious tool whose IP addresses keep changing', 'A WAF rule matching its **JA3 fingerprint**.'],
              ['Each IoT device must publish only to its own topic', 'An **IoT policy** using a **policy variable** for the thing name, attached to the device certificate.'],
              ['Cap requests per client to slow an HTTP flood', 'A WAF **rate-based rule**.'],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['CORS stops people from downloading my S3 objects', 'It only instructs **browsers**. Use bucket policies and IAM for access control.'],
              ['Adding a CORS rule makes a private bucket public', 'CORS does not grant access. The request still needs permission to read the object.'],
              ['CloudFront caches CORS correctly without configuration', 'Forward the **Origin** header or use a response headers policy, or responses for one origin can be served to another.'],
              ['One shared certificate for all IoT devices is fine', 'Use a **unique certificate per device** so one can be revoked alone.'],
              ['Bot Control is part of free WAF rules', 'It is a **paid** managed rule group.'],
            ],
          },
          { t: 'source', files: ['Not in your notes: AWS documentation "Configuring CORS on S3", "CloudFront response headers policies", "AWS WAF Bot Control and fraud control", "AWS IoT Core policies"'], sections: ['CORS configuration', 'Response headers policies', 'Bot Control, ATP, ACFP', 'IoT policy variables'] },
        ],
      },
    ],

    quiz: [
      {
        q: 'A company wants remote employees to reach internal web applications without a VPN. Access must depend on the user identity from the corporate IdP and on the health of the device, evaluated on every request. Which service fits?',
        opts: ['AWS Client VPN', 'AWS Verified Access', 'AWS Site-to-Site VPN', 'An internet-facing ALB with security group rules'],
        ans: [1],
        explain: 'Verified Access evaluates identity and device posture per request with Cedar policies and keeps the application private. Client VPN and Site-to-Site VPN are network-level and have no device-posture evaluation per application request. Security groups cannot check identity or device.',
        topic: 'd3-verified-access',
      },
      {
        q: 'Which TWO statements about AWS Verified Access are correct?',
        opts: ['Access policies are written in Cedar', 'Users must install a VPN client', 'AWS WAF can be associated with a Verified Access instance', 'The application must have a public IP address', 'It replaces security groups on the instances'],
        ans: [0, 2],
        explain: 'Verified Access uses Cedar policies and supports an AWS WAF association. No VPN client is needed, the application stays private, and security groups remain in use.',
        topic: 'd3-verified-access',
      },
      {
        q: 'A security team must build hardened AMIs every month with the latest patches and CIS-style hardening, test them, and share them encrypted with other accounts in the organization. Which approach has the LEAST operational effort?',
        opts: ['Engineers launch an instance each month, harden it by hand and create an AMI', 'An EC2 Image Builder pipeline with hardening components, a test stage, a schedule and a distribution configuration', 'Use Systems Manager Patch Manager on all running instances only', 'A Lambda function that runs yum update on every instance'],
        ans: [1],
        explain: 'Image Builder automates build, hardening, test and distribution (with KMS encryption) on a schedule. Manual builds are error-prone. Patch Manager patches running instances but does not produce a tested golden image. A Lambda yum update is an unmanaged in-place patch.',
        topic: 'd3-image-builder',
      },
      {
        q: 'An encrypted AMI built by Image Builder was shared with another account, but instances there fail to launch from it. What is the most likely cause?',
        opts: ['The AMI must be public', 'The KMS key used to encrypt the AMI snapshots was not shared with the other account', 'Image Builder cannot share AMIs', 'The AMI was created in the wrong instance type'],
        ans: [1],
        explain: 'Launching an encrypted AMI needs access to its KMS key. Launch permission alone is not enough; share the key (key policy or grant) with the target account. Public AMIs are not required, Image Builder can distribute to accounts, and instance type is not the issue.',
        topic: 'd3-image-builder',
      },
      {
        q: 'A company runs ECS tasks on Fargate. The application code must read objects from one S3 bucket. ECS itself must pull the image from ECR and read a secret from Secrets Manager when the task starts. Which roles are needed?',
        opts: ['One task role for both purposes', 'A task role for the S3 access and a task execution role for the image pull and secret retrieval', 'The EC2 instance role of the cluster', 'An IAM user whose keys are stored in the image'],
        ans: [1],
        explain: 'The task role is used by the code in the container (S3). The task execution role is used by ECS to pull images, write logs and fetch secrets. Fargate has no instance role, and keys in an image are a security failure.',
        topic: 'd3-containers',
      },
      {
        q: 'On Amazon EKS, different pods need different AWS permissions and must not inherit the permissions of the worker node role. Which TWO solutions meet this?',
        opts: ['IAM roles for service accounts (IRSA)', 'EKS Pod Identity', 'Attach all permissions to the node instance profile', 'Put IAM user access keys in Kubernetes ConfigMaps', 'Use one shared role for the whole cluster'],
        ans: [0, 1],
        explain: 'IRSA and EKS Pod Identity both give a Kubernetes service account its own IAM role. Node roles, keys in ConfigMaps or a shared role break per-workload least privilege.',
        topic: 'd3-containers',
      },
      {
        q: 'A team wants known vulnerabilities in container images stored in Amazon ECR reported continuously, including CVEs published after the image was pushed. What should they enable?',
        opts: ['ECR basic scanning on push only', 'ECR enhanced scanning with Amazon Inspector', 'A weekly CloudTrail review', 'GuardDuty S3 protection'],
        ans: [1],
        explain: 'Enhanced scanning uses Inspector for continuous scanning and re-evaluates when new CVEs appear. Basic scanning on push only checks at push time. CloudTrail and S3 protection are unrelated.',
        topic: 'd3-containers',
      },
      {
        q: 'Security wants to find hard-coded credentials and SQL injection flaws in application source code as part of the CI/CD pipeline, failing the build on high-severity findings. Which tool type and service fit?',
        opts: ['Amazon Inspector scanning the running EC2 instances', 'A static application security testing scan such as Amazon CodeGuru Security', 'Amazon Macie scanning the S3 artifact bucket', 'AWS Config managed rules'],
        ans: [1],
        explain: 'A SAST scan (CodeGuru Security, or Q Developer security scans) analyses source code and secrets before deployment. Inspector scans deployed resources, Macie finds sensitive data in S3, and Config evaluates resource configuration.',
        topic: 'd3-code-security',
      },
      {
        q: 'A single-page application served from one domain fails to load images from a private-bucket-backed CloudFront distribution on another domain. The browser console shows a cross-origin error. What is the correct fix?',
        opts: ['Make the S3 bucket public', 'Configure CORS (bucket CORS rules and forward the Origin header or add a response headers policy)', 'Open port 443 in the bucket policy', 'Disable CloudFront caching'],
        ans: [1],
        explain: 'The browser enforces CORS; the origin or CloudFront must return the correct CORS headers for the app origin, and CloudFront must vary or forward the Origin header. Making the bucket public does not fix CORS and weakens security.',
        topic: 'd3-edge-extras',
      },
      {
        q: 'A login page is being hit with millions of username and password pairs taken from other breaches. Which AWS WAF feature is purpose-built for this?',
        opts: ['AWS WAF Account Takeover Prevention (ATP) managed rule group', 'The Core rule set only', 'AWS Shield Standard', 'A security group rule'],
        ans: [0],
        explain: 'ATP is designed to stop credential stuffing and account takeover on login endpoints. The Core rule set targets general web exploits, Shield Standard handles network and transport DDoS, and security groups cannot inspect application payloads.',
        topic: 'd3-edge-extras',
      },
      {
        q: 'Each IoT device connecting to AWS IoT Core must be able to publish only to topics that include its own thing name, using a single policy for the whole fleet. What should the team use?',
        opts: ['A separate IAM user per device', 'An IoT policy with a thing-name policy variable attached to the device certificates', 'A security group on each device', 'An S3 bucket policy'],
        ans: [1],
        explain: 'IoT policies attached to certificates can use policy variables such as the thing name, so one policy scopes every device to its own topics. IAM users, security groups and bucket policies do not control IoT topic access.',
        topic: 'd3-edge-extras',
      },
    ],

    flashcards: [
      { q: 'Verified Access: what makes it different from Client VPN?', a: 'It is **application-level, per-request** access using identity and **device posture** with Cedar policies; Client VPN gives network-level access.', topic: 'd3-verified-access' },
      { q: 'Verified Access: what are the two kinds of trust providers?', a: '**Identity** (IAM Identity Center or OIDC) and **device** (third-party such as CrowdStrike or Jamf).', topic: 'd3-verified-access' },
      { q: 'Verified Access: where can the endpoint point?', a: 'At an internal **load balancer** or a **network interface** (newer types exist for non-HTTP resources).', topic: 'd3-verified-access' },
      { q: 'Image Builder: what does a recipe contain?', a: 'A **base image** plus an ordered list of **components** (build and test steps).', topic: 'd3-image-builder' },
      { q: 'Image Builder: how does it run commands on the build instance?', a: 'Through **Systems Manager** (SSM agent + instance profile). No SSH needed.', topic: 'd3-image-builder' },
      { q: 'Image Builder vs Patch Manager?', a: 'Image Builder **builds new golden images**. Patch Manager patches **running instances** in place.', topic: 'd3-image-builder' },
      { q: 'Image Builder: what must you do to launch an encrypted shared AMI in another account?', a: 'Share the **KMS key** as well as the AMI launch permission.', topic: 'd3-image-builder' },
      { q: 'ECS: task role vs task execution role?', a: '**Task role** = your code. **Execution role** = ECS pulling the image, writing logs and fetching secrets.', topic: 'd3-containers' },
      { q: 'EKS: two ways to give a pod its own IAM role?', a: '**IRSA** (OIDC provider + service account annotation) and **EKS Pod Identity**.', topic: 'd3-containers' },
      { q: 'ECR: basic vs enhanced scanning?', a: 'Basic scans on push or on demand; **enhanced** uses **Amazon Inspector** and scans continuously.', topic: 'd3-containers' },
      { q: 'EKS control plane log types?', a: '**API, audit, authenticator, controller manager, scheduler**. Off by default; sent to CloudWatch Logs.', topic: 'd3-containers' },
      { q: 'GuardDuty for containers: what two features?', a: '**EKS audit log monitoring** and **runtime monitoring** (EKS, ECS, Fargate).', topic: 'd3-containers' },
      { q: 'CodeGuru Security / Q Developer vs Inspector?', a: 'Code scanners (SAST, secrets) check **source before release**. Inspector scans **deployed** EC2, ECR images and Lambda for CVEs.', topic: 'd3-code-security' },
      { q: 'What do you do after a scanner finds a key committed to a repository?', a: '**Revoke and rotate** the key; deleting the line does not remove it from git history. Move it to Secrets Manager.', topic: 'd3-code-security' },
      { q: 'Does CORS control who can read an S3 object?', a: 'No. CORS only tells **browsers** what cross-origin requests to allow. Bucket policy and IAM control access.', topic: 'd3-edge-extras' },
      { q: 'Which CloudFront feature adds HSTS and CSP headers to responses?', a: 'A **response headers policy**.', topic: 'd3-edge-extras' },
      { q: 'WAF: ATP vs Bot Control vs rate-based rule?', a: '**ATP** protects login against credential stuffing. **Bot Control** manages automated clients. **Rate-based** rules cap request volume.', topic: 'd3-edge-extras' },
      { q: 'IoT Core: how is a device authorised to publish?', a: 'An **IoT policy** attached to its **X.509 certificate**, using policy variables to scope topics per device.', topic: 'd3-edge-extras' },
    ],
  });
})();
