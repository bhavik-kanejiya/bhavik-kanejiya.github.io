/* ============================================================
   D2 — Incident Response (14%)
   Source: 1. Threat Detection and Incident Response.md
           + 7.1 Exam Quick Recap.md (IR order table)
   THIS FILE IS THE REFERENCE EXAMPLE: copy its structure for other domains.
   ============================================================ */
(function () {
  'use strict';

  /* ---------- custom widget: revoke-sessions simulator ---------- */
  SCS.registerWidget('d2-revoke-sim', function (box) {
    const { h } = SCS;
    let clock, sessions, revokedAt, trustOpen, stolen, log;
    const reset = () => { clock = 1; sessions = [{ id: 1, t: 1, who: 'App on EC2', stolen: false }]; revokedAt = null; trustOpen = true; log = 'The EC2 instance role issued credentials at T1. The app is using them.'; draw(); };
    const denied = (s) => revokedAt != null && s.t < revokedAt;
    const act = {
      steal: () => { sessions[0].stolen = true; log = '😈 Attacker reads the credentials from the metadata service (169.254.169.254). They now hold a **copy of the same session** and can use it from anywhere.'; },
      revoke: () => { clock++; revokedAt = clock; log = '⛔ **Revoke active sessions** at T' + clock + ': IAM adds `AWSRevokeOlderSessions` (Deny * where `aws:TokenIssueTime` < T' + clock + '). Every session issued **before** this moment is denied, the app\'s and the attacker\'s.'; },
      refresh: () => { clock++; sessions.push({ id: sessions.length + 1, t: clock, who: 'App on EC2 (fresh)', stolen: false }); log = '🔁 Instance stop/start → fresh credentials issued at T' + clock + '.' + (revokedAt != null ? ' The app works again, because these are newer than the revoke time.' : ' (No revoke yet, so nothing changes: the old session is still valid too.)'); },
      reassume: () => {
        if (!trustOpen) { log = '🔒 The attacker tries to get new credentials but the access path is closed. **Nothing issued.**'; return; }
        clock++; sessions.push({ id: sessions.length + 1, t: clock, who: 'Attacker (re-assumed)', stolen: true }); log = '😈 The attacker **gets new credentials** (assumes the role again) at T' + clock + '.' + (revokedAt != null ? ' They are issued after the revoke time → **valid**. This is why revoking is only step one.' : ' No revoke yet, so of course they work.');
      },
      fix: () => { trustOpen = false; log = '🔒 You closed the way in (removed the attacker\'s access to the instance / the identity that can assume the role, or fixed the trust policy). New attempts to get credentials now fail.'; },
    };
    const btn = (k, label, cls) => h('button', { class: 'btn sm ' + (cls || ''), onclick: () => { act[k](); draw(); } }, label);
    function draw() {
      SCS.clear(box).append(
        h('div', { class: 'btnrow wrap', style: { marginTop: 0 } }, btn('steal', '1 · Attacker steals creds'), btn('revoke', '2 · Revoke active sessions', 'primary'), btn('refresh', '3 · Restart instance (fresh creds)'), btn('reassume', '4 · Attacker re-assumes role'), btn('fix', '5 · Close the way in', 'good'), h('button', { class: 'btn sm ghost', onclick: reset }, '↺ Reset')),
        h('table', { class: 'sim-t' }, h('thead', null, h('tr', null, ['Session', 'Issued', 'Held by', 'Status'].map((x) => h('th', null, x)))),
          h('tbody', null, sessions.map((s) => h('tr', null, h('td', null, 'S' + s.id), h('td', null, 'T' + s.t), h('td', null, s.who + (s.stolen && s.who.indexOf('Attacker') < 0 ? ' + 😈 copy' : '')), h('td', { class: denied(s) ? 'sim-no' : 'sim-ok', html: denied(s) ? '✗ DENIED <span class="muted">(issued before T' + revokedAt + ')</span>' : '✓ valid' }))))),
        h('div', { class: 'sim-log', html: SCS.mdi(log) }));
    }
    reset();
  });

  SCS.registerDomain({
    id: 'd2',
    tagline: 'Detect → contain → preserve evidence → investigate → eradicate → recover. The exam loves the order of operations, and the difference between revoking a role session and deactivating an access key.',

    /* ---------- domain-level visuals shown above the topic grid ---------- */
    overview: [
      {
        t: 'mindmap', title: 'Incident Response at a glance', center: 'Incident Response', branches: [
          { label: 'Detect', children: [{ label: 'GuardDuty', note: 'Detects only. Finding → EventBridge.' }, 'Security Hub', { label: 'Abuse report', note: 'Unrecognised resource = treat as a **security incident**.' }] },
          { label: 'Contain', children: [{ label: 'Isolation SG', note: 'Swap the SG. Add a **NACL deny** to cut open connections.' }, 'NACL deny', { label: 'Revoke sessions', note: '`AWSRevokeOlderSessions`: deny where TokenIssueTime < now.' }, 'Deactivate key'] },
          { label: 'Preserve', children: ['EBS snapshots', 'Memory capture', 'Tag instance', { label: 'Termination protection', note: 'Blocks accidental API/console termination. It does **not** stop Auto Scaling: detach the instance from the ASG too.' }] },
          { label: 'Investigate', children: [{ label: 'Detective', note: 'Behaviour graph, 1 year of data. (Older material: GuardDuty on for 48 h first. AWS removed that requirement in 2024.)' }, 'CloudTrail', 'Isolated forensics VPC'] },
          { label: 'Eradicate / recover', children: ['Golden AMI rebuild', 'Rotate credentials', 'Delete attacker resources', 'Fix root cause'] },
          { label: 'Policy', children: [{ label: 'AUP', note: 'Legal policy. Not an IAM control.' }, { label: 'Pentest policy', note: 'Listed services need **no approval**. **DDoS testing is not allowed** without the DDoS policy.' }, 'Abuse report'] },
        ],
      },
      {
        t: 'cards', title: 'Quick check: tap to flip', items: [
          { front: 'Which control **cuts an attacker\'s open connection right now**?', back: 'A **NACL deny** (applies immediately). Removing an SG rule leaves existing connections running.' },
          { front: 'Leaked **temporary** credentials?', back: '**Revoke active sessions** on the role. Not the trust policy.' },
          { front: 'Leaked **access key**?', back: '**Deactivate** the key, investigate, then delete/rotate.' },
          { front: 'GuardDuty finding → who emails the team?', back: 'Nobody. **EventBridge → SNS**.' },
        ],
      },
    ],

    topics: [
      /* ============ 1. lifecycle ============ */
      {
        id: 'd2-lifecycle', title: 'IR lifecycle and the two playbooks', difficulty: 2,
        summary: 'The order of operations, and what each step means for a compromised instance vs compromised credentials.',
        tags: ['ordering', 'playbook'],
        blocks: [
          {
            t: 'overview',
            what: 'An **incident** is a security event that threatens your account or workloads, such as a compromised instance or leaked credentials. **Incident response (IR)** is the planned order of actions you take: stop the damage, keep the evidence, find out what happened, and return to a clean state. It is a process, not a single AWS service.',
            why: 'Acting in the wrong order either lets the attacker carry on or destroys the evidence you need. A fixed sequence means you contain first and never rebuild before the evidence is safe.',
            how: [
              '**Detect**: notice the problem (a GuardDuty finding, an alarm or an abuse report).',
              '**Contain**: stop the damage now (isolate the instance, revoke or deactivate credentials) without deleting anything.',
              '**Preserve evidence**: take EBS snapshots, capture memory and tag the resource so there is something to examine.',
              '**Investigate**: work out what happened, how far it spread and the root cause, on copies rather than the live system.',
              '**Eradicate**: remove the attacker\'s malware, access and anything they created.',
              '**Recover**: rebuild clean from a known-good image, rotate credentials and fix the root cause.',
            ],
            recall: 'Detect, contain, preserve evidence, investigate, eradicate, recover: stop the damage first, and keep the evidence before you rebuild.',
            terms: [['Blast radius', 'how much the attacker could reach or damage'], ['Forensics', 'examining preserved copies of disks and logs to learn what happened'], ['Root cause', 'the underlying weakness that let the incident happen'], ['Golden AMI', 'a hardened, known-good machine image used to rebuild']],
            needs: [['d1-guardduty', 'its findings usually start the process']],
            related: [['d2-ec2', 'the instance playbook'], ['d2-revoke', 'the credentials playbook'], ['d2-automation', 'automates detect and contain'], ['d2-detective', 'the investigate step']],
          },
          {
            t: 'flow', title: 'The sequence (this is what "ordering" questions test)', steps: [
              { label: '**Detect**', detail: 'GuardDuty / Security Hub finding, abuse report, or a CloudWatch alarm.' },
              { label: '**Contain**', detail: 'Stop the damage **before** investigating. Isolate the instance; revoke or deactivate credentials.' },
              { label: '**Preserve evidence**', detail: 'EBS snapshots, memory capture, tagging. Do this **before** you rebuild or terminate anything.' },
              { label: '**Investigate**', detail: 'Detective, CloudTrail, forensics in an **isolated** account/VPC. What happened, how far did it spread, root cause?' },
              { label: '**Eradicate**', detail: 'Remove malware, persistence and anything the attacker created.' },
              { label: '**Recover**', detail: 'Rebuild from a **golden AMI**, patch, rotate credentials, close the root cause.' },
            ],
          },
          {
            t: 'compare', title: 'Compromised EC2 instance vs compromised IAM credentials', cols: ['Step', 'Compromised EC2 instance', 'Compromised IAM credentials'], rows: [
              ['Contain', 'Swap to an **isolation SG** (add a **NACL deny** to cut open connections), detach from the ASG, deregister from the load balancer, turn on termination protection', 'Deactivate the access key, or **revoke active sessions** on the role'],
              ['Preserve evidence', '**EBS snapshots**, memory capture, tag the instance', 'Keep the key deactivated (**not deleted**) until investigated'],
              ['Investigate', 'Detective, CloudTrail, forensics in an isolated account/VPC', 'CloudTrail: what did the credentials do?'],
              ['Eradicate / recover', 'Rebuild from a golden AMI, patch', 'Delete what the attacker created, rotate credentials, fix the root cause'],
            ],
          },
          { t: 'callout', kind: 'exam', title: 'Why contain before investigate?', md: 'Every minute a compromised credential or instance stays live is more damage and more attacker activity to untangle. Investigation happens on **preserved copies**, not on the live running thing.' },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Respond automatically to a GuardDuty finding', '**EventBridge** rule → Lambda / Step Functions (notify → SNS)'],
              ['Isolate a compromised instance without destroying evidence', 'Swap to an **isolation SG** (+ NACL deny), detach from ASG/LB, **snapshot** the EBS volumes'],
              ['Cut an attacker\'s established connection immediately', '**NACL deny**', 'Security group changes don\'t drop connections that are already tracked.'],
              ['Temporary (role) credentials were leaked', '**Revoke active sessions** (`AWSRevokeOlderSessions`)'],
              ['An IAM user\'s access key leaked', '**Deactivate** the key, then rotate / delete'],
              ['Root cause and blast radius of a finding', '**Detective**'],
            ],
          },
          { t: 'source', files: ['1. Threat Detection and Incident Response.md', '7.1 Exam Quick Recap.md'], sections: ['Revoking Temporary Credentials', 'Incident response order'] },
        ],
      },

      /* ============ 2. automated response ============ */
      {
        id: 'd2-automation', title: 'Automated response: finding → EventBridge → fix', difficulty: 2,
        summary: 'Detection services only detect. The glue that responds is EventBridge, then SNS or Lambda.',
        tags: ['EventBridge', 'GuardDuty', 'automation'],
        blocks: [
          {
            t: 'overview',
            what: 'Amazon **GuardDuty** is a managed **threat-detection** service: it continuously analyses AWS logs with machine learning and threat intelligence and raises **findings**, but it only detects. **Automated response** is the glue you add: each finding becomes an **EventBridge** event, and a rule sends it to **SNS** (tell people) or **Lambda / Step Functions** (isolate, disable, block).',
            why: 'Attackers move in minutes. A rule that reacts the moment a finding appears contains the damage faster than a person reading an email.',
            how: [
              'GuardDuty reads its own copy of CloudTrail, VPC Flow Logs and DNS logs, so you do not have to enable them.',
              'It raises a finding (named `ThreatPurpose:ResourceType/ThreatFamily`, with a severity) and sends it to EventBridge and Security Hub.',
              'An EventBridge rule matches the findings you care about, for example severity HIGH.',
              'The rule targets SNS to notify the team and/or Lambda or Step Functions to contain.',
              'The function acts: swap the security group, deactivate the key or revoke sessions, block the IP in a NACL or WAF.',
            ],
            recall: 'GuardDuty only detects; EventBridge routes each finding to SNS to notify people or to Lambda to fix it.',
            terms: [['Finding', 'one alert GuardDuty raises, with severity, resource and details'], ['EventBridge', 'the AWS event bus: rules match events and route them to targets'], ['Suppression rule', 'auto-archives findings you have decided are expected'], ['Protection plan', 'optional per-account GuardDuty extra, e.g. S3 or EKS Protection']],
            needs: [['d1-guardduty', 'raises the findings'], ['d1-eventbridge', 'routes findings to targets']],
            related: [['d1-securityhub', 'also receives the findings'], ['d2-ec2', 'what the response does to an instance']],
          },
          {
            t: 'diagram', title: 'Event-driven response pipeline', caption: 'Use **▶ Step** to replay the sequence. Click nodes for the exam note.',
            spec: {
              cols: 6, rows: 3,
              groups: [{ x: 2, y: 0, w: 3, h: 3, kind: 'aws', label: 'Automated response' }],
              nodes: [
                { id: 'ec2', x: 0, y: 1, label: 'Compromised\nEC2', kind: 'danger', icon: '🖥️', note: 'Beaconing to a C2 server, or its role credentials used from outside AWS.' },
                { id: 'gd', x: 1, y: 1, label: 'GuardDuty', sub: 'finding', kind: 'd1', note: 'e.g. `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration`. **Detects only.**' },
                { id: 'hub', x: 2, y: 0, label: 'Security Hub', sub: 'aggregates', kind: 'd1', note: 'Receives GuardDuty findings too. Supports **custom actions** (analyst picks a finding → EventBridge).' },
                { id: 'eb', x: 2, y: 1, label: 'EventBridge', sub: 'rule: severity ≥ HIGH', kind: 'd2', note: 'The trigger for every automated response. Filter on severity or finding type.' },
                { id: 'sns', x: 3, y: 0, label: 'SNS', sub: 'notify team', kind: 'service', note: 'Email / Slack / pager. Security services **never email you directly**.' },
                { id: 'fn', x: 3, y: 1, label: 'Lambda /\nStep Functions', kind: 'service', note: 'Step Functions when the response needs several ordered steps or approvals.' },
                { id: 'a1', x: 4, y: 0, label: 'Swap to\nisolation SG', kind: 'danger', note: 'Contain the instance. Add a NACL deny to drop open connections.' },
                { id: 'a2', x: 4, y: 1, label: 'Deactivate key /\nrevoke sessions', kind: 'danger', note: 'Access key → deactivate. Role session → `AWSRevokeOlderSessions`.' },
                { id: 'a3', x: 4, y: 2, label: 'Block IP:\nNACL / WAF', kind: 'danger', note: 'NACL for subnet-level deny; WAF for web traffic.' },
                { id: 'dt', x: 5, y: 1, label: 'Detective', sub: 'investigate', kind: 'd2', note: 'Root cause + blast radius. Fed by CloudTrail, Flow Logs and GuardDuty findings.' },
              ],
              edges: [
                { from: 'ec2', to: 'gd', n: 1, label: 'activity', say: 'The instance behaves suspiciously; **GuardDuty** analyses CloudTrail, Flow Logs and DNS (its own copy).' },
                { from: 'gd', to: 'eb', n: 2, label: 'finding', say: 'GuardDuty publishes the finding to **EventBridge** (and to Security Hub).' },
                { from: 'gd.t', to: 'hub.l', style: 'dash', dir: '->', say: '' },
                { from: 'eb', to: 'sns', n: 3, say: 'Rule fans out: **SNS** notifies the humans.' },
                { from: 'eb', to: 'fn', n: 4, say: 'Same rule invokes **Lambda / Step Functions** for automatic containment.' },
                { from: 'fn', to: 'a1', n: 5, style: 'danger', say: 'The function contains: isolate the instance…' },
                { from: 'fn', to: 'a2', style: 'danger' }, { from: 'fn', to: 'a3', style: 'danger' },
                { from: 'a2', to: 'dt', n: 6, style: 'dash', say: 'Then a human investigates in **Detective**.' },
              ],
            },
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              'GuardDuty is **regional**: enable it in **every** Region. Manage via a **delegated administrator** account with auto-enable.',
              'Finding names follow `ThreatPurpose:ResourceType/ThreatFamily`.',
              '**Suppression rules** archive findings you\'ve decided are expected. **Trusted IP lists** = never alert, **threat lists** = always alert.',
              '**Detection ≠ prevention.** GuardDuty doesn\'t block anything. Prevention/remediation = EventBridge + Lambda, WAF, NACLs.',
              'Findings can be **exported to S3** (KMS-encrypted) for retention.',
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Stop findings from our approved vulnerability scanner', '**Suppression rule** or **trusted IP list**'],
              ['Detect malware on EC2 with **no agent**', 'GuardDuty **Malware Protection for EC2** (scans EBS snapshots)'],
              ['Detect malware in newly uploaded S3 objects', 'GuardDuty **Malware Protection for S3**'],
              ['"Do we need Flow Logs / a trail on for GuardDuty?"', '**No**: it reads its own copy'],
              ['Notify the team on any HIGH finding with least overhead', 'EventBridge rule (severity filter) → **SNS**'],
            ],
          },
        ],
      },

      /* ============ 3. revoking temporary credentials ============ */
      {
        id: 'd2-revoke', title: 'Revoking temporary credentials', difficulty: 3,
        summary: 'Temporary credentials can\'t be deleted. They can only be denied. Know exactly which policy change does that.',
        tags: ['STS', 'IAM', 'lab'],
        blocks: [
          {
            t: 'overview',
            what: 'Temporary credentials come from **STS** (Security Token Service) when someone or something, such as an EC2 instance, **assumes a role**. They cannot be deleted or cancelled: they stay valid until they expire unless a policy **denies** them. **Revoking** them means adding a deny to the role that blocks every session issued before now.',
            why: 'A thief holding a copy of the credentials can use them from anywhere until they expire. Revoking is the immediate kill switch.',
            how: [
              'The role has a **trust policy** (who may assume it) and a **permissions policy** (what its sessions may do).',
              'Assuming the role makes STS issue temporary credentials (key, secret and session token) with an expiry time.',
              'To revoke, open the role in the IAM console and choose **Revoke active sessions**.',
              'IAM adds the inline policy `AWSRevokeOlderSessions`: Deny `*` where `aws:TokenIssueTime` is earlier than now.',
              'Every older session is denied, stolen copies included; credentials issued afterwards work normally.',
              'Then close the attacker\'s way back in, and stop and start the legitimate instance so it picks up fresh credentials.',
            ],
            recall: 'To revoke temporary credentials, deny older sessions through the permissions policy (Revoke active sessions); a trust policy change does not touch sessions that already exist.',
            terms: [['STS', 'Security Token Service: issues temporary credentials'], ['Trust policy', 'who may assume the role; checked only at assume time'], ['Permissions policy', 'what the role may do; checked on every call'], ['aws:TokenIssueTime', 'condition key: when the temporary credentials were issued']],
            needs: [['d4-sts', 'where temporary credentials come from'], ['d4-roles', 'trust vs permissions policy']],
            related: [['d4-imds', 'where the credentials were stolen'], ['d2-lifecycle', 'the credentials playbook']],
          },
          {
            t: 'callout', kind: 'memo', title: 'The rule', md: '**Changing the TRUST policy does NOT affect existing credentials.**\n**Changing the PERMISSIONS policy affects ALL credentials (existing + future).**\n\nThe trust policy is only checked **when the role is assumed**.',
          },
          {
            t: 'numbers', title: 'Limits to know', items: [
              ['15 min – 12 h', 'STS session duration range (capped by the role\'s maximum session duration)'],
              ['1 h', 'default session length when assuming a role'],
              ['1 h', 'maximum session when role chaining'],
              ['169.254.169.254', 'metadata service address that hands out role credentials'],
            ],
          },
          {
            t: 'diagram', title: 'Lab walkthrough: steal, then revoke', caption: 'Mirrors your lab: attacker reads IMDS credentials, uses them elsewhere, you revoke.',
            spec: {
              cols: 5, rows: 3,
              groups: [{ x: 0, y: 0, w: 3, h: 3, kind: 'aws', label: 'AWS account' }, { x: 3, y: 0, w: 2, h: 3, kind: 'internet', label: 'Internet' }],
              nodes: [
                { id: 'admin', x: 0, y: 0, label: 'You', sub: 'responder', kind: 'actor', icon: '🧑‍💻' },
                { id: 'role', x: 1, y: 0, label: 'IAM role', sub: '+ Deny policy', kind: 'd4', note: '"Revoke active sessions" adds inline policy **AWSRevokeOlderSessions**.' },
                { id: 'ec2', x: 0, y: 1, label: 'EC2 (app)', sub: 'attacker has a shell', kind: 'danger', icon: '🖥️' },
                { id: 'imds', x: 1, y: 1, label: 'Instance metadata', sub: '169.254.169.254', kind: 'service', note: 'IMDS hands the role\'s temporary credentials to anything on the instance. IMDSv2 reduces SSRF risk but won\'t help once an attacker has a shell.' },
                { id: 'atk', x: 3, y: 1, label: 'Attacker laptop', kind: 'danger', icon: '😈', note: 'Uses `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` from anywhere.' },
                { id: 'api', x: 4, y: 1, label: 'AWS APIs', sub: 's3 ls · ec2 describe', kind: 'service' },
              ],
              edges: [
                { from: 'ec2', to: 'imds', n: 1, label: 'read creds', say: 'Attacker on the instance runs `curl …/iam/security-credentials/` to find the attached role, then fetches its **temporary credentials**.' },
                { from: 'role.b', to: 'imds.t', style: 'dash', label: 'issued by' },
                { from: 'ec2.b', to: 'atk.b', n: 2, style: 'danger dash', label: 'creds exfiltrated', mid: 36, say: 'Credentials (key, secret, **session token**) leave the instance.' },
                { from: 'atk', to: 'api', n: 3, style: 'danger', label: 'works', say: 'From anywhere: `aws s3 ls`, `aws ec2 describe-instances` all succeed, valid until `Expiration`.' },
                { from: 'admin', to: 'role', n: 4, style: 'ok', label: 'revoke', say: 'You open the **role** and choose **Revoke active sessions**. IAM adds a Deny where `aws:TokenIssueTime` < now.' },
                { from: 'api.t', to: 'atk.t', n: 5, style: 'ok', label: 'AccessDenied', mid: -34, say: 'Every credential issued **before** the revoke time is now denied, **including the stolen ones**.' },
              ],
            },
          },
          {
            t: 'code', title: 'What IAM adds to the role', lang: 'JSON', code: '{\n  "Version": "2012-10-17",\n  "Statement": [{\n    "Effect": "Deny",\n    "Action": ["*"],\n    "Resource": ["*"],\n    "Condition": {\n      "DateLessThan": { "aws:TokenIssueTime": "2026-01-06T16:33:23.713Z" }\n    }\n  }]\n}', caption: 'A **permissions-policy deny** with a time condition. Sessions issued after that time are unaffected.',
          },
          { t: 'widget', id: 'd2-revoke-sim', title: '🎮 Try it: revoke, then watch what the attacker can still do' },
          {
            t: 'traps', title: 'Exam traps', items: [
              ['Edit the **trust policy** to cut off the attacker', 'Only affects **future** assume-role calls. Existing sessions keep working.'],
              ['Wait for the credentials to expire', 'Not "immediate". Sessions can last up to 12 h.'],
              ['Delete the IAM user', 'Does **not** revoke role sessions already issued.'],
              ['Revoke sessions on a leaked **access key**', 'Revoking is for **temporary** credentials. Access keys: **deactivate** then delete.'],
              ['Revocation leaves the app running', 'Legit workloads lose access too. **Stop/start** the instance to pick up fresh credentials.'],
            ],
          },
          {
            t: 'callout', kind: 'tip', title: 'The part people forget', md: 'After revoking, the role can **still be assumed**. Also stop the attacker getting **new** credentials: fix the trust policy or the access path, and rotate any leaked long-term keys.',
          },
          {
            t: 'handson', title: 'Hands-on: steal a role\'s credentials, then revoke them', time: '~20 min',
            goal: 'See for yourself that a stolen copy of temporary credentials keeps working until you deny older sessions, and that revoking also locks out your own application until you stop and start the instance.',
            prereq: ['An EC2 instance with an instance profile role that allows `s3:ListAllMyBuckets` and `ec2:DescribeInstances`', 'Plain `curl` to the metadata service works only if the instance allows IMDSv1 (the lab does). If it requires IMDSv2, use the token variant below: it needs a session token first', 'AWS CLI on a **second machine** (not the instance)', 'Permission to edit IAM roles and to stop/start the instance'],
            steps: [
              'On the instance (you play the attacker), ask the metadata service which role is attached. Note `<ROLE_NAME>`.',
              'Fetch that role\'s temporary credentials and copy `AccessKeyId`, `SecretAccessKey` and `Token`.',
              'On your **second machine**, export the three values and run `aws s3 ls` and `aws ec2 describe-instances`. Both **succeed** from outside AWS.',
              'Now play the defender: IAM console → **Roles** → `<ROLE_NAME>` → **Revoke sessions** tab → **Revoke active sessions** → confirm.',
              'Open the role\'s **Permissions** tab and read the new inline policy **AWSRevokeOlderSessions** (Deny `*` where `aws:TokenIssueTime` is before the revoke time).',
              'Repeat the two commands from the second machine and from the instance\'s own shell: both now fail with an access-denied error (`AccessDenied` for S3, `UnauthorizedOperation` for EC2). The application on the instance is locked out too.',
              '**Stop and start** the instance (a plain reboot may keep the old cached credentials) so it fetches fresh credentials issued after the revoke time, then rerun the commands on it: they work again.',
              'Rerun the stolen copy on the second machine: it is **still denied**, because it was issued before the revoke.',
            ],
            commands: [
              { label: 'On the instance: find the role, then read its credentials', lang: 'bash', code: 'curl http://169.254.169.254/latest/meta-data/iam/security-credentials/\ncurl http://169.254.169.254/latest/meta-data/iam/security-credentials/<ROLE_NAME>' },
              { label: 'IMDSv2 variant (if the instance requires a token): get a token, then read the credentials', lang: 'bash', code: 'TOKEN=$(curl -s -X PUT http://169.254.169.254/latest/api/token \\\n  -H "X-aws-ec2-metadata-token-ttl-seconds: 300")\ncurl -H "X-aws-ec2-metadata-token: $TOKEN" \\\n  http://169.254.169.254/latest/meta-data/iam/security-credentials/<ROLE_NAME>' },
              { label: 'On the second machine: use the stolen credentials', lang: 'bash', code: 'export AWS_ACCESS_KEY_ID=<ACCESS_KEY_ID>\nexport AWS_SECRET_ACCESS_KEY=<SECRET_ACCESS_KEY>\nexport AWS_SESSION_TOKEN=<TOKEN>\naws s3 ls\naws ec2 describe-instances --region <REGION>' },
            ],
            verify: 'Before the revoke the stolen credentials work from anywhere. After it, **every session issued before the revoke time is denied**: the attacker\'s copy and your app\'s. Only credentials issued **afterwards** (the stop/start) work. The lesson: you cannot delete temporary credentials, you can only **deny** them through the permissions policy, and the role can still be assumed, so also close the attacker\'s way back in.',
            cleanup: 'Terminate the instance (it bills while it runs) and delete the role and instance profile if you made them just for this. Run `unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN` on the second machine. If you keep the role, you may delete the `AWSRevokeOlderSessions` inline policy: it only denies sessions issued before its timestamp, so leaving it is harmless.',
            source: '1. Threat Detection and Incident Response.md (Lab - Revoking Temporary Credentials)',
          },
          { t: 'source', files: ['1. Threat Detection and Incident Response.md'], sections: ['Revoking Temporary Credentials', 'Lab - Revoking Temporary Credentials'] },
        ],
      },

      /* ============ 4. compromised EC2 ============ */
      {
        id: 'd2-ec2', title: 'Compromised EC2: containment and evidence', difficulty: 2,
        summary: 'Isolate, don\'t destroy. The same instance is both a victim and your best evidence.',
        tags: ['forensics', 'EC2', 'NACL'],
        blocks: [
          {
            t: 'overview',
            what: '**Containing a compromised EC2 instance** means cutting it off from the network and from your own traffic while keeping the instance and its disks intact as **evidence**. You isolate it (a locked-down security group plus a NACL deny), snapshot its volumes and analyse copies elsewhere. You do not terminate it.',
            why: 'The instance is both the victim and your best evidence. Terminating it destroys the disk evidence and stopping it loses the memory, which is what you need to learn how the attacker got in.',
            how: [
              'Take it out of the load balancer and detach it from any Auto Scaling group, so nothing terminates or replaces it.',
              'Swap its security group for an **isolation SG** with no inbound or outbound rules.',
              'Add a **NACL deny** to cut connections that are already open, because SG changes do not drop them.',
              'Snapshot the EBS volumes, capture memory, tag the instance and turn on termination protection.',
              'Analyse a copy of the volumes in an isolated forensics account or VPC.',
              'Rebuild from a golden AMI once the evidence is safe.',
            ],
            recall: 'Isolate, don\'t destroy: isolation SG plus NACL deny, snapshot the volumes, analyse a copy, then rebuild from a golden AMI.',
            terms: [['Isolation SG', 'security group with no inbound or outbound rules, used to quarantine'], ['EBS snapshot', 'point-in-time copy of a volume: your disk evidence'], ['Volatile memory', 'RAM contents, lost when the instance stops'], ['Golden AMI', 'hardened, known-good machine image used to rebuild']],
            needs: [['d3-sg-nacl', 'isolation SG and NACL deny'], ['d3-ebs-encryption', 'CMK needed to share snapshots']],
            related: [['d2-lifecycle', 'where this fits in the order'], ['d2-revoke', 'the credentials side']],
          },
          {
            t: 'diagram', title: 'Isolating a compromised instance', caption: 'Use **▶ Step**. Order matters: contain first, but never lose the evidence.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'lb', x: 0, y: 0, label: 'Load balancer', kind: 'service', note: '**Deregister** the instance so it stops receiving customer traffic.' },
                { id: 'asg', x: 1, y: 0, label: 'Auto Scaling group', kind: 'service', note: '**Detach** (or set to Standby) so the ASG doesn\'t terminate it (health-check failure, scale-in) and destroy the evidence. A replacement launches if you keep desired capacity.' },
                { id: 'ec2', x: 2, y: 1, label: 'Compromised instance', kind: 'danger', icon: '🖥️' },
                { id: 'prod', x: 1, y: 1, label: 'Production SG', sub: 'removed', kind: 'ghost' },
                { id: 'iso', x: 3, y: 1, label: 'Isolation SG', sub: 'no inbound · no outbound', kind: 'ok', note: 'Forensics access only (e.g. from a single analyst SG). **Open tracked connections can survive an SG change**: pair with a NACL deny.' },
                { id: 'nacl', x: 2, y: 0, label: 'NACL deny', sub: 'attacker IP / subnet', kind: 'd3', note: 'Stateless: applies **immediately** and cuts existing connections. Doesn\'t filter traffic between instances in the **same subnet**.' },
                { id: 'snap', x: 2, y: 2, label: 'EBS snapshots', sub: '+ memory capture', kind: 'store', shape: 'cyl', note: 'Evidence. Snapshot **before** rebuilding or terminating.' },
                { id: 'lab', x: 4, y: 2, label: 'Forensics VPC', sub: 'isolated account', kind: 'd2', note: 'Analyse **copies** (volumes from snapshots) in an isolated environment.' },
              ],
              edges: [
                { from: 'lb', to: 'ec2', n: 1, style: 'dash danger', label: 'deregister', say: 'Take the instance out of the **load balancer** so customers aren\'t served by it.' },
                { from: 'asg', to: 'ec2', n: 2, style: 'dash danger', label: 'detach', say: '**Detach from the ASG** (it would otherwise terminate/replace it and lose evidence).' },
                { from: 'prod', to: 'ec2', n: 3, style: 'dash danger', dir: '-', label: 'remove', say: 'Remove the production security group…' },
                { from: 'iso', to: 'ec2', n: 4, style: 'ok', label: 'attach', say: '…and attach the **isolation SG**. New connections are blocked.' },
                { from: 'nacl.b', to: 'ec2.t', n: 5, style: 'ok', label: 'cut live conns', say: 'SG changes don\'t drop connections already tracked, so add a **NACL deny** to cut them **now**.' },
                { from: 'ec2.b', to: 'snap.t', n: 6, say: '**Snapshot** the EBS volumes and capture memory. Tag the instance; enable **termination protection**.' },
                { from: 'snap', to: 'lab', n: 7, style: 'key', label: 'analyse copy', say: 'Investigate **a copy** in an isolated forensics VPC/account. Then rebuild from a **golden AMI**.' },
              ],
            },
          },
          {
            t: 'callout', kind: 'gap', title: 'Check against the exam guide', md: 'Your notes cover the **order** but not the mechanics of memory acquisition (e.g. via SSM Run Command) or building a dedicated **forensics account** with cross-account snapshot sharing. Know that the pattern is: share snapshot → copy into the forensics account → mount to an analysis instance. A **customer managed** KMS key is needed to share encrypted snapshots.',
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ['Compromised instance, keep it for forensics', 'Isolation SG (+ NACL deny), **snapshot**, don\'t terminate'],
              ['Why detach from the ASG?', 'Otherwise the ASG can **terminate** it and destroy evidence'],
              ['Where to analyse the volume?', 'A **copy**, in an isolated account/VPC'],
              ['Terminated instance, need the disk evidence', 'Only if you already took **EBS snapshots**'],
              ['Stop the instance to contain it?', 'Loses **volatile memory** evidence. Prefer isolating over stopping.'],
            ],
          },
        ],
      },

      /* ============ 5. Detective ============ */
      {
        id: 'd2-detective', title: 'Amazon Detective', difficulty: 1,
        summary: 'GuardDuty finds it. Detective investigates it.',
        tags: ['Detective', 'investigation'],
        blocks: [
          {
            t: 'overview',
            what: '**Amazon Detective** is a security **investigation** service. After GuardDuty or another tool raises an alert, it helps you work out what happened, how far it spread and the root cause. It builds a **behaviour graph** that links CloudTrail, VPC Flow Logs and GuardDuty data and keeps up to a year of history. It does not detect or prevent anything.',
            why: 'Raw logs show separate events, not relationships. Detective links users, roles, IPs and instances over time, so "is this normal?" can be answered quickly.',
            how: [
              'Detective collects CloudTrail management events, VPC Flow Logs and GuardDuty findings (optionally EKS audit logs and Security Hub findings).',
              'It links them into a behaviour graph of users, roles, IP addresses and instances, keeping up to one year.',
              'You pivot from a finding to the related entities and compare their activity with what is normal.',
              'Finding groups gather related findings into one view of an incident.',
              'An administrator account owns the graph and investigates; member accounts only send their data to it.',
            ],
            recall: 'GuardDuty finds it, Detective investigates it: a behaviour graph for root cause and scope across accounts.',
            terms: [['Behaviour graph', 'linked, time-aware model of entities and their activity'], ['Finding group', 'related findings gathered into one incident view'], ['Administrator account', 'owns the graph, invites members and investigates']],
            needs: [['d1-guardduty', 'its findings usually trigger it'], ['d1-cloudtrail', 'API activity source'], ['d1-flowlogs', 'network activity source']],
            related: [['d2-automation', 'detection and response before it'], ['d1-securityhub', 'optional findings source']],
          },
          {
            t: 'diagram', title: 'How the behaviour graph is built', spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'ct', x: 0, y: 0, label: 'CloudTrail', sub: 'mgmt events', kind: 'd1' }, { id: 'fl', x: 0, y: 2, label: 'VPC Flow Logs', kind: 'd1' },
                { id: 'gd', x: 0, y: 1, label: 'GuardDuty', sub: 'findings', kind: 'd1', note: 'The usual trigger for an investigation. Older notes say GuardDuty must be on for **48 hours** first; AWS removed that requirement in 2024.' },
                { id: 'bg', x: 2, y: 1, label: 'Behaviour graph', sub: 'up to 1 year', kind: 'd2', shape: 'pill', note: 'Linked, time-aware model of users, roles, IPs and instances, built from all three sources directly.' },
                { id: 'inv', x: 4, y: 0.5, label: 'Investigate', sub: 'is this normal?', kind: 'ok', note: '"What else did this IP talk to?" "Is this behaviour normal for this role?"' },
                { id: 'grp', x: 4, y: 1.5, label: 'Finding groups', sub: 'one incident view', kind: 'ok' },
              ],
              edges: [{ from: 'ct', to: 'bg' }, { from: 'fl', to: 'bg' }, { from: 'gd', to: 'bg' }, { from: 'bg', to: 'inv' }, { from: 'bg', to: 'grp' }],
            },
          },
          {
            t: 'compare', title: 'Account model', cols: ['Role', 'What it does'], rows: [['**Administrator**', 'Owns the behaviour graph, invites members, runs investigations'], ['**Member**', 'Sends data to the administrator\'s graph. Doesn\'t investigate itself']],
          },
          { t: 'facts', title: 'Must-knows', items: ['Optional extra sources: **EKS audit logs** and **Security Hub findings**.', 'With Organizations: management account picks a **delegated administrator**; auto-enable new accounts; can also invite accounts **outside** the org.', 'Used **after** detection, for **root cause** and scoping. Doesn\'t detect or prevent.'] },
          { t: 'scenarios', title: 'Scenario → answer', rows: [['Root cause / visualise everything related to a finding', '**Detective**'], ['"What else did this IP talk to?"', '**Detective**'], ['Which service feeds Detective\'s investigations?', '**GuardDuty** findings (plus CloudTrail and Flow Logs). Older material: "GuardDuty on for 48 h first", a rule AWS removed in 2024'], ['How much history does Detective keep?', 'Up to **1 year**']] },
        ],
      },

      /* ============ 6. AUP and abuse ============ */
      {
        id: 'd2-aup', title: 'Acceptable Use Policy and abuse reports', difficulty: 1,
        summary: 'A legal policy, not a control, and what to do when AWS emails you about something you didn\'t do.',
        tags: ['AUP', 'abuse', 'pentest'],
        blocks: [
          {
            t: 'overview',
            what: 'The **AWS Acceptable Use Policy (AUP)** is a legal and compliance policy listing what you **may not do** on AWS: illegal or fraudulent activity, violating others\' rights, attacks on systems, spam. An **abuse report** is the notice AWS **Trust & Safety** sends when abuse seems to come from your resources. Neither is a technical control.',
            why: 'The policy protects other customers, AWS infrastructure and the wider internet from harm. Breaking it can lead to suspension, termination or legal action, and abuse from your resources often means you were compromised.',
            how: [
              'AWS, or anyone using the "Report Amazon AWS abuse" form, spots abuse coming from your resources.',
              'Trust & Safety emails you and posts the report in the AWS Health Dashboard.',
              'You read it, stop the activity and fix the cause (isolate the instance, rotate leaked keys).',
              'You reply to AWS: it is fixed and how you will prevent a repeat, or a justification if it was legitimate.',
              'No reply risks suspension of the resources or the whole account.',
            ],
            recall: 'The AUP says what customers may not do on AWS; an abuse report for something you do not recognise means treat it as a security incident, then reply to AWS.',
            terms: [['Trust & Safety', 'the AWS team that sends abuse reports; not technical support'], ['Penetration Testing Policy', 'lists the services you may test without asking AWS'], ['DDoS simulation testing policy', 'separate policy, plus an approved partner, for DDoS tests']],
            related: [['d2-lifecycle', 'respond as to any incident'], ['d3-shield-ddos', 'DDoS and its testing rules']],
          },
          { t: 'callout', kind: 'warn', title: 'Not a technical control', md: 'The **AUP** is a legal and compliance policy: it isn\'t configurable, isn\'t an IAM policy and isn\'t enforced by security groups. It applies to **every** AWS customer.' },
          {
            t: 'flow', title: 'You got an abuse report: what AWS expects', steps: [
              { label: 'Read the report', detail: 'What activity, from which resource, when. Delivered by email and the **AWS Health Dashboard**, sent by Trust & Safety.' },
              { label: 'Stop it and fix the cause', detail: 'Isolate the instance, rotate leaked keys. Abuse often means a **compromise**, not intent.' },
              { label: 'Reply to AWS', detail: 'Confirm it\'s fixed and explain how you\'ll prevent a repeat. If the activity is legitimate, give a **justification**.' },
              { label: 'Or lose the account', detail: 'No response can lead to **suspension** of resources or the whole account.' },
            ],
          },
          {
            t: 'compare', title: 'Security testing: what\'s allowed', cols: ['Activity', 'Status'], rows: [
              ['Pen test EC2, RDS, Aurora, CloudFront, API Gateway, Lambda, ELB, ECS/Fargate…', '✅ **No approval needed** (follow the pentest policy)'],
              ['DoS / DDoS simulation', '❌ Needs the separate **DDoS simulation testing policy** + approved partner'],
              ['Request / port flooding, Route 53 **zone walking**', '❌ Not allowed'],
              ['Testing outside these rules', '🚩 Counts as **abuse**'],
            ],
          },
          { t: 'scenarios', title: 'Scenario → answer', rows: [['Abuse notice for a resource we don\'t recognise', 'Treat as a **security incident** (account/credentials may be compromised)'], ['Pentest EC2 / RDS / CloudFront…', 'Allowed **without approval** for listed services. **DDoS testing is not.**'], ['Someone is scanning us from an EC2 IP', 'Use the **Report Amazon AWS abuse** form'], ['Ignore an abuse report', 'Risk **suspension** of resources or the account']] },
        ],
      },
    ],

    /* ---------- practice content owned by this domain ---------- */
    quiz: [
      { q: 'A security analyst finds that an EC2 instance role\'s **temporary credentials** were exfiltrated and are being used from an external IP. The credentials must be made unusable **immediately**. What should the analyst do?', opts: ['Edit the role\'s trust policy to remove the EC2 service principal', 'Choose **Revoke active sessions** on the role', 'Delete the IAM user that launched the instance', 'Wait for the credentials to expire, then rotate'], ans: [1], explain: 'Revoke active sessions adds `AWSRevokeOlderSessions` (deny where `aws:TokenIssueTime` is before now). Trust-policy edits only affect future assume-role calls; deleting a user doesn\'t revoke role sessions; waiting isn\'t immediate.', topic: 'd2-revoke' },
      { q: 'An EC2 instance is communicating with a known command-and-control server. The team must **stop the traffic immediately**, including established connections, and **preserve the instance for forensics**. Which approach is best?', opts: ['Terminate the instance and launch a replacement', 'Remove the outbound rule from the instance\'s security group', 'Attach an isolation security group, add a NACL deny for the attacker IP, and snapshot the EBS volumes', 'Stop the instance'], ans: [2], explain: 'Isolation SG blocks new traffic, **NACL deny** cuts existing connections, snapshots preserve evidence. Terminating destroys evidence; removing an SG rule doesn\'t drop already-tracked connections; stopping loses volatile memory.', topic: 'd2-ec2' },
      { q: 'A company receives an **AWS abuse report** about port scanning from an EC2 instance that nobody on the team recognises. What should they do first?', opts: ['Reply to AWS that it is a false positive', 'Ignore it, as abuse reports are informational', 'Open a support case to ask AWS to remove the report', 'Treat it as a security incident: investigate for compromised credentials, contain the resource, then respond to AWS'], ans: [3], explain: 'An unrecognised resource often means a compromised account. Contain, investigate (CloudTrail), fix the cause and reply. Ignoring it risks suspension.', topic: 'd2-aup' },
      { q: 'Which **THREE** data sources does Amazon Detective ingest by default to build its behaviour graph?', opts: ['AWS CloudTrail management events', 'VPC Flow Logs', 'GuardDuty findings', 'AWS Config configuration items', 'Amazon Macie findings'], ans: [0, 1, 2], explain: 'Detective builds its graph from CloudTrail management events, VPC Flow Logs and GuardDuty findings (optionally EKS audit logs and Security Hub findings). Config and Macie aren\'t sources.', topic: 'd2-detective' },
      { q: 'A security team wants to be **notified by email** whenever GuardDuty raises a HIGH severity finding, with the **least operational overhead**. Which solution fits?', opts: ['A Lambda function polling `GetFindings` every minute that sends email via SES', 'An EventBridge rule matching HIGH-severity GuardDuty findings that targets an SNS topic', 'Enable VPC Flow Logs and a CloudWatch alarm on REJECT counts', 'Configure GuardDuty to send email directly to the security team'], ans: [1], explain: 'GuardDuty publishes findings to EventBridge; a rule with a severity filter → SNS is native and needs no code. GuardDuty has no direct email option.', topic: 'd2-automation' },
      { q: 'A company wants to run a **DDoS simulation** against its public application to test resilience. Which statement is correct?', opts: ['It is allowed without approval, like other penetration tests of EC2 and ELB', 'It is allowed if Shield Standard is enabled', 'It must follow the separate DDoS simulation testing policy and use an approved partner', 'It is never permitted under any circumstances'], ans: [2], explain: 'Pentesting listed services needs no approval, but DoS/DDoS simulation is the exception and requires the DDoS simulation testing policy.', topic: 'd2-aup' },
      { q: 'Security Hub is enabled but its **compliance checks show no data**. What is the most likely cause?', opts: ['GuardDuty is not enabled', 'AWS Config is not recording', 'CloudTrail data events are disabled', 'The account is not a delegated administrator'], ans: [1], explain: 'Security Hub\'s control checks run as **AWS Config rules**, so Config recording must be on.', topic: 'd2-automation' },
      { q: 'Which **TWO** steps should be taken after **revoking active sessions** on a role whose credentials were stolen?', opts: ['Stop and start the legitimate EC2 instances so they receive fresh credentials', 'Delete the CloudTrail trail to prevent log tampering', 'Close the attacker\'s route to re-assume the role (fix the trust/access path)', 'Disable GuardDuty to avoid noisy findings'], ans: [0, 2], explain: 'Revoking denies all earlier sessions, **including the app\'s**, so legitimate instances need fresh credentials. The role can still be assumed, so also stop the attacker obtaining new ones.', topic: 'd2-revoke' },
      { q: 'A company lets customers upload files to S3 and must **scan newly uploaded objects for malware** with the least operational effort. Which option meets this?', opts: ['Amazon Macie with a custom data identifier', 'GuardDuty Malware Protection for S3', 'Amazon Inspector scanning the bucket', 'An AWS Config rule that checks object hashes'], ans: [1], explain: 'GuardDuty Malware Protection for S3 scans newly uploaded objects natively. Macie finds sensitive data (PII), not malware; Inspector scans EC2/ECR/Lambda for CVEs; Config tracks configuration, not file contents.', topic: 'd2-automation' },
      { q: 'A security team runs workloads in **four Regions** and wants all Security Hub findings visible in **one Region** with the least effort. What should they configure?', opts: ['Security Hub cross-Region aggregation to a home Region', 'A Lambda function in each Region that copies findings to S3', 'Enable GuardDuty only in the home Region', 'A CloudTrail organization trail'], ans: [0], explain: 'Security Hub is regional; cross-Region aggregation links Regions into a home Region. The others are custom work or unrelated to Security Hub finding aggregation.', topic: 'd2-automation' },
      { q: 'An organization with 120 accounts wants GuardDuty enabled **everywhere**, including **new accounts automatically**, managed centrally. What is the best approach?', opts: ['Enable GuardDuty manually in each account when it is created', 'Designate a delegated administrator account in AWS Organizations and turn on auto-enable for members', 'Enable GuardDuty only in the management account; it covers member accounts automatically', 'Use AWS Config conformance packs to deploy GuardDuty'], ans: [1], explain: 'A delegated administrator manages GuardDuty for the organization and can auto-enable it (and protection plans) for new members. GuardDuty is regional, so it must be enabled in every Region too.', topic: 'd2-automation' },
      { q: 'Which **TWO** statements about Amazon GuardDuty are correct?', opts: ['VPC Flow Logs must be enabled in the account before GuardDuty can analyse network activity', 'GuardDuty is a regional service and should be enabled in every Region, including unused ones', 'GuardDuty automatically blocks traffic from malicious IP addresses', 'GuardDuty analyses CloudTrail management events, VPC Flow Logs and DNS logs from its own independent copy', 'GuardDuty can only monitor a single AWS account'], ans: [1, 3], explain: 'It reads its own copy of CloudTrail, Flow Logs and DNS data, so you do not need those enabled. It is regional (attackers may use unused Regions). It only detects: blocking needs EventBridge + Lambda, WAF or NACLs. It supports many accounts via a delegated administrator.', topic: 'd2-automation' },
      { q: 'An IAM **user\'s long-term access key** was posted in a public repository. What should the responder do FIRST?', opts: ['Deactivate the access key, then review CloudTrail for what it did', 'Choose "Revoke active sessions" on the user', 'Edit the trust policy of every role in the account', 'Delete the CloudTrail trail so the key cannot be traced'], ans: [0], explain: 'For leaked long-term access keys: deactivate (not delete yet, keep evidence), investigate with CloudTrail, then rotate. "Revoke active sessions" applies to role (temporary) credentials. Trust policies only matter at assume-role time.', topic: 'd2-revoke' },
      { q: 'GuardDuty keeps raising findings for traffic from the company\'s **approved vulnerability scanner**. Which **TWO** actions reduce this noise without disabling detection?', opts: ['Create a suppression rule that auto-archives matching findings', 'Add the scanner\'s IP addresses to a trusted IP list', 'Add the scanner\'s IP addresses to a threat list', 'Disable GuardDuty in the Region', 'Delete the findings manually each day'], ans: [0, 1], explain: 'Suppression rules auto-archive expected findings; trusted IP lists mean "never alert on these". A threat list does the opposite (always alert). Disabling GuardDuty removes all detection; manual deletion does not scale.', topic: 'd2-automation' },
      { q: 'An EC2 instance in an Auto Scaling group is compromised. The team isolates it with a restrictive security group, but the ASG\'s health checks then fail. What should they do to **protect the evidence**?', opts: ['Do nothing: the ASG will fix it', 'Detach the instance from the Auto Scaling group (or set it to Standby) before investigating', 'Terminate the instance and let the ASG replace it', 'Increase the ASG health-check grace period to one week'], ans: [1], explain: 'With ELB health checks, an isolated instance fails them and the ASG would terminate and replace it, destroying evidence. Detach it (or use Standby) and keep the original for forensics. Terminating it or leaving it in the group loses the evidence; a long grace period doesn\'t fix an instance that is now cut off.', topic: 'd2-ec2' },
      { q: 'A company with 40 accounts in AWS Organizations wants one security team to **investigate GuardDuty findings across all accounts** in a single behaviour graph, with new accounts added automatically. What should they do?', opts: ['Enable Detective separately in every account; each account investigates its own findings', 'Enable Detective only in the management account: it automatically covers every member account', 'Use Security Hub in the management account: it builds the behaviour graph', 'Designate a delegated administrator account for Detective and enable auto-enable for organization accounts'], ans: [3], explain: 'Detective uses an administrator account that owns the behaviour graph; member accounts send their data to it. With Organizations, the management account designates a delegated administrator, which can add all organization accounts and auto-enable new ones. Detective is not automatic per account, and Security Hub aggregates findings but doesn\'t build a behaviour graph.', topic: 'd2-detective' },
    ],
    ordering: [
      { title: 'Compromised EC2 instance', prompt: 'GuardDuty reports an instance beaconing to a C2 server. Put the response in order.', steps: ['Detect: GuardDuty finding raised', 'Contain: isolation SG + NACL deny, detach from ASG / LB', 'Preserve evidence: EBS snapshots, memory, tag the instance', 'Investigate: Detective, CloudTrail, isolated forensics environment', 'Eradicate: remove malware and persistence', 'Recover: rebuild from a golden AMI and patch'], why: 'Contain **before** investigate; preserve evidence **before** you rebuild.' },
      { title: 'Leaked role credentials', prompt: 'An instance role\'s temporary credentials are being used from the internet.', steps: ['Detect: InstanceCredentialExfiltration finding', 'Contain: revoke active sessions on the role', 'Contain: close the attacker\'s way back in (access path / trust policy)', 'Investigate: review CloudTrail for what the stolen credentials did', 'Eradicate: delete attacker-created resources and rotate secrets', 'Recover: stop/start legitimate instances to pick up fresh credentials'], why: 'Follows the IR order. Revocation denies everything issued earlier, including the app\'s. The role can still be assumed, so close the way in before restoring workloads.' },
    ],
    matching: [
      { title: 'IR phases → what you do', pairs: [['Contain', 'Isolation SG + NACL deny, revoke sessions'], ['Preserve evidence', 'EBS snapshots + memory capture'], ['Investigate', 'Detective + CloudTrail'], ['Eradicate', 'Remove malware, persistence and attacker-created resources'], ['Recover', 'Rebuild from a golden AMI']] },
      { title: 'What is compromised → the containment action', pairs: [
        ['IAM user\'s long-term access key', 'Deactivate the key (keep it for evidence), then rotate'],
        ['Role / instance-role temporary credentials', 'Revoke active sessions (AWSRevokeOlderSessions)'],
        ['EC2 instance beaconing to a C2 server', 'Isolation security group + NACL deny'],
        ['Instance that is part of an Auto Scaling group', 'Detach it so the ASG does not terminate the evidence'],
        ['Attacker connection that is already established', 'NACL deny (applies immediately)'],
      ] },
      { title: 'GuardDuty features → what each does', pairs: [
        ['Suppression rule', 'Auto-archives findings you have decided are expected'],
        ['Trusted IP list', 'Never alert on these IP addresses'],
        ['Threat list', 'Always alert on these IP addresses'],
        ['Malware Protection for EC2', 'Agentless scan of EBS volumes (via snapshots) when suspicious behaviour is found'],
        ['Runtime Monitoring', 'OS-level activity on EC2, ECS and EKS via a GuardDuty security agent'],
        ['Extended Threat Detection', 'Links related findings into one attack-sequence finding'],
      ] },
      { title: 'Automated response pipeline → role of each piece', pairs: [
        ['GuardDuty', 'Raises the finding (detects only)'],
        ['Security Hub', 'Aggregates findings in ASFF and scores posture'],
        ['EventBridge', 'Routes the finding event to its targets'],
        ['SNS', 'Notifies the people'],
        ['Lambda / Step Functions', 'Runs the containment steps'],
        ['Detective', 'Investigates root cause and blast radius afterwards'],
      ] },
      { title: 'AUP and abuse reports → the right response', pairs: [
        ['Pen test of EC2, RDS or CloudFront', 'Allowed without approval (listed services)'],
        ['DDoS simulation', 'Needs the DDoS simulation testing policy and an approved partner'],
        ['Abuse report for a resource you do not recognise', 'Treat it as a security incident (possible compromise)'],
        ['No reply to an abuse report', 'Risk of suspension of resources or the whole account'],
        ['Scan hitting you from an AWS IP', 'Use the "Report Amazon AWS abuse" form'],
      ] },
    ],
    flashcards: [
      { q: 'What is the name of the inline policy added by "Revoke active sessions"?', a: '**AWSRevokeOlderSessions**: Deny * where `aws:TokenIssueTime` is before the revoke time.', topic: 'd2-revoke' },
      { q: 'Does editing the **trust policy** revoke existing role sessions?', a: '**No.** It only affects future assume-role calls. Permissions-policy deny affects all credentials.', topic: 'd2-revoke' },
      { q: 'Older notes say GuardDuty must be on for how long before enabling Detective?', a: '**48 hours.** That prerequisite was **removed by AWS in 2024**, but GuardDuty findings are still Detective\'s usual trigger. Exam material written earlier may still cite 48 h.', topic: 'd2-detective' },
      { q: 'Who sends an AWS abuse report, and where do you see it?', a: 'AWS **Trust & Safety**: by email and in the **AWS Health Dashboard**.', topic: 'd2-aup' },
      { q: 'GuardDuty finding format?', a: '`ThreatPurpose:ResourceType/ThreatFamily` e.g. `CryptoCurrency:EC2/BitcoinTool.B`', topic: 'd2-automation' },
      { q: 'What is the incident response order for ordering questions?', a: '**Detect → contain → preserve evidence → investigate → eradicate → recover.** Contain before investigating; preserve evidence before rebuilding.', topic: 'd2-lifecycle' },
      { q: 'Which condition key and operator does `AWSRevokeOlderSessions` use?', a: '`aws:TokenIssueTime` with `DateLessThan` the revoke time. Sessions issued **before** it are denied.', topic: 'd2-revoke' },
      { q: 'After you revoke active sessions, are credentials issued **later** also denied?', a: '**No.** Credentials issued after the revoke time work normally, which is why you must also stop the attacker obtaining new ones (close the access path).', topic: 'd2-revoke' },
      { q: 'Why do the legitimate application\'s credentials stop working after a revoke?', a: 'The Deny covers **every** session issued before the revoke time, the app\'s included. The notes\' fix: **stop and start** the instance to get fresh credentials.', topic: 'd2-revoke' },
      { q: 'Does deleting the IAM user revoke role sessions that were already issued?', a: '**No.** Role sessions are separate temporary credentials. Use Revoke active sessions on the role.', topic: 'd2-revoke' },
      { q: 'Why **deactivate** a leaked access key rather than delete it straight away?', a: 'To keep it as **evidence**: you can still investigate what it did in CloudTrail. Delete or rotate after the investigation.', topic: 'd2-lifecycle' },
      { q: 'Which control is for **long-term access keys** and which for **temporary role credentials**?', a: 'Access key → **deactivate**. Temporary (role) credentials → **revoke active sessions**.', topic: 'd2-revoke' },
      { q: 'Why add a NACL deny on top of swapping to an isolation security group?', a: 'Security group changes don\'t drop connections already tracked; a **NACL deny** applies immediately and cuts them.', topic: 'd2-ec2' },
      { q: 'What rules does an isolation security group have?', a: '**No inbound and no outbound** (at most forensic access from a single analyst security group).', topic: 'd2-ec2' },
      { q: 'Why detach a compromised instance from its Auto Scaling group?', a: 'Otherwise the ASG can **terminate** (and replace) it, destroying the evidence. Termination protection alone doesn\'t stop an ASG.', topic: 'd2-ec2' },
      { q: 'Where should forensics on a compromised instance\'s disk be done?', a: 'On a **copy** (volumes from EBS snapshots) in an **isolated account or VPC**, never on the live instance.', topic: 'd2-ec2' },
      { q: 'What do you rebuild a compromised instance from?', a: 'A known-good **golden AMI**, after patching and fixing the root cause.', topic: 'd2-ec2' },
      { q: 'What are GuardDuty\'s foundational data sources?', a: '**CloudTrail management events, VPC Flow Logs and Route 53 Resolver DNS logs.** Always on, from GuardDuty\'s own copy.', topic: 'd2-automation' },
      { q: 'Does GuardDuty block or fix anything?', a: '**No, detection only.** Prevention and remediation come from EventBridge + Lambda, WAF, NACLs and similar.', topic: 'd2-automation' },
      { q: 'What does GuardDuty Extended Threat Detection do?', a: 'Correlates related findings across sources into one **attack-sequence** finding, so a multi-step attack shows as one critical alert.', topic: 'd2-automation' },
      { q: 'How does GuardDuty Malware Protection for EC2 scan without an agent?', a: 'It scans **EBS volumes using snapshots** when suspicious behaviour is found.', topic: 'd2-automation' },
      { q: 'What does GuardDuty Runtime Monitoring watch?', a: '**OS-level activity** on EC2, ECS (including Fargate) and EKS, using a GuardDuty security agent.', topic: 'd2-automation' },
      { q: 'Trusted IP list vs threat list in GuardDuty?', a: '**Trusted** = never alert on these IPs. **Threat** list = always alert on these IPs.', topic: 'd2-automation' },
      { q: 'What does a GuardDuty suppression rule do?', a: '**Auto-archives** findings you have decided are expected (e.g. from an approved scanner).', topic: 'd2-automation' },
      { q: 'How do you manage GuardDuty across many accounts, and in how many Regions?', a: 'A **delegated administrator** in Organizations with **auto-enable**; it is **regional**, so enable it in every Region.', topic: 'd2-automation' },
      { q: 'What does a Security Hub custom action do?', a: 'Lets an analyst send a chosen finding to **EventBridge** by hand, to trigger a response.', topic: 'd2-automation' },
      { q: 'Which data does Detective\'s behaviour graph ingest, and for how long?', a: '**CloudTrail management events, VPC Flow Logs and GuardDuty findings** (optionally EKS audit logs and Security Hub findings), up to **1 year**.', topic: 'd2-detective' },
      { q: 'Detective administrator account vs member accounts?', a: 'The **administrator** owns the behaviour graph and investigates; **members** only send their data to it.', topic: 'd2-detective' },
      { q: 'Is the AWS Acceptable Use Policy something you configure?', a: '**No.** It is a legal/compliance policy: not an IAM policy, not enforced by security groups, and it applies to every customer.', topic: 'd2-aup' },
      { q: 'Which testing activities are NOT allowed without extra policy?', a: '**DoS/DDoS simulation** (needs the DDoS simulation testing policy + approved partner), request or port flooding, and Route 53 **zone walking**.', topic: 'd2-aup' },
      { q: 'What should you send back to AWS after an abuse report?', a: 'A reply confirming the activity is **stopped and fixed**, what you did to prevent a repeat, or a **justification** if the activity was legitimate.', topic: 'd2-aup' },
    ],
  });
})();
