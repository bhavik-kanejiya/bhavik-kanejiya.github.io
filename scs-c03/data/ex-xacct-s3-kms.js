/* ============================================================
   Worked example: cross-account S3 read with an SSE-KMS key  (REFERENCE EXAMPLE)
   Topics: d4-eval-cross-account · d4-s3-crossacct · d5-key-policy · d5-s3-encryption
   Copy this file's structure for new examples (see _AUTHORING.md §12).
   ============================================================ */
SCS.registerExample({
  id: 'ex-xacct-s3-kms',
  title: 'Cross-account S3 read with an SSE-KMS key',
  domain: 'd4',
  difficulty: 3,
  tags: ['cross-account', 'S3', 'KMS', 'policy evaluation'],
  topics: ['d4-eval-cross-account', 'd4-s3-crossacct', 'd5-key-policy', 'd5-s3-encryption'],
  summary: 'A role in one account reads an encrypted object in another account\'s bucket. **Four separate Allows** are needed (two in each account), and removing any one makes the request fail.',

  scenario: 'A partner shares report files with you. The bucket `partner-data` lives in **Account B** (`444455556666`) and its objects are encrypted with **SSE-KMS** using a **customer managed key** that also lives in Account B.\n\nA role called `AnalyticsRole` in **Account A** (`111122223333`) must read `reports/*`. Nothing else: no writes, no listing.\n\nYou are the engineer in Account A. Which policies must exist, in which account, for `s3:GetObject` to succeed?',

  diagram: {
    cols: 5, rows: 3,
    groups: [
      { x: 0, y: 0, w: 2, h: 3, kind: 'account', label: 'Account A · 111122223333' },
      { x: 2, y: 0, w: 3, h: 3, kind: 'aws', label: 'Account B · 444455556666' },
    ],
    nodes: [
      { id: 'role', x: 0, y: 1, label: 'AnalyticsRole', sub: 'the caller', kind: 'd4', icon: '🔑', note: 'An IAM role in Account A. Its **identity policy** is Account A\'s say in what the role may do.' },
      { id: 's3', x: 3, y: 1, label: 'partner-data', sub: 'S3 bucket · SSE-KMS', kind: 'store', shape: 'cyl', note: 'Owned by Account B. Its **bucket policy** is B\'s say on who may read it.' },
      { id: 'kms', x: 3, y: 0, label: 'KMS key', sub: 'customer managed', kind: 'key', shape: 'pill', note: 'Lives in Account B. A KMS key trusts **only its key policy**.' },
    ],
    edges: [
      { from: 'role', to: 's3', n: 1, label: 'GetObject', say: 'The role calls `s3:GetObject` on `partner-data/reports/...`. Because the bucket is in **another account**, S3 needs an Allow from **both** accounts: Account A (the caller) and Account B (the bucket).' },
      { from: 's3.t', to: 'kms.b', n: 2, dir: '<->', label: 'Decrypt', say: 'The object is SSE-KMS, so S3 asks **KMS** to decrypt its data key **using the caller\'s permissions**. That needs `kms:Decrypt` in A\'s identity policy **and** an Allow in B\'s key policy.' },
      { from: 's3.b', to: 'role.b', n: 3, label: 'plaintext', mid: 40, style: 'ok', say: 'Only when every check passes does S3 return the decrypted object to the role.' },
    ],
  },

  files: [
    {
      id: 'identity', label: 'Identity policy (A)', lang: 'JSON',
      where: 'Attached to `AnalyticsRole` in **Account A**',
      code: '{\n  "Version": "2012-10-17",\n  "Statement": [\n    {\n      "Sid": "ReadPartnerBucket",\n      "Effect": "Allow",\n      "Action": ["s3:GetObject"],\n      "Resource": "arn:aws:s3:::partner-data/reports/*"\n    },\n    {\n      "Sid": "UsePartnerKey",\n      "Effect": "Allow",\n      "Action": ["kms:Decrypt"],\n      "Resource": "arn:aws:kms:eu-west-1:444455556666:key/1234abcd-12ab-34cd-56ef-1234567890ab"\n    }\n  ]\n}',
      notes: [
        { lines: [4, 9], text: '**Account A\'s Allow for S3.** The role may read objects under `reports/` only. Even though B\'s bucket policy also allows the role, cross-account access needs **both** sides.' },
        { lines: [10, 15], text: '**Account A\'s Allow for the key.** S3 decrypts **on the caller\'s behalf**, so the role itself must be allowed to use the key. Note the Resource is the key\'s full ARN **in Account B**.' },
      ],
    },
    {
      id: 'bucket', label: 'Bucket policy (B)', lang: 'JSON',
      where: 'On the bucket `partner-data` in **Account B**',
      code: '{\n  "Version": "2012-10-17",\n  "Statement": [\n    {\n      "Sid": "AllowAnalyticsRoleFromAccountA",\n      "Effect": "Allow",\n      "Principal": { "AWS": "arn:aws:iam::111122223333:role/AnalyticsRole" },\n      "Action": "s3:GetObject",\n      "Resource": "arn:aws:s3:::partner-data/reports/*"\n    }\n  ]\n}',
      notes: [
        { lines: [4, 6], text: '**Account B\'s Allow for S3.** This is the usual way the bucket owner says yes to someone outside the account (ACLs and access point policies are other, less common routes).' },
        { lines: [7, 7], text: 'The **Principal** names the exact role in **Account A**. Only resource-based policies can name a principal from another account (an identity policy has no Principal). A named role is not "public", so Block Public Access does not interfere.' },
        { lines: [8, 10], text: 'Same action and prefix as the identity policy: least privilege on both sides. Assumes the objects are **owned by Account B** (Bucket owner enforced, the default for new buckets); a bucket policy does not govern objects owned by another account.' },
      ],
    },
    {
      id: 'key', label: 'Key policy (B)', lang: 'JSON',
      where: 'Key policy of the customer managed key in **Account B**',
      code: '{\n  "Version": "2012-10-17",\n  "Id": "partner-key-policy",\n  "Statement": [\n    {\n      "Sid": "EnableIAMPoliciesInAccountB",\n      "Effect": "Allow",\n      "Principal": { "AWS": "arn:aws:iam::444455556666:root" },\n      "Action": "kms:*",\n      "Resource": "*"\n    },\n    {\n      "Sid": "AllowAnalyticsRoleToDecrypt",\n      "Effect": "Allow",\n      "Principal": { "AWS": "arn:aws:iam::111122223333:role/AnalyticsRole" },\n      "Action": "kms:Decrypt",\n      "Resource": "*"\n    }\n  ]\n}',
      notes: [
        { lines: [5, 11], text: 'The default statement: trusts Account B\'s root, so B\'s **own** IAM policies can grant access to the key. Without it, IAM policies in B have no effect on this key. It does nothing for Account A (it names B\'s root).' },
        { lines: [12, 14], text: '**Account B\'s Allow for the key.** A KMS key trusts only its key policy, so Account A\'s IAM policy alone can never open it.' },
        { lines: [15, 15], text: 'The Principal is the exact role in **Account A**. A key policy can name principals from other accounts.' },
        { lines: [16, 16], text: 'Only `kms:Decrypt`: enough to read. Uploading with SSE-KMS would also need `kms:GenerateDataKey`.' },
        { lines: [17, 18], text: 'Resource is `*` because in a key policy it means "this key".' },
      ],
    },
    {
      id: 'scp', label: 'SCP (A)', lang: 'JSON',
      where: 'Service control policy on **Account A** (or its OU) in AWS Organizations',
      code: '{\n  "Version": "2012-10-17",\n  "Statement": [\n    {\n      "Sid": "DenyKmsOutsideOurAccounts",\n      "Effect": "Deny",\n      "Action": "kms:Decrypt",\n      "Resource": "*",\n      "Condition": {\n        "StringNotEquals": { "aws:ResourceAccount": ["111122223333"] }\n      }\n    }\n  ]\n}',
      notes: [
        { lines: [6, 8], text: 'A **Deny** on `kms:Decrypt`. SCPs never grant anything: they only set the ceiling for principals in Account A, and an explicit Deny wins over every Allow.' },
        { lines: [9, 11], text: 'The condition makes it a **data perimeter**: it applies when the key\'s account is **not** Account A. Our key is in Account B, so the Deny matches and the request fails even though all four Allows exist. (Assumes `aws:ResourceAccount` is populated for the `kms:Decrypt` call S3 makes for the caller: S3 signs it with the caller\'s credentials, so the caller\'s SCPs apply. Confirm in your own account before relying on this exact condition.)' },
      ],
    },
  ],

  sim: {
    request: '`AnalyticsRole` (Account A) calls `s3:GetObject` on `partner-data/reports/q3.csv` in Account B. The object is encrypted with Account B\'s customer managed key.',
    success: '**All four Allows are present and no Deny matches.** S3 returns the object. Cross-account S3 + SSE-KMS needs an Allow in the role\'s identity policy (S3 **and** KMS), in the bucket policy, **and** in the key policy.',
    layers: [
      { id: 'deny', kind: 'deny', on: false, label: 'Account A has a **data-perimeter SCP** that denies `kms:Decrypt` on keys outside Account A', file: 'scp', lines: [4, 12], whyOn: 'An explicit Deny in **any** policy beats every Allow. All four Allows are still there, yet the request fails, because the SCP on Account A matches a key in Account B (S3 makes the KMS call with the caller\'s credentials, so Account A\'s SCPs apply to it). When a policy "looks right" but is denied, look for SCPs, permission boundaries, session policies and Deny statements.', fix: 'Have the platform team add Account B (`444455556666`) to the trusted accounts in the SCP condition, or exempt this role. You cannot fix it from the role\'s identity policy.', node: 'role' },
      { id: 'id-s3', label: 'A: identity policy allows `s3:GetObject`', file: 'identity', lines: [4, 9], node: 'role', whyOff: 'Cross-account access needs **both accounts** to allow. B\'s bucket policy alone is never enough: the caller\'s own account must also allow the S3 action. The call fails with AccessDenied from S3.', fix: 'Add the S3 statement to the role\'s identity policy in Account A.' },
      { id: 'id-kms', label: 'A: identity policy allows `kms:Decrypt` on B\'s key', file: 'identity', lines: [10, 15], node: 'role', whyOff: 'S3 uses the **caller\'s** permissions to decrypt, so the role must be allowed to use the key. S3 access is fine, but GetObject still fails with AccessDenied because the decrypt step is refused (the error typically says the role is not authorized to perform `kms:Decrypt` because no identity-based policy allows it).', fix: 'Add `kms:Decrypt` on the key\'s ARN to the identity policy.' },
      { id: 'bucket', label: 'B: bucket policy allows the role', file: 'bucket', lines: [4, 10], node: 's3', whyOff: 'Account B owns the bucket, and its bucket policy is where B says yes to a role from another account. Without it the request is denied even though A allows everything.', fix: 'Add a statement naming the role (or Account A) as Principal.' },
      { id: 'key', label: 'B: key policy allows the role to decrypt', file: 'key', lines: [12, 18], node: 'kms', whyOff: 'A KMS key trusts **only its key policy**: IAM in Account A cannot open B\'s key by itself. The client still sees AccessDenied on GetObject, but the error is about `kms:Decrypt` (typically: no resource-based policy allows it) and CloudTrail shows a failed KMS Decrypt call, not a bucket-policy denial.', fix: 'Add a key policy statement for the role (or for Account A\'s root so A\'s IAM policies can delegate the permission).' },
    ],
  },

  twists: [
    { q: 'The role and the bucket are in the **same** account. What changes?', a: 'For S3, **either** the identity policy **or** the bucket policy is enough (the union). For KMS the key policy is still the root of trust: it must allow the role directly, or trust the account root so IAM policies can grant.' },
    { q: 'The bucket uses the **AWS managed key** (`aws/s3`) instead of a customer managed key.', a: 'Cross-account access **fails**. You cannot edit an AWS managed key\'s policy, so you cannot grant another account. Switch to a **customer managed key**.' },
    { q: 'Account B\'s key policy grants **Account A\'s root** (`arn:aws:iam::111122223333:root`) instead of the role.', a: 'Then Account A\'s **IAM policies decide** which principals may use the key. The `kms:Decrypt` statement in the role\'s identity policy is exactly that delegation, so it still works (provided the key policy statement for A\'s root allows `kms:Decrypt`).' },
    { q: 'Account **B** has an SCP that denies `kms:Decrypt` for everyone.', a: 'SCPs only limit **principals in the accounts they are attached to**: they do not touch Account A\'s role. To restrict who can reach B\'s own resources, use the key/bucket policy or a **resource control policy (RCP)**, which applies to B\'s resources whoever the caller is.' },
    { q: 'The objects are **SSE-S3**, not SSE-KMS.', a: 'The two KMS layers disappear. You only need the identity policy Allow (A) and the bucket policy Allow (B).' },
    { q: 'Is **S3 Block Public Access** in the way?', a: 'No. It only blocks **public / anonymous** grants. A bucket policy that names one specific account\'s role is not public. (A policy with `Principal: "*"` and no restricting condition would be.)' },
  ],

  takeaway: 'Cross-account + SSE-KMS = **four Allows and no Deny**: the role\'s identity policy (S3 **and** KMS), the bucket policy, and the key policy. S3 needs the union of identity/resource in one account but **both** across accounts; a KMS key trusts only its **key policy**; AWS managed keys can\'t be shared.',
});
