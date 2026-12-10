/* ============================================================
   D6: Security Foundations and Governance (14%)
   Source: 6. Management and Security Governance.md
           + 7.1 Exam Quick Recap.md (section 6)
   ============================================================ */
(function () {
  'use strict';

  /* ---------- widget 1: SCP effective-permissions calculator ---------- */
  SCS.registerWidget("d6-scp-calc", function (box) {
    const { h } = SCS;
    const LEVELS = [["root", "Root"], ["ou", "OU (Production)"], ["acct", "Member account"]];
    const SCP_OPTS = [
      ["all", "FullAWSAccess only (default allow *)"],
      ["allow", "Allow-list SCP that lists this action"],
      ["other", "Allow-list SCP, action NOT listed"],
      ["deny", "FullAWSAccess + explicit Deny on this action"],
    ];
    const IAM_OPTS = [["allow", "Allows the action"], ["none", "No statement for it"], ["deny", "Explicit Deny"]];
    const WHO_OPTS = [
      ["member", "IAM user / role in a member account"],
      ["root", "Root user of a member account"],
      ["mgmt", "Principal in the management account"],
      ["slr", "Service-linked role"],
    ];
    const PRESETS = [
      ["Defaults, nothing added", { root: "all", ou: "all", acct: "all", iam: "allow", who: "member" }],
      ["Deny-list: root denies it", { root: "deny", ou: "all", acct: "all", iam: "allow", who: "member" }],
      ["Lower allow can't undo upper deny", { root: "deny", ou: "allow", acct: "allow", iam: "allow", who: "member" }],
      ["Allow-list gap at the OU", { root: "all", ou: "other", acct: "all", iam: "allow", who: "member" }],
      ["SCP ok, IAM silent", { root: "all", ou: "all", acct: "all", iam: "none", who: "member" }],
      ["Management account", { root: "deny", ou: "all", acct: "all", iam: "allow", who: "mgmt" }],
      ["Member root user", { root: "all", ou: "all", acct: "deny", iam: "none", who: "root" }],
    ];
    let st;
    const reset = () => { st = Object.assign({}, PRESETS[0][1]); draw(); };

    function evaluate() {
      const rows = []; let scpOk = true; let anyDeny = false; let anyOther = false; let firstBlock = -1;
      const skip = st.who === "mgmt" || st.who === "slr";
      LEVELS.forEach(([k, label], i) => {
        const v = st[k];
        if (skip) { rows.push({ n: "SCP at " + label, s: "skip", t: "Not evaluated: SCPs don't apply to " + (st.who === "mgmt" ? "the management account" : "service-linked roles") }); return; }
        if (v === "all") rows.push({ n: "SCP at " + label, s: "ok", t: "Allows (FullAWSAccess is attached)" });
        else if (v === "allow") rows.push({ n: "SCP at " + label, s: "ok", t: "Allows (the allow-list names this action)" });
        else if (v === "other") { scpOk = false; anyOther = true; if (firstBlock < 0) firstBlock = i; rows.push({ n: "SCP at " + label, s: "no", t: "Implicit deny: FullAWSAccess was removed and nothing here allows this action" }); }
        else { scpOk = false; anyDeny = true; if (firstBlock < 0) firstBlock = i; rows.push({ n: "SCP at " + label, s: "no", t: "Explicit Deny: a Deny always wins" }); }
      });
      let iamOk;
      if (st.who === "root") { iamOk = true; rows.push({ n: "IAM policy", s: "ok", t: "Not applicable: the root user isn't limited by IAM policies, only by SCPs" }); }
      else if (st.iam === "allow") { iamOk = true; rows.push({ n: "IAM policy", s: "ok", t: "Allows the action" }); }
      else if (st.iam === "none") { iamOk = false; rows.push({ n: "IAM policy", s: "no", t: "Implicit deny: SCPs never grant, so something in IAM must" }); }
      else { iamOk = false; rows.push({ n: "IAM policy", s: "no", t: "Explicit Deny" }); }
      const allowed = (skip || scpOk) && iamOk;
      const explicit = anyDeny || (st.who !== "root" && st.iam === "deny");
      let why;
      if (allowed) why = skip ? "Only IAM decides here, and it allows." : st.who === "root" ? "Every SCP level allows, and the root user isn't limited by IAM policies, so the SCP chain is its only ceiling." : "Every SCP level allows AND IAM allows: only the overlap of SCP ceiling and IAM grant is allowed.";
      else if (explicit) why = "An explicit Deny anywhere beats every Allow.";
      else if (!skip && !scpOk) why = "SCP ceiling: an action needs an allow at EVERY level of the path.";
      else why = "No one granted it. SCPs only limit, IAM (or a resource policy) must allow.";
      const tips = [];
      if (anyOther) tips.push("**Allow-list strategy:** very tight, new services stay blocked until you list them, but more maintenance.");
      if (anyDeny) tips.push("**Deny-list strategy:** keep FullAWSAccess and deny the risky things. Low maintenance, the usual choice.");
      if (!skip && firstBlock >= 0 && firstBlock < 2 && (st.ou === "allow" || st.ou === "all" || st.acct === "allow" || st.acct === "all")) tips.push("An allow **lower down can't re-grant** what a higher level blocked. Permissions only narrow as you go down.");
      if (st.who === "mgmt") tips.push("**Management account:** SCPs are ignored even when attached to the root. Don't run workloads there; delegate to a security account.");
      if (st.who === "slr") tips.push("**Service-linked roles** are outside SCPs, so a service can still do its job.");
      if (st.who === "root") tips.push("**Member-account root users ARE restricted by SCPs.** That's how you lock the root user down.");
      return { rows, allowed, why, tips };
    }

    function sel(key, opts) {
      return h("select", { style: { background: "var(--panel2)", color: "var(--text)", border: "1px solid var(--line)", borderRadius: "8px", padding: "6px 8px", font: "inherit", fontSize: "13px", maxWidth: "100%" }, onchange: (e) => { st[key] = e.target.value; draw(); } },
        opts.map(([v, l]) => h("option", { value: v, selected: st[key] === v }, l)));
    }
    const lab = (txt, ctl) => h("label", { style: { display: "flex", flexDirection: "column", gap: "4px", fontSize: "12px", color: "var(--mute)", minWidth: "190px", flex: "1 1 190px" } }, txt, ctl);

    function draw() {
      const r = evaluate();
      const col = r.allowed ? "var(--good)" : "var(--bad)";
      SCS.clear(box).append(
        h("div", { class: "btnrow wrap", style: { marginTop: 0 } }, PRESETS.map(([l, v]) => h("button", { class: "btn sm ghost", onclick: () => { st = Object.assign({}, v); draw(); } }, l))),
        h("div", { style: { display: "flex", flexWrap: "wrap", gap: "10px", margin: "12px 0" } },
          lab("Who is calling?", sel("who", WHO_OPTS)),
          LEVELS.map(([k, l]) => lab("SCP at " + l, sel(k, SCP_OPTS))),
          lab("Identity-based IAM policy", sel("iam", IAM_OPTS))),
        h("table", { class: "sim-t" }, h("thead", null, h("tr", null, ["Check", "Result"].map((x) => h("th", null, x)))),
          h("tbody", null, r.rows.map((x) => h("tr", null, h("td", null, x.n), h("td", { class: x.s === "ok" ? "sim-ok" : x.s === "no" ? "sim-no" : "", style: x.s === "skip" ? { color: "var(--mute)" } : {}, html: (x.s === "ok" ? "✓ " : x.s === "no" ? "✗ " : "↷ ") + SCS.esc(x.t) }))))),
        h("div", { style: { padding: "10px 14px", borderRadius: "10px", border: "1.5px solid " + col, background: "color-mix(in srgb, " + col + " 12%, transparent)", fontSize: "14px" } },
          h("strong", { style: { color: col } }, r.allowed ? "✓ ALLOWED" : "✗ DENIED"), h("span", { html: " &nbsp;" + SCS.mdi(r.why) })),
        r.tips.length ? h("div", { class: "sim-log", style: { marginTop: "8px" }, html: r.tips.map(SCS.mdi).join("<br>") }) : null,
        h("div", { class: "btnrow", style: { marginTop: "8px" } }, h("button", { class: "btn sm ghost", onclick: reset }, "↺ Reset")));
    }
    reset();
  });

  /* ---------- widget 2: CloudFormation delete / replace / change-set tester ---------- */
  SCS.registerWidget("d6-cfn-sim", function (box) {
    const { h } = SCS;
    const RES = {
      rds: { l: "RDS DB instance", snap: true },
      ebs: { l: "EBS volume", snap: true },
      s3: { l: "S3 bucket (holding objects)", snap: false },
      ddb: { l: "DynamoDB table", snap: false },
      ec2: { l: "EC2 instance", snap: false },
    };
    const POL = [["", "(not set, default Delete)"], ["Delete", "Delete"], ["Retain", "Retain"], ["Snapshot", "Snapshot"]];
    const EVENTS = [
      ["delete", "Delete the stack"],
      ["remove", "Remove the resource from the template, then update"],
      ["replace", "Update a property that forces REPLACEMENT"],
      ["modify", "Update a property that changes it in place"],
      ["manual", "Someone deletes it in the console"],
    ];
    let st;
    const reset = () => { st = { res: "rds", dp: "", urp: "", ev: "delete", sp: false, tp: false }; draw(); };

    function outcome(p, res, what) {
      if (p === "Retain") return { s: "ok", t: what + " is **kept** but CloudFormation **stops managing it**. Data is safe; cleanup is now your job." };
      if (p === "Snapshot") return { s: "ok", t: "A **snapshot** is taken, then " + what.toLowerCase() + " is deleted. The snapshot **outlives the stack** and keeps costing money." };
      if (res === "s3") return { s: "no", t: what + " is deleted, **but only if the bucket is empty**. A bucket with objects fails to delete (DELETE_FAILED), so teams empty it first, e.g. with a custom resource." };
      return { s: "no", t: what + " is **deleted. Its data is gone** (nothing was retained or snapshotted)." };
    }

    function run() {
      const R = RES[st.res];
      const dp = st.dp || "Delete"; const urp = st.urp || "Delete";
      if ((st.dp === "Snapshot" || st.urp === "Snapshot") && !R.snap) return { bad: "**Snapshot** isn't valid for " + R.l + ". Only resource types that support snapshots (RDS, EBS volumes, Redshift, ElastiCache…) accept it." };
      const out = []; let cs = null;
      const blockedBySP = () => st.sp ? { s: "ok", t: "The **stack policy** denies updates to this resource, so the update **fails and nothing changes**. (A change set could still preview it.)" } : null;
      if (st.ev === "delete") {
        cs = "No change set: change sets preview **updates**, not stack deletion.";
        if (st.tp) out.push({ s: "ok", t: "**Termination protection** blocks the stack deletion. Nothing changes." });
        else out.push(outcome(dp, st.res, "The physical resource"), { s: "info", t: "Applied policy: **DeletionPolicy = " + dp + "**" + (st.dp ? "" : " (default)") + "." });
      } else if (st.ev === "remove") {
        cs = "Action: **Remove**";
        const b = blockedBySP();
        if (b) out.push(b); else out.push(outcome(dp, st.res, "The physical resource"), { s: "info", t: "Applied policy: **DeletionPolicy = " + dp + "** (the resource was removed from the template)." });
      } else if (st.ev === "replace") {
        cs = "Action: **Modify**, Replacement: **True**";
        const b = blockedBySP();
        if (b) out.push(b); else out.push({ s: "info", t: "CloudFormation creates a **new** resource, then deletes the **old** one." }, outcome(urp, st.res, "The OLD resource"), { s: "info", t: "Applied policy: **UpdateReplacePolicy = " + urp + "**" + (st.urp ? "" : " (default)") + ". **DeletionPolicy is NOT used** on replacement." });
      } else if (st.ev === "modify") {
        cs = "Action: **Modify**, Replacement: **False**";
        const b = blockedBySP();
        if (b) out.push(b); else out.push({ s: "ok", t: "Updated **in place** (possibly with a brief interruption). Nothing is deleted, so neither policy applies." });
      } else {
        cs = "None: this happened outside CloudFormation.";
        out.push({ s: "no", t: "**DeletionPolicy doesn't protect against manual deletion.** The resource is gone. CloudFormation only notices on the next **drift detection** (status DELETED)." });
      }
      return { out, cs };
    }

    function sel(key, opts) {
      return h("select", { style: { background: "var(--panel2)", color: "var(--text)", border: "1px solid var(--line)", borderRadius: "8px", padding: "6px 8px", font: "inherit", fontSize: "13px", maxWidth: "100%" }, onchange: (e) => { st[key] = e.target.value; draw(); } },
        opts.map(([v, l]) => h("option", { value: v, selected: st[key] === v }, l)));
    }
    const lab = (txt, ctl) => h("label", { style: { display: "flex", flexDirection: "column", gap: "4px", fontSize: "12px", color: "var(--mute)", minWidth: "190px", flex: "1 1 190px" } }, txt, ctl);
    const chk = (key, txt) => h("label", { style: { display: "flex", alignItems: "center", gap: "6px", fontSize: "13px", flex: "1 1 220px" } },
      h("input", { type: "checkbox", checked: st[key], onchange: (e) => { st[key] = e.target.checked; draw(); } }), txt);

    function draw() {
      const r = run();
      const body = r.bad
        ? h("div", { class: "sim-log", html: SCS.mdi("⚠ " + r.bad) })
        : h("div", null,
          h("div", { class: "sim-log", style: { marginBottom: "8px" }, html: "<strong>Change set preview:</strong> " + SCS.mdi(r.cs) }),
          h("table", { class: "sim-t" }, h("tbody", null, r.out.map((x) => h("tr", null, h("td", { class: x.s === "ok" ? "sim-ok" : x.s === "no" ? "sim-no" : "", style: { width: "28px" } }, x.s === "ok" ? "✓" : x.s === "no" ? "✗" : "ℹ"), h("td", { html: SCS.mdi(x.t) }))))));
      SCS.clear(box).append(
        h("div", { style: { display: "flex", flexWrap: "wrap", gap: "10px", margin: "0 0 12px" } },
          lab("Resource type", sel("res", Object.keys(RES).map((k) => [k, RES[k].l]))),
          lab("DeletionPolicy", sel("dp", POL)),
          lab("UpdateReplacePolicy", sel("urp", POL)),
          lab("What happens?", sel("ev", EVENTS))),
        h("div", { style: { display: "flex", flexWrap: "wrap", gap: "10px", margin: "0 0 12px" } },
          chk("sp", "Stack policy denies updates to this resource"), chk("tp", "Termination protection is ON")),
        body,
        h("div", { class: "btnrow", style: { marginTop: "8px" } }, h("button", { class: "btn sm ghost", onclick: reset }, "↺ Reset")));
    }
    reset();
  });

  SCS.registerDomain({
    id: 'd6',
    tagline: "Stop it before it happens (SCPs, Service Catalog, CloudFormation hooks), find it afterwards (Config, Trusted Advisor), and deploy through governed pipelines (Control Tower, StackSets, stack roles). Most questions are 'which control type, at which level'.",

    overview: [
      {
        t: 'mindmap', title: 'Governance at a glance', center: 'Governance', branches: [
          {
            label: 'Organizations', children: [
              { label: 'SCP', note: "**Maximum permissions** for principals in member accounts. Never grants. Not applied to the management account or service-linked roles." },
              { label: 'RCP', note: "Maximum permissions on **resources** whoever calls, e.g. only our org (`aws:PrincipalOrgID`) reaches S3, KMS, secrets." },
              'Delegated admin', 'OUs (5 deep)', 'Declarative policies',
            ],
          },
          {
            label: 'Control Tower', children: [
              { label: 'Landing zone', note: "Multi-account baseline: Security OU with **Log Archive** and **Audit** accounts, Identity Center, controls." },
              'Account Factory',
              { label: 'Preventive = SCP', note: "Blocks the action." },
              { label: 'Detective = Config', note: "Finds non-compliant resources, doesn't fix." },
              { label: 'Proactive = Hooks', note: "CloudFormation hooks reject non-compliant templates **before** creation." },
            ],
          },
          {
            label: 'AWS Config', children: [
              'Recorder (per Region)', 'Managed / Lambda / Guard rules',
              { label: 'SSM remediation', note: "Auto-fix non-compliant resources with an **SSM Automation** runbook." },
              { label: 'Aggregator', note: "Read-only multi-account, multi-Region view. Doesn't deploy rules." },
              { label: 'Conformance pack', note: "A bundle of rules and remediations, deployable org-wide." },
            ],
          },
          {
            label: 'Approved deployment', children: [
              { label: 'Service Catalog', note: "**Preventive at deploy time.** Launch role lets users deploy what they can't create directly." },
              { label: 'RAM', note: "Share subnets, TGW, Resolver rules. Not S3 buckets, roles or instances." },
              'AZ IDs',
            ],
          },
          { label: 'Trusted Advisor', children: [{ label: 'Core checks free', note: "Basic/Developer: core security checks + service limits." }, { label: 'Business+: all checks', note: "Plus API, CloudWatch metrics, **organizational view**." }, 'Advice only'] },
          {
            label: 'CloudFormation', children: [
              { label: 'Stack role', note: "CFN assumes a restricted role. Developer needs `iam:PassRole`." },
              { label: 'DeletionPolicy', note: "Retain / Snapshot on **delete**. UpdateReplacePolicy for **replacement**." },
              { label: 'Change set', note: "Preview: does this update **replace** my database?" },
              'NoEcho / dynamic refs', 'Stack policy · drift',
            ],
          },
        ],
      },
      {
        t: 'cards', title: 'Quick check: tap to flip', items: [
          { front: "IAM allows it, member account still gets AccessDenied. First suspect?", back: "An **SCP** on the account, an OU above it, or the root. Every level must allow." },
          { front: "SCP attached to the root, but it has no effect on one user. Why?", back: "The user is in the **management account** (or it's a service-linked role)." },
          { front: "Preventive vs detective vs proactive in Control Tower?", back: "**SCPs** / **Config rules** / **CloudFormation hooks**." },
          { front: "DB must survive stack deletion AND replacement?", back: "**DeletionPolicy** AND **UpdateReplacePolicy**: Retain or Snapshot on both." },
          { front: "Developers deploy stacks but can't create IAM users?", back: "**Stack role** without IAM-user permissions + `iam:PassRole` for the developers." },
        ],
      },
    ],

    topics: [
      /* ============ 1. Organizations ============ */
      {
        id: 'd6-org-structure', title: 'Organizations: OUs, accounts, delegated admin', difficulty: 1,
        summary: 'Root, OUs (5 deep), member vs management account, the access role, and why security tooling lives in a delegated admin.',
        tags: ['Organizations', 'OU', 'delegated admin'],
        blocks: [
          {
            t: 'overview',
            what: "**AWS Organizations** is a **global** service for running **many AWS accounts as one organisation**: one bill, one shared structure, and **policies that apply across accounts**. A normal account creates the organisation and becomes its **management account**. Other accounts join as **member accounts**, grouped into **organizational units (OUs)** under a **root**.",
            why: "Real environments spread workloads over many accounts for isolation. You still need one place to pay, group, govern and delegate security tooling, instead of managing each account by hand.",
            how: [
              "A standard account creates the organisation and becomes the **management account**: it pays the bill and administers the organisation.",
              "Accounts are **created** in it or **invited** in, and become member accounts under the **root**.",
              "Accounts are grouped into **OUs** (nestable 5 levels deep). A policy attached to the root or an OU is **inherited** by everything below.",
              "Turn on **all features** mode so policies such as SCPs work. Consolidated billing alone isn't enough.",
              "Day-to-day security tooling (GuardDuty, Security Hub, Config…) is run from a **delegated administrator** member account, not the management account.",
            ],
            recall: "Organizations = many accounts, one bill, policies flowing root → OU → account. The management account pays and administers but SCPs never limit it, so keep workloads out of it.",
            terms: [
              ["Root", "top container of the organisation; a policy here reaches every account"],
              ["OU", "organizational unit: a group of accounts that inherit policies"],
              ["Management account", "the account that created the organisation and pays the bill"],
              ["Delegated administrator", "a member account trusted to run an org-wide service day to day"],
            ],
            related: [
              ["d6-scp", "the policy type attached to this tree"],
              ["d6-control-tower", "builds and governs an organisation for you"],
              ["d4-eval-logic", "SCPs are one layer of evaluation"],
              ["d3-firewall-manager", "org-wide firewall rules via delegated admin"],
            ],
          },
          {
            t: 'diagram', title: 'An organisation: policies flow down, nothing flows up', caption: 'Click nodes for the exam angle. The effective permissions of an account = **everything on the path from the root down to it**.',
            spec: {
              cols: 5, rows: 5,
              groups: [{ x: 0, y: 0, w: 4, h: 5, kind: 'aws', label: 'AWS Organization' }],
              nodes: [
                { id: 'mgmt', x: 0, y: 0, label: 'Management account', sub: 'pays the bill', kind: 'warn', icon: '👑', note: "Created the organisation. **Not restricted by SCPs**, even when the SCP is on the root. Don't run workloads here." },
                { id: 'root', x: 0, y: 2, label: 'Root', sub: 'SCP: no LeaveOrganization', kind: 'd6', note: "Top container. A policy attached here applies to **every** member account." },
                { id: 'ousec', x: 1, y: 0, label: 'OU: Security', sub: 'SCP: protect log buckets', kind: 'd6', note: "Typically holds the Audit and Log Archive accounts (see Control Tower)." },
                { id: 'ouprod', x: 1, y: 2, label: 'OU: Production', sub: 'SCP: approved Regions only', kind: 'd6', note: "Policies here are inherited by everything below, including nested OUs." },
                { id: 'oudev', x: 1, y: 4, label: 'OU: Development', sub: 'SCP: test services only', kind: 'd6' },
                { id: 'secacct', x: 2, y: 0, label: 'Audit account', sub: 'delegated administrator', kind: 'service', icon: '🛡️', note: "Day-to-day management of GuardDuty, Security Hub, Macie, Inspector, Detective, Config, Firewall Manager, IAM Identity Center happens here, **not** in the management account." },
                { id: 'oupci', x: 2, y: 1, label: 'OU: PCI (nested)', sub: 'SCP: no public S3', kind: 'd6', note: "OUs nest **up to 5 levels** deep." },
                { id: 'prodacct', x: 2, y: 2, label: 'Account: web app', kind: 'service' },
                { id: 'pciacct', x: 3, y: 1, label: 'Account: payments', kind: 'service', note: "Effective SCP = Root ∩ Production ∩ PCI ∩ the account's own SCP." },
                { id: 'devacct', x: 2, y: 4, label: 'Account: sandbox', kind: 'service' },
                { id: 'eff', x: 4, y: 1, label: 'Effective ceiling', sub: 'intersection of the path', kind: 'gate', shape: 'pill', note: "An action must be allowed at **every** level. A deny anywhere on the path blocks it. A policy attached at an OU **can't be detached** from a single account below it." },
              ],
              edges: [
                { from: 'mgmt', to: 'root', style: 'dash', label: 'created the org' },
                { from: 'root', to: 'ousec' }, { from: 'root', to: 'ouprod', label: 'inherits' }, { from: 'root', to: 'oudev' },
                { from: 'ousec', to: 'secacct' },
                { from: 'ouprod', to: 'oupci' }, { from: 'ouprod', to: 'prodacct' },
                { from: 'oupci', to: 'pciacct' }, { from: 'oudev', to: 'devacct' },
                { from: 'pciacct', to: 'eff', style: 'ok' },
              ],
            },
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              "Organizations is **global**. The account that creates it is the **management account** (was \"master\").",
              "SCPs need **all features** mode, not \"consolidated billing only\". Consolidated billing also shares volume discounts and RI / Savings Plan benefits.",
              "**Creating** an account auto-creates **`OrganizationAccountAccessRole`** (AdministratorAccess, trusts the management account). **Inviting** an existing account does **not**; create the role yourself.",
              "Use it with console **Switch role**: member account ID + `OrganizationAccountAccessRole`.",
              "Security services run from a **delegated administrator** member account (usually a security/audit account) to keep work out of the management account.",
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ["Admin in the management account needs to work inside a member account created by Organizations", "**Switch role** to `OrganizationAccountAccessRole`"],
              ["An existing account was **invited** into the org and the access role is missing", "Create the role in the member account, trusting the **management account**", "Only created accounts get it automatically."],
              ["Run GuardDuty / Security Hub for the whole org without logging into the management account", "**Delegated administrator** (a dedicated security account)"],
              ["Combine bills and share Savings Plan discounts", "**Organizations** consolidated billing"],
              ["Apply a restriction to every member account at once", "Attach it at the **root**"],
              ["How deep can OUs nest?", "**5 levels**"],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ["SCPs work in an org that only uses consolidated billing", "SCPs need the organisation's **all features** mode."],
              ["Invited accounts get `OrganizationAccountAccessRole` too", "Only **created** accounts. For invited ones you build the role."],
              ["Run workloads in the management account, SCPs will protect them", "SCPs **don't apply** there. Keep it for billing and organisation admin."],
              ["Detach an inherited OU policy from one account", "Not possible. Detach it from the OU or **move the account**."],
            ],
          },
          { t: 'source', files: ['6. Management and Security Governance.md'], sections: ['AWS Organisations', 'Structure', 'Delegated Administrator', 'Adding Accounts and Accessing Them'] },
        ],
      },

      /* ============ 2. SCPs ============ */
      {
        id: 'd6-scp', title: 'Service control policies (SCPs)', difficulty: 3,
        summary: 'The ceiling on member-account permissions: intersection with IAM, deny-list vs allow-list, and who is exempt.',
        tags: ['SCP', 'policy evaluation', 'widget'],
        blocks: [
          {
            t: 'overview',
            what: "A **service control policy (SCP)** is a JSON policy attached to the **root, an OU or an account** in AWS Organizations. It sets the **maximum permissions** for **principals in member accounts**, like an account-level **permissions boundary**: it limits what IAM can grant, but never grants anything itself.",
            why: "Gives the organisation guardrails (no leaving the org, no switching off CloudTrail, only approved Regions) that even a member account's administrators can't undo.",
            how: [
              "Every level starts with the AWS-managed **FullAWSAccess** SCP (allow `*`), so nothing is blocked at first.",
              "Add **Deny** SCPs (the usual **deny list**), or remove FullAWSAccess and **allow-list** only chosen services.",
              "A request must be allowed by the SCPs at **every level** on the path: root, each OU, then the account.",
              "IAM (or a resource policy) must also allow it: effective permissions = SCP ceiling ∩ IAM grant.",
              "An explicit Deny anywhere wins, and a lower-level allow can't undo a higher block.",
            ],
            recall: "SCPs only restrict, never grant: effective access = every SCP on the path ∩ IAM. Exempt: the management account and service-linked roles. Member root users are NOT exempt.",
            terms: [
              ["Principal", "the user, role or root user making a request"],
              ["FullAWSAccess", "default allow-everything SCP present at every level"],
              ["Permissions boundary", "an IAM ceiling on one user or role; an SCP is the same idea for a whole account"],
            ],
            needs: [
              ["d6-org-structure", "SCPs attach to the OU tree"],
            ],
            related: [
              ["d4-eval-logic", "where SCPs sit in policy evaluation"],
              ["d4-boundaries", "same ceiling idea, per identity"],
              ["d6-policy-types", "RCPs limit resources instead"],
            ],
          },
          {
            t: 'diagram', title: 'Effective permissions = SCP chain ∩ IAM', caption: 'Use **▶ Step** for the evaluation. The two dashed warn lines are the **exemptions** the exam loves.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'who', x: 0, y: 1, label: 'Principal in a member account', kind: 'actor', icon: '🧑‍💻', note: "IAM users and roles **and the member account's root user**. All are limited by SCPs." },
                { id: 'r', x: 1, y: 1, label: 'SCP: Root', sub: 'FullAWSAccess + denies', kind: 'gate', note: "`FullAWSAccess` (allow *) is attached to every level by default. Remove it without another allow and **everything is denied**." },
                { id: 'o', x: 2, y: 1, label: 'SCP: OU', sub: 'each OU on the path', kind: 'gate', note: "Every OU between the root and the account must also allow." },
                { id: 'a', x: 3, y: 1, label: 'SCP: Account', kind: 'gate', note: "SCPs can sit directly on an account too." },
                { id: 'iam', x: 4, y: 1, label: 'IAM policies', sub: 'identity / resource', kind: 'd4', note: "SCPs **never grant**. An IAM (or resource) policy must still allow." },
                { id: 'eff', x: 4, y: 2, label: 'Effective access', sub: 'the overlap only', kind: 'ok', shape: 'pill' },
                { id: 'mgmt', x: 0, y: 0, label: 'Management account principal', kind: 'warn', icon: '👑', note: "**Never restricted by SCPs**, even if the SCP is on the root." },
                { id: 'slr', x: 0, y: 2, label: 'Service-linked role', kind: 'warn', note: "Also **outside** SCPs, so AWS services can still do their job." },
              ],
              edges: [
                { from: 'who', to: 'r', n: 1, say: "A request arrives from a principal **in a member account**." },
                { from: 'r', to: 'o', n: 2, say: "The **root SCP** must allow the action (and have no Deny for it)." },
                { from: 'o', to: 'a', n: 3, say: "Each **OU SCP** on the path must allow it too. A lower allow can't undo a higher block." },
                { from: 'a', to: 'iam', n: 4, say: "The **account SCP** must allow it. The SCP chain is only a **ceiling**…" },
                { from: 'iam', to: 'eff', n: 5, style: 'ok', say: "…so access exists only where an **IAM policy also allows** it: the overlap. An explicit Deny anywhere wins." },
                { from: 'mgmt.r', to: 'iam.t', style: 'warn dash', label: 'SCPs skipped', say: '' },
                { from: 'slr.r', to: 'eff.l', style: 'warn dash', label: 'SCPs skipped', say: '' },
              ],
            },
          },
          { t: 'callout', kind: 'memo', title: 'The rule', md: "**SCPs only restrict, never grant.** Effective permissions = the **intersection** of every SCP on the path and the IAM policy.\nSCPs **don't** affect: the **management account**, **service-linked roles**, and principals from **other accounts** (that's what **RCPs** are for)." },
          { t: 'widget', id: 'd6-scp-calc', title: '🎮 SCP effective-permissions calculator: tick the levels, see the verdict' },
          {
            t: 'compare', title: 'Deny list vs allow list', hl: 1, cols: ['', 'Deny list (default)', 'Allow list'], rows: [
              ['How', "Keep **`FullAWSAccess`**, add **Deny** statements", "**Remove** `FullAWSAccess`, **Allow** only chosen services"],
              ['New AWS services', "Allowed until you deny them", "**Blocked** until you add them"],
              ['Maintenance', 'Low', 'High'],
              ['Typical use', "Block specific risky actions (stop CloudTrail, leave the org, leave approved Regions)", 'Very tight environments'],
              ['If you remove FullAWSAccess and add nothing', '-', "**Everything is denied** (implicit deny)"],
            ],
          },
          {
            t: 'code', title: 'Deny-list SCP: protect the audit trail', lang: 'JSON', code: `{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Deny",
    "Action": ["cloudtrail:DeleteTrail", "cloudtrail:StopLogging",
               "organizations:LeaveOrganization"],
    "Resource": "*"
  }]
}`, caption: "Attached next to `FullAWSAccess`. Other common SCPs: restrict Regions with `aws:RequestedRegion`, deny turning off GuardDuty / Config, require IMDSv2, deny root-user actions in member accounts.",
          },
          { t: 'callout', kind: 'gap', title: 'Break-glass exception pattern', md: "A frequent real-world twist: a deny-list SCP with a **condition that exempts an admin role** (e.g. `ArnNotLike` on `aws:PrincipalARN`), so a break-glass role can still act. The exam wording is usually \"deny for everyone **except** the security team's role\"." },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ["Stop every member account from leaving the organisation", "SCP **Deny `organizations:LeaveOrganization`** on the root"],
              ["IAM policy allows the action, but it's still AccessDenied", "Check **SCPs** on the account and every OU above it"],
              ["An SCP has no effect on a user", "The user is in the **management account** (or it's a service-linked role)"],
              ["Lock down the **root user** of member accounts", "**SCP** (it does apply to member root users)"],
              ["Only dev accounts may use a certain service", "SCP on the **Dev OU**"],
              ["Prevent disabling CloudTrail, GuardDuty or Config everywhere", "**Deny-list SCP** on the root"],
              ["Restrict which Regions can be used", "SCP **Deny** with `aws:RequestedRegion` condition"],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ["An SCP that allows an action grants the permission", "SCPs **never grant**. IAM must also allow."],
              ["Allowing at the account level fixes a block at the root", "Every level must allow. Lower allows **can't override** a higher block."],
              ["SCPs apply to the management account if attached to the root", "The management account is **always exempt**."],
              ["SCPs limit what outsiders can do to my S3 bucket", "SCPs only affect **your** principals. Outsiders on your resources need an **RCP** or resource policy."],
              ["Removing FullAWSAccess is harmless", "Without another allow, **everything is denied**."],
            ],
          },
          { t: 'source', files: ['6. Management and Security Governance.md', '7.1 Exam Quick Recap.md'], sections: ['Service Control Policies (SCP)', 'Allow list vs Deny list', 'User Permission Diagram', 'Exam Tips'] },
        ],
      },

      /* ============ 3. policy types ============ */
      {
        id: 'd6-policy-types', title: 'RCPs and other Organizations policy types', difficulty: 2,
        summary: 'SCP limits principals, RCP limits resources. Declarative, tag, backup and AI opt-out policies each do one job.',
        tags: ['RCP', 'declarative', 'tag policy'],
        blocks: [
          {
            t: 'overview',
            what: "Besides SCPs, AWS Organizations has other **policy types** you attach to the root, OUs or accounts. A **resource control policy (RCP)** sets the maximum permissions **on resources** in your accounts, whoever the caller is. **Declarative policies** enforce a service's baseline **configuration**. **Tag**, **backup** and **AI services opt-out** policies standardise tags, apply AWS Backup plans, and stop AWS using your content to improve AI services.",
            why: "SCPs only limit your own principals. Stopping outsiders reaching your data, locking service settings, or enforcing tags and backups each needs a different policy type.",
            how: [
              "Pick the policy type that matches the job: principals, resources, service configuration, tags, backups or AI opt-out.",
              "Attach it to the root, an OU or an account. It applies to everything below, like an SCP.",
              "An **RCP** is checked whenever someone calls a **resource** in the target accounts, including callers from outside the organisation.",
              "A **declarative policy** sets the service's configuration at the service itself, so it holds even as new APIs and features appear.",
              "None of these grant permissions, and the management account is exempt from RCPs.",
            ],
            recall: "SCP = what my principals may do. RCP = who may touch my resources (`aws:PrincipalOrgID`). Declarative = a service's baseline settings. Tag, backup and AI opt-out each do one job.",
            terms: [
              ["RCP", "resource control policy: the ceiling on access to a resource, whoever calls"],
              ["aws:PrincipalOrgID", "condition key: the caller belongs to this organisation"],
              ["Declarative policy", "org-wide enforcement of a service's baseline configuration"],
            ],
            needs: [
              ["d6-scp", "the principal-side sibling"],
            ],
            related: [
              ["d4-eval-logic", "how ceilings and resource policies combine"],
              ["d5-key-policy", "a KMS key an RCP can protect"],
            ],
          },
          {
            t: 'decision', title: 'Which Organizations policy type?', start: 'q', nodes: {
              q: {
                q: "What do you need to control across the organisation?", opts: [
                  { l: "What **principals in my accounts** may do", to: 'scp' },
                  { l: "Who may access **my resources**, whoever the caller (incl. outsiders)", to: 'rcp' },
                  { l: "A service's **configuration** (public AMI sharing, IMDSv2 default)", to: 'decl' },
                  { l: "Consistent **tag keys / values**", to: 'tag' },
                  { l: "**AWS Backup** plans in every account", to: 'bkp' },
                  { l: "Stop AWS using my content to improve AI services", to: 'ai' },
                ],
              },
              scp: { answer: 'SCP', why: "Maximum permissions of **principals** in member accounts. Never grants; management account and service-linked roles are exempt." },
              rcp: { answer: 'RCP (resource control policy)', why: "Maximum permissions **on resources** in your accounts, regardless of caller. Example: only principals in our org (`aws:PrincipalOrgID`) can reach our S3 buckets, KMS keys and secrets." },
              decl: { answer: 'Declarative policy', why: "Enforces a service's **baseline configuration** itself (block public AMI sharing, IMDSv2 defaults) even as new APIs and features appear." },
              tag: { answer: 'Tag policy', why: "Standardises tag keys and allowed values." },
              bkp: { answer: 'Backup policy', why: "Applies AWS Backup plans across accounts." },
              ai: { answer: 'AI services opt-out policy', why: "Opts the organisation out of AWS using content to improve AI services." },
            },
          },
          {
            t: 'compare', title: 'SCP vs RCP', hl: 2, cols: ['', 'SCP', 'RCP'], rows: [
              ['Limits', '**Principals** in your accounts', '**Resources** in your accounts'],
              ['Caller from another account / org', "Not covered", "**Covered** (that's the point)"],
              ['Typical statement', "Deny actions outside approved Regions", "Deny access unless `aws:PrincipalOrgID` is my org"],
              ['Grants permissions?', 'Never', 'Never'],
              ['Management account', 'Exempt', 'Exempt: RCPs **don\'t affect resources in the management account**'],
            ],
          },
          {
            t: 'code', title: 'RCP sketch: only my organisation reaches my data stores', lang: 'JSON', code: `{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Deny",
    "Principal": "*",
    "Action": ["s3:*", "kms:*", "secretsmanager:*"],
    "Resource": "*",
    "Condition": {
      "StringNotEqualsIfExists": { "aws:PrincipalOrgID": "o-exampleorgid" },
      "BoolIfExists": { "aws:PrincipalIsAWSService": "false" }
    }
  }]
}`, caption: "Illustrative. Real data-perimeter RCPs also exempt AWS service principals (hence `aws:PrincipalIsAWSService`) and the exam only needs: **RCP + `aws:PrincipalOrgID`**.",
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ["Only our organisation may access our buckets, keys and secrets, in every account", "**RCP** with `aws:PrincipalOrgID`"],
              ["Enforce a service setting org-wide (block public AMI sharing, IMDSv2 default)", "**Declarative policy**"],
              ["Make sure every resource carries a `CostCenter` tag with valid values", "**Tag policy**"],
              ["Apply the same AWS Backup plan to every account", "**Backup policy**"],
              ["Opt out of AI content use", "**AI services opt-out policy**"],
            ],
          },
          { t: 'callout', kind: 'exam', title: 'How it is tested', md: "Look at **who the caller is and what you are protecting**. \"Principals in my accounts\" → SCP. \"Anyone, including outsiders, touching my resource\" → RCP. A service-wide **setting** → declarative policy." },
          { t: 'source', files: ['6. Management and Security Governance.md'], sections: ['Resource Control Policies (RCPs) and Other Policy Types', 'Applying an SCP (Console)'] },
        ],
      },

      /* ============ 4. Control Tower ============ */
      {
        id: 'd6-control-tower', title: 'Control Tower: landing zone, Account Factory, controls', difficulty: 2,
        summary: 'A governed multi-account baseline. Memorise the three control types and which service implements each.',
        tags: ['Control Tower', 'landing zone', 'guardrails'],
        blocks: [
          {
            t: 'overview',
            what: "**AWS Control Tower** sets up and governs a **secure multi-account AWS environment**, called a **landing zone**, following AWS best practices. It is built on AWS Organizations, IAM Identity Center, CloudTrail, Config and Service Catalog, and adds ready-made **controls** (formerly guardrails) plus **Account Factory** for creating new, pre-configured accounts.",
            why: "Accounts created by hand drift apart in security, networking, logging and access. Control Tower gives every account the same governed baseline from day one.",
            how: [
              "You deploy it from an account, which becomes the **management account**.",
              "It creates the OUs, including a **Security OU** holding the shared **Log Archive** and **Audit** accounts, and sets up IAM Identity Center for sign-in.",
              "You enable **controls** on OUs: preventive (SCPs), detective (Config rules) or proactive (CloudFormation hooks).",
              "New accounts come from **Account Factory** and inherit the OU's controls and baseline automatically.",
              "A dashboard shows accounts, OUs and their compliance.",
            ],
            recall: "Controls = SCPs (preventive) + Config rules (detective) + CloudFormation hooks (proactive), enabled on OUs. Account Factory vends accounts that already follow the standards.",
            terms: [
              ["Landing zone", "a pre-configured, secure multi-account baseline environment"],
              ["Control", "a governance rule enabled on an OU (formerly a guardrail)"],
              ["Account Factory", "vends new accounts that already follow the standards"],
              ["Log Archive / Audit", "shared accounts: central log store / security team access"],
            ],
            needs: [
              ["d6-org-structure", "built on Organizations"],
              ["d6-scp", "implements preventive controls"],
              ["d6-config", "implements detective controls"],
            ],
            related: [
              ["d6-service-catalog", "Account Factory is delivered through it"],
              ["d6-cfn-security", "hooks implement proactive controls"],
              ["d4-fed-idc", "central sign-in for all accounts"],
            ],
          },
          {
            t: 'diagram', title: 'Control Tower architecture', caption: 'Use **▶ Step**. The account you deploy it from becomes the **management account**.',
            spec: {
              cols: 4, rows: 3,
              groups: [
                { x: 0, y: 0, w: 2, h: 3, kind: 'account', label: 'Management account' },
                { x: 2, y: 0, w: 2, h: 1, kind: 'secure', label: 'Security OU' },
                { x: 2, y: 2, w: 2, h: 1, kind: 'zone', label: 'Workloads' },
              ],
              nodes: [
                { id: 'idc', x: 0, y: 0, label: 'IAM Identity Center', sub: 'central sign-in', kind: 'd4', note: "One place to sign in across all accounts." },
                { id: 'ct', x: 0, y: 1, label: 'Control Tower', sub: 'builds + governs', kind: 'd6', icon: '🗼', note: "Built on Organizations, IAM Identity Center, CloudTrail, Config and Service Catalog." },
                { id: 'af', x: 0, y: 2, label: 'Account Factory', sub: 'via Service Catalog', kind: 'service', note: "\"Account vending\": new accounts get network settings, baselines and logging, and sit in an OU so they **inherit its controls**. AFT = the Terraform version." },
                { id: 'orgs', x: 1, y: 0, label: 'AWS Organizations', sub: 'OUs created', kind: 'd6', note: "Control Tower creates the Security OU and workload OUs." },
                { id: 'log', x: 2, y: 0, label: 'Log Archive account', sub: 'CloudTrail + Config logs', kind: 'store', shape: 'cyl', note: "**Central log store** for every account. \"Central log storage for all accounts\" → this." },
                { id: 'aud', x: 3, y: 0, label: 'Audit account', sub: 'security team, SNS', kind: 'd1', note: "For the security team and audit tools. Receives notifications (SNS, CloudWatch) and has cross-account access for audits." },
                { id: 'ctl', x: 3, y: 1, label: 'Controls on OUs', sub: 'SCP · Config · Hooks', kind: 'gate', note: "Enabled **per OU**, apply to every account in it. Don't edit Control Tower's own SCPs or Config rules by hand: that causes **drift**." },
                { id: 'new', x: 2, y: 2, label: 'New account', sub: 'vended', kind: 'ok', note: "Already compliant with the standards when it arrives." },
                { id: 'wl', x: 3, y: 2, label: 'Workload accounts', kind: 'service' },
              ],
              edges: [
                { from: 'ct', to: 'orgs', n: 1, say: "Control Tower sets up **AWS Organizations** and the OU structure, including the Security OU." },
                { from: 'ct', to: 'idc', n: 2, say: "It configures **IAM Identity Center** for central sign-in." },
                { from: 'ct', to: 'ctl', n: 3, label: 'enable controls', say: "**Controls** are applied to OUs: preventive (SCPs), detective (Config rules), proactive (CloudFormation hooks)." },
                { from: 'af', to: 'new', n: 4, label: 'vend account', say: "**Account Factory** creates a new account with the standard baseline." },
                { from: 'new', to: 'log', n: 5, label: 'logs', say: "The new account's **CloudTrail and Config** logs flow to the **Log Archive** account automatically." },
                { from: 'ctl', to: 'aud', n: 6, style: 'dash', label: 'alerts', say: "Non-compliance and notifications reach the **Audit** account." },
                { from: 'ct', to: 'af', style: 'dash' },
                { from: 'ctl', to: 'wl', style: 'dash', label: 'applies to' },
              ],
            },
          },
          {
            t: 'compare', title: 'The three control behaviours', hl: 1, cols: ['Behaviour', 'What it does', 'Implemented with', 'Example'], rows: [
              ['**Preventive**', '**Blocks** the action', '**SCPs** (and RCPs)', 'Prevent disabling Config or CloudTrail'],
              ['**Detective**', '**Finds** non-compliant resources, does not block or fix', '**AWS Config rules**', 'Detect unencrypted EBS volumes, root access keys'],
              ['**Proactive**', 'Checks resources **before** they are created', '**CloudFormation hooks**', 'Reject a template with an unencrypted S3 bucket'],
            ],
          },
          { t: 'callout', kind: 'memo', title: 'One line', md: "**Controls = SCPs (preventive) + Config rules (detective) + CloudFormation hooks (proactive)**, enabled on OUs.\nGuidance levels: **Mandatory** (always on) · **Strongly recommended** · **Elective**." },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ["Set up a secure multi-account environment quickly using best practices", "**Control Tower** (landing zone)"],
              ["New accounts must automatically follow company standards", "**Account Factory**"],
              ["Central, separate storage of CloudTrail and Config logs for all accounts", "The **Log Archive** account"],
              ["Which account do security auditors and notification topics use?", "The **Audit** account"],
              ["Block an action across an OU **and** report on non-compliant resources", "**Preventive** control (SCP) + **detective** control (Config rule)"],
              ["Reject a CloudFormation template that would create an unencrypted bucket before deployment", "**Proactive** control (CloudFormation hook)"],
              ["Which controls cannot be turned off?", "**Mandatory** ones"],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ["Detective controls fix the problem", "They **report** only. Remediation is a separate step (e.g. Config + SSM)."],
              ["Edit the Control Tower SCPs directly if you need a tweak", "Manual edits cause **drift**. Control Tower manages them."],
              ["Controls apply to a single account", "Enabled **per OU**, to every account in it."],
              ["Control Tower replaces Organizations", "It is **built on** Organizations (plus Identity Center, Config, CloudTrail, Service Catalog)."],
            ],
          },
          { t: 'source', files: ['6. Management and Security Governance.md', '7.1 Exam Quick Recap.md'], sections: ['AWS Control Tower', 'AWS Landing Zone', 'AWS Account Factory', 'Controls (Guardrails)'] },
        ],
      },

      /* ============ 5. Config ============ */
      {
        id: 'd6-config', title: 'AWS Config: rules, aggregators, remediation', difficulty: 2,
        summary: 'Record, evaluate, remediate. Detective not preventive, regional, and the aggregator vs conformance-pack split.',
        tags: ['Config', 'conformance pack', 'SSM Automation'],
        blocks: [
          {
            t: 'overview',
            what: "**AWS Config** is a **regional** service that **records, audits and evaluates the configuration** of your AWS resources over time. It answers: what does this resource look like now, how did it change, and does it follow our rules? It is a **detective** control: it reports non-compliance and can trigger a fix, but it doesn't block changes.",
            why: "Configurations change constantly and mistakes slip in. Config keeps a timeline of every change and continuously grades resources against your rules, so you can prove compliance and react.",
            how: [
              "The **configuration recorder** (switched on per Region) captures each resource change as a **configuration item**.",
              "History and snapshots are delivered to an S3 bucket, and changes can raise SNS or EventBridge events.",
              "**Rules** evaluate resources when they change or periodically, and mark them compliant or non-compliant.",
              "Non-compliant resources can be remediated manually or automatically with an **SSM Automation** runbook.",
              "An **aggregator** gives a read-only multi-account, multi-Region view. **Conformance packs** and organization rules deploy rules org-wide.",
            ],
            recall: "Config = record, evaluate, remediate. It is detective and regional, never preventive. Aggregators only view; conformance packs and organization rules deploy.",
            terms: [
              ["Configuration item", "a snapshot of one resource's configuration at a point in time"],
              ["Config rule", "a check that marks a resource compliant or non-compliant"],
              ["Aggregator", "read-only multi-account, multi-Region compliance view"],
              ["Conformance pack", "a bundle of rules and remediations deployed together"],
            ],
            related: [
              ["d1-cloudtrail", "shows who made the call; Config shows what changed"],
              ["d1-securityhub", "its compliance checks run as Config rules"],
              ["d6-control-tower", "detective controls are Config rules"],
              ["d6-service-catalog", "the preventive counterpart"],
            ],
          },
          {
            t: 'diagram', title: 'Config → rule → noncompliant → SSM remediation', caption: 'Use **▶ Step** for the pipeline. Config is **detective**: this is the **after-the-fact** loop.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'res', x: 0, y: 1, label: 'Resource changes', sub: 'SG opened to 0.0.0.0/0', kind: 'danger', icon: '🔓', note: "Any supported resource change, or a periodic check." },
                { id: 'rec', x: 1, y: 1, label: 'Config recorder', sub: 'per Region', kind: 'd1', note: "Must be on in **every Region** you use. Record global resources (IAM) in **one** Region only." },
                { id: 's3', x: 2, y: 0, label: 'S3 bucket', sub: 'history + snapshots', kind: 'store', shape: 'cyl', note: "Configuration items, history and snapshots are delivered here." },
                { id: 'rule', x: 2, y: 1, label: 'Config rule', sub: 'restricted-ssh', kind: 'gate', note: "Evaluated **when a resource changes** or **periodically**. Managed, custom Lambda or custom policy (CloudFormation Guard)." },
                { id: 'nc', x: 3, y: 1, label: 'NON_COMPLIANT', kind: 'warn', shape: 'pill', note: "Reported on the compliance dashboard. **Config does not block the change.**" },
                { id: 'eb', x: 3, y: 0, label: 'EventBridge / SNS', sub: 'notify', kind: 'service', note: "Compliance changes can raise events and notifications." },
                { id: 'agg', x: 3, y: 2, label: 'Aggregator', sub: 'multi-account view', kind: 'd6', note: "**Read-only** central view across accounts and Regions. Doesn't deploy rules." },
                { id: 'ssm', x: 4, y: 1, label: 'SSM Automation', sub: 'remediation action', kind: 'd2', note: "The remediation mechanism: an SSM Automation runbook, manual or automatic." },
                { id: 'fix', x: 4, y: 2, label: 'Resource fixed', sub: 're-evaluated', kind: 'ok' },
              ],
              edges: [
                { from: 'res', to: 'rec', n: 1, label: 'change', say: "A resource is changed. The **configuration recorder** captures it as a **configuration item**." },
                { from: 'rec', to: 'rule', n: 2, label: 'config item', say: "The **Config rule** evaluates the new configuration (on change or periodically)." },
                { from: 'rule', to: 'nc', n: 3, label: 'evaluates', say: "The resource doesn't meet the rule, so it is marked **NON_COMPLIANT**." },
                { from: 'nc', to: 'ssm', n: 4, label: 'remediate', say: "A configured **remediation action** invokes an **SSM Automation** runbook (automatically or on demand)." },
                { from: 'ssm', to: 'fix', n: 5, style: 'ok', label: 'fixes', say: "The runbook corrects the resource and Config **re-evaluates** it to COMPLIANT." },
                { from: 'rec', to: 's3', style: 'dash' },
                { from: 'nc', to: 'eb', style: 'dash', label: 'notify' },
                { from: 'nc', to: 'agg', style: 'dash' },
              ],
            },
          },
          {
            t: 'compare', title: 'Rule types', cols: ['Type', 'What', 'Example'], rows: [
              ['**AWS managed**', 'Ready-made by AWS', '`s3-bucket-public-read-prohibited`, `cloudtrail-enabled`, `encrypted-volumes`, `restricted-ssh`, `iam-root-access-key-check`, `rds-storage-encrypted`'],
              ['**Custom Lambda**', 'Your logic in a Lambda function', 'EC2 instances must have the tag `Environment`'],
              ['**Custom policy**', 'Written in **CloudFormation Guard**, no Lambda', 'Simple property checks'],
              ['**Conformance pack**', 'Bundle of rules **+ remediations**, deployable org-wide', 'CIS, PCI DSS, HIPAA packs'],
            ],
          },
          {
            t: 'compare', title: 'Aggregator vs conformance pack vs organization rule', hl: 0, cols: ['', 'Aggregator', 'Conformance pack', 'Organization rule'], rows: [
              ['Does what', "**See** compliance across accounts and Regions", "**Deploy** a bundle of rules + remediation", "**Deploy** a single rule to all accounts"],
              ['Read-only?', 'Yes. No rules applied', 'No', 'No'],
              ['Run from', 'Admin or delegated admin account', 'Management or delegated admin', 'Management or delegated admin'],
              ['Exam wording', '"multi-account, multi-Region compliance **dashboard**"', '"same set of compliance rules in every account"', '"enforce this one check org-wide"'],
            ],
          },
          {
            t: 'compare', title: 'Config vs CloudTrail', cols: ['', 'AWS Config', 'CloudTrail'], rows: [
              ['Focus', 'Resource **configuration** and compliance', '**API activity** (who did what)'],
              ['Answers', '"What changed, is it compliant?"', '"Who made the call, from where?"'],
              ['Remediation', 'Yes (SSM Automation)', 'No'],
              ['Multi-account', 'Aggregator', 'Organization trail'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ["Continuously check resources against rules", "**Config rules**"],
              ["Automatically fix non-compliant resources", "Config rule + **SSM Automation** remediation"],
              ["One compliance dashboard for many accounts and Regions", "**Config aggregator**"],
              ["Deploy a standard set of compliance rules to all accounts", "**Conformance pack** (organisation-wide)"],
              ["What did this security group look like last week?", "Config **configuration history** / timeline"],
              ["Security Hub compliance checks show no data", "**Config isn't recording** (Security Hub controls run as Config rules)"],
              ["Detect root access keys or unencrypted EBS volumes in every account", "Config rules (`iam-root-access-key-check`, `encrypted-volumes`) via org rules / pack"],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ["Config prevents non-compliant changes", "It's **detective**. Prevent with **SCPs** or **CloudFormation hooks**."],
              ["Enable the recorder once and every Region is covered", "Config is **regional**: record in every Region. Global resources (IAM) in **one**."],
              ["The aggregator applies rules to the member accounts", "It's **read-only**. Deploy rules with org rules or conformance packs."],
              ["Config tells me who made the change", "That's **CloudTrail** (Config links to the CloudTrail event, though)."],
            ],
          },
          { t: 'source', files: ['6. Management and Security Governance.md', '7.1 Exam Quick Recap.md'], sections: ['AWS Config', 'Types of Config Rules', 'Multi-Account and Integrations', 'Config vs CloudTrail', 'Exam Traps'] },
        ],
      },

      /* ============ 6. Service Catalog ============ */
      {
        id: 'd6-service-catalog', title: 'Service Catalog: approved products, launch roles', difficulty: 2,
        summary: 'Preventive at deploy time: users launch pre-approved templates through a launch role without holding the permissions themselves.',
        tags: ['Service Catalog', 'launch constraint'],
        blocks: [
          {
            t: 'overview',
            what: "**AWS Service Catalog** lets administrators publish a catalog of **approved, pre-configured products** (mostly CloudFormation templates, Terraform too) that users can **launch themselves**, without permissions to create those resources directly. Think of an internal AWS Marketplace: products are grouped into **portfolios** and shared with users, accounts or OUs.",
            why: "Developers get self-service speed, and every deployment still matches company security, compliance and cost rules: a preventive control at deployment time.",
            how: [
              "The admin creates **products** (versioned templates) and groups them into **portfolios**.",
              "The admin adds **constraints** and a **launch role** (the IAM role Service Catalog uses to deploy).",
              "The portfolio is shared with IAM users, groups or roles, other accounts, or OUs through Organizations.",
              "A user launches a product. Service Catalog runs CloudFormation **with the launch role**, so the user needs only Service Catalog permissions.",
              "CloudTrail records every launch and change.",
            ],
            recall: "Service Catalog = preventive at deployment time: only approved templates, deployed through a launch role. AWS Config = detective after deployment.",
            terms: [
              ["Product", "a versioned, deployable template (CloudFormation or Terraform)"],
              ["Portfolio", "a collection of products plus who may use them"],
              ["Constraint", "a rule on how a product may be launched"],
              ["Launch role", "the IAM role Service Catalog assumes to deploy a product"],
            ],
            needs: [
              ["d6-cfn-security", "products deploy as CloudFormation stacks"],
            ],
            related: [
              ["d6-config", "detective counterpart, after creation"],
              ["d6-control-tower", "Account Factory is delivered through it"],
              ["d4-roles", "the launch role is an IAM role"],
            ],
          },
          {
            t: 'flow', title: 'How it works (click through)', steps: [
              { label: '**Admin creates products**', detail: "CloudFormation (or Terraform) templates with approved AMIs, security groups, tags." },
              { label: '**Group into a portfolio**', detail: "A portfolio is a collection of products plus who can use them." },
              { label: '**Add constraints + launch role**', detail: "**Template** constraints limit values (instance type). The **launch** constraint names the IAM role Service Catalog uses to deploy." },
              { label: '**Share the portfolio**', detail: "With IAM users, groups or roles, other accounts, or **OUs** through Organizations." },
              { label: '**User launches the product**', detail: "Service Catalog runs CloudFormation **with the launch role**. The user only needs Service Catalog permissions, not EC2/IAM." },
              { label: '**CloudTrail records it**', detail: "Every launch and change is logged. No extra charge for Service Catalog itself." },
            ],
          },
          {
            t: 'compare', title: 'Constraint types', cols: ['Constraint', 'Description', 'Example'], rows: [
              ['**Launch**', 'IAM role used to deploy', "Users need only Service Catalog permissions, not EC2/IAM"],
              ['**Template**', 'Limits the values users can enter', 'Instance type must be `t3.micro`'],
              ['**Notification**', 'Sends stack events to **SNS**', 'Notify the SecOps team'],
              ['**Tag update**', 'Whether tags may change after launch', 'Keep cost-centre tags fixed'],
              ['**StackSet**', 'Deploy across accounts and Regions', 'Roll GuardDuty setup to many accounts'],
            ],
          },
          {
            t: 'compare', title: 'Prevent vs detect', hl: 1, cols: ['Service', 'Control type', 'Role'], rows: [
              ['**Service Catalog**', '**Preventive** (before creation)', 'Only approved templates can be deployed'],
              ['**AWS Config**', '**Detective** (after creation)', 'Detects and reports non-compliance'],
              ['**Control Tower**', 'Preventive + detective + proactive', 'Sets up and governs the multi-account environment'],
              ['**CloudFormation**', 'None on its own', 'Deployment engine'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ["Developers should deploy only pre-approved, secure infrastructure templates", "**Service Catalog**"],
              ["Users must deploy resources without having IAM permissions to create them", "Service Catalog **launch constraint** (launch role)"],
              ["Restrict instance types or parameter values users can choose", "**Template constraint**"],
              ["A self-service portal for approved stacks", "**Service Catalog**"],
              ["Notify SecOps of product stack events", "**Notification constraint** (SNS)"],
              ["Track compliance after deployment", "**AWS Config**"],
            ],
          },
          { t: 'callout', kind: 'memo', title: 'One line', md: "**Service Catalog = preventive control at deployment time. AWS Config = detective control after deployment.**" },
          {
            t: 'traps', title: 'Exam traps', items: [
              ["Users need EC2 and IAM permissions to launch a Service Catalog product", "The **launch role** deploys it. Users need Service Catalog access only."],
              ["Service Catalog detects drift from standards", "It prevents non-approved deployments. Detecting is **Config**."],
              ["Service Catalog products are only CloudFormation", "Mostly CloudFormation, **Terraform** is supported too."],
            ],
          },
          { t: 'source', files: ['6. Management and Security Governance.md', '7.1 Exam Quick Recap.md'], sections: ['AWS Service Catalog?', 'Types of Constraints', 'Service Catalog vs Related Services', 'Security Exam Triggers'] },
        ],
      },

      /* ============ 7. RAM + AZ IDs ============ */
      {
        id: 'd6-ram', title: 'Resource Access Manager and AZ IDs', difficulty: 2,
        summary: 'Share subnets, Transit Gateways and Resolver rules without copying. Know what RAM cannot share, and why AZ IDs matter.',
        tags: ['RAM', 'shared VPC', 'AZ ID'],
        blocks: [
          {
            t: 'overview',
            what: "**AWS Resource Access Manager (RAM)** lets you **share AWS resources with other accounts** so they can use them **without copying them**: VPC subnets, Transit Gateways, Route 53 Resolver rules and more. You can share with a whole **organisation**, specific **OUs**, or individual accounts. This topic also covers **Availability Zone IDs**, the account-independent name of a physical zone.",
            why: "One central VPC or Transit Gateway can serve every account instead of a copy per account, while the owner keeps control and billing. AZ IDs make shared subnets land in the same physical zone.",
            how: [
              "The **owner** creates a **resource share**: which resources, which recipients, and which permissions.",
              "Inside the organisation (with sharing enabled) recipients get it automatically. Outside it, they must accept an invitation.",
              "Recipients use the shared resource in their own account, but the **owner keeps ownership and billing**.",
              "For a shared subnet, participants launch their own resources but can't change the VPC, route tables or NACLs.",
              "AZ **names** are mapped differently per account, so resources are placed by AZ **ID**.",
            ],
            recall: "RAM shares supported resources (subnets, Transit Gateway, Resolver rules) without copying and doesn't override IAM. It can't share S3 buckets, IAM roles or EC2 instances. Compare zones by AZ ID, not name.",
            terms: [
              ["Resource share", "the owner's bundle of resources, recipients and permissions"],
              ["Participant", "an account using resources shared with it"],
              ["AZ ID", "physical-zone identifier, the same in every account (e.g. aps1-az1)"],
            ],
            needs: [
              ["d6-org-structure", "shares go to an organisation or OU"],
            ],
            related: [
              ["d3-multi-vpc", "Transit Gateway; sharing a subnet replaces peering"],
              ["d3-dns", "Resolver rules can be shared"],
              ["d3-vpc-basics", "the subnets being shared"],
            ],
          },
          {
            t: 'diagram', title: 'RAM: one owner, many participants', caption: 'Use **▶ Step**. Inside the organisation sharing is accepted **automatically**; outside it needs an **invitation**.',
            spec: {
              cols: 4, rows: 3,
              groups: [
                { x: 0, y: 0, w: 2, h: 3, kind: 'account', label: 'Owner (network) account' },
                { x: 3, y: 0, w: 1, h: 3, kind: 'aws', label: 'Participants' },
              ],
              nodes: [
                { id: 'vpc', x: 0, y: 0, label: 'VPC subnets', sub: 'shared VPC', kind: 'd3', note: "Participants launch EC2, RDS, Lambda… into them. They **can't change** the VPC, subnets, route tables or NACLs, and **can't see or change other accounts' resources**. Each manages its **own security groups**." },
                { id: 'tgw', x: 0, y: 1, label: 'Transit Gateway', kind: 'd3', note: "One central network hub for all accounts." },
                { id: 'dns', x: 0, y: 2, label: 'Resolver rules', sub: 'central DNS forwarding', kind: 'd3' },
                { id: 'ram', x: 1, y: 1, label: 'RAM resource share', sub: 'resources + permissions', kind: 'd6', note: "The owner chooses resources, recipients, and the permissions (AWS managed or customer managed). The owner keeps ownership and billing of the shared resource." },
                { id: 'org', x: 2, y: 1, label: 'Organizations', sub: 'sharing enabled', kind: 'gate', note: "Turn on sharing with Organizations and shares to the org or an OU are accepted **automatically**." },
                { id: 'a', x: 3, y: 0, label: 'Account A', sub: 'in the org', kind: 'service', note: "Still needs **IAM permissions** to use the shared resources: RAM doesn't override IAM." },
                { id: 'b', x: 3, y: 1, label: 'Account B', sub: 'in the org', kind: 'service' },
                { id: 'c', x: 3, y: 2, label: 'Account C', sub: 'outside the org', kind: 'warn', note: "Must **accept an invitation**. An SCP can deny sharing outside the org (`ram:RequestedAllowsExternalPrincipals`)." },
              ],
              edges: [
                { from: 'tgw', to: 'ram', n: 1, label: 'add', say: "The owner creates a **resource share** and adds resources (TGW, subnets, Resolver rules…)." },
                { from: 'vpc', to: 'ram' }, { from: 'dns', to: 'ram' },
                { from: 'ram', to: 'org', n: 2, label: 'share', say: "It shares with the **organisation or an OU**." },
                { from: 'org', to: 'b', n: 3, style: 'ok', label: 'auto', say: "Recipients **inside the org** see the resources automatically." },
                { from: 'org', to: 'a', style: 'ok' },
                { from: 'ram.b', to: 'c.l', n: 4, style: 'warn dash', label: 'invitation', say: "An account **outside** the organisation must **accept an invitation**." },
              ],
            },
          },
          {
            t: 'callout', kind: 'memo', title: 'AZ names differ, AZ IDs don\'t', md: "`ap-south-1a` in account A can be a **different physical zone** than `ap-south-1a` in account B. The **AZ ID** (e.g. `aps1-az1`) is **consistent across accounts**. With shared subnets, resources are placed by **AZ ID** so everyone lands in the same physical zone." },
          {
            t: 'compare', title: 'RAM vs the alternatives', hl: 1, cols: ['', 'RAM', 'Resource-based policy', 'VPC peering'], rows: [
              ['Use for', 'Share **supported resource types** (subnets, TGW, Route 53 Resolver rules…)', 'Cross-account access to **one resource** (S3 bucket policy, KMS key policy)', 'Connect two VPCs'],
              ['Shares S3 buckets / IAM roles / EC2 instances?', '**No**', 'Yes (bucket, key policy), roles via trust', '-'],
              ['Alternative to peering', 'Share the **same subnet** instead of linking VPCs', '-', '-'],
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ["Share a central Transit Gateway, VPC subnets or DNS rules with all accounts", "**RAM** with organisation sharing"],
              ["Let teams launch workloads into one central VPC but not change it", "**Shared VPC subnets** (participants can't touch route tables or NACLs)"],
              ["Two accounts must place resources in the same physical zone", "Use the **AZ ID**, not the AZ name"],
              ["Prevent shares going outside the organisation", "**SCP** on RAM (`ram:RequestedAllowsExternalPrincipals`) or turn off external sharing"],
              ["Share an S3 bucket cross-account", "Not RAM: use a **bucket policy** / resource policy"],
              ["Recipients inside the org must approve each share", "No: **auto-accepted** once sharing with Organizations is enabled"],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ["RAM can share S3 buckets, IAM roles and EC2 instances", "It can't. Those use **resource policies** or role trust."],
              ["RAM grants access on its own", "Recipients still need **IAM permissions**. RAM doesn't override IAM."],
              ["Participants manage the shared VPC", "The **owner** does. Participants control only their own resources and SGs."],
              ["Everyone in the shared subnet pays for the VPC", "The **owner pays** for the VPC, participants pay for their own resources."],
            ],
          },
          { t: 'source', files: ['6. Management and Security Governance.md'], sections: ['AWS Resource Access Manager (RAM)', 'Shared VPC Subnets (Exam Favourite)', 'Availability Zone ID'] },
        ],
      },

      /* ============ 8. Trusted Advisor ============ */
      {
        id: 'd6-trusted-advisor', title: 'Trusted Advisor', difficulty: 1,
        summary: 'Account-wide best-practice checks. What the free tier gives you, and when to pick a different service.',
        tags: ['Trusted Advisor', 'support plans'],
        blocks: [
          {
            t: 'overview',
            what: "**AWS Trusted Advisor** checks your account against **AWS best practices** and recommends improvements. It is account-wide, needs **no agents**, and runs automatically across six categories: **security, cost optimisation, performance, fault tolerance, service limits** and **operational excellence**. It **advises only**: it never enforces or fixes anything.",
            why: "A quick, no-setup health check for common mistakes (open ports, public snapshots, no root MFA) without writing your own rules.",
            how: [
              "Trusted Advisor runs a fixed set of AWS checks against your account automatically.",
              "Each check reports its status and a recommended action.",
              "Which checks you see depends on your **support plan**: Basic and Developer get core security and service-limit checks, Business and above get all checks.",
              "Results are published as **EventBridge events** and **CloudWatch metrics**, so you can alert or automate with SNS or Lambda.",
              "Business and above also get the Support API and an **organizational view** from the management account.",
            ],
            recall: "Trusted Advisor = AWS's account-wide best-practice auditor that only advises. Core security checks are free, the rest need Business support or higher, and the plan, not IAM, decides what you see.",
            terms: [
              ["Support plan", "Basic, Developer, Business or Enterprise tier; decides which checks you see"],
              ["Organizational view", "one view of Trusted Advisor results for every account in the organisation"],
            ],
            related: [
              ["d6-config", "your own rules, per-resource detail"],
              ["d1-inspector-macie", "CVE scanning, which Trusted Advisor doesn't do"],
              ["d1-securityhub", "consolidated findings and standards"],
            ],
          },
          {
            t: 'decision', title: 'Which service answers this question?', start: 'q', nodes: {
              q: {
                q: "What is the requirement?", opts: [
                  { l: "**Quick** check: open ports, public snapshots, root MFA", to: 'ta' },
                  { l: "**Access keys exposed** in a public repo", to: 'keys' },
                  { l: "Continuous compliance against **our own rules**", to: 'cfg' },
                  { l: "**Software vulnerabilities** (CVEs) on EC2", to: 'insp' },
                  { l: "One place for **security findings** and standards (FSBP, CIS, PCI)", to: 'hub' },
                  { l: "Best-practice view across **all accounts**", to: 'org' },
                ],
              },
              ta: { answer: 'Trusted Advisor', why: "Fixed AWS best-practice checks. The **core security checks are free**: S3 bucket permissions, SGs with specific ports unrestricted, IAM use, root MFA, public EBS and RDS snapshots." },
              keys: { answer: 'Trusted Advisor exposed access keys check', why: "Also GuardDuty and AWS Health alerts. It advises, it doesn't revoke the key for you." },
              cfg: { answer: 'AWS Config', why: "You choose the rules and get per-resource detail and history. Trusted Advisor's checks are fixed." },
              insp: { answer: 'Amazon Inspector', why: "CVE and network exposure scanning per instance/image/function. Not Trusted Advisor." },
              hub: { answer: 'Security Hub', why: "Consolidated findings and posture standards. (The link runs the other way too: Security Hub FSBP controls can show up as checks in Trusted Advisor on Business+.)" },
              org: { answer: 'Trusted Advisor Organizational view', why: "From the management account, for all accounts in AWS Organizations. Needs **Business or higher**." },
            },
          },
          {
            t: 'compare', title: 'Access levels (support plan, not IAM)', hl: 2, cols: ['Support plan', 'Basic / Developer', 'Business · Enterprise On-Ramp · Enterprise'], rows: [
              ['Checks', '**Core security checks** + all **service limits** checks', '**All checks**'],
              ['Support API', 'No', 'Yes'],
              ['CloudWatch metrics', 'No', 'Yes'],
              ['Organizational view', 'No', 'Yes'],
            ],
          },
          {
            t: 'facts', title: 'Must-knows', items: [
              "Six categories: **security, cost optimisation, performance, fault tolerance, service limits, operational excellence**.",
              "It **advises only**: doesn't enforce or fix anything.",
              "Free core security checks: **S3 bucket permissions**, **SGs with unrestricted ports** (22, 3389 to `0.0.0.0/0`), **IAM use**, **root MFA**, **public EBS snapshots**, **public RDS snapshots**.",
              "Paid extras include **IAM access key rotation** (90+ days), password policy, **exposed access keys**, CloudTrail logging, ELB listener security, CloudFront SSL certificates.",
              "Results are **EventBridge events** and **CloudWatch metrics** (us-east-1; both need **Business+**) → SNS / Lambda. Weekly email option.",
              "With **Business+** and the Security Hub FSBP standard enabled, **Security Hub controls appear as Trusted Advisor checks** (Security Hub → Trusted Advisor, not the reverse).",
            ],
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ["Quick check for open ports, public snapshots, root MFA", "**Trusted Advisor**"],
              ["Access keys exposed on GitHub", "**Trusted Advisor** exposed keys check (also GuardDuty, AWS Health)"],
              ["Best-practice view across all accounts", "**Trusted Advisor Organizational view**"],
              ["Trusted Advisor shows only a few checks on a Developer plan", "That's the plan: **Business+** unlocks all checks. IAM can't change it."],
              ["Alert automatically when a Trusted Advisor check changes", "**EventBridge** event → SNS / Lambda"],
              ["Continuous compliance against our own rules", "**AWS Config**, not Trusted Advisor"],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ["Grant IAM permissions to see all Trusted Advisor checks", "Visibility is decided by the **support plan**, not IAM."],
              ["Trusted Advisor remediates open ports", "It only **recommends**."],
              ["Trusted Advisor finds software vulnerabilities", "That's **Inspector**."],
            ],
          },
          { t: 'source', files: ['6. Management and Security Governance.md', '7.1 Exam Quick Recap.md'], sections: ['AWS Trusted Advisor', 'Access Levels (Important for Exam)', 'Security Exam Triggers'] },
        ],
      },

      /* ============ 9. CloudFormation security ============ */
      {
        id: 'd6-cfn-security', title: 'CloudFormation: stack roles, secrets, guardrails', difficulty: 3,
        summary: 'How CloudFormation deploys with least privilege, keeps secrets out of templates, and blocks risky changes.',
        tags: ['CloudFormation', 'stack role', 'NoEcho', 'drift'],
        blocks: [
          {
            t: 'overview',
            what: "**AWS CloudFormation** is AWS's **Infrastructure as Code (IaC)** service. You **declare** the resources you want in a **template** (YAML or JSON). CloudFormation builds them as a **stack** and keeps them in sync with the template when you update or delete it, so deployments are **repeatable, reviewable and auditable**. This topic covers the security controls around that: stack roles, secrets handling and guardrails.",
            why: "Clicking resources together by hand is slow, error-prone and impossible to review. A template is code you can version and check, and a stack role lets people deploy it with least privilege.",
            how: [
              "You write a **template** that declares the **desired state** of your resources (not step-by-step actions).",
              "You create a **stack** from it. CloudFormation builds the resources and records each **logical name → physical ID** mapping.",
              "It acts with your permissions, or with a **stack role** you pass it, which gives least privilege.",
              "On update it changes or replaces resources to match the new template, and it **rolls back** if a deployment fails.",
              "Deleting the stack deletes its resources, unless a DeletionPolicy says otherwise.",
              "Guardrails: termination protection, stack policy, drift detection, `NoEcho` and dynamic references, Guard and hooks.",
            ],
            recall: "CloudFormation = AWS IaC: templates → stacks → managed physical resources. A stack role lets CloudFormation deploy with its own restricted permissions, so developers need only CloudFormation access plus `iam:PassRole`.",
            terms: [
              ["Template", "the YAML or JSON file that declares the resources"],
              ["Stack", "one deployed instance of a template and the resources it created"],
              ["Logical vs physical ID", "the name in the template vs the real resource's own ID"],
              ["Stack role", "IAM role CloudFormation assumes instead of using the user's permissions"],
              ["Drift", "real resources changed outside CloudFormation"],
            ],
            related: [
              ["d4-slr-passrole", "`iam:PassRole` lets developers hand over the role"],
              ["d4-roles", "a stack role is a normal IAM role"],
              ["d6-cfn-data-safety", "keeping data safe on delete and update"],
              ["d6-control-tower", "proactive controls use CloudFormation hooks"],
            ],
          },
          {
            t: 'diagram', title: 'Stack lifecycle with the security controls', caption: 'Use **▶ Step**. The **stack role** is why a developer can deploy what they could not create directly.',
            spec: {
              cols: 5, rows: 3,
              nodes: [
                { id: 'dev', x: 0, y: 0, label: 'Developer', sub: 'CFN + iam:PassRole', kind: 'actor', icon: '🧑‍💻', note: "Needs `cloudformation:CreateStack` and **`iam:PassRole`** for that one stack role. **No** permission to create the resources directly." },
                { id: 'tmpl', x: 0, y: 1, label: 'Template', sub: 'YAML / JSON', kind: 'store', note: "Reviewed code. **Guard / Hooks** can check it before anything is created." },
                { id: 'cs', x: 1, y: 1, label: 'Change set', sub: 'preview', kind: 'gate', note: "Shows Add / Modify / Remove and **Replacement True / False / Conditional**." },
                { id: 'stack', x: 2, y: 1, label: 'Stack', sub: 'term. protection · stack policy', kind: 'd6', note: "**Termination protection** stops accidental stack deletion. A **stack policy** blocks updates to chosen resources." },
                { id: 'role', x: 2, y: 0, label: 'Stack role', sub: 'trusts CloudFormation', kind: 'key', note: "A restricted IAM role that CloudFormation assumes. **Only the role's permissions** are used, not the user's. Not a service-linked role." },
                { id: 'res', x: 3, y: 1, label: 'Resources', sub: 'physical IDs', kind: 'service', note: "CloudFormation keeps the **logical → physical** mapping, so it can update or delete the right things." },
                { id: 'rb', x: 4, y: 1, label: 'Rollback', sub: 'on failure', kind: 'warn', note: "A failed deployment rolls back automatically." },
                { id: 'dr', x: 3, y: 2, label: 'Drift detection', sub: 'changes outside CFN', kind: 'gate', note: "Finds **manual, unauthorised** changes made outside the template." },
                { id: 'dp', x: 4, y: 2, label: 'DeletionPolicy', sub: 'Retain · Snapshot', kind: 'key', note: "Protects data when the stack is **deleted** or the resource **removed**." },
              ],
              edges: [
                { from: 'dev', to: 'tmpl', n: 1, label: 'submit', say: "The developer submits a template. They hold only CloudFormation + `iam:PassRole` permissions." },
                { from: 'tmpl', to: 'cs', n: 2, label: 'preview', say: "A **change set** previews the update: what is added, modified, removed or **replaced**." },
                { from: 'cs', to: 'stack', n: 3, label: 'execute', say: "After review, the change set is **executed** against the stack." },
                { from: 'stack', to: 'role', n: 4, label: 'assumes', say: "CloudFormation **assumes the stack role**. Everything below happens with the role's permissions, not the developer's." },
                { from: 'stack', to: 'res', n: 5, label: 'create/update', say: "Resources are created or updated. If the role denies an action, the stack **fails**." },
                { from: 'res', to: 'rb', n: 6, style: 'danger', label: 'failure', say: "On failure CloudFormation **rolls back**." },
                { from: 'dev.r', to: 'role.l', style: 'key dash', label: 'iam:PassRole' },
                { from: 'res', to: 'dr', style: 'dash', dir: '<->' },
                { from: 'res', to: 'dp', style: 'dash' },
              ],
            },
          },
          {
            t: 'table', title: 'CloudFormation security features', cols: ['Feature', 'What it does'], rowHead: true, rows: [
              ['**Stack role** (service role)', 'CFN uses a restricted role, **not the caller\'s permissions**. Separation of duties.'],
              ['**Drift detection**', 'Finds **manual changes outside** CloudFormation.'],
              ['**Termination protection**', 'Stops a stack being **deleted** by accident.'],
              ['**Stack policy**', 'Blocks **updates** to chosen resources (e.g. never replace the prod DB). Doesn\'t block deletion.'],
              ['**`NoEcho`**', 'Hides a parameter value in console, CLI and API **output**.'],
              ['**Dynamic references**', '`{{resolve:secretsmanager:…}}` / `{{resolve:ssm-secure:…}}` pull secrets at **deploy time**, never stored in the template.'],
              ['**Guard / Hooks**', 'Policy-as-code **before** creation. Control Tower **proactive** controls use hooks.'],
              ['**StackSets**', 'Roll **security baselines** (GuardDuty, Config, IAM roles) to every account in the org, including new ones.'],
            ],
          },
          {
            t: 'code', title: 'The stack role trust policy', lang: 'JSON', code: `{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Service": "cloudformation.amazonaws.com" },
    "Action": "sts:AssumeRole"
  }]
}`, caption: "Missing this → stack creation fails. The **permissions** policy then says what CloudFormation may create (e.g. EC2 and S3 yes, IAM users no).",
          },
          {
            t: 'callout', kind: 'gap', title: 'Secrets in templates: what NoEcho does and doesn\'t do', md: "`NoEcho` masks the parameter in `describe-stacks` and the console, but it is **not encryption**, and the value can still leak through **Outputs** or **Metadata** that echo it. Best practice is a **dynamic reference** to Secrets Manager or SSM `SecureString` so the secret never passes through the template at all. **Never put secrets in Outputs.**" },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ["Developers deploy stacks but must not create IAM users", "**Stack role** without IAM-user permissions + `iam:PassRole` for devs"],
              ["CloudFormation must create networking that developers can't create themselves", "Platform-owned **stack role** + developers get `iam:PassRole`"],
              ["Hide a password parameter in the console", "**`NoEcho`**, or better a **dynamic reference**"],
              ["Keep a DB password out of the template entirely", "`{{resolve:secretsmanager:…}}` **dynamic reference**"],
              ["Block updates that would replace the production database", "**Stack policy**"],
              ["Someone changed a resource outside CloudFormation", "**Drift detection**"],
              ["Prevent a stack being deleted by accident", "**Termination protection**"],
              ["Roll the same GuardDuty / Config baseline to every account including new ones", "**StackSets** (org integration)"],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ["The user's own permissions limit CloudFormation even with a stack role", "With a stack role, **only the role's permissions** apply. Without one, the user's apply."],
              ["A stack role is a service-linked role", "It is a normal IAM role **you** create, trusting `cloudformation.amazonaws.com`."],
              ["A stack policy protects against stack deletion", "It only guards **updates**. Use **termination protection** for deletion."],
              ["Drift detection fixes the drift", "It only **reports** it."],
              ["Mark a password parameter NoEcho and it's safe in the template", "Better to **not pass it** at all: dynamic reference."],
            ],
          },
          { t: 'source', files: ['6. Management and Security Governance.md', '7.1 Exam Quick Recap.md'], sections: ['Security Features', 'CloudFormation Stack Roles', 'Parameter Controls (Security/Governance)'] },
        ],
      },

      /* ============ 10. DeletionPolicy / change sets ============ */
      {
        id: 'd6-cfn-data-safety', title: 'CloudFormation: DeletionPolicy, change sets, protecting data', difficulty: 3,
        summary: 'What survives a delete vs a replacement, and how to preview an update before it destroys your database.',
        tags: ['DeletionPolicy', 'UpdateReplacePolicy', 'change set', 'widget'],
        blocks: [
          {
            t: 'overview',
            what: "A **change set** is a **preview** of what an update to a CloudFormation stack will do: which resources are added, modified, removed or **replaced**. **DeletionPolicy** is a per-resource setting that decides what happens to the real resource when the stack is deleted or the resource is removed from the template: **Delete**, **Retain** or **Snapshot**. **UpdateReplacePolicy** does the same when an update replaces the resource.",
            why: "By default CloudFormation deletes the real resource, so a stack delete or a replacing update can silently wipe a database. These settings let you see it coming and keep the data.",
            how: [
              "Submit the new template as a **change set** instead of updating directly. It lists Add, Modify or Remove, and Replacement True, False or Conditional.",
              "Review it, watching for Replacement **True** on data resources, then **execute** or delete it.",
              "Set **DeletionPolicy** on data resources: Retain keeps the resource (unmanaged), Snapshot snapshots it first (supported types only).",
              "Set **UpdateReplacePolicy** too, because DeletionPolicy isn't used when an update replaces a resource.",
              "Add a **stack policy** to block risky updates and **termination protection** to block stack deletion.",
            ],
            recall: "Change set previews, stack policy blocks updates, DeletionPolicy covers delete, UpdateReplacePolicy covers replacement. None of them stops someone deleting the resource by hand in the console.",
            terms: [
              ["Replacement", "an update that must create a new resource and delete the old one"],
              ["Stack policy", "JSON policy that blocks updates to chosen resources"],
              ["Termination protection", "a stack setting that stops the whole stack being deleted"],
            ],
            needs: [
              ["d6-cfn-security", "what a stack is and its guardrails"],
            ],
            related: [
              ["d6-cfn-stacks", "a custom resource can empty a bucket first"],
              ["d6-config", "also records out-of-band changes"],
            ],
          },
          { t: 'callout', kind: 'memo', title: 'The distinction that decides the questions', md: "**DeletionPolicy** applies to **DELETE** (stack deleted, or resource removed from the template).\n**UpdateReplacePolicy** applies to **REPLACEMENT** during an update.\n**DeletionPolicy does NOT apply when a resource is replaced.** A DB with only `DeletionPolicy: Snapshot` can still lose data on an update that replaces it." },
          { t: 'widget', id: 'd6-cfn-sim', title: '🎮 Try it: what happens to the physical resource, and what would the change set show?' },
          {
            t: 'compare', title: 'DeletionPolicy values', hl: 1, cols: ['Value', 'What happens', 'Typical use'], rows: [
              ['**Delete** (default)', 'Resource is deleted', 'Temporary resources'],
              ['**Retain**', 'Kept; CloudFormation **stops managing** it', 'S3 buckets, DynamoDB tables, anything with important data'],
              ['**Snapshot**', 'Snapshot taken, then resource deleted', 'RDS, Aurora, Redshift, EBS volumes, ElastiCache'],
            ],
          },
          {
            t: 'flow', title: 'Using a change set safely', steps: [
              { label: '**Submit the new template** for the existing stack', detail: "Instead of updating directly, ask CloudFormation to create a **change set**." },
              { label: '**CloudFormation builds the preview**', detail: "Per resource: **Add / Modify / Remove**, and Replacement **True / False / Conditional**." },
              { label: '**Review it**', detail: "Look for Replacement **True** on data resources. You can create several and compare." },
              { label: '**Execute or delete**', detail: "Execute applies it. Deleting it changes nothing." },
            ],
          },
          {
            t: 'decision', title: 'Which CloudFormation feature?', start: 'q', nodes: {
              q: {
                q: "What do you need?", opts: [
                  { l: "Preview whether an update will **replace** the prod DB", to: 'cs' },
                  { l: "**Block** updates to a critical resource", to: 'sp' },
                  { l: "Find changes made **outside** CloudFormation", to: 'dd' },
                  { l: "Keep data when the stack is **deleted**", to: 'dp' },
                  { l: "Keep data when an update **replaces** the resource", to: 'urp' },
                  { l: "Stop someone **deleting the whole stack**", to: 'tp' },
                ],
              },
              cs: { answer: 'Change set', why: "A **preview** only: doesn't apply, doesn't block, doesn't detect drift." },
              sp: { answer: 'Stack policy', why: "Blocks chosen **updates** during stack updates." },
              dd: { answer: 'Drift detection', why: "Reports manual, unauthorised changes. Doesn't fix them." },
              dp: { answer: 'DeletionPolicy: Retain or Snapshot', why: "Applies on stack deletion and on resource removal from the template." },
              urp: { answer: 'UpdateReplacePolicy: Retain or Snapshot', why: "Applies when an update **replaces** the resource." },
              tp: { answer: 'Termination protection', why: "Prevents accidental **stack** deletion." },
            },
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ["Will this update replace the production database?", "**Change set** (Replacement: True)"],
              ["Keep the DB when the stack is deleted", "**DeletionPolicy: Snapshot** (or Retain)"],
              ["Keep the DB when an update replaces it", "**UpdateReplacePolicy: Snapshot** (or Retain)"],
              ["Retain an S3 bucket full of data after stack deletion", "**DeletionPolicy: Retain** (Snapshot isn't available for S3)"],
              ["Block updates to a critical resource", "**Stack policy**"],
              ["Resource was deleted manually in the console", "DeletionPolicy **doesn't help**. Detect it with **drift detection**."],
              ["After deleting a stack with Snapshot, the bill keeps growing", "**Snapshots outlive the stack**: clean them up"],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ["DeletionPolicy: Snapshot protects the DB during updates", "It applies to **delete** only. Replacement needs **UpdateReplacePolicy**."],
              ["Retain means CloudFormation keeps managing it", "Retained resources are **no longer managed** by CloudFormation."],
              ["Snapshot works for every resource type", "Only types that **support snapshots** (RDS, EBS, Redshift, ElastiCache…)."],
              ["A change set blocks the risky update", "It only **previews**. Blocking is a **stack policy**."],
              ["DeletionPolicy stops a console delete", "It doesn't. It only governs CloudFormation operations."],
            ],
          },
          { t: 'source', files: ['6. Management and Security Governance.md', '7.1 Exam Quick Recap.md'], sections: ['CloudFormation DeletionPolicy', 'DeletionPolicy vs UpdateReplacePolicy', 'CloudFormation ChangeSet'] },
        ],
      },

      /* ============ 11. template mechanics ============ */
      {
        id: 'd6-cfn-template', title: 'CloudFormation templates: parameters, functions, conditions', difficulty: 2,
        summary: 'Template sections, pseudo parameters, the intrinsic functions that get asked about, mappings, outputs, conditions, DependsOn.',
        tags: ['CloudFormation', 'intrinsic functions', 'Mappings', 'Conditions'],
        blocks: [
          {
            t: 'overview',
            what: "A **CloudFormation template** is the YAML or JSON file that **declares the desired state** of your infrastructure: what you want, not the steps to get there. Its sections are **Resources** (the only required one), **Parameters** (inputs), **Mappings** (fixed lookup tables), **Conditions** (create-or-not logic) and **Outputs** (returned values). **Intrinsic functions** such as `Ref`, `GetAtt` and `Sub` wire values together.",
            why: "One reusable template can serve dev and prod, any Region and any account, instead of a separate copy for each.",
            how: [
              "You declare **Resources**. Each has a logical name, a Type and Properties.",
              "**Parameters** take values when the stack is created or updated. **Pseudo parameters** (`AWS::Region`, `AWS::AccountId`) are filled in by CloudFormation.",
              "**Intrinsic functions** are evaluated at stack create or update: `Ref` and `GetAtt` reference resources, `Sub` builds strings, `FindInMap` reads Mappings.",
              "**Conditions** decide whether a resource or property is created at all.",
              "CloudFormation infers the creation order from references. **DependsOn** forces an order when nothing references the dependency.",
              "**Outputs** return values, optionally exported for other stacks.",
            ],
            recall: "Only Resources is required. Parameters are user input, Mappings are hard-coded. `Ref` gives an ID, not always an ARN. Functions run at create/update, and DependsOn forces order.",
            terms: [
              ["Parameter", "an input supplied when the stack is created or updated"],
              ["Pseudo parameter", "built-in read-only value such as `AWS::Region`"],
              ["Intrinsic function", "built-in function (`Ref`, `Sub`, `GetAtt`…) evaluated at create or update"],
              ["Logical ID", "the resource's name inside the template"],
            ],
            needs: [
              ["d6-cfn-security", "what a template and stack are"],
            ],
            related: [
              ["d6-cfn-stacks", "exports, imports and nested templates"],
            ],
          },
          {
            t: 'mindmap', title: 'Template anatomy', center: 'Template', branches: [
              {
                label: 'Sections', children: [
                  { label: 'Resources', note: "The **only required** section." },
                  { label: 'Parameters', note: "Input values at create/update, so one template serves many environments." },
                  { label: 'Mappings', note: "Fixed lookup tables in the template, read with `Fn::FindInMap`. **Hard-coded**, not user input." },
                  { label: 'Conditions', note: "Decide whether resources/properties are created, evaluated at create/update time." },
                  { label: 'Outputs', note: "Values returned from a stack. Optionally **exported** for cross-stack references. **No secrets here.**" },
                ],
              },
              { label: 'Parameter controls', children: ['AllowedValues', 'AllowedPattern', 'Min/MaxLength', { label: 'NoEcho', note: "Hides the value in console/CLI/API output. Prefer **dynamic references**." }] },
              { label: 'Pseudo parameters', children: ['AWS::AccountId', 'AWS::Region', { label: 'AWS::Partition', note: "`aws`, `aws-cn` or `aws-us-gov`: portable ARNs." }, 'AWS::StackName / StackId'] },
              { label: 'Ordering', children: [{ label: 'Implicit', note: "From `Ref` / `GetAtt`. Independent resources are created **in parallel**." }, { label: 'DependsOn', note: "Explicit order when nothing references it, e.g. an **EIP** waiting for the **IGW attachment**." }] },
              { label: 'Functions', children: ['Ref · GetAtt', 'Sub · Join · Split', 'Select · GetAZs · Cidr', 'Base64', 'FindInMap · ImportValue', 'If · Equals · And · Or · Not'] },
            ],
          },
          {
            t: 'compare', title: 'Intrinsic functions: what each returns', cols: ['Function', 'Returns', 'Remember'], rows: [
              ['**`Ref`**', "A parameter's value, or a resource's **physical ID**", "**Not always an ARN**"],
              ['**`GetAtt`**', 'A specific attribute (ARN, DNS name, IP)', 'Use for ARNs: `!GetAtt Bucket.Arn`'],
              ['**`Sub`**', 'Substitutes `${Param}`, `${Resource.Attr}`, `${AWS::AccountId}`', '**Preferred over Join**; works with params, resources and attributes'],
              ['**`Join` / `Split`**', 'Join a list into a string / split a string into a list', ''],
              ['**`Select` + `GetAZs`**', 'One item by index (from 0) / list of AZs', '`!Select [0, !GetAZs ""]`'],
              ['**`Base64`**', 'Base64-encodes text', '**EC2 UserData needs it**'],
              ['**`Cidr`**', 'A **list** of subnet CIDRs from a bigger block', 'IPv4 mask = **32 − cidrBits** (`cidrBits` = host bits). Pair with `Select`'],
              ['**`FindInMap`**', 'A value from a **Mappings** table', '`!FindInMap [Map, !Ref AWS::Region, Key]`'],
              ['**`ImportValue`**', 'A value **exported** by another stack', 'Cross-stack reference'],
            ],
          },
          {
            t: 'code', title: 'Mapping + condition together', lang: 'YAML', code: `Conditions:
  IsProd: !Equals [ !Ref EnvType, 'prod' ]
Mappings:
  RegionMap:
    us-east-1: { HVM64: ami-0ff8a91507f77f867 }
Resources:
  Web:
    Type: AWS::EC2::Instance
    Condition: IsProd            # only created in prod
    Properties:
      ImageId: !FindInMap [ RegionMap, !Ref 'AWS::Region', HVM64 ]`, caption: "`Cidr` example: `!Cidr [ 10.16.0.0/16, 16, 12 ]` → mask 32 − 12 = **/20**, giving 16 subnets of /20 (`10.16.0.0/20`, `10.16.16.0/20`…).",
          },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ["Which template section must exist in every template?", "**Resources**"],
              ["Inject the account ID or Region into a name", "**Pseudo parameters** (`AWS::AccountId`, `AWS::Region`) via `!Sub`"],
              ["One template, different AMIs per Region", "**Mappings** + `Fn::FindInMap`"],
              ["Create a resource only in prod", "**Conditions** (`Fn::Equals`) with `Condition:` on the resource"],
              ["EIP must wait for the internet gateway attachment", "**`DependsOn`** (no reference to infer the order)"],
              ["Pass user data script into EC2", "Wrap it in **`Fn::Base64`**"],
              ["Restrict a parameter to approved values / a regex", "**`AllowedValues`** / **`AllowedPattern`**"],
              ["A stack needs more than 500 resources", "Split with **nested stacks**"],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ["`Ref` always returns the ARN", "Depends on the resource. Use `GetAtt …Arn` for ARNs."],
              ["Intrinsic functions run at runtime on the instance", "They are evaluated at **stack create/update**."],
              ["`Sub` only works with pseudo parameters", "Works with parameters, resources and attributes."],
              ["UserData can be plain text in the template", "Wrap it in **`Fn::Base64`**."],
              ["Mappings take user input", "Mappings are **hard-coded** tables. Parameters take user input."],
            ],
          },
          { t: 'source', files: ['6. Management and Security Governance.md'], sections: ['CloudFormation - Templates & Pseudo Parameters', 'CloudFormation Intrinsic Functions', 'CloudFormation Mappings', 'CloudFormation Outputs', 'CloudFormation Conditions', 'CloudFormation DependsOn'] },
        ],
      },

      /* ============ 12. stacks: signals, nesting, custom resources ============ */
      {
        id: 'd6-cfn-stacks', title: 'CloudFormation: signals, nested stacks, cross-stack, custom resources', difficulty: 2,
        summary: 'Wait for bootstrap with CreationPolicy + cfn-signal, share templates vs resources, and extend CloudFormation with custom resources.',
        tags: ['CreationPolicy', 'nested stacks', 'cross-stack', 'custom resource'],
        blocks: [
          {
            t: 'overview',
            what: "Four CloudFormation features for **coordinating stacks and resources**. A **nested stack** is a stack created by a parent stack, so templates can be reused as modules. A **cross-stack reference** lets independent stacks share values: one **exports** an output and others **import** it. A **CreationPolicy** with **cfn-signal** makes CloudFormation wait until an instance reports its setup is finished. A **custom resource** runs your own code during stack operations.",
            why: "Real systems outgrow one template. You need modular pieces, shared network resources, an honest signal that bootstrapping finished, and a way to do things CloudFormation can't do natively.",
            how: [
              "**Nested:** the parent declares a child with `AWS::CloudFormation::Stack` and a `TemplateURL` in S3. Parameters flow in, outputs flow back, and the stacks share one lifecycle.",
              "**Cross-stack:** a producer **exports** an output name (unique per account and Region). Consumers read it with `Fn::ImportValue`. Lifecycles stay separate.",
              "**Signal:** CloudFormation launches the instance and UserData runs the setup. You end the script with **`cfn-signal`**, which reports SUCCESS or FAILURE. No signal before the timeout, or FAILURE, rolls the stack back.",
              "**Custom resource:** CloudFormation sends Create, Update or Delete to your code (usually Lambda), which replies SUCCESS or FAILED, optionally with data.",
            ],
            recall: "Nested stacks reuse templates (one lifecycle). Cross-stack references reuse resources (separate lifecycles). CreationPolicy plus cfn-signal waits for bootstrap. Custom resources run your own code.",
            terms: [
              ["Export / ImportValue", "publish an output from one stack / read it in another"],
              ["cfn-signal", "helper script you call yourself to report SUCCESS or FAILURE"],
              ["Custom resource", "a template resource backed by your own code, usually Lambda"],
            ],
            needs: [
              ["d6-cfn-security", "what a stack is"],
            ],
            related: [
              ["d6-cfn-template", "Outputs and `Fn::ImportValue` syntax"],
              ["d6-cfn-data-safety", "a custom resource can empty a bucket first"],
            ],
          },
          {
            t: 'diagram', title: 'Nested stacks reuse templates, exports reuse resources', caption: 'Click nodes for the rules.',
            spec: {
              cols: 3, rows: 4,
              groups: [
                { x: 0, y: 0, w: 3, h: 2, kind: 'aws', label: 'Nested: one lifecycle, reuse templates' },
                { x: 0, y: 2, w: 3, h: 2, kind: 'account', label: 'Cross-stack: separate lifecycles, reuse resources' },
              ],
              nodes: [
                { id: 'par', x: 0, y: 0.5, label: 'Parent stack', sub: 'AWS::CloudFormation::Stack', kind: 'd6', note: "Child templates must be in **S3** (`TemplateURL`). Parameters go parent → child; **Outputs** go child → parent. Also gets around the **500 resources per stack** limit." },
                { id: 'c1', x: 2, y: 0, label: 'Child: network', kind: 'service', note: "Deleting the parent **deletes the nested stacks**. Use only when pieces are lifecycle-linked." },
                { id: 'c2', x: 2, y: 1, label: 'Child: app', kind: 'service' },
                { id: 'net', x: 0, y: 2.5, label: 'Network stack', sub: 'Export: SharedVpcId', kind: 'd3', note: "Export names are **unique per account + Region**. Exports **don't cross Regions or accounts**." },
                { id: 'a1', x: 2, y: 2, label: 'App stack A', sub: 'Fn::ImportValue', kind: 'service', note: "**You can't delete or change an export while another stack imports it.**" },
                { id: 'a2', x: 2, y: 3, label: 'App stack B', sub: 'Fn::ImportValue', kind: 'service' },
              ],
              edges: [
                { from: 'par', to: 'c1', label: 'TemplateURL' }, { from: 'par', to: 'c2' },
                { from: 'net', to: 'a1', style: 'key', label: 'ImportValue' }, { from: 'net', to: 'a2', style: 'key' },
              ],
            },
          },
          {
            t: 'flow', title: 'CreationPolicy + cfn-signal: wait for the bootstrap', steps: [
              { label: '**CloudFormation launches the instance** with a CreationPolicy', detail: "On an EC2 instance or an **Auto Scaling group**: wait for **N success signals** within a **timeout**." },
              { label: '**UserData installs and configures** the software', detail: "Without a signal, CloudFormation would mark the instance **CREATE_COMPLETE** the moment it is running." },
              { label: '**`cfn-signal`** sends SUCCESS (or FAILURE)', detail: "Helper script **you call** at the end of UserData. It doesn't run automatically." },
              { label: '**CloudFormation continues**', detail: "No signal before the timeout, or a FAILURE → the stack **fails and rolls back**." },
            ],
          },
          {
            t: 'compare', title: 'Wait mechanisms', cols: ['Feature', 'What it is', 'Notes'], rows: [
              ['**CreationPolicy**', 'On a resource (EC2 / ASG): wait for N signals in a timeout', '**Preferred**, simpler, tied to the resource'],
              ['**cfn-signal**', 'Script inside the instance sending SUCCESS/FAILURE', 'You must call it'],
              ['**WaitCondition + Handle**', 'Separate resource that pauses the stack until signals hit a pre-signed URL', 'Older. For waiting on things **outside** a resource'],
            ],
          },
          {
            t: 'compare', title: 'Nested vs cross-stack', hl: 2, cols: ['', 'Nested stacks', 'Cross-stack references'], rows: [
              ['Relationship', 'Parent-child', 'Independent stacks'],
              ['Lifecycle', 'Same', 'Separate'],
              ['Mechanism', '`AWS::CloudFormation::Stack`', '`Export` / `Fn::ImportValue`'],
              ['Reuses', '**Templates**', '**Actual resources**'],
            ],
          },
          {
            t: 'flow', title: 'Custom resources: run your own logic', steps: [
              { label: '**CloudFormation sends a request**', detail: "Create, Update or Delete, with the template's properties." },
              { label: '**Your code runs**', detail: "Usually **Lambda** (or SNS / an HTTPS endpoint)." },
              { label: '**It replies SUCCESS or FAILED**', detail: "Optionally with **output data** the template can use." },
              { label: '**CloudFormation continues or rolls back**', detail: "**No response → the stack waits, then fails.**" },
            ],
          },
          { t: 'callout', kind: 'gap', title: 'Custom-resource trust', md: "A custom resource's Lambda runs with **its own execution role**, so whoever can put it in a template (and is allowed to invoke it, e.g. via `lambda:InvokeFunction` on the caller or stack role) makes that code run on every stack operation. Keep that role **least privilege**, and remember the stack role only governs what **CloudFormation** does, not what the Lambda does." },
          {
            t: 'scenarios', title: 'Scenario → answer', rows: [
              ["Don't mark the stack successful until the bootstrap script finishes", "**CreationPolicy + cfn-signal**"],
              ["CreationPolicy times out", "Nothing called **`cfn-signal`** (or it sent FAILURE), so the stack fails and rolls back"],
              ["Reuse a template as a module inside a bigger stack", "**Nested stack**"],
              ["A long-lived network stack shares VPC and subnet IDs with many app stacks", "**Cross-stack reference** (`Export` / `ImportValue`)"],
              ["Can't delete the network stack's export", "Another stack still **imports** it"],
              ["Empty an S3 bucket before the stack deletes it, or call a third-party API", "**Custom resource** (Lambda-backed)"],
              ["Use a resource type CloudFormation doesn't support yet", "**Custom resource**"],
            ],
          },
          {
            t: 'traps', title: 'Exam traps', items: [
              ["CloudFormation waits for UserData to finish by itself", "Not without **CreationPolicy + cfn-signal**."],
              ["Exports work across Regions and accounts", "They don't, and names are unique per account **and** Region."],
              ["Nested stacks are independent of the parent", "They share **one lifecycle**: deleting the parent deletes them."],
              ["WaitCondition/CreationPolicy monitor the app after launch", "They only control **stack creation**."],
            ],
          },
          { t: 'source', files: ['6. Management and Security Governance.md', '7.1 Exam Quick Recap.md'], sections: ['CloudFormation Wait Condition, Creation Policy & cfn-signal', 'CloudFormation Nested Stacks', 'CloudFormation Cross-Stack Reference', 'CloudFormation Custom Resources'] },
        ],
      },
    ],

    /* ---------- practice content ---------- */
    quiz: [
      { q: "A security architect must make sure **no account in the Development OU** can stop or delete CloudTrail, while everything else stays usable and maintenance stays **minimal**. What should they do?", opts: ["Remove `FullAWSAccess` from the OU and allow-list every service except CloudTrail", "Attach an SCP with an explicit **Deny** on CloudTrail stop/delete actions to the Development OU, keeping `FullAWSAccess`", "Add an IAM policy denying CloudTrail changes to every user in each account", "Create an AWS Config rule that detects trails being stopped"], ans: [1], explain: "A **deny-list SCP** is the low-maintenance way to block specific actions for a whole OU. Allow-listing everything but CloudTrail is high maintenance. Per-account IAM policies can be edited by account admins. A Config rule only **detects**.", topic: 'd6-scp' },
      { q: "An SCP denying `s3:*` is attached to the organisation **root**. A user in the **management account** can still use S3 normally. Why?", opts: ["SCPs take up to 24 hours to propagate", "The SCP must also be attached to the management account's OU", "The user's IAM policy overrides the SCP", "SCPs do not apply to the management account"], ans: [3], explain: "The management account is **never restricted by SCPs**, even when the SCP is on the root. An IAM allow can't override an SCP deny, propagation is near-immediate, and the management account sits at the root rather than in an OU.", topic: 'd6-scp' },
      { q: "Which **TWO** principals are **not** restricted by service control policies?", opts: ["Users in the management account", "IAM roles in member accounts", "The root user of a member account", "Service-linked roles", "IAM users in member accounts"], ans: [0, 3], explain: "SCPs don't affect the **management account** or **service-linked roles**. They do affect IAM users and roles in member accounts, **including the member account's root user**.", topic: 'd6-scp' },
      { q: "A company wants **only principals from its own organisation** to be able to access S3 buckets, KMS keys and Secrets Manager secrets in **every account**, including requests from outside accounts. Which control fits?", opts: ["An SCP using `aws:PrincipalOrgID`", "A bucket policy on every bucket", "A **resource control policy (RCP)** using `aws:PrincipalOrgID`", "A declarative policy"], ans: [2], explain: "An **RCP** limits permissions **on resources** regardless of who calls. SCPs only affect principals in your accounts, so they can't stop outsiders. Per-bucket policies don't cover keys and secrets and don't scale. Declarative policies enforce service settings.", topic: 'd6-policy-types' },
      { q: "Which **TWO** mechanisms implement AWS Control Tower's **preventive** and **detective** controls?", opts: ["CloudFormation hooks", "AWS Config rules", "Amazon GuardDuty findings", "Service control policies", "Trusted Advisor checks"], ans: [1, 3], explain: "Preventive controls use **SCPs**, detective controls use **AWS Config rules**. CloudFormation hooks implement **proactive** controls. GuardDuty and Trusted Advisor aren't used for Control Tower controls.", topic: 'd6-control-tower' },
      { q: "A company wants every **newly created account** to automatically have standard network settings, logging, and the OU's controls. Which Control Tower capability provides this?", opts: ["Dashboard", "Log Archive account", "Account Factory", "A custom SCP"], ans: [2], explain: "**Account Factory** vends accounts pre-configured with baselines and places them in an OU so they inherit its controls. The dashboard only shows status; Log Archive stores logs.", topic: 'd6-control-tower' },
      { q: "A company must **automatically correct** S3 buckets that become publicly readable, with the **least operational overhead**. Which solution fits?", opts: ["CloudTrail with a Lambda function polling for `PutBucketAcl`", "Trusted Advisor with a weekly email", "Amazon Macie with an EventBridge rule", "The AWS Config managed rule `s3-bucket-public-read-prohibited` with an **SSM Automation** remediation action"], ans: [3], explain: "Config evaluates continuously and can remediate automatically through SSM Automation. Trusted Advisor only advises, Macie finds sensitive data, and a polling Lambda is custom code to build and run.", topic: 'd6-config' },
      { q: "A security team needs one **compliance dashboard** covering **40 accounts and three Regions**. They don't want to change any rules. What should they use?", opts: ["A conformance pack in each account", "An AWS Config **aggregator**", "An organisation CloudTrail trail", "A Config **organization rule** deployed from the management account"], ans: [1], explain: "An **aggregator** gives a read-only central view of configuration and compliance across accounts and Regions. Conformance packs and organization rules *deploy* rules, which they don't want. CloudTrail is activity, not compliance.", topic: 'd6-config' },
      { q: "Developers must launch pre-approved EC2 stacks, but they have **no IAM permissions** to create EC2 or networking resources. What enables this?", opts: ["AWS RAM shares the EC2 resources with them", "A permission boundary on the developers' role", "An AWS Config remediation", "AWS Service Catalog products with a **launch constraint** (launch role)"], ans: [3], explain: "Service Catalog deploys the CloudFormation product using the **launch role**, so users need only Service Catalog access. RAM doesn't share instances; Config remediates after the fact.", topic: 'd6-service-catalog' },
      { q: "A central network account shares VPC subnets with other accounts through RAM. Which **TWO** actions can a **participant** account perform?", opts: ["Launch its own EC2 instances into the shared subnet", "Modify the subnet's route table", "Create and manage its own security groups", "Modify the subnet's network ACL", "Modify instances owned by other participant accounts"], ans: [0, 2], explain: "Participants launch their own resources and manage their own **security groups**. They can't change the VPC, route tables or NACLs, and can't see or change other accounts' resources.", topic: 'd6-ram' },
      { q: "A company on the **Developer** support plan wants Trusted Advisor results aggregated for **all accounts** in the organisation. What is required?", opts: ["Grant IAM users the `support:*` permission", "Upgrade to **Business** support or higher and use the **organizational view** from the management account", "Enable the organisation trail in CloudTrail", "Enable Security Hub in each account"], ans: [1], explain: "Trusted Advisor visibility depends on the **support plan**, not IAM. The organizational view is available with Business, Enterprise On-Ramp and Enterprise support.", topic: 'd6-trusted-advisor' },
      { q: "Developers should be able to deploy CloudFormation stacks that create EC2 and S3 resources, but they must **not** be able to create IAM users or modify networking directly. What is the best approach?", opts: ["Create a **stack role** with only the needed permissions, and give developers `cloudformation:*` plus `iam:PassRole` for that role", "Give developers `PowerUserAccess` and rely on SCPs", "Give developers `AdministratorAccess` limited by a permission boundary", "Have developers deploy through the root user"], ans: [0], explain: "CloudFormation assumes the **stack role** and uses only its permissions, so the developers need CloudFormation access and `iam:PassRole`, nothing broader. The other options give the developers themselves broad permissions.", topic: 'd6-cfn-security' },
      { q: "A template creates an RDS instance with `DeletionPolicy: Snapshot`. A stack update changes an immutable property that forces **replacement**. What happens to the old database?", opts: ["A snapshot is taken first because of DeletionPolicy", "The update is blocked automatically", "The old database is **deleted without a snapshot** (UpdateReplacePolicy defaults to Delete)", "The old database is retained and still managed"], ans: [2], explain: "**DeletionPolicy applies only to delete actions**. Replacement is governed by **UpdateReplacePolicy**, which defaults to Delete. Set `UpdateReplacePolicy: Snapshot` (or Retain) too. A change set would have shown Replacement: True beforehand.", topic: 'd6-cfn-data-safety' },
      { q: "Which **TWO** approaches avoid hard-coding a database password in a CloudFormation template **and** avoid displaying it in `describe-stacks` output?", opts: ["Put the password in the parameter `Default`", "Use a `{{resolve:secretsmanager:…}}` **dynamic reference**", "Return the password in the stack **Outputs**", "Declare the password parameter with **`NoEcho: true`**", "Store it in the **Mappings** section"], ans: [1, 3], explain: "Dynamic references pull the secret at deploy time so it never sits in the template. `NoEcho` masks the parameter value in console, CLI and API output. A Default, Outputs or Mappings all expose it.", topic: 'd6-cfn-security' },
      { q: "A stack launches an EC2 instance whose UserData installs software. CloudFormation reports `CREATE_COMPLETE` **before** the installation finishes. How should this be fixed?", opts: ["Add a DependsOn on the instance", "Use a Condition on the instance", "Increase the instance size", "Add a **CreationPolicy** and call **cfn-signal** at the end of UserData"], ans: [3], explain: "CloudFormation completes the resource when the instance is running. A CreationPolicy makes it wait for success signals from `cfn-signal`; no signal in the timeout fails and rolls back the stack. DependsOn only orders resources.", topic: 'd6-cfn-stacks' },
      { q: "Before updating a production stack, the team must find out whether the new template will **replace** the database. What should they use?", opts: ["A change set", "Drift detection", "A stack policy", "Termination protection"], ans: [0], explain: "A **change set** previews Add/Modify/Remove and whether Replacement is True, False or Conditional. A stack policy blocks updates, drift detection finds out-of-band changes, termination protection stops stack deletion.", topic: 'd6-cfn-data-safety' },
      { q: "A platform team's network stack exports the VPC ID, which several application stacks import with `Fn::ImportValue`. An engineer can't **delete** the network stack. Why?", opts: ["Exports can only be deleted from the management account", "The stack has termination protection enabled by default", "Stacks that contain a VPC can never be deleted", "Other stacks still **import** its export, and an in-use export can't be deleted or changed"], ans: [3], explain: "A stack's export can't be removed or modified while any stack imports it. Remove the imports first.", topic: 'd6-cfn-stacks' },
      { q: "A stack must **empty an S3 bucket** before CloudFormation deletes the bucket. CloudFormation has no native feature for this. What is the standard solution?", opts: ["DeletionPolicy: Snapshot on the bucket", "A **custom resource** backed by a Lambda function that empties the bucket on Delete", "A nested stack that contains the bucket", "An Fn::ImportValue of the bucket name"], ans: [1], explain: "Custom resources run your logic on Create/Update/Delete. Snapshot isn't supported for S3, and nested stacks and imports don't empty anything.", topic: 'd6-cfn-stacks' },
      { q: "Two AWS accounts share a VPC subnet through RAM, and they must place resources in the **same physical Availability Zone**. What should they rely on?", opts: ["The AZ name such as `ap-south-1a`", "The AZ **ID** such as `aps1-az1`", "The subnet CIDR block", "The Region's default AZ"], ans: [1], explain: "AZ **names are mapped differently per account**, but AZ **IDs are consistent**. RAM uses the AZ ID for shared subnets.", topic: 'd6-ram' },
      { q: "A company wants to enforce, across every account, that **public sharing of AMIs is blocked** and IMDSv2 is the default, without writing per-service SCPs. Which Organizations policy type fits best?", opts: ["Tag policy", "RCP", "Declarative policy", "Backup policy"], ans: [2], explain: "**Declarative policies** enforce a service's baseline configuration (e.g. block public AMI sharing, IMDSv2 defaults) across the organisation. Tag, backup and resource-control policies cover other jobs.", topic: 'd6-policy-types' },
    ],

    ordering: [
      { title: 'Config auto-remediation loop', prompt: 'A security group is opened to 0.0.0.0/0 on port 22 and a Config rule with remediation is configured. Order the events.', steps: ['A resource change is captured by the configuration recorder as a configuration item', 'The Config rule (e.g. restricted-ssh) evaluates the configuration', 'The resource is marked NON_COMPLIANT', 'The remediation action invokes an SSM Automation runbook', 'The runbook fixes the security group and Config re-evaluates it as COMPLIANT'], why: 'Config is **detective**: it records, evaluates, reports, and remediates **after** the change.' },
      { title: 'Least-privilege CloudFormation deployment', prompt: 'Order the steps to let a developer deploy stacks without having the resource permissions themselves.', steps: ['Platform team creates a role trusting cloudformation.amazonaws.com with only the approved permissions', 'Developers are granted CloudFormation actions and iam:PassRole for that one role', 'Developer submits the template and creates a change set to preview it', 'Developer reviews Replacement flags and executes the change set', 'CloudFormation assumes the stack role to create resources and rolls back on failure'], why: 'The **stack role** supplies the permissions, so the developer needs only CloudFormation access and **`iam:PassRole`**.' },
      { title: 'CreationPolicy bootstrap', prompt: 'Order what happens when a stack waits for an instance to finish its setup.', steps: ['CloudFormation launches the EC2 instance that has a CreationPolicy', 'UserData installs and configures the software', 'cfn-signal sends SUCCESS to CloudFormation', 'CloudFormation marks the instance CREATE_COMPLETE and continues with dependent resources'], why: 'No signal before the timeout (or FAILURE) → the stack **fails and rolls back**.' },
      { title: 'Rolling out a new SCP', prompt: 'Put the console steps for restricting S3 in a target OU in order.', steps: ['Confirm the organisation uses all features and enable service control policies', 'Create the policy: keep FullAWSAccess and add a Deny for the actions', 'Attach it to the root, an OU or an account', 'It applies immediately to the target and everything below it'], why: 'An SCP on the **root** hits every member account; on an **OU** it flows down to nested OUs and accounts.' },
    ],

    matching: [
      { title: 'Organizations policy types → what they control', pairs: [['SCP', 'Maximum permissions of principals in member accounts'], ['RCP', 'Maximum permissions on resources, whoever calls'], ['Declarative policy', "Enforces a service's baseline configuration (e.g. block public AMIs)"], ['Tag policy', 'Standard tag keys and values'], ['Backup policy', 'AWS Backup plans across accounts'], ['AI services opt-out policy', 'Stops AWS using your content to improve AI services']] },
      { title: 'Control Tower: concept → what it is', pairs: [['Preventive control', 'Implemented with SCPs'], ['Detective control', 'Implemented with AWS Config rules'], ['Proactive control', 'Implemented with CloudFormation hooks'], ['Log Archive account', 'Central store of CloudTrail and Config logs'], ['Audit account', 'Security team, notifications, cross-account audit access'], ['Account Factory', 'Vends new accounts that inherit OU controls']] },
      { title: 'CloudFormation need → feature', pairs: [['Preview if an update replaces the DB', 'Change set'], ['Block updates to a critical resource', 'Stack policy'], ['Find manual changes outside the template', 'Drift detection'], ['Keep data when the stack is deleted', 'DeletionPolicy'], ['Keep data when an update replaces a resource', 'UpdateReplacePolicy'], ['Least-privilege deployment by developers', 'Stack role + iam:PassRole'], ['Wait for the bootstrap to finish', 'CreationPolicy + cfn-signal']] },
      { title: 'Governance service → how it controls', pairs: [['Service Catalog', 'Preventive: only approved products can be launched'], ['AWS Config', 'Detective: evaluates resources after creation'], ['Trusted Advisor', 'Advisory: fixed best-practice checks by support plan'], ['AWS RAM', 'Shares subnets, TGW and Resolver rules across accounts'], ['SCP', 'Ceiling on member-account principals']] },
    ],

    flashcards: [
      { q: "How many levels can OUs be nested?", a: "**5 levels.**", topic: 'd6-org-structure' },
      { q: "What role is created automatically when you CREATE an account in an organisation?", a: "**`OrganizationAccountAccessRole`**: AdministratorAccess, trusting the management account. Not created for invited accounts.", topic: 'd6-org-structure' },
      { q: "What mode must an organisation use for SCPs?", a: "**All features** (not consolidated-billing-only).", topic: 'd6-org-structure' },
      { q: "Which SCP is attached to every level by default, and what if you remove it?", a: "**`FullAWSAccess`** (allow *). Remove it without another allow and **everything is denied**.", topic: 'd6-scp' },
      { q: "Who is NOT affected by SCPs?", a: "The **management account**, **service-linked roles**, and principals in **other** accounts reaching your resources (use RCPs).", topic: 'd6-scp' },
      { q: "SCP effective permissions in one phrase?", a: "The **intersection** of every SCP on the path and the IAM policy. SCPs never grant.", topic: 'd6-scp' },
      { q: "Where do Control Tower's central logs live?", a: "The **Log Archive account** (CloudTrail + Config logs of every account).", topic: 'd6-control-tower' },
      { q: "Control Tower control types and implementations?", a: "Preventive = **SCPs**, detective = **Config rules**, proactive = **CloudFormation hooks**.", topic: 'd6-control-tower' },
      { q: "Config recorder scope: regional or global? What about IAM?", a: "**Regional**: enable it in every Region you use. Record global resources (IAM) in **one** Region only.", topic: 'd6-config' },
      { q: "Three Config rule types?", a: "**AWS managed**, **custom Lambda**, **custom policy** (CloudFormation Guard, no Lambda).", topic: 'd6-config' },
      { q: "What remediates a non-compliant Config resource?", a: "An **SSM Automation** runbook (automatic or manual).", topic: 'd6-config' },
      { q: "Service Catalog constraint that lets users deploy without IAM rights?", a: "The **launch constraint** (launch role). **Template** constraints limit input values.", topic: 'd6-service-catalog' },
      { q: "Which resource types can RAM NOT share?", a: "**S3 buckets, IAM roles, EC2 instances.** Use resource policies or role trust.", topic: 'd6-ram' },
      { q: "Participant rights in a shared VPC subnet?", a: "Launch their own resources and manage their own **SGs**. Can't change the VPC, route tables or NACLs.", topic: 'd6-ram' },
      { q: "Why use AZ IDs instead of AZ names across accounts?", a: "Names are **mapped differently per account**; IDs (e.g. `aps1-az1`) are **consistent**.", topic: 'd6-ram' },
      { q: "What decides which Trusted Advisor checks you see?", a: "The **support plan**: Basic/Developer get core security + service limits; Business+ all checks.", topic: 'd6-trusted-advisor' },
      { q: "What does a stack role's trust policy name as principal?", a: "**`cloudformation.amazonaws.com`**. The user needs `iam:PassRole` for it.", topic: 'd6-cfn-security' },
      { q: "DeletionPolicy default and the three values?", a: "Default **Delete**. Others: **Retain**, **Snapshot** (only for types that support snapshots).", topic: 'd6-cfn-data-safety' },
      { q: "What is the only required template section?", a: "**Resources**.", topic: 'd6-cfn-template' },
      { q: "Resource limit per stack and the escape hatch?", a: "**500 resources**. Split with **nested stacks**.", topic: 'd6-cfn-stacks' },
      { q: "Rules for CloudFormation exports?", a: "Unique per **account and Region**, don't cross Regions or accounts, can't be deleted or changed while imported.", topic: 'd6-cfn-stacks' },
      { q: "What happens if a custom resource never responds?", a: "The stack **waits, then fails**.", topic: 'd6-cfn-stacks' },
    ],
  });
})();
