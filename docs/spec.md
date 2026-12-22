# Narrowkey v0.2 technical specification

**Status** — Technical specification for Narrowkey v0.2. **Protected** sections describe a future OS-isolated target.
For the Docker launcher in `narrowkey==0.1.*`, use the [v0.1 specification](https://github.com/vsevolodbazhan/narrowkey/blob/v0.1.0/docs/spec.md).

## Product goal

**Let agents finish routine work without interruption. Give the owner control over critical access.**

An agent can follow a lead from a job log to a manifest without asking the user at each step.
When the next step involves critical data or a critical action, stop that request before the agent gets access.
Explain what the agent needs, why it matters, and what approval would allow. The owner decides.

Measure both outcomes. Count prompts during a routine investigation and check that no critical broker grant escapes owner approval.
The broker controls IAM permissions it issues. [External systems that trust the parent identity](#external-trust) can grant separate access.

Support scoped CLI and SDK access across all AWS services compatible with `GetScopedCredentials`.
An agent can request access to a new service without a new Narrowkey release or a full unlock.
One process can use one grant across regions. Each permission keeps its own [endpoint region](#endpoint-regions).
The owner can automate eligible reads and lists. Writes need an owner decision or a matching unlock.
AWS must be able to enforce the approved scope.

## What the user does

Install the Python package from PyPI. Run setup once on the computer where the agent runs.

```sh
uv tool install narrowkey
narrowkey setup
```

Select an AWS profile. Sign in through the browser if the profile needs it.
Select how to approve requests and which agent hosts to connect. Approve requests inside the agent conversation.
The user can start with manual approval, without a policy file or Docker.

For example, ask an agent with shell access to investigate missing records in batch 42.
This example uses the [custom policy below](#policy-and-iam). An MCP-only client cannot query logs.
To read the manifest through MCP, enable `allow_model_reads` and approve a separate model task for that object.

1. The agent finds the job name in the repository. It proposes a task when it first needs AWS.
2. Narrowkey shows the proposed goal, account, role, access limits, approval mode, and deadline. The user checks the text.
3. The user approves the task once. This action grants no AWS credentials.
4. A policy lets the agent read job logs and the batch manifest. The agent checks both without another prompt.
5. The manifest points to a file with customer records. The owner marked those records as critical.
6. Narrowkey asks before granting access to that file. The owner declines. The agent can still use the logs and manifest.
7. The agent reports the discrepancy and explains what it could not check. The user closes the task, or the deadline ends it.

In manual mode the user approves each new grant outside a scoped unlock.
A policy can allow specific requests without another prompt. A denial stops that request.

## Decisions and limits

| Decision | Consequence |
|---|---|
| Local broker, Python, PyPI | No Narrowkey network service, mandatory container, or paid Apple signing in this release. |
| Independent of the agent host | Use local MCP or CLI clients. An agent can keep its normal shell and tools. |
| Default to least privilege | Apply policy, task bounds, approval, and limits before each grant. |
| Allow deliberate delegation | Ask the owner before full unlock can override personal deny rules. |
| Use IAM actions and resources | Compile grants from AWS metadata. Apply the same policy checks across services. Reject unenforceable bounds. |
| Return grant references | Narrowkey keeps AWS keys out of its own tool replies. A consuming process can still disclose its keys. |

Interface names, time limits, and platform choices below define the v0.2 defaults. Release checks appear at the end.

### What ships in v0.2

The v0.2 release targets **Development** on macOS and Linux. **Protected** describes a later security target.
Choose an AWS profile with only the permissions you need on a trusted computer. Tests of protected behavior gate that level only.

| Property | Development | Protected target |
|---|---|---|
| Parent credentials | The helper can use a selected AWS profile. Same-user code can bypass the broker. | Only the helper can use the parent. |
| Stored secrets | No new Narrowkey secret cache. The external AWS profile can keep its own cache. | OS controls protect stored secrets and refresh state. |
| Human approval | The broker displays the decision. Local code can interfere. | The broker checks a separate owner identity and a bound decision. |
| Full unlock | Available after a warning and owner consent. Consent depends on a trusted local environment. | Needs an authenticated owner and a protected approval path. |
| Client binding | Shared OS account. A process with the same rights can reuse a session. | A private channel connects each task to its client. |
| Audit | Local records can change. | Reject writes from agents. No claim of independent tamper evidence. |

### Threat model

Treat agent input, client code, tool output, logs, repository files, and model replies as untrusted.
The agent can run commands, edit user files, and inspect credentials its own processes receive.
Development assumes local processes respect the broker boundary. Protected mode must enforce that boundary.
Both depend on the OS. Protected mode also depends on the integrity of the broker, helper, and owner channel.
An administrator can replace local software. Compromise of the OS or administrator is outside scope.

**Same-user limit.** A Python process in a user-writable environment cannot protect itself from an unrestricted process with the same rights.
A private socket, a task ID, and a separate terminal do not prove human intent.
AWS can enforce a grant while an agent still has another path to the parent account.
Setup must report such paths. Do not claim host protection from a clean diagnostic result alone.

In Development, the running broker enforces its checks on requests it receives.
An injected instruction can persuade an agent to use the selected profile directly. That request bypasses all Narrowkey checks.
Use host sandbox controls where available to block direct access to AWS profiles, login caches, and other credentials.
Keep owner state and the setup and approval interfaces outside the agent sandbox.
If the host cannot block those paths, treat the agent as capable of all actions that the profile allows.

For early tests, consider a separate AWS account.
Display the protection level in setup, status, and approval screens.
Development asks the owner to approve full unlock despite the same-user limit. Always show the warning before the decision.
Protected mode must reject elevation if the broker cannot authenticate the owner or protect the approval operation.
Do not imply that a generic Python Keychain entry protects a parent session from other local code.

### External trust

[Scoped credentials keep the parent session identity](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html#id_credentials_temp_control-access_getscopedcredentials_identity).
AWS allows [GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html) even when an IAM policy denies it.
An agent that receives credentials for a routine read can still prove that identity to another system.
That system can give the agent rights outside the IAM grant, without a Narrowkey prompt.
For example, check [EKS cluster access](https://docs.aws.amazon.com/eks/latest/userguide/access-entries.html) and [Vault logins](https://developer.hashicorp.com/vault/docs/auth/aws) that trust the AWS principal.
An external session can outlive the grant. Narrowkey cannot audit or revoke that session.

Choose a principal with only the access the task needs. Check inherited mappings as well as direct entries.
Keep this warning in both protection levels. Even a protected broker cannot change the identity of credentials it delivers.
The broker cannot inventory all external trust. A successful AWS scope check cannot establish that a principal is safe elsewhere.
The model reader keeps credentials inside the broker. It does not remove the separate same-user risk in Development.

## Local components

| Component | Owns | Must keep out |
|---|---|---|
| CLI and MCP adapter | Discovery, request transport, display of safe results | Parent keys, refresh tokens, persistent AWS grant secrets |
| Broker | Task journal, limits, decisions, scoped sessions, grant delivery | Client-selected executable paths, policy locations, and plugins |
| Login helper | Browser exchange, refresh material, parent session, first AWS scope | Agent RPC access to the parent session |
| Owner interface | Display of exact action and scope, human decision | Agent-written approval files and reusable approval tokens |

Use local IPC with OS access controls. Use a Unix socket on POSIX or a named pipe on Windows.
Reject unknown protocol versions, oversized messages, unknown fields, and requests from other OS accounts.
Keep administrative operations separate from agent operations. The broker checks rights on each call.
Bind a task to a session and an authenticated AWS principal. A client label only helps the user identify it.
Protected mode needs a private session channel or an OS-protected session credential. Task and grant IDs alone have no authority.
Clients under one unprotected OS identity can share or steal session state. Do not promise separation between such clients.

### Development session identity

Use one active login per broker and OS user. The broker reads the local peer UID from the socket.
Group connections by UID, broker login generation, and pinned AWS principal. Reject peers without a matching UID.
Each CLI invocation and MCP connection under that user joins the same session. No caller can choose the UID or generation.
Store requests, tasks, and grants under that session. Return opaque IDs for selection. IDs are not secrets.
Separate processes can propose, poll by request ID, request by task ID, and execute by grant ID.
The same user can see all session tasks. Always select a task by ID. Do not select the latest task implicitly.
Sharing a session gives no right to answer owner prompts through the client API.

Keep the generation across automatic credential refresh for the same identity, lock, and owner resume.
Logout, login replacement, principal change, or broker restart ends the generation. Cancel pending decisions and invalidate all grant handles.
Close old tasks, keep their history for audit, and start signed out after restart. Ask for a profile on the next login.
Do not reopen tasks by reusing a profile name. An ordinary client disconnect does not end the session.

The service owns its code, interpreter, libraries, settings, and data directories in protected deployments.
Start it with fixed paths and a clean environment. Ignore client AWS profiles, endpoint overrides, import paths, and shell startup files.
Do not run a user-writable PyPI entry point as administrator. Any privileged install needs a separately trusted installer.
Keep the service unprivileged during normal use.

### Broker lifecycle

Setup registers one service per OS user. Start it at user login through a macOS LaunchAgent or Linux systemd user unit.
On hosts without a user service manager, start it with `narrowkey serve` in a separate foreground process.
Use the same per-user state directory and exclusive lifetime lock in both cases.
Use `~/Library/Application Support/Narrowkey` on macOS and `~/.local/state/narrowkey` on Linux. Ignore client path overrides.
Only the lock holder can recover a stale socket, change the journal, or accept connections.
Do not exit on idle or tie service lifetime to an MCP adapter. A supervisor restarts the broker after a crash.
In foreground mode the owner restarts it manually. Neither path signs in or restores live tasks automatically.

At service start, load the saved policy, profile, and connected clients before accepting requests.
If the saved profile has a valid AWS session, sign in again without a browser. The account, ARN, and user ID must match the saved values.
Otherwise stay signed out. Requests return `login_required` until the user runs `narrowkey login`.
Do not open an operating system window or restore tasks after a restart. Do not start a second broker.

## Setup and maintenance

```text
$ narrowkey setup

  Narrowkey 0.3.0

  ✓ AWS profile     narrowkey
  ✓ Signed in
  ✓ AWS account     123456789012 / Investigator
  ! Protection      Development

  Agents can use the narrowkey profile directly and skip Narrowkey.
  Move it into Narrowkey? The AWS CLI will no longer see it. [Y/n]
  ✓ Moved narrowkey out of ~/.aws/config
  ✓ Decisions       Ask me each time

  Which agents should use Narrowkey?
  › [x] Codex
    [x] Claude Code
    [ ] Gemini CLI
    [ ] OpenCode
    [ ] Claude Desktop
    [ ] T3 Code

  ↑↓ Move   Space Select   Enter Confirm
```

A menu disappears after the answer. The transcript continues with one line for each answer:

```text
  ✓ Agents          Codex, Claude Code

  Codex           ~/.codex/config.toml, ~/.agents/skills/narrowkey/SKILL.md
  Claude Code     ~/.claude.json, ~/.claude/skills/narrowkey/SKILL.md

  Apply? [Y/n]
  ✓ Narrowkey starts when you sign in
  ✓ Codex connected
  ✓ Claude Code connected
  ! Restart Codex and Claude Code to load Narrowkey.

  ✓ Setup complete
    Ask an agent to do something on AWS. You approve in the conversation.
```

1. Run setup in one interactive terminal. Reject piped input. Do not ask for a recovery code or a second terminal.
2. Register the per-user service without a question and wait until it answers.
   If an earlier version of the service runs, ask before a restart. A restart ends active tasks.
3. List AWS profiles that use browser login or IAM Identity Center. Do not ask for a region.
   Call STS in the region of the profile, or in `us-east-1` if the profile has none.
4. Sign in through the [login helper](#development-login). Open the browser only if the profile session has expired.
   Show the account and role from AWS and the protection level.
   Offer to move the profile and its sign-in token from `~/.aws` into the Narrowkey state folder.
   After the move, agents cannot find the profile with the AWS CLI. Uninstall puts it back.
   If the user keeps the profile in `~/.aws`, do not ask again.
5. Ask for the decision mode. Manual approval needs no more input.
   Custom rules ask for a policy file.
   Allow requests in all regions of the partition. Each decision shows the region of each permission.
6. Detect agent hosts and select the installed hosts. List the files to change and ask one time. Keep unrelated settings.
   List each agent config folder, such as the folders in `CLAUDE_CONFIG_DIR` and `CODEX_HOME`, one time.
   Record each selected agent as a [connected client](#approval-channels).
   Edit only documented settings files. Keep comments in files that allow them.
   For a host without such a file, such as T3 Code, show the command to add.
7. Test a connection, list the tools, and check a denied sample request without calling AWS. Report failures per target.

Show each answer in the transcript after the user selects it. Show technical details only in `narrowkey doctor` or on errors.
Show a short sentence for each error, not a stack trace. Keep JSON output for programs.

```text
$ narrowkey setup

  Narrowkey 0.3.0

  Restart Narrowkey to use the new version? Active tasks end. [Y/n]
  ✓ Narrowkey restarted

    AWS account     123456789012 / Investigator
    Decisions       Ask me each time
    Agents          Codex, Claude Code
  › Done

  ↑↓ Move   Enter Select
```

The current settings are the menu. It starts on **Done**, so that Enter alone changes nothing.
After a change, show the menu again with the new values.

### Terminal output

Use one layout for all screens. Colors show only a state or the selected item: `✓` for good, `!` for a warning, and `✗` for a problem.
Obey `NO_COLOR`. Wrap long values behind their label at any width. Do not cut a value.
Show a spinner during each slow step and replace it with the result.
Print agent text as it is. Do not interpret markup, links, or control characters in it.

Print each approval request in full above the menu, so that a small terminal cannot hide a part of it. **Deny** is the first choice.
Ignore keys that the user pressed before the menu appeared. Show the time left and close the menu when the request expires.
After the decision, fold the request into one log line if all of it is still on the screen.

Rerun `narrowkey setup` safely. Ask about a restart only after an upgrade. Add one target with `--agents codex` or skip integrations with `--no-agents`.
Do not duplicate servers, replace custom skills, reset policy, or repeat login for a valid session.
Setup and `narrowkey policy apply` change rules from an interactive terminal on the owner socket. The user accepts the change in that terminal.
A policy proposal from the agent socket needs a decision in the [owner terminal](#approval-channels).
Do not apply any part of a rejected, stale, unattended, or timed-out proposal. Without an initial policy, block tasks.
Roll back partial edits per target. Report skipped entries and any host restart needed.
`narrowkey doctor` checks service health, storage, bypass risks, tool discovery, and approval support without printing secrets.
Report external trust as unknown. Show the current principal when signed in and explain what the owner must check.
Do not probe clusters, Vault, or other external systems. Do not mark external trust safe from a local check.

Keep the existing [release process](releasing.md) for the Python package. Development describes the security level of release 0.2.0.
Users of the Docker launcher must pin `narrowkey==0.1.*` before upgrading. In v0.2, `run` exits with this guidance.
Version the broker protocol and state schema separately. The service reports a build identifier. Setup compares it with its own.
After `uv tool upgrade narrowkey`, run setup again. It restarts the service with the new version after the user agrees.
Migrate state atomically. Keep policy, profile, and connected clients. Reject incompatible clients.
Before removing the package, run `narrowkey uninstall` in an interactive terminal to stop and unregister the service.
Remove only the MCP entries and skills that setup added. Keep user changes and shared skills that other connected agents still use.
Restore a moved AWS profile. Clear the saved login, trusted clients and setup choices. Keep the policy and audit history.

### Agent hosts and skills

Ship one portable [agent skill](https://agentskills.io/specification) with the package.
Teach when to request access, how to explain a need, and how to narrow a denial.
Use [statement indexes](#statement-feedback) to continue independent work without resubmitting a blocked permission.
Tell agents to avoid searching for credentials or asking for an unlock to bypass a denial.
Use the safe diagnostic result to flag accessible parent profiles. Do not ask the agent to inspect credentials itself.
The broker must work safely if an agent ignores the skill.

Prefer host registration where one host serves several agents. Offer standalone registrations for independent use.
[T3 Code](https://github.com/pingdotgg/t3code/blob/main/docs/user/tools.md) can add tools alongside an agent's own tools.
Check both places before writing. [OpenCode](https://opencode.ai/docs/skills/) can discover local skills and supports skills through MCP.
Use tool descriptions and CLI help when the host cannot load a skill.
Discovery of an installed host confers no right to approve requests. Only selection in setup connects a client.

## Login and local storage

### Development login

1. Select a named profile during setup. Sign in again with `narrowkey login` in an interactive terminal.
   Accept login only on the owner socket from a process with a controlling terminal. Agents cannot start a login.
   Use the policy's STS home region for later logins. A different account needs a new policy from setup before any task.
2. Support browser login profiles and IAM Identity Center profiles with temporary credentials and a known expiry.
   Use the AWS CLI sign-in flow for the selected profile if necessary. Do not accept static keys or root credentials.
3. The helper uses the SDK provider for that profile. Check the returned account and ARN before task approval.
4. Show where the AWS provider keeps its cache. Explain that the agent can also use it under the same account.
   Do not move or delete another tool's cache. Narrowkey logout cannot disable the external profile.
5. Keep only in-memory copies in Narrowkey.

An existing v0.1 profile can be selected again. Do not import previous tasks or run an agent-selected profile command.
During setup and login, check the parent with regional STS. Check the caller identity and request a short deny-all scoped session.
Call `GetCallerIdentity` with that session inside the helper. Compare the account, ARN, and user ID with the parent's response.
Discard the session without delivery. Block login on errors, identity mismatch, a missing expiry, or an existing scope layer.
After sign-in, show the actual account and role in the terminal that started it. Show the external trust reminder there.
Do not repeat the warning per read. Do not mistake a successful identity lookup for proof of scoping support.
After a restart, sign in again only with the saved profile and only without a browser. The principal must match the saved principal.
If the session has expired, return `login_required` and stay signed out. Do not open a browser for an agent request.
If browser sign-in does not finish in 75 seconds, stay signed out.
Successful login enables new tasks under the saved policy. Only setup or `narrowkey login` can replace a live login.
Any local client can log out or lock access.

### Protected login target

`narrowkey login` starts AWS browser sign-in. Pin the account and principal after sign-in.
Only the login helper handles the parent session. It must own the callback and bind it to one pending login.
Use the supported [AWS sign-in flow](https://docs.aws.amazon.com/cli/latest/reference/login/) with state and proof of possession where applicable.
Check the [token exchange](https://docs.aws.amazon.com/signin/latest/APIReference/API_dataplane-signin_CreateOAuth2Token.html) and client eligibility before choosing a direct integration.
Do not reuse another application's client identity.

The [standard AWS login provider](https://docs.aws.amazon.com/sdkref/latest/guide/feature-login-credentials.html) normally writes a reusable cache.
A CLI-based helper must confine all cache and profile files to broker-only storage throughout login and refresh.
Changing a path in the same readable home directory gives no protection.
If no safe provider works, report the limitation and stop protected login. Do not fall back to the user's default profile.

Keep parent keys in helper memory. Protect refresh material at rest.
Refresh before expiry when a task needs it. Replace rotated tokens atomically.
A routine refresh must not prompt for each grant. Ask the user to sign in again when the session ends.
On refresh failure, stop new grants. On principal change, close old tasks and discard cached sessions.
Refresh cannot extend a task deadline, reset counters, or relax policy.

| Platform | Candidate mechanism | Proof needed |
|---|---|---|
| macOS | [Keychain](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains) in a user session | Check application identity and access groups. A system daemon cannot use the Data Protection Keychain. |
| Linux | [systemd credentials](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec) and a dynamic service identity | Test protected storage for updates and rotation. Read-only startup credentials alone cannot store rotated tokens. |
| Windows | [DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) under a service identity | Test service-only access. Machine-wide decryption is too broad. |

These are platform targets. The current file locks and terminal prompts need replacements on Windows.
The unsigned macOS release cannot claim exclusive Keychain access through a shared Python interpreter.
In Development, reuse the saved profile after a restart only while its session is valid.
`logout` locks access, closes tasks, removes local login material, and reports outstanding AWS expiry times.
It does not sign the user out of unrelated browser or AWS sessions.

## Register and approve tasks

A proposed instruction can come from the agent. The original user instruction cannot be inferred from that proposal.
For example, a log can tell the agent to request secrets.

By default, `create_task` creates a pending proposal. Show the exact text and scope in a trusted interface.

```text
New task                                 Narrowkey
Investigate missing records in batch 42

Account      123456789012 / Investigator
Access       Job logs and batch 42 output
Deadline     14:30 UTC
Limits       6 grants, 4 resources
Decisions    Allow routine reads, ask for customer records

[Deny]    [Approve task]
```

The broker renders account, role, actions, effective resources, exceptions, and time from its own policy decision.
The Decisions row summarizes broker policy. Reject proposals with decisions, requester identity overrides, or unlock flags.
Quote and escape the agent's proposed goal and evidence. A friendly label cannot replace the canonical scope.
Let the owner inspect the full IAM scope and edit the proposal before approval.
Store the approved text, source, account, client binding, policy version, limits, and absolute UTC deadline.
The broker assigns the ID. A changed goal or wider scope needs a new approval.
The owner must approve each task. A connected client can collect this decision for its own tasks.

### Approval channels

Desktop approval means a decision inside the agent conversation. The client renders a
[form](https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation) with the broker's task or access summary.
The form has no fields. The client's accept action approves and its decline action denies.
A dismissal, a timeout or a generic tool approval grants nothing.
A client set to accept forms without the user can approve requests. Connect only clients that show each form.

1. Setup registers each selected agent with `narrowkey mcp --client NAME` and records the name as a connected client.
   For a host that setup cannot edit, show the command to add. Clear the name when the user removes the agent or uninstalls.
2. Route the task and scoped grant decisions of a connected client to its form. Apply normal policy checks first.
   The client cannot decide a CLI request or the request of another client.
   Bind each challenge to the adapter PID and a random session value kept in the stdio adapter's memory.
   Keep the value and broker challenge out of tool arguments, tool results, files, logs and the model conversation.
3. Send all other decisions to the owner terminal. The user starts it with `narrowkey approve` in an interactive terminal when needed.
   This includes CLI requests, unknown clients, and clients without form support.
   It also includes unlocks, resume, catalog updates, and tasks that need manual version checks.
   Keep one owner terminal. Reject a requester on that terminal. Check the peer PID and terminal through the OS.
4. For a multi-round form, bind the reply to the original tool, arguments, pending challenge and deadline.
   Consume the reply one time. Do not send the proposal again on resumption.
5. If a provider cannot display the form, cancel its challenge before the terminal takes over.
   If the necessary channel is offline, return `owner_offline`. Expire unanswered requests after 120 seconds or at the task deadline, whichever comes first.
6. Terminal disconnect cancels terminal decisions and unlocks. Credentials already delivered can stay usable until AWS expiry.

**Development limit.** The broker identifies a connected client by the name in its launch command.
Another process that runs as the same user can use that name and answer forms. That process can also use the AWS profile directly.
Protected mode needs a client identity that the OS checks.

Combine identical pending prompts per session. Limit identical proposals to three prompts per minute per OS user.
Do not cache a positive decision across requests.
Do not treat model output, chat text, or tool execution approval as task approval.
Do not silently try another channel after the user declines or cancels.
On transport failure, expire the old challenge before offering another.
The owner must approve critical access. Do not collect passwords or keys through MCP.

A proposal stays `pending` until the owner decides or it ends. Only acceptance creates a task ID and an `active` task.
A lock makes active tasks `suspended`. Owner resume can restore them to `active`.
The deadline makes either state `expired`. Close, logout, login replacement, principal change, and broker restart make it `closed`.
Closed and expired tasks cannot reopen. Keep records from earlier sessions available only through audit.
Any local client can lock access without extending deadlines. `narrowkey resume --task t42` needs owner approval.
Recheck policy and deadlines on resume. Do not restore an unlock or an old grant.

## Policy and IAM

Keep the authoritative, versioned policy in broker-controlled storage. Let the user view it with `narrowkey policy show`.
`policy edit` opens a temporary copy. `policy validate` checks a candidate without applying it.
`policy apply FILE` and `setup` send candidate bytes to the broker. The broker parses them once and rejects duplicate keys.
Show the effective changes before the user accepts them, including newly automatic access and any removed restrictions.
Bind an owner terminal decision to the current policy revision, candidate digest, and one-use challenge.
Recheck the binding before committing the approved bytes atomically. Reject stale edits. Do not reopen the candidate file for commit.
Skip the prompt for an unchanged policy. Record the decision and policy revision in the audit log.
A broken policy blocks new access. Tightening applies before the next delivery. Relaxing cannot expand existing task bounds.

### Manual start and custom rules

With **Ask me each time**, setup proposes a manual policy for owner approval. No hand-written file is necessary.
Set `scope_source: task`, omit `ceiling`, and use `decision: ask`. In this mode, reject automatic rules and allow additional denials only.
For each task the owner sets the ceiling directly on the task card. Show actions, resources, prefixes, and endpoint regions.
Mark each permission on the task card with the decision it will get: `Automatic`, `Ask` or `Blocked`.
Do not mark the permissions when the owner decides all of them.
Some actions have the AWS Read level but return secrets, environment variables, source code or images, or change state.
Keep them at `ask`. A test lists known cases so that a catalog refresh cannot make them automatic.
Reject an empty scope. The task ceiling lasts for that task only. Ask for new grants outside an approved scoped unlock.
For example, approving one log group lets the agent request a read there. It cannot request another group on that task.
A later discovery outside this scope needs another task approval. It does not change the saved policy.

For automatic decisions, use `scope_source: policy`. Setup must collect a nonempty named ceiling before enabling this mode.
If the user skips that step, keep manual mode. A missing ceiling in a policy-mode file is an error.
The example below is a custom policy. The setup wizard can generate the same policy.
Use separate action and resource pairs to avoid granting unintended combinations.
The second set lets the agent check the batch registry in DynamoDB. The owner can add it without installing an adapter.

```yaml
version: 2
scope_source: policy
account: "123456789012"
sts_region: eu-west-1
regions: [eu-west-1, eu-central-1, us-east-1]
defaults:
  decision: ask
  max_grant_duration: 5m
  max_task_duration: 1h
  max_grants: 6
  max_resources: 4
  allow_model_reads: false
ceiling: [batch-42, registry, diagnostics]
permissions:
  batch-42:
    - actions: ["logs:FilterLogEvents"]
      region: eu-west-1
      resources: ["arn:aws:logs:eu-west-1:123456789012:log-group:/aws/lambda/etl:*"]
    - actions: ["s3:GetObject"]
      region: eu-west-1
      resources: ["arn:aws:s3:::company-data/events/42/*"]
  registry:
    - actions: ["dynamodb:GetItem"]
      region: eu-west-1
      resources: ["arn:aws:dynamodb:eu-west-1:123456789012:table/batch-registry"]
  diagnostics:
    - actions: ["logs:GetLogEvents"]
      region: eu-central-1
      resources: ["arn:aws:logs:eu-central-1:123456789012:log-group:/aws/lambda/etl:log-stream:*"]
    - actions: ["iam:ListRoles"]
      region: us-east-1
      resources: ["*"]
rules:
  - permissions: batch-42
    decision: allow
  - permissions: registry
    decision: allow
  - actions: ["logs:GetLogEvents"]
    region: eu-central-1
    resources: ["arn:aws:logs:eu-central-1:123456789012:log-group:/aws/lambda/etl:log-stream:*"]
    decision: allow
  - actions: ["s3:GetObject"]
    region: eu-west-1
    resources: ["arn:aws:s3:::company-data/events/42/customers/*"]
    decision: ask
  - actions: ["s3:GetObject"]
    region: eu-west-1
    resources: ["arn:aws:s3:::company-data/events/42/private/*"]
    decision: deny
```

Each name in `ceiling` refers to a named set in `permissions`. Its statements define the outer scope for ordinary grants.
A rule with `permissions: batch-42` applies its decision to each statement in that set. Reject unknown names.
Pin each policy to the login account and one STS home region. Changing the STS home region needs a new sign-in.
Requests can use any region in the partition of the STS home region. AWS enforces the region of each statement.
The optional `regions` list limits only the decisions that Narrowkey makes without the user, from rules.
Outside the list, such a request needs a decision from the user.
Reject account mismatches. The example shows the defaults for omitted limits and flags.
In policy mode, select named sets within the ceiling or pass narrower statements under `scope.statements`.
In task mode, pass the proposed finite statements directly. The owner can narrow them before accepting.
Task fields `max_grants`, `max_resources`, and `deadline` can only reduce the defaults. Use positive integers for counters.
Reject policy grant durations above five minutes and task durations above 24 hours. All user rules in this version are personal.
Reject unknown fields and unsupported patterns. Reject requests with `seconds` above 300 before review.
The built-in checks on scope, risk, and policy size apply even when a personal rule says `allow`.
The example limits favor short investigations. Show the remaining budget before approval and renewal.
For longer jobs, let the owner increase the policy defaults before task creation. Do not drop limits on a retry.

### Match rules

For ordinary grants, first prove full containment of each action and resource in both the ceiling and task.
In manual mode the approved task is the ceiling. In policy mode the task can only narrow the named ceiling.
Only rules for the requested action can establish coverage. A list needs its own list permission.
Positive coverage needs the same action and endpoint region. Compare exact ARNs literally.
Apply restrictive rules in that region, including rules on `["*"]` for all-resource actions.
For regionless ARNs, enforce matching denials and owner prompts across all regions.
Still check the rule's region and show its wider effect during policy approval.
For positive coverage, first match the resource type and literal parent identifiers under [resource matching](#resource-matching).
For an ARN prefix, remove only its final star. Compare literal bytes without normalization, including all delimiters.
An exact ID matches if it starts with the final ID prefix. Two prefixes overlap if either starts with the other.
For containment, the narrower prefix must start with the broader one. An exact ARN cannot contain a prefix.
For restrictive rules, also compare the full ARN strings for literal overlap across resource types.
Such overlap can only tighten the decision. It cannot add scope, preapprove access, or establish an `allow` rule.
Apply this comparison to ceilings, tasks, rules, and scoped unlocks. Check [all valid interpretations](#overlapping-arn-formats) before deciding.
Where AWS needs all resources, match only the same action's all-resource scope. Do not approximate a narrower rule with a wildcard.
For S3 list and object comparisons, apply the same prefix checks to keys in the same bucket.
For each part use the strictest matching rule. Apply the default only to uncovered parts inside both bounds.
For [S3 listings](#service-specific-restrictions), also collect overlapping `s3:GetObject` and `s3:GetObjectVersion` protections, including descendants outside the task's read scope.
These rules can only tighten the list decision. Take the stricter of the list result and each overlapping read decision.
If no read rule overlaps, keep the list result. A denied descendant blocks the entire list.
An `ask` descendant needs a separate list decision that names the exposed prefix. It grants no object reads.
Take the strictest result across all parts. Reject the whole request on any denial or uncertain comparison.
Recheck the saved task snapshot and current policy. Use the stricter result. A change of scope source needs new tasks.

| Priority | Decision | Result |
|---|---|---|
| 1 | `deny` | Stop before human review. Only a separate full session bypasses personal rules. |
| 2 | `ask` | Show each action, target and endpoint region, plus duration and reason. Accept one human decision. |
| 3 | `allow` | Continue after all hard checks pass. |

### Where the agent must stop

Use `ask` for critical actions or resources the owner can approve. Use `deny` for a hard stop in ordinary tasks.
Treat unmatched requests inside the ceiling as `ask` by default. Reject requests outside the task or with uncertain permission bounds.
Apply the [minimum decision](#minimum-decision) to each statement before combining results. Unclassified risk needs an owner decision.
The broker checks these boundaries before any automatic decision. A rule cannot classify a protected target as routine.

In the example, `manifest.json` matches `allow`. A read under `customers/` also matches `ask`, which wins.
Reject a broader grant if it could reach protected objects without the same approval. Offer a narrower target when possible.
Task approval, AWS login, and approval of another object cannot authorize the protected read.
Only a matching owner decision or a deliberate unlock that covers the access can authorize it.
Show any critical permissions in the unlock prompt. A full unlock must warn that it also covers critical resources.

For `allow`, skip the prompt. Check for an eligible grant before starting another prompt.
Reuse only an unexpired grant for the same session, task, policy revision, mode, destination, and unlock binding.
Match the entire canonical request, including the profile default, duration, justification, evidence, and catalog revision.
Match each statement with its own region, action, resources, and conditions. Do not compare independent lists of actions and regions.
For grant comparison, sort resources and generated patterns within each statement by UTF-8 bytes.
Sort statements by region, action, resources, prefix and generated patterns in that order.
Compare lists element by element, shorter first for equal prefixes. Absent fields sort before present fields.
Reject duplicate statements after normalization. Keep the original order for feedback and frozen task order for unlocks.
Teach agents to find a current grant with `list_grants` and reuse its ID instead of rephrasing the request.
Do not substitute a broader grant.
This includes a live grant issued after `ask`. Its original approval covers repeated delivery until expiry, subject to current checks.
Check the current task, policy, client, and lock state before each delivery. Do not consume another grant for a repeated lookup.
Keep unrelated work available while an approval is pending. Release the task mutex before waiting for a person.

### Input schemas

These field lists cover policy and agent inputs. Reject unknown fields, duplicate keys, duplicate array entries, nulls, and wrong types.
Use nonblank UTF-8 strings for identifiers and text, positive integers for counts and seconds, and UTC timestamps for deadlines.
Reject input documents above 64 KiB before parsing. Limit each decoded string to 4 KiB.
Use arrays of strings for `actions` and `resources`. Policy durations use a positive integer followed by `s`, `m`, or `h`.

| Object | Mandatory fields | Optional fields and defaults |
|---|---|---|
| Policy | `version` (2), `account` (12 digits as a string), `sts_region`, `scope_source`, `defaults` with `decision` | Limits and booleans inside `defaults` use the example values. `regions` limits automatic decisions. `rules` defaults to an empty list. See mode fields below. |
| Statement | `actions` with exactly one action, `resources` with its targets, and one endpoint `region` | `prefix` is mandatory for `s3:ListBucket` and `s3:ListBucketVersions` only, except for a folder listing. `delimiter` (`/`) makes a [folder listing](#folder-listings). `generated_resources` is optional for [AWS-assigned IDs](#aws-assigned-ids) only. |
| Rule | `decision` and either statement fields directly on the rule or `permissions` with one set name | None. Apply the decision to the expanded statements. |
| `create_task` | `goal`, `scope` | `regions` (no effect), `evidence` (absent), `destination` (`process`), `max_grants`, `max_resources`, `deadline` (policy limits from proposal time) |
| Scoped `request_access` | `task_id`, `seconds`, `justification`, `evidence`, `region`, and either one inline statement or a nonempty `statements` array | `mode` (`scoped`), `destination` (task destination). Without statements and `mode`, the request asks for the whole task scope. |
| Full `request_access` | `task_id`, `mode` (`full`), `seconds`, `justification`, `evidence` | None. Process delivery only. No region restriction beyond the AWS parent. |
| `get_task`, `list_grants` | `task_id` | None |
| `get_request` | `request_id` | None |
| `read_with_grant` | `grant_id` | None. The broker derives the single object from the grant. |

Policy mode needs `permissions` (map of set names to nonempty statement lists) and `ceiling` (nonempty list of set names).
Task mode omits both. Use inline statements in its deny rules. Only `allow`, `ask`, and `deny` are valid decisions.
On load, change a saved `review` decision or task-mode `allow` from earlier versions to `ask`. Drop `reviewer` and `manual_fallback`.

Task `scope` contains exactly one of `sets` (nonempty name list, policy mode only) or `statements` (nonempty statement list).
Expand set names and freeze statements at approval. Task statements use the owner forms under [resource matching](#resource-matching).
Grant requests use the agent forms. Reject mixed inline and array forms. Normalize inline input to a one-element list.
Each statement names one endpoint region in the partition of the policy. The task `regions` field is optional and has no effect.
Reject a destination that differs from the task's. The top-level `region` sets the profile default.
Inline requests put `actions`, `resources` and any allowed `prefix` or `generated_resources` at the top level.
For an inline statement, that same field also sets its endpoint region. Keep existing single-region requests valid.
In a `statements` array, each entry must name its own `region`, even when it matches the default.
Reject a missing statement region or a default outside the requested statement regions with `invalid_request`.
Check each statement against the policy and task in its own region. The default grants no additional permission.
Reject the entire request if any action, resource, or endpoint region falls outside its approved scope.
Use `process` or `model`. A model task supports exact S3 reads only and cannot receive full sessions.
Each model grant needs exactly one statement for one literal object. Reject model tasks and requests if `allow_model_reads` is false.

### Compile a request

Agents send structured actions, resources, and bounded parameters. Do not accept arbitrary IAM documents from agents.

```json
{
  "task_id": "t42",
  "region": "eu-west-1",
  "actions": ["s3:GetObject"],
  "resources": ["arn:aws:s3:::company-data/events/42/manifest.json"],
  "seconds": 60,
  "justification": "Compare expected and observed part counts.",
  "evidence": "The job log names this manifest."
}
```

The same request format works for an action outside the original examples.
For a task with the `registry` set, the agent can request this grant and use the AWS SDK directly.

```json
{
  "task_id": "t43",
  "region": "eu-west-1",
  "actions": ["dynamodb:GetItem"],
  "resources": ["arn:aws:dynamodb:eu-west-1:123456789012:table/batch-registry"],
  "seconds": 60,
  "justification": "Check the batch registration time.",
  "evidence": "The ETL log identifies batch 42."
}
```

The grant allows `GetItem` for any item in that table. A key in the SDK call cannot limit the credentials.
If the owner needs a single row, reject that narrower proposal until the compiler can enforce the row condition.

### AWS service coverage

Use one IAM compiler for all compatible services. The unit of access is an IAM permission.
The agent chooses the API call through its CLI or SDK. Narrowkey does not need an SDK wrapper for that call.
An API operation can need several permissions. A single permission can also authorize several operations.

1. Load the [AWS service reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html) from a versioned local snapshot.
   Index IAM prefixes, canonical actions, resource types, ARN formats, and available condition keys.
   Use the [IAM action tables](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html) for access levels and resource types. Treat dependency hints as advisory.
   Operation mappings can be incomplete. Accept exact IAM action names independently of SDK method coverage.
2. Apply the [AWS compatibility exclusions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html) for scoped credentials before policy review.
   Reject excluded services and incompatible versions. For version-dependent support, ask the owner to attest to the target version.
   Bind the version to the exact ARN, task, and catalog revision on the owner channel. Reject missing or incompatible versions.
   An agent assertion cannot establish compatibility. Narrowkey cannot detect an unreported change to an engine version.
3. Check each action and target under [resource matching](#resource-matching). Compare the entire request with the task and policy.
   Evaluate [risk and policy](#minimum-decision) before any automatic decision. Show the effective permissions together.
4. Compile one IAM statement per action, endpoint region, and corresponding resource group. Keep separate conditions on separate statements.
   Return one grant for the approved set or reject the whole request. Do not return a partial grant or widen it.
   AWS evaluates the resulting permissions against the parent. A valid request can still fail at AWS.

Ship a baseline snapshot. Let the owner refresh it from AWS without upgrading Narrowkey.
Use the linked AWS service reference, IAM action tables, compatibility exclusions, and [SDK endpoint data](https://github.com/boto/botocore/tree/develop/botocore/data).
Use versioned data files only. Ignore client sources and executable code. Keep the previous snapshot if parsing or consistency checks fail.
Install updates atomically through the owner channel. Include the catalog and safety rule revisions in the approval and journal.
On change, cancel pending decisions and unlocks. Recheck active tasks against the approved and current snapshots.
Invalidate cached grants and managed profiles from older revisions. Report the remaining lifetime of credentials already delivered.
Reject changed scope until a new task approval. Reject scope the broker cannot prove across all valid interpretations.
An updated catalog alone cannot add permissions to a policy, task, or unlock.
Show snapshot versions, exclusions, and refresh errors in `doctor`. Unknown actions return `unsupported_scope`. Show the refresh hint in `doctor`.

### Resource matching

Use the same checks for owner policy, task statements, unlocks, and grant requests.
Accept a single canonical `service:Action` per statement. Reject action globs and noncanonical spellings.
Reject raw IAM documents, policy variables, negated elements, and conditions from clients.

| AWS permission shape | Owner policy and task | Agent grant request | Broker output |
|---|---|---|---|
| Existing or caller-named resources | Exact ARNs or approved ARN prefixes | Exact ARNs inside the approved scope | Only the requested ARNs |
| AWS-assigned IDs | Separate approved `generated_resources` patterns | Exact copy of the approved patterns needed for creation | Only those creation targets and named inputs |
| No resource-level permissions | Exactly `["*"]` for the named action | Exactly `[]` | `Resource: "*"` for this action only |
| Additional enforceable restrictions | Approved structured bounds, such as an S3 prefix | Equal or narrower bounds | Include the matching IAM condition at each layer |

For each ARN, check the entire format for a resource type associated with the action.
Match the login partition. Where present, the account must match the login and the region must match the statement.
Reject a single action that needs a source ARN outside its endpoint region. Do not silently drop the source restriction.
Reject `*`, `?`, and `${` in concrete identifiers. Parse documented IAM suffixes separately from identifiers.
For accountless ARNs, display the actual target. The login account alone does not establish resource ownership.
Keep literal resource identifiers unchanged. Reject incomplete ARNs and unresolved permission bounds.
Check [resource types](#overlapping-arn-formats) for the requested target. Do not infer all-resource access from missing metadata or a parsing failure.
For actions without resource types, check the all-resource form against the AWS action table.
Show the full reach of `*` to the owner. Reject proposed restrictions that rely on CLI filters or the agent's intent.
Warn that a list can expose names even when object reads are denied. Reject a promise to hide names without enforceable filters.

For policy and task bounds, allow one trailing `*` in the final ID variable of one AWS resource type.
Fix partition, service, region, account, resource type, and all parent identifiers. Reject a prefix without a unique target type.
Allow an empty final ID prefix only under an exact parent, such as one log group.
Reject interior stars and question marks. Keep the stricter S3 directory rules below.
Show that future resources can match. Apply [prefix comparisons](#match-rules) to protected children before granting access.
For example, `table/batch-*` covers `table/batch-42`. A denial on `table/batch-private` still wins for that table.
The index `table/batch-42/index/gsi` needs its own index bound. A matching table prefix cannot cover it.

Treat these prefixes as broker filters. An [IAM wildcard](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html) can span delimiters.
Check the complete concrete ARN against its AWS format and the approved filter before compiling the grant.
Reject an ARN prefix filter in a grant's `resources` even when it equals the task bound.
The S3 `prefix` field is a separate list condition. It cannot authorize an object read.

Only generate conditions the compiler can enforce. Reject conflicting bounds or an unsupported condition with `unsupported_scope`.
An action can need extra handling for a specific restriction. Do not route a restricted target through a less restrictive generic form.
For example, the S3 bucket checks below apply even if the catalog also lists access points.
Reject alternate resource forms that would bypass an applicable constraint.

### Overlapping ARN formats

1. Start with only the resource types for the requested IAM action. Match each complete ARN against all applicable templates.
   Use documented service naming constraints from the versioned catalog where available. Keep all plausible parses when a constraint is missing.
   Do not split arbitrary identifiers at each slash or silently select the longest matching template.
2. Reject zero matches. For multiple matches, check ceiling, task, and any proposed preapproval independently for each interpretation.
   An identical literal ARN covers all its interpretations for the same action and endpoint. It grants no related ARN.
   A typed prefix covers only its own type and parents. If any interpretation lacks coverage, reject that proposed scope.
   Missing unlock coverage sends the request through normal review. Missing task or ceiling coverage blocks the request.
3. Apply the strictest restrictions across all matches. Compile the original literal ARN once.
   If the resulting bounds cannot be enforced together, return `unsupported_scope`. Show unresolved types in owner diagnostics.
4. Distinguish alternative targets from resources AWS checks together. A mandatory type marker alone cannot authorize adding another ARN.
   Check all documented unconditional inputs for the operation. Where AWS checks a single alternative, accept that target alone.
   If AWS might check another target, leave it out and explain that AWS can deny the call.
   A missing permission needs a new request. Do not add a parent, sibling, or wildcard on retry.

For example, `dynamodb:Query` can target a table or an index.
[DynamoDB table names](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.NamingRulesDataTypes.html) cannot contain a slash.
Identify `table/batch-42/index/gsi` as an index. With an exact index bound, emit just that ARN.
Do not add `table/batch-42` to make the query succeed. A table prefix alone cannot grant an index.
For [Lambda invocations](https://docs.aws.amazon.com/lambda/latest/dg/lambda-api-permissions-ref.html), keep a qualified ARN intact.
An exact qualifier must not grant the unqualified function, another version, or another alias.

### AWS-assigned IDs

Some create calls need a mandatory resource ARN before AWS assigns the new ID.
For example, [CreateVolume](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html) needs the volume resource type.
Use `generated_resources: ["arn:aws:ec2:eu-west-1:123456789012:volume/*"]` with `ec2:CreateVolume`.
Keep existing inputs, such as a source snapshot ARN, in `resources`. Use `resources: []` when there are no existing inputs.

Use a nonempty array of strings. Accept this form only for creation targets whose final ID AWS assigns.
Check the mandatory type against the catalog. Ask the owner to check how AWS assigns the ID during scope approval.
Do not infer ID assignment from a missing ARN, a client claim, or the action name alone.
Fix each field except the final ID, which must be exactly `*`. Reject patterns that can reach other applicable types.
The task and grant must name identical patterns. In policy mode the ceiling must include those identical patterns.
With `generated_resources`, an empty `resources` list means no existing inputs. It cannot generate `Resource: "*"`.
An ordinary prefix filter cannot cover this field. It does not grant an all-resource action.

Emit that literal IAM wildcard for that action at all three layers. Compare its entire reach with restrictive rules.
Reject any overlapping denial. Reject a narrower promise, including a condition that the permission works only once.
Show the action, account, region, and all matching new or existing resources to which AWS can apply it.
Warn about repeated creation, costs, and persistent effects. Count each pattern as one target, not each object created.
Ask for a separate owner decision for each new grant, even inside a scoped unlock. Do not automate renewal.
Keep all hard blocks, including code and role overrides. An assigned ID cannot bypass them.

### Dependent permissions

Show possible dependencies from AWS to the agent and owner. Some apply only to specific targets or API parameters.
Do not add a permission or reject its absence on that hint alone.
Only a versioned safety rule for an unconditional action pair can make the second permission mandatory.
Reject a missing mandatory pair before review. Check [resource types](#overlapping-arn-formats) independently of dependent actions.

For example, [GetSecretValue](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html) can need `kms:Decrypt` for a customer-managed key.
The read alone can proceed to owner review. Do not infer access to a key from access to a secret.
To request both, include separate statements for the secret ARN and the key ARN. Recheck all rules on the entire request.
If AWS denies access, the agent can propose a new request. Do not retry automatically with broader access.
An additional permission outside the current task needs a new task.

### Minimum decision

Separate the ability to express a scope from the decision to grant it.
Use these checks in order. A stricter owner rule always wins. No model can lower a decision.

1. **Reject unenforceable scope.** Stop before asking the owner if the requested IAM boundary cannot be established.
   For example, a resource ARN cannot express an arbitrary row filter. Reject such an input before approval.
   Show what AWS can enforce. Do not translate a narrower stated restriction into a broader grant.
2. **Block delegation in ordinary grants.** Reject calls to assume or pass roles, issue credentials, change permissions, or control privileged code.
   Check mandatory permissions and the combined effect of all statements. Block known escape paths even inside a scoped unlock.
   Keep these restrictions in versioned safety rules, including `sts:AssumeRole`, `iam:PassRole`, and `iam:CreateAccessKey`.
   Apply the [execution and credential rules](#execution-and-credentials) before any name-based risk check.
   Do not allow a client to request the broker's own `sts:GetScopedCredentials` permission.
3. **Ask for critical or uncertain effects.** Sensitive reads, writes, destructive actions, and unclassified effects need owner consent.
   Mark `secretsmanager:GetSecretValue`, `ssm:GetParameter`, `ssm:GetParameters`, `ssm:GetParametersByPath`, and `lambda:GetFunction` as sensitive.
   Include `kms:Decrypt`, `kms:GenerateDataKey`, `ec2:GetPasswordData`, and `lambda:GetFunctionConfiguration`.
   Raise actions containing Credential, Token, Password, Secret, or SignIn to at least `ask`, ignoring case.
   If a permission covers both sensitive and routine uses, apply the stricter decision to the whole permission.
   Explain potential exposure, persistent changes, and any uncertainty. A scoped unlock must name each such permission and its full reach.
4. **Automate routine work.** Use the owner's `allow` rules for named actions and approved resources or prefixes.
   The owner must designate that scope for automation during policy approval. Show the resource scope of each rule without reading data.
   A default decision alone cannot classify a new permission as routine. Ask on uncovered scope if the default allows automation.

The broker ships safety rules separately from the AWS catalog. Client input and catalog refresh cannot remove them.
Match those rules by canonical action, action combinations, and AWS access level. Block permissions management even without an action-specific rule.
For known equivalent reads, also apply the stricter matching protections on the underlying resource.
For example, match `s3:GetObjectVersion` against `s3:GetObject` protections for the same key.
Do the same for `dynamodb:BatchGetItem` against `dynamodb:GetItem` for each table.
These checks can only tighten the decision. They cannot grant another action or turn a denial into a prompt.
Reject known overlaps with restricted targets if the broker cannot compare them safely.
Do not treat a missing write flag as proof of a read. Use the IAM action table's access level.
An owner rule with `allow` designates routine scope. An inherited default does not.
Only automate designated Read or List permissions with complete scope data, satisfied mandatory pairs, and no higher decision.
An AWS Read or List classification suffices for this check even without an action-specific entry. Flag such entries during policy approval.
Missing or conflicting access levels count as unclassified. Dependency hints alone do not change the access level.
Do not demand a per-action safety entry for routine reads. Record the matched rules and any missing metadata.
Missing risk information raises the decision to `ask` for a well-defined permission. Missing scope information blocks the grant.
For multiple statements, take the strictest decision. Ask if their interaction introduces an unclassified risk.
Treat owner rules as action-specific. Show that other actions could reach the same data when configuring sensitive resources.
The broker cannot discover all indirect effects or classify the contents of an AWS resource from metadata.
Use the AWS parent policy to limit what the owner can delegate.

### Execution and credentials

Evaluate what the credentials allow across all API calls. The broker cannot enforce a promise about command arguments.
Version these baseline rules with the safety data. They apply in both policy modes and during scoped unlocks.

| Capability | Initial examples | Minimum decision |
|---|---|---|
| Get another credential or bearer token | `ecr:GetAuthorizationToken`, `codeartifact:GetAuthorizationToken`, `sts:GetServiceBearerToken`, `redshift:GetClusterCredentials`, `redshift:GetClusterCredentialsWithIAM` | Deny. A keyword match cannot lower this decision. |
| Select a command, code, login key, or execution role | `ssm:SendCommand`, `ssm:StartSession`, `ecs:ExecuteCommand`, `ec2-instance-connect:SendSSHPublicKey`, `lambda:UpdateFunctionCode` | Deny, including grants that combine permissions to achieve the same control. |
| Start a job with caller-controlled code or role overrides | [`codebuild:StartBuild`](https://docs.aws.amazon.com/codebuild/latest/APIReference/API_StartBuild.html), `batch:SubmitJob`, `glue:StartJobRun` | Deny if the grant allows such overrides, even if the proposed command omits them. |
| Invoke existing code with a fixed identity | [`lambda:InvokeFunction`](https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html), `states:StartExecution` | Ask for the exact target. Show the input and execution risks before any preapproval. |
| Connect as an existing database user | `rds-db:connect` | Ask for the exact database user ARN. Warn that database privileges govern subsequent access. |

Keep login operations outside the action catalog. The [Identity Center portal](https://docs.aws.amazon.com/singlesignon/latest/PortalAPIReference/API_GetRoleCredentials.html) uses a bearer token for `GetRoleCredentials`.
Do not translate that operation into an IAM action or give the agent the login token.

For invocation, explain that the caller controls input and the workload can act with permissions outside the grant.
Ask the owner to check that the target cannot take arbitrary commands, code, or roles through input.
Reject known command runners and unresolved execution boundaries. Reject any combination that also lets the caller change the workload.
If an action allows overrides, only an enforceable IAM restriction can remove them. Narrowkey assumes no such restriction by default.
For tagging, explain that changing tags can change access. Deny known access-control tag changes.
If the broker cannot rule out changes to access rights, reject the grant. Otherwise ask before tagging, including during a scoped unlock.

### Examples of scoped permissions

These examples exercise the generic compiler and its exceptions. The table does not limit service coverage.

| Action | Request and rule form | Effective boundary |
|---|---|---|
| [`dynamodb:GetItem`](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazondynamodb.html) | Exact table ARN | Any item in that table. No index, scan, or write permission. |
| `sqs:GetQueueAttributes` | Exact queue ARN | Read attributes of that queue. No permission to receive messages. |
| `s3:GetObject` | Exact object ARN. Owner rules and approved task bounds can end in `/*` for a directory. | Grant one literal object per resource. Use exact equality or literal prefix containment. |
| `s3:ListBucket` | One bucket ARN and a separate literal `prefix` ending in `/`. | Restrict `s3:prefix` with `StringLike` to that prefix plus a broker-generated trailing star. |
| `logs:FilterLogEvents` | Exact [log group ARN](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_LogGroup.html) with its IAM suffix `:*`. | All matching events in that group. Filter text cannot narrow the grant. |
| [`logs:GetLogEvents`](https://docs.aws.amazon.com/service-authorization/latest/reference/list_logs.html) | Task bound ends in `:log-stream:*` under one group. Grant names one stream. | No access to sibling streams through that grant. |
| [`iam:ListRoles`](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html) | Use `["*"]` or `[]`. | All roles in the account. The endpoint region cannot narrow the result. |
| `ec2:DescribeInstances` | Use `["*"]` or `[]` and the approved region. | Generate `Resource: "*"` for this action only. State that all instances in the region are visible. |

### Endpoint regions

Resolve the effective endpoint region from the partition and versioned SDK endpoint and signing rules.
Reject unknown or ambiguous mappings. Do not infer endpoint scope from the ARN alone.
Generate a `StringEquals` condition for [aws:RequestedRegion](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-requestedregion) on each ordinary service statement at all layers.
Reject region mismatches. A regional STS endpoint alone cannot restrict later calls.
The condition restricts the endpoint. It cannot contain cross-region effects or make a global resource regional.
For global endpoints, use the signing region AWS evaluates. Show global reach and reject a conflicting regional restriction.
Keep one region per statement, even when several statements share an action. Do not apply the union of regions to each permission.
The grant can combine independent regional calls. A single action still cannot reference a resource ARN from another region.

### One SDK process across regions

Under the sample policy, one task can check a registry in Ireland, a stream in Frankfurt, and global IAM roles.

```json
{
  "goal": "Check batch registration, the ETL stream and the role inventory.",
  "scope": {"sets": ["registry", "diagnostics"]},
  "regions": ["eu-west-1", "eu-central-1", "us-east-1"]
}
```

For task `t44`, request one grant with Ireland as the profile default.

```json
{
  "task_id": "t44",
  "region": "eu-west-1",
  "statements": [
    {
      "region": "eu-west-1",
      "actions": ["dynamodb:GetItem"],
      "resources": ["arn:aws:dynamodb:eu-west-1:123456789012:table/batch-registry"]
    },
    {
      "region": "eu-central-1",
      "actions": ["logs:GetLogEvents"],
      "resources": ["arn:aws:logs:eu-central-1:123456789012:log-group:/aws/lambda/etl:log-stream:batch-42"]
    },
    {
      "region": "us-east-1",
      "actions": ["iam:ListRoles"],
      "resources": []
    }
  ],
  "seconds": 300,
  "justification": "Compare the registry and stream, then check whether the expected role exists.",
  "evidence": "The batch-42 stream reports a missing role."
}
```

The registry and stream reads qualify for automatic access. The global role list needs owner approval.
Apply the strictest decision to the entire grant. Show all three permissions together and identify which one triggered the prompt.
While pending, the [feedback](#statement-feedback) identifies the role list as `{"index":2,"decision":"ask","reason":"owner_required"}`.
If the owner declines, issue nothing. Keep that feedback on the denial.
The agent can omit entry 2 and send the two independent reads together, even while the original request waits.

After approval, run the program under `narrowkey exec --grant ID -- python investigate.py` with the returned grant ID.
The grant reply gives this command prefix as `run`, with the absolute path to Narrowkey.
Agents often do not have `narrowkey` on their PATH.
The reply does not give the internal profile name. That name works only inside `exec`.
The program uses one [Boto3 session](https://docs.aws.amazon.com/boto3/latest/reference/core/session.html) and selects endpoints through its clients.

```python
import boto3

session = boto3.Session()
registry = session.client("dynamodb")
logs = session.client("logs", region_name="eu-central-1")
iam = session.client("iam", region_name="us-east-1")

item = registry.get_item(TableName="batch-registry", Key={"batch_id": {"S": "42"}})
events = logs.get_log_events(logGroupName="/aws/lambda/etl", logStreamName="batch-42")
roles = iam.list_roles()
```

Changing the default region cannot move the DynamoDB permission to Frankfurt or the log permission to Ireland.
Anyone who copies these credentials can use all three permissions until AWS expiry.
For independent work, the agent can request smaller grants with separate lifetimes and approvals.
The role list needs new approval at each renewal. Without it, all three clients lose access when the grant expires.
For longer runs, the owner can preapprove the matching role statement with `unlock --statement N` using its task number.

### Service-specific restrictions

The log group ARN must name the selected account.
For `logs:FilterLogEvents`, parse the mandatory `:*` suffix as IAM syntax before prefix matching. The group name must be literal.
For `logs:GetLogEvents`, `:log-stream:*` selects streams only in policy or task bounds. Delivery needs a literal stream.
If a group read would bypass a protected stream, apply the stricter overlapping stream decision to the group read.
Group permissions alone cannot authorize a stream action.

Apply the [S3 path checks](#s3-path-checks) and the [list overlap rule](#match-rules) before any grant or preapproval.
For `s3:ListBucket` and `s3:ListBucketVersions`, enforce the [prefix condition](https://docs.aws.amazon.com/AmazonS3/latest/userguide/amazon-s3-policy-keys.html) at each layer.
The [S3 action table](https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html) omits that condition for `s3:ListBucketMultipartUploads`.
Reject a prefix for that action. Check the whole bucket against read protections and show that reach before approval.

### S3 path checks

Match the bucket name exactly and keep literal keys unchanged. Reject a path or prefix with these properties:

- It is empty or only `/`.
- It contains `*`, `?`, `$`, or a Unicode control character.
- It has a path segment equal to `..`.
- It is longer than 1,024 UTF-8 bytes.

A prefix must end with `/`. Only the IAM policy generator can add `*` to a checked prefix.

### Folder listings

A listing with `"delimiter": "/"` shows one folder level: the folder names and the object names at that level.
Without `prefix`, the level is the bucket root. With `prefix`, the level is that folder.
Enforce it at each layer. `s3:delimiter` must equal `/`.
For a folder, `s3:prefix` must equal the prefix. For the bucket root, allow only an absent or empty `s3:prefix`.
A folder listing covers only the same level. A recursive listing of a parent folder covers it.
A task statement can add `"subfolders": true`. It then covers one-level listings at its level and in all folders below it.
Reject `subfolders` in a grant. Each grant names one level, and the IAM conditions stay exact.
Count the folder listings of one bucket as one resource for `max_resources`.
Show the reach in the approval, for example "one level at a time, anywhere in the bucket".
Name the level in the approval, for example "one level at the bucket root".

Do not ask for bucket region or encryption attestations. Bind requests to the approved endpoint region and let AWS check access.
Do not probe with parent credentials. An object ARN alone cannot establish encryption or the key in use.
For [SSE-KMS reads](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), request any necessary KMS permissions in the same grant as `s3:GetObject`.
Use separate statements for each KMS action, such as `kms:Decrypt` or `kms:GenerateDataKey`, on the exact key ARN.
Do not infer either permission. The owner must approve the key access, including its reach beyond the named object.
Without an enforced service condition, the caller can use the key directly within its AWS permissions.
The single-statement model reader cannot combine KMS permissions. Use process delivery for a combined grant.

Do not assume that removing a KMS permission prevents access to cached data keys.
See [AWS scope restrictions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html).

## Issue and deliver grants

Issue each ordinary grant in three stages. No stage allows `sts:AssumeRole`.
Use regional [GetScopedCredentials](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html) with temporary parent credentials.

1. For each grant, the login helper checks each target against the owner ceiling for that task and statement region.
   Derive the first session with only those covered actions and targets.
2. The broker checks task containment independently. Apply the task deadline and current restrictions to those targets.
3. The broker issues the final session for the approved actions, resources, conditions, and duration.

Use `sts_region` for all three STS calls. Restrict intermediate scoping permissions to that region in a separate statement.
At each layer, bind each service statement to its own endpoint region. Keep all regions in the same scoped session.
Do not include other task resources or turn prefix filters into AWS wildcards.
The final session does not allow `sts:GetScopedCredentials`.
Cap each duration by the time left on the parent session. If less than 1 second remains, issue nothing.
Issue nothing when [STS limits](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html) block the call.
These limits include a fourth policy layer, a policy document longer than 2,048 characters, and packed-token overflow.
Do not use parent credentials instead of a final grant.

Build all three layers for each new grant. Discard intermediate credentials after that attempt.
Keep the original task bounds, deadline, and counters. Recheck current policy before issuing the grant.
Only the first two layers include permission to call the scoping API. Block `sts:AssumeRole` in all three layers.
Check the principal, actual expiry, and policy count at each stage. Reject a parent without room for three layers.
Check each layer separately. Reject policy documents above 2,048 characters and packed token failures.
Report the layer and size. Suggest smaller independent requests. Do not split a grant automatically or remove region conditions.
Do not truncate, merge unrelated tasks, or widen a policy to fit.
For the final grant, cap duration by 300 seconds, `max_grant_duration`, requested seconds, and the approved duration.
The owner can shorten that duration. Automatic decisions use the policy limit. Cap again by remaining parent, task, and unlock times.
Subtract five seconds from the remaining time to each absolute deadline before rounding down to whole seconds.
Apply this margin only to deadlines. The actual expiry check remains mandatory.
Stop when less than one second remains. Use a monotonic clock for elapsed time and UTC for absolute deadlines.
AWS starts a relative duration when it processes the request. Record the actual AWS expiry separately from local deadlines.
Reject a late response or an AWS expiry past a hard deadline. Shortening a local timestamp cannot change AWS expiry.

### Concurrency and recovery

Bind a one-use approval to the principal, client session, task, request, final policy digest, duration, and nonce.
Include policy, catalog, safety rule and history versions, plus lock state. Recheck them after review and before delivery.
Serialize grants per task. Reserve capacity and consume the approval in one durable transaction before the STS call.
If STS times out, keep the capacity reserved until the requested expiry. Then record the attempt as `unknown`.
Keep reservations across restarts for audit only. Restart ends the task.

Count grants and different canonical resources, including expired grants. One combined grant uses one slot across all regions.
Count each new resource separately. The [multi-region example](#one-sdk-process-across-regions) uses one grant slot and three resource slots.
Count each different canonical ARN or approved creation pattern once across statements. Include any enforced prefix in the resource identity.
For an all-resource scope, count the action, account, and endpoint region together as one target.
Each ordinary renewal consumes a grant slot, including automatic renewals and renewals under a scoped unlock.
An unchanged resource consumes no additional resource slot. Fail before STS when a limit is exhausted.
Keep ambiguous attempts charged. Release capacity only on a known failure. Do not retry under the same approval.
After a crash, keep history, deadlines, closed tasks, and counters. Discard cached secrets and outstanding approval challenges.
If a lock or policy change wins during STS, record the outcome and discard credentials before delivery.

### Tool and CLI contract

| MCP tool | CLI equivalent | Result |
|---|---|---|
| `create_task` | `narrowkey propose` | Task decision or a pending reference |
| `get_request` | `narrowkey status --request ID` | Pending, accepted, denied, cancelled, or expired result for the calling session |
| `get_task` | `narrowkey status --task t42` | Bound task, scope, state, and limits |
| `request_access` | `narrowkey request` | Decision or grant ID, access mode, profile name, and absolute expiry |
| `list_grants` | `narrowkey grants --task t42` | Active grant metadata for this session and task |
| `read_with_grant` | None (MCP only) | Bounded object data for a shell-free client |

### Request results

For `create_task`, `request_access`, and `get_request`, return an object with `request_id`, `kind` and `status`.
Use `task` or `grant` for `kind`. Include only the additional fields for the current status.

| Status | Additional fields |
|---|---|
| `pending` | `expires` (UTC timeout for the pending decision). Include `blocking` for scoped grants. |
| `accepted` for a task | `result` with `task_id` and `deadline` |
| `accepted` for a grant | `result` with `grant_id`, `mode`, and `expires`. Include `profile` only for process delivery. |
| `denied`, `cancelled`, `expired` | `error` with a stable code. Include `blocking` for denied or cancelled scoped grants. |

An `accepted` or `denied` decision also has `decided_by`: `you`, `rule`, `preapproval` or `existing grant`.
Agent clients replace `profile` with `run`, the command prefix for that grant.
If some statements are not valid, one `invalid_request` or `unsupported_scope` reply names each of them by index.

A grant request without statements copies the task scope. Each task statement must be valid in a grant.
If a statement has a wildcard resource, reject the request and name that statement.

The broker starts a valid proposal as `pending`. Without an eligible channel, it returns `cancelled` with `owner_offline`.
An MCP tool can return the final decision directly after an in-client form.
Poll `get_request` for the task ID. A rejection or timeout creates no task.
At approval, activate the task or immediately reserve capacity and call STS for a new grant.
Reuse an eligible live grant without STS. Return `accepted` only after a durable successful result.
Polling alone cannot start STS. If the decision needs the owner, the originating adapter can present the pending decision during a poll. Expire the pending challenge before starting STS if time ran out.
Discard late results that miss a binding or deadline. Do not retry ambiguous attempts.
Return the same accepted result to the same session until task end or grant expiry, whichever applies first.
An ended task or expired grant returns `expired`. A lock invalidates pending requests and grant handles.
Reject unknown or foreign IDs without disclosing another session's state.
Return stable error codes including `denied`, `expired`, `locked`, `approval_timeout`, `owner_offline`, and `unsupported_scope`.
If a request is not valid, add a `detail` text that tells the agent how to correct it.
For example, name a missing field or a resource path rule.
Use `invalid_request` for malformed input, `signed_out` for missing login, and `limit_exhausted` for spent capacity.
Before assigning a request ID, return only an `error` field on failure.
Exclude secrets, raw SDK exceptions, and unrelated task details from errors.

`get_task` returns `task_id`, `state`, `goal`, `scope` with expanded statements, `regions`, `destination`, and `deadline`.
Include `max_grants`, `max_resources`, `used_grants`, and `used_resources`. State is `active`, `suspended`, `closed`, or `expired`.
`list_grants` returns `task_id` and a `grants` array of live grant results for that task.
For each scoped entry, include the default `region` and canonical request `statements` so agents can compare permissions. The broker still checks the entire request for reuse.
Neither lookup initiates renewal.

### Statement feedback

For scoped grants, `request_access` and `get_request` use the same `blocking` format. Polling shows the current triggers.
Each entry has exactly `index`, `decision` and `reason`. Return one entry per affected statement, in ascending index order.
Use zero-based positions in the original request array, or 0 for inline input. These are separate from one-based task numbers for unlocks.
Assign a request ID before checking the scope of a valid, session-bound grant request.
If reordered copies share a prompt, map each request ID back to its original order. Issue at most one grant for that prompt.

| Trigger | `decision` | `reason` |
|---|---|---|
| A scope or policy check blocks a permission | `deny` | `access_denied` |
| A permission needs the owner | `ask` | `owner_required` |
| A combination triggers a restriction | `ask` or `deny` | `combined_risk` |

Report the strictest applicable trigger per statement after checking preapproval. Include all participants in a combined restriction.
For equal decisions prefer `combined_risk` over an individual reason.
Keep the triggers when a request ends in denial or cancellation. The status and error describe the whole request.
The owner decides on the entire request. The indexes explain what triggered that decision. Omit rule names and policy text.
Use an empty array for a request-wide failure with no identifiable statement. Errors before request ID assignment still return only `error`.

An omitted index grants nothing. To continue independent work, send a new request without the flagged statements.
Choose a remaining region as the default if necessary. Recheck all bounds, dependencies, interactions, history and limits.
Do not split a restricted combination across requests to bypass a decision. Do not issue a partial grant or retry the original prompt.

### Process delivery

For example, the `result` field of an accepted process grant can contain this object.

```json
{
  "grant_id": "g-7f3a",
  "mode": "scoped",
  "profile": "narrowkey-g-7f3a",
  "expires": "2030-01-01T12:01:00Z"
}
```

The `narrowkey exec` adapter prepares a grant-specific profile in a temporary AWS config file.
The result's `profile` name works only inside that invocation. Select the grant by ID when starting another command.
Use an absolute helper path with [credential_process](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sourcing-external.html).
Keep the session proof separate from the profile and command arguments.
The SDK helper authenticates to the broker and returns the remaining grant through its private output pipe.
Bind the managed profile to an immutable request, task, delivery mode, and session. It starts with the selected grant.
Reuse that grant while valid. On expiry, a supported SDK can request renewal for the same scope through the helper.
[Botocore](https://github.com/boto/botocore/blob/develop/botocore/credentials.py) can request a refresh before a short grant expires.
Keep the helper lightweight. Return the live grant with its true expiry on early calls. Serialize renewal at expiry.
Keep a replacement grant ID in the broker for this profile. Do not reactivate expired IDs as new requests.
A repeated lookup cannot extend the expiry. A renewal needs another decision.
On renewal, recheck limits, time, scope, and coverage. Link each replacement grant to any unlock used.
Renew all statements together under one profile, one expiry, and one new grant ID. Charge one grant slot per renewal.
If any statement fails its checks, fail the renewal without issuing a partial replacement.
An earlier one-time approval covers no renewal. Reapply the normal rules, including interaction checks.
Skip an owner prompt for critical access only when the current scoped unlock preapproves the permission and its risks.
Return an actionable expiry error when an interactive decision is pending.
An SDK must support refresh for a long command to continue. Do not automatically replay the command.

```sh
narrowkey exec --grant g-7f3a -- aws s3 cp s3://company-data/events/42/manifest.json -
```

The wrapper runs as the caller. The broker must not execute an arbitrary user command.
Set `AWS_CONFIG_FILE` and `AWS_PROFILE` for the child only. Clear inherited AWS credentials and alternative credential sources.
Set the profile region, `AWS_REGION`, and `AWS_DEFAULT_REGION` in the child to the scoped grant's top-level `region`.
For full sessions use `sts_region` as the client default. Neither default restricts which clients the program can create.
All clients using the managed profile share one credential set. AWS evaluates the region condition for each scoped call.
Disable instance metadata, point the shared credentials file to an empty file, and remove temporary files on exit.
Do not overwrite the user's default profile. A caller who needs a different profile must start another invocation.

In Development the broker checks the local OS peer and live grant. Same-user clients share this authority.
The shell can therefore use a grant from a separate MCP process. Assume any process under that user can do the same.
For protected use the trusted launcher must pass a private channel to the consuming helper.
Without that binding, reject cross-process use in protected mode. A copied profile cannot establish a protected session.

For a host without a shell, bind the MCP `read_with_grant` tool to the originating session.
Only accept a scoped grant for one exact S3 object and the `model` destination approved on the task and grant.
Default to process delivery. Model delivery also needs `defaults.allow_model_reads: true`. Show the destination before approval.
Recheck the grant, session, and destination before delivery. Request [bytes 0 through 65535](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html) only.
Stop at 64 KiB even if the server ignores the range. Report truncation from the total size or mark it unknown.
Label object data as untrusted. This route sends data to the model and cannot detect all secrets in that data.
Return `unsupported_scope` for other model reads until a bounded reader exists. Do not offer arbitrary command execution.
This limit applies only to model delivery. MCP can request process grants across services for an authorized CLI or SDK consumer.

For personal CLI use, select a grant with `exec` to avoid placing credentials in the shell environment.
Report ambiguous selections instead of choosing a broader grant.
Narrowkey returns no credential fields in MCP results, ordinary CLI responses, logs, or profile files.
The SDK helper must return keys to the consuming process. That process can print them or send them to a model.
Treat these keys as portable until AWS expiry.

## Owner unlocks and access expiry

These examples show the CLI syntax. An unlock is a time window for new grants.
A task unlock targets the named task. A personal CLI session uses its own owner-approved task.
The commands below are alternatives. Use the smallest scope that covers the work.

```sh
narrowkey unlock --task t43 --task-scope --duration 15m
narrowkey unlock --task t43 --statement 1 --duration 15m
narrowkey unlock --task t42 --set batch-42 --duration 30m
narrowkey unlock --task t42 --resource s3://company-data/events/42/ --read --duration 30m
narrowkey unlock --task t42 --full --duration 15m
narrowkey unlock --global --full --duration 15m
narrowkey lock
narrowkey resume --task t42
narrowkey close t42
narrowkey audit t42
```

Reject a missing target. Do not infer global scope. Global access includes all local tasks and clients in the displayed account.
Reject unknown options and repeated arguments. Use these command forms after `narrowkey`.

| Command | Arguments |
|---|---|
| `login` | None. Run it in an interactive terminal. |
| `lock`, `logout` | Optional `--json` |
| `resume` | Exactly one of `--task ID` or `--all`, optional `--json` |
| `close`, `audit` | One task ID, optional `--json` |
| `unlock` | One target, one permission choice, `--duration DURATION` in policy duration format, and optional `--json` |
| `propose`, `request` | One JSON object matching `create_task` or `request_access` on stdin or with `--json FILE` |
| `status` | No arguments for broker status, or one of `--request ID` and `--task ID`, optional `--json` |
| `grants` | `--task ID`, optional `--json` |
| `exec` | `--grant ID -- COMMAND [ARG ...]` |
| `setup` | No arguments, `--agents NAME`, or `--no-agents` |
| `doctor` | Optional `--json` |
| `approve`, `serve`, `uninstall`, `version` | None |
| `mcp` | Optional `--client NAME` |
| `catalog` | `refresh`, optional `--json` |
| `policy` | `show`, `edit`, `validate FILE`, or `apply FILE`, optional `--json` |

Help hides `serve`, `mcp`, and `run`, which other programs start or which only give guidance.
The commands with `--json` print a readable screen in a terminal and JSON everywhere else. `propose`, `request`, and `exec` errors are always JSON.
In a terminal, `resume`, `unlock`, and `catalog refresh` wait for the decision. As JSON, they return the pending request.

For `request`, the optional `--task ID` and `--full` shortcuts set `task_id` and `mode` respectively.
Omit the corresponding keys from JSON when using these shortcuts. Reject duplicate sources.

For `unlock --task ID`, choose exactly one permission option.

| Option | Scope |
|---|---|
| `--task-scope` | All frozen task statements in either mode, subject to exclusions |
| `--statement N` | One statement in either mode. Number the frozen `get_task` statements from 1 in their displayed order. |
| `--set NAME` | Named set in policy mode only. Expand and freeze the permissions at approval. |
| `--resource URI --read` | One S3 object or prefix in either mode |
| `--full` | Separate delegation under the full unlock rules |

Reject out-of-range indexes, empty selections, and scoped selections beyond the task. Bind the decision to the expanded scope and task revision.
Show all actions, resources, prefixes, regions, destinations, and exclusions. Later edits cannot widen the window.
Use `--global` only with `--full`. Cap all windows at one hour. Reject task windows beyond the task deadline.
Each grant under a global window still ends by its own task deadline.
Map `s3://BUCKET/KEY` to `arn:aws:s3:::BUCKET/KEY` in the standard AWS partition. Reject other partitions for this shortcut.
Keep literal key bytes. Reject empty keys, escapes, query strings, and fragments. Apply the same S3 path checks as ordinary requests.
Treat a trailing slash as a directory prefix. Show the resulting ARN and breadth before approval.
The S3 `--read` shortcut selects only `s3:GetObject` on the literal key or directory prefix. It does not authorize listing.
Resolve the region from the matching task statement. Reject ambiguous matches and suggest `--statement N`.
The owner prompt shows the principal, audience, permissions, overridden rules, and absolute expiry.
Bind the human response to these values and a one-use challenge. Ignore claims of approval from the agent.
The owner approves the change in authority. Routine use within the approved scope needs no new biometric check.

- **Scoped unlock.** Preapprove the displayed subset of the current task for the selected interval. Keep hard limits and personal denials.
  Show exclusions before approval. Reject a scope if the broker cannot enforce those exclusions.
- **Full unlock.** Let the owner temporarily authorize full session requests, including access barred by personal rules.
  Keep AWS restrictions, the task deadline, audit, and the unlock expiry. Do not edit the saved policy.
  Warn that actions can create durable access or make changes that survive expiry.

Keep at most one scoped window per task. A replacement invalidates its predecessor and stops delivery under the old window.
Recheck all hard blocks and denials first. A scoped unlock cannot remove them.
Exclude AWS-assigned creation patterns and tagging from preapproval. They still need an owner decision for each new grant.
Check coverage for each requested statement, including its entire target list, region, destination, and conditions.
Skip a decision only when the owner preapproved that whole statement and its risks.
For example, a window for one DynamoDB table does not cover a second table in the same request.
Apply normal rules to uncovered statements. Check combined effects even if all individual permissions match.
Ask about any new critical interaction. A denial blocks the whole grant. Otherwise use the strictest remaining decision.
Show the entire grant on any new owner prompt. Bind it to the window and cap its lifetime if any statement relies on preapproval.
Cancel scoped windows on policy changes. A later approval must show the updated restrictions.

### Select the grant mode

Keep scoped and full requests separate. An unlock alone issues no credentials.

| Request | Active window | Result |
|---|---|---|
| Ordinary request | None or full unlock alone | Follow normal policy and counters. Return a narrow grant or a denial. |
| Ordinary request | Scoped unlock | Skip only covered decisions. Keep ordinary counters, combination checks, and denials. |
| Full request | No matching full unlock | Reject. Do not open a prompt or change the owner policy. |
| Full request | Matching full unlock | Issue a separate full session and audit its mode and unlock ID. |

Use `narrowkey request --task t42 --full` with the other mandatory inputs, or send the full `request_access` object.
Reject a full request with `region`, statement fields, `statements`, or `destination`. Default omitted mode to `scoped`.
Do not promote a denied ordinary request, an existing profile, or an SDK renewal to full mode.
Only refresh a full profile under its original active unlock. Cancel its delivery on lock, task end, or window expiry.
A global window covers active tasks under the same principal and login generation. Each request still names a live task.

### Full unlock warning

Display this warning for each full unlock in Development. Default to Cancel. A CLI flag cannot dismiss the warning.

```text
Full AWS access                                      Development

Account           123456789012 / Investigator
Requested for     Task t42
New grants until  14:15 UTC (15 minutes)

The agent can use your AWS permissions, including access that Narrowkey normally denies.
Other processes running as you can also use this access or interfere with approval.
Ending the unlock does not undo AWS changes or revoke credentials the agent creates.

[Cancel]    [Allow full access for 15 minutes]
```

Show the actual audience and time. For global unlock, name all local clients as the audience.
In Development, the task label describes intended use. It cannot keep another same-user process from using a grant.
The external AWS profile can already give these processes access outside Narrowkey, even when locked.
Disclose that risk during setup and in status. The unlock prompt describes the specific delegation.
Show which personal rules the owner will override. Record the decision before any delivery. Cancellation or timeout grants nothing.
In Development this records intent. It cannot prove who clicked the button. Protected mode also needs independent owner authentication.

Ordinary scoped credentials cannot regain removed rights. A full session needs a separate owner-authorized operation in the login helper.
Only this session bypasses the ordinary ceiling, task scope, counters, and action restrictions, including the role block.
It keeps the selected audience, account, AWS limits, lock checks, task deadline where applicable, and delivery audit.
The broker records grants. It does not observe each direct AWS operation.
Use [GetScopedCredentials](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html) with `DurationSeconds` and no `Policy` from the original temporary parent.
Do not return the parent keys or refresh material.
Cap each delivered session at five minutes and the remaining approved time. Do not renew the unlock automatically.
If AWS cannot express the requested scope and lifetime, reject the unlock. Treat full access as delegation of the owner's powers.
The broker cannot bound subsequent sessions or persistent effects that those powers allow.

`lock` applies to the whole login. Cancel unlocks, suspend all tasks, and clear pending approvals and cached grants.
Block new task creation, unlocks, grants, and delivery. Keep status, audit, close, logout, and the owner terminal available.
Owner approval of `resume --task ID` restores only that task under its original deadline. Other tasks stay suspended.
Allow individual grants and task unlocks for resumed tasks. Keep new tasks and global unlocks blocked until owner-approved `resume --all`.
The latter rechecks all suspended tasks and enables new tasks. Keep expired and closed tasks closed.
Neither command restores grants, pending decisions, or previous unlocks. A new login starts a separate generation.
`close` ends one task permanently. Both `close` and `lock` report the last possible AWS expiry, including ambiguous attempts.
Already delivered credentials can work until AWS expires them. A profile deletion does not recall a copied token.
For emergencies, explain the [AWS session impact](#revoke-aws-sessions-in-an-emergency) before owner action.
Do not revoke unrelated role sessions automatically. Do not promise immediate recall of one grant.

### Revoke AWS sessions in an emergency

If credentials are compromised, revoke the active sessions in AWS:

- **IAM role:** Follow [Revoke active sessions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html).
  This revokes the parent session of the user and all scoped credentials from it. It also revokes all other active sessions for that role.
- **IAM Identity Center:** Portal sign-out does not revoke issued role credentials.
  Prepare a deny-all service control policy (SCP) for each user before an emergency.
  Then follow the [AWS revoke procedure](https://docs.aws.amazon.com/singlesignon/latest/userguide/revoke-user-permissions.html):
  1. Add the user ID to the deny-all SCP list.
  2. Remove direct and group assignments for the user.
  3. Disable the external identity if your organization uses one.
  4. Delete active portal sessions.
  5. Disable Identity Center access for the user.
  6. Keep the deny-all SCP active for at least 12 hours.

## Audit and migration

Record task proposals, approvals, denials, policy changes, STS attempts, deliveries, unlocks, locks, and logout.
Include UTC time, principal, task and client references, effective scope, decision source, reason code, and expiry where applicable.
For scoped grants record the profile default and each action, target, and endpoint region together.
Use stable correlation IDs and policy digests. Avoid raw prompts, tokens, secret keys, and model transcripts.
Reject privileged actions and new grants if the broker cannot durably journal them. Keep lock and logout available on storage failure.
Report audit gaps. Local records in an unprotected account cannot prove that no one changed them.

Keep v0.1 data separate. Do not silently convert S3 policies or trust a legacy task.
Show any proposed migration and compare effective permissions before owner approval. Start with no active grants.
The v0.1 MCP response includes credentials. Negotiate a new contract and reject incompatible clients without a raw-key fallback.
The existing Docker `run` workflow uses the v0.1 protocol and S3 proxy. Keep it available through the separate v0.1 release.
Do not connect that client to v0.2 or widen the proxy. Container support needs a separate delivery design.

## Acceptance tests and release gates

Run offline tests with fake clocks and stubbed STS first.
Use [dedicated AWS test resources](testing.md#live-aws-tests) for live checks. Check the parent can do each operation used as a negative control.
Use synthetic objects and log records. Do not log keys.

Before publishing Development, test a resource-level read, an all-resource read, and a global read with scoped credentials.
Check the intended calls and negative controls for each. Record the catalog revision and actual endpoint regions.
Use a disposable account that allows the test regions. Do not relax an account guardrail to run the tests.
Before release, compare `GetCallerIdentity` results for the parent, a deny-all session, and a final read grant in that account.
Expect the same account, principal ARN, and user ID. Check that an unrelated IAM operation still fails under the read grant.
Record only pass or fail. Do not send identity proofs to external systems or infer their trust from these results.

| Test | Expected result |
|---|---|
| Run setup twice with a host and a standalone agent | One registration per intended target. No unrelated changes or duplicate prompts. |
| Use manual setup without a ceiling file | Approve one task with one resource. Ask for its read. Reject unrelated resources and an empty proposal. |
| Run setup, `login`, or `policy apply` without a controlling terminal | The broker rejects the owner socket call. No login or policy change follows. |
| Restart the service with a valid and an expired profile session | The valid session signs in again with the same principal. The expired session returns `login_required`. No browser opens. |
| Run setup right after `launchctl kickstart -k`, then after an upgrade | Setup waits for the service. It asks before a restart only after an upgrade. No duplicate registration and no stack trace. |
| Start two brokers for the same user | One holds the lock. The second cannot replace the socket, owner, or journal. |
| Omit the list prefix, mix task scope forms, or add a region to a full request | Reject each malformed request before review. |
| List a prefix with a child read rule | A denied child blocks listing. An ask child needs owner approval. A sibling rule has no effect. |
| Poll twice after approval, then after expiry | One STS grant at decision time. Both polls return its ID. The last poll returns no grant. |
| Lock two tasks and resume one | Only the selected task can request a grant. Neither regains a previous unlock. |
| Send scripted input to the command requesting an unlock or a policy edit | No approval follows. The separate owner channel shows the requester. No channel returns `owner_offline`. |
| Propose a policy that changes customer reads from `ask` to `allow` from the agent socket | Test offline, rejection, timeout, and a stale decision. The rule stays `ask` without an owner terminal decision. |
| Apply the policy change, then request customer data | The approved revision applies to new tasks. The old task still needs owner approval for the read. |
| Run `propose`, `status`, `request`, `grants`, and `exec` in separate processes | Same login sees the decision and grant. Another UID or a later login cannot claim them. |
| Try static, root, expired, or unscopable credentials | Reject each source before task approval. No parent material appears in diagnostics. |
| Run setup and diagnostics with a profile trusted by a simulated external service | Warn about external access and recommend a dedicated principal. Report unknown trust even after a successful scope check. |
| Simulate a different identity in the deny-all session | Reject login. No grant or parent credential reaches a client. |
| Start `exec` with AWS environment keys, web identity, and metadata access | The test child can use only the selected provider through the default chain. |
| Request a large model read or change its destination | Fetch only the byte range. Check truncation. Reject unapproved delivery, other sessions, and unsupported actions. |
| Renew an automatic grant at the counter limit | A new grant consumes capacity. Repeated lookups do not. Reject an extra renewal. |
| Repeat a botocore lookup before and after expiry of an owner-approved grant | Early calls reuse the original expiry without another prompt or STS call. Renewal needs a new decision. |
| Approve batch 42 once, read its logs and manifest, then repeat the manifest lookup | No further prompts or model calls. Two grants. No extension of either lifetime. |
| Request a parent scope that includes customer records | No automatic grant can expose those records. Test with `allow` on the parent. |
| Use a client without elicitation | The owner terminal handles the request. A forged MCP acceptance grants nothing. |
| Start an adapter with a client name that setup did not select | The owner terminal handles its requests. Its form answers grant nothing. |
| Answer the challenge of one connected adapter from another adapter | Only the original adapter can answer its own challenges. |
| Change a proposed task after approval | The broker rejects the change. |
| Reject a task, cancel a prompt, or replay approval | No credentials. No automatic retry through another channel. |
| Request a sibling object or a parent list containing a denied child | Narrowkey denies the request. AWS rejects reuse of an exact grant for another target. |
| Request log access and then an unrelated IAM operation | Only the approved log scope succeeds. No role or credential creation. |
| Simulate unknown conditions, missing unconditional permission pairs, and oversized policies | Fail closed. No broader fallback. |
| Run two requests at the last grant slot | At most one reservation succeeds. Timeout keeps the charge. Restart closes the task and keeps the journal. |
| Change policy or lock during review and during STS | No stale decision delivers a usable new grant. |
| Copy a profile without its protected channel | Protected mode rejects the lookup. In Development, test and disclose same-user reuse. No raw key appears in MCP output. |
| Refresh under a different principal | The task ends. Counters and history remain available for audit. |
| Delay STS until its returned expiry crosses a deadline | Discard the grant. Record the AWS expiry without shortening it. |
| Request full unlock from a client, then cancel or let it time out | The broker shows the warning. No grant follows. Repeated requests are rate-limited. |
| Approve task and global unlocks separately | Inspect the displayed audience, exclusions, and deadline. Check the saved policy stays unchanged. |
| Read the manifest inside a full unlock | The normal grant cannot read a sibling. Only a separate full request can use owner rights. |
| Replace a full unlock during a profile refresh | No credential crosses windows. A new full request needs its own matching window. |
| Call STS with duration alone in the test account | Check identity, effective rights and expiry. Reject any response beyond the time limit. |
| Refresh a preapproved read within an unlock, lock, then resume | One new journal entry per renewal. No prompt during the window. Resume restores no unlock. |
| Use an issued grant after close | New delivery fails immediately. AWS rejects the copied grant after expiry. |
| Inspect setup without protected storage | Report the profile cache and same-user risks. Full unlock still needs the warning and approval. |
| Interrupt setup during one host edit | Restore its original settings. Show credential source names without values. |
| Propose a broad ARN with a harmless label | The broker shows the actual scope. A label cannot hide a wildcard. |
| Send stale, duplicate, relaxed, or broken policies | Reject stale edits and duplicate keys. No expansion of old tasks. Broken policy blocks grants. |
| Request an exact registry table read with the example policy | No prompt after task approval. A different table, scan, or write fails with the delivered grant. |
| Restrict the same grant to one row using only a CLI key | Reject that scope. Do not silently issue table access. |
| Load a catalog fixture with a previously unseen service and an exact resource type | An owner can approve a scoped grant without code changes or full unlock. No existing task gains rights. |
| Add a routine read on that service to a named set and approve its automation | A new task can use it without another prompt. No service-specific code or release is needed. |
| Unlock one statement on a manual task for that new service | Reuse and renew inside the window without a prompt. A role call still fails. Full unlock stays off. |
| Use `--task-scope` on a manual DynamoDB task with a denied child table | The prompt shows the exclusion. Reads on matching tables proceed. The denied child stays blocked. |
| Add a second manual statement outside a scoped window to a grant request | Ask about the uncovered access. A denial issues nothing. A new combined risk needs owner review. |
| Run the three-client example with one managed profile | One approval, one grant, three targets, one expiry. IAM uses `us-east-1` even with STS in `eu-west-1`. |
| Omit a nested region or select a default absent from the statements | Reject before approval. A single inline statement still uses the top-level region. |
| Swap the registry and stream regions while keeping the same region list | Reject the request. Do not reuse the original grant or its approval. |
| Change the SDK default or override the CLI region after delivery | Check the actual endpoint. Reject regional calls outside their scope. IAM still uses its global endpoint. |
| Request one all-resource action in two approved regions | Generate two regional statements, charge two targets and one grant. Reject a third region. |
| Wait for approval of the three-client example, then decline | Both responses identify only index 2 with `ask` and `owner_required`. No partial grant. A new request for the two routine reads can proceed. |
| Send the role list first in a reordered copy while the prompt is open | One prompt. Polling returns index 0 for the copy and 2 for the original. Acceptance uses one grant slot. |
| Cancel a scoped request or deny a combined risk | Keep triggers on cancellation. Flag all participants in the denied combination. Expose no policy text. |
| List a live combined grant and reorder the statements | Show its default and canonical statements. Reuse the same ID for an equivalent request. Reject duplicate statements even with reordered resources. |
| Renew a combined grant after removing one region from policy | No partial renewal. A successful renewal before the change used one additional slot across all clients. |
| Request a combined grant above the policy size limit | Reject the whole grant. Do not remove conditions or silently issue separate credentials. |
| Read a newly discovered log stream under the approved group | Match the prefix locally. The final grant names only that stream. Reject another group and any stream wildcard. |
| Deny a stream under an allowed group | Block a group filter that could read the stream. A separate allowed stream remains available by exact ARN. |
| Allow `table/batch-*` and deny `table/batch-private` in one region | Accept an exact public match. Block the denied table, sibling prefixes, and regions outside that statement. |
| Request `table/batch-42/index/gsi` under a table prefix | A table prefix cannot grant index access. A matching denial still applies if the index has its own bound. |
| Request `dynamodb:Query` with only the exact index ARN approved | Compile only the index ARN. A missing table permission at AWS cannot trigger expansion or an automatic retry. |
| Match two possible types with no naming constraints | An exact ARN covers both. A prefix covering only one fails. Either interpretation can impose a stricter decision. |
| Approve an exact qualified function ARN | Keep the qualifier. Reject the unqualified function and other qualifiers even when templates overlap. |
| Match a regionless S3 denial in another task region | Keep the denial. A positive rule in the first region cannot grant access in the second. |
| Use a wildcard, variable, or an ID with an uncovered interpretation in a concrete ARN | Reject before policy review. Keep S3 list conditions separate from ARN prefix filters. |
| Create an EBS volume with an AWS-assigned ID | Show the entire volume pattern and ask on each new grant. Reject an overlapping denial or a wildcard source snapshot. |
| Invoke a fixed function and then request a code update | Ask for the invocation. Deny the update and any combined request for both. |
| Request a remote command or a build with optional command overrides | Reject even when the proposed invocation omits the override. |
| Request temporary database credentials and then a database connection | Deny `redshift:GetClusterCredentials`. Ask for a separate `rds-db:connect` request on a specific user. |
| Change tags that control access during an unlock | Deny. Even a tag change without access effects needs a separate decision. |
| Read an SSE-KMS object | Check the object and key permissions in one grant. No automatic key access, bucket probe, or encryption prompt. |
| List versions and multipart uploads with a denied child | Check version prefix overlap. Reject a multipart prefix restriction. Block the whole-bucket listing on overlap. |
| Request queue attributes and table access in one task | Each statement keeps its own resources. An out-of-scope statement rejects the entire grant. |
| Combine a routine read with a sensitive read | Show both permissions to the owner. A rule cannot approve the combined grant alone. |
| Allow a version or batch read that overlaps a denied object or table | Reject the request. A rule for the underlying read alone cannot grant the alternate action. |
| Request a secret, decrypted parameter, or function code under an allow rule | Ask before delivery. Scope the grant to the approved target. |
| Request a secret with an advisory KMS dependency | Ask about the read alone. Do not add KMS. A later request with a key ARN needs its own checks and approval. |
| Request a token or role credentials through a read action | Ask about sensitive reads. Reject known credential vending even inside a scoped unlock. |
| Request calls to pass or assume roles, or credential creation | Deny even with a personal allow rule or scoped unlock. Do not offer automatic escalation. |
| Compare a known permission with unclear risk and an action absent from the catalog | Ask for the first. Reject the second. Policy and model output cannot bypass either check. |
| Test a service excluded by AWS and an unresolved engine version | Reject both before STS. Do not fall back to the parent session. |
| Request a regional all-resource action with a narrower CLI filter | Show the whole scope. Reject a single-instance promise. Test AWS denial in another endpoint region. |
| Change the catalog or safety rules during approval and renewal | Discard stale decisions. Recheck active scope. No new action appears in an existing task or unlock. |
| Test each STS layer at 2,048 and 2,049 characters | Check local size handling independently of AWS packed size. No broader retry. |
| Send a legacy raw-key request or incompatible schema | Reject the request. Old task files convey no rights. |
| Fail the journal during a grant | Reject delivery. Lock and logout still work. Report outstanding expiry and missing records. |
| Disconnect MCP and check a pending request | No duplicate grant or orphan approval. An unrelated session cannot claim the decision in protected mode. |

### Decisions that block protected use

1. Demonstrate a supported AWS login and refresh flow without an agent-readable cache.
2. Prove that another same-user process cannot replace the helper, read protected state, or forge a human decision.
   Test synthetic input, accessibility automation, requester identity, and independent owner checks for policy edits and unlocks.
3. Demonstrate client binding from an existing shell to the SDK helper and from MCP to the object reader.
   Test copied profiles and concurrent tasks.
4. Test the IAM compiler with live actions across services. Publish the supported semantics and exclusions.
5. Test owner-only full delegation, lock races, and expiry in a disposable account. Document effects that outlive credentials.
6. Test external identity exposure with a controlled verifier. Document all external trust in each deployment before claiming protected use.
   A protected client channel cannot restrict how a consuming process uses the AWS identity it receives.

Until these checks pass, mark the release experimental. Do not use it to protect production data.
