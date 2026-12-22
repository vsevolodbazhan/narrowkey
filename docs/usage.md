# Setup and usage

This guide explains how to install, set up, and use Narrowkey.
It runs as a local broker on macOS and Linux. See the [threat model](spec.md#threat-model) for its limits.
Choose an AWS profile with only the permissions you need on a trusted computer.
The profile needs `sts:GetScopedCredentials` so Narrowkey can limit the permissions of each grant.
Code that runs as you can use your AWS profile, read its cache, or interfere with approval.
The broker cannot prevent those actions. Check which external systems trust the AWS identity.
A process that receives scoped credentials can copy them until AWS expiry.

## Install and start

Use Python 3.15, [uv](https://docs.astral.sh/uv/), and a named AWS browser login or IAM Identity Center profile.
Install the package and run setup in one interactive terminal:

```sh
uv tool install narrowkey
narrowkey setup
```

Setup starts the Narrowkey service and keeps it running when you sign in to your computer.
Use the arrow keys and Enter to choose an option. In the agent list, press Space to select or clear an agent.
Select an existing profile or choose **Sign in to another account** to create one.
If there are no profiles, setup asks how you sign in. You need AWS CLI v2 to create a profile.

- For IAM Identity Center, choose **AWS access portal (SSO)** and name the profile.
  Narrowkey uses the profile name as the SSO session name.
  If that session exists, check the portal URL before you agree to use it.
  Choose a different name to start a separate session.
  For a new session, enter the start URL. Narrowkey reads the IAM Identity Center region
  from the public page of a standard AWS access portal. If it cannot find the region, enter it manually.
  Narrowkey accepts the default registration scope `sso:account:access`.
  If your AWS CLI shows a different prompt, answer it in the terminal.
  Sign in through your organization and select the AWS account and role.
  The default region for AWS commands can differ from the IAM Identity Center region.
  Setup accepts JSON as the default output format for the AWS CLI.
- For console login, choose **AWS console**, name the profile, and sign in through the browser.

For an existing profile, setup opens the browser only if the AWS session has expired.
Setup can move the profile out of `~/.aws/config` and its sign-in token into Narrowkey.
If another profile uses the same SSO session, both profiles keep access through the AWS CLI.
Create a separate session to move a profile into Narrowkey.
An earlier version can leave the SSO token in the public cache.
Setup asks before it moves that token.

When you change profiles, setup checks the new sign-in first.
After a successful change, setup puts the previous private profile and its token back in `~/.aws`.
To sign in again under the name of the profile that Narrowkey holds, enter that name for the new profile.
Setup asks before it replaces the profile. If the new sign-in fails, Narrowkey keeps the old one.
Setup does not replace a profile that is in `~/.aws/config`.
Use `--no-agents` to set up Narrowkey without changing any agent settings.

Run `narrowkey setup` again at any time. It shows the current account, decisions, and agents.
Select one of them to change it, or select **Done** to keep everything.
After a restart, the service signs in again with the same profile while its AWS session is valid.
If the session has expired, run `narrowkey login`.
Use `narrowkey status` to check the service and `narrowkey doctor` to check local health and bypass risks.
Run `narrowkey` to list all commands, or add `--help` to a command to see its options.

To run from a source checkout instead of a PyPI install, see [Development and testing](testing.md).

## Approve requests in your client

Setup connects each agent that you select. A connected agent shows each Narrowkey decision in the conversation.
Select **Accept** to approve or **Decline** to deny. The agent continues after your decision.

For T3 Code, add the MCP server command that setup shows, for example `narrowkey mcp --client t3-code`.
Use `narrowkey setup --agents t3-code` to see the command again. The active provider must support MCP forms.

Other requests go to a terminal. These are CLI requests, clients without forms, unlocks, and catalog updates.
When an agent reports `owner_offline`, run `narrowkey approve` in a terminal and leave it open.
Each request shows the time left. After your decision, the request folds into one line, so the terminal keeps a log.
Press Ctrl-C to stop it.

A connected client can answer forms for you. Another app that runs as you can use the same client name.
That app can also use your AWS profile directly. A same-user local broker cannot prevent this.

## Try a task

Replace the example account and table with a test table in your account.
Approve the task in the `narrowkey approve` terminal. Approval of this task alone gives no credentials.

```sh
narrowkey propose <<'JSON'
{
  "goal": "Check the batch registry",
  "scope": {
    "statements": [{
      "actions": ["dynamodb:DescribeTable"],
      "resources": ["arn:aws:dynamodb:eu-west-1:123456789012:table/batch-registry"],
      "region": "eu-west-1"
    }]
  }
}
JSON
```

The `propose` and `request` commands always print JSON. Other commands print a readable screen in a terminal.
They print JSON in a pipe or with `--json`. Set `NO_COLOR` to turn off colors.

Use the returned request ID with `narrowkey status --request ID`.
After approval, replace `TASK_ID` with the returned task ID.

```sh
narrowkey request --task TASK_ID <<'JSON'
{
  "region": "eu-west-1",
  "actions": ["dynamodb:DescribeTable"],
  "resources": ["arn:aws:dynamodb:eu-west-1:123456789012:table/batch-registry"],
  "seconds": 120,
  "justification": "Check whether the registry is active.",
  "evidence": "The job reports that its table is not available."
}
JSON
```

Approve the read. Check the new request ID for the grant ID. Use that ID in the command below.
This command calls AWS. The parent profile must already have the requested permission.

```sh
narrowkey exec --grant GRANT_ID -- aws dynamodb describe-table --table-name batch-registry
narrowkey grants --task TASK_ID
narrowkey audit TASK_ID
narrowkey close TASK_ID
```

Use `narrowkey lock` to stop all new delivery. A lock cannot recall credentials that a client has copied.
Use `narrowkey resume --task TASK_ID` or `narrowkey resume --all` with owner approval to resume after a lock.
In a terminal, `resume`, `unlock`, and `catalog refresh` wait until you decide in the `narrowkey approve` terminal.
Use `narrowkey unlock` for a time-limited delegation, and `narrowkey logout` to sign out of Narrowkey.
A full unlock needs separate owner approval. It lets a full request use the parent's permissions.
Changes in AWS can persist after the unlock ends.

## Configure custom rules

Start with the [example policy](spec.md#manual-start-and-custom-rules).
Check the account, region, ceilings, automatic rules, and denials before use.
Run `narrowkey policy validate FILE`, then `narrowkey policy apply FILE` in a terminal and accept the change.
Use `narrowkey policy show` to read the active policy or `narrowkey policy edit` to edit a copy.
If a combined grant needs approval, check the zero-based indexes in `blocking`.
A separate request can cover independent work. The original request stays active until it ends.

Use `narrowkey setup --agents codex` to add one agent.
Other choices include `claude-code`, `gemini`, `opencode`, `t3-code`, and `claude-desktop`.
The [agent skill](../src/narrowkey/local/SKILL.md) describes the six MCP tools.
Use `narrowkey catalog refresh` to request an AWS metadata update. Approval of the new revision closes active tasks.

## Upgrade and uninstall

To upgrade Narrowkey, update the tool package and run setup again:

```sh
uv tool upgrade narrowkey
narrowkey setup
```

After an upgrade, setup asks to restart the service. A restart ends active tasks and keeps your settings.

To undo setup, run `narrowkey uninstall` in an interactive terminal and enter `y` at the prompt.
This stops the service and removes the MCP entries and skills that setup added.
Narrowkey keeps skills and entries that you changed. Remove any MCP server you added by hand, for example in T3 Code.

If setup moved an AWS profile, uninstall puts it back in `~/.aws/config`. Agents can use that profile directly again.
Narrowkey clears the saved login, trusted agents and setup choices. It keeps the policy and audit history.
The next setup asks you to choose a profile, rules and agents again.

To remove the package too, run `uv tool uninstall narrowkey` after `narrowkey uninstall`.

The Docker launcher from version 0.1 is not part of this release.
To keep using it, pin `narrowkey==0.1.*` and read the [v0.1 documentation](https://github.com/vsevolodbazhan/narrowkey/tree/v0.1.0#readme).
