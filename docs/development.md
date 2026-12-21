# Test the local broker

This checkout implements the [v0.2 Development design](spec-v0.2.md).
On a trusted Mac or Linux computer, choose an AWS profile with only the permissions you need.
Code that runs as you can use your AWS profile, read its cache, or interfere with approval.
The broker cannot prevent those actions. Check which external systems trust the AWS identity.
A process that receives scoped credentials can copy them until AWS expiry.

## Start

Use Python 3.15 and a named AWS browser login or IAM Identity Center profile. Run setup in one terminal.

```sh
uv sync --locked
uv run --locked narrowkey setup
```

Setup starts the Narrowkey service and keeps it running when you sign in to your computer.
Use the arrow keys and Enter to choose an option. In the agent list, press Space to select or clear an agent.
Setup opens the browser only if the AWS session of the profile has expired.
Use `--no-agents` to test without changing any agent settings.

Run setup again at any time. It shows the current account, region, decisions and agents.
After an update, setup asks to restart the service. A restart ends active tasks and keeps your settings.
After a restart, the service signs in again with the same profile while its AWS session is valid.
If the session has expired, run `uv run --locked narrowkey login`.
Use `uv run --locked narrowkey status` to check the service.

## Approve requests in your client

Setup connects each agent that you select. A connected agent shows each Narrowkey decision in the conversation.
Select **Approve** or **Deny**. The agent continues after your decision.

For T3 Code or Claude Desktop, add the MCP server command that setup shows, for example `narrowkey mcp --client t3-code`.
Use `narrowkey setup --agents t3-code` to see the command again. The active provider must support MCP forms.

Other requests go to a terminal. These are CLI requests, clients without forms, unlocks and catalog updates.
When an agent reports `owner_offline`, run `uv run --locked narrowkey approve` in a terminal and leave it open.
Press Ctrl-C to stop it.

A connected client can answer forms for you. Another app that runs as you can use the same client name.
That app can also use your AWS profile directly. The Development preview cannot prevent this.

## Try a task

Replace the example account and table with a test table in your account.
Approve the task in the `narrowkey approve` terminal. Approval of this task alone gives no credentials.

```sh
uv run --locked narrowkey propose <<'JSON'
{
  "goal": "Check the batch registry",
  "regions": ["eu-west-1"],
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

Use the returned request ID with `uv run --locked narrowkey status --request ID`.
After approval, replace `TASK_ID` with the returned task ID.

```sh
uv run --locked narrowkey request --task TASK_ID <<'JSON'
{
  "region": "eu-west-1",
  "actions": ["dynamodb:DescribeTable"],
  "resources": ["arn:aws:dynamodb:eu-west-1:123456789012:table/batch-registry"],
  "seconds": 120,
  "justification": "Check whether the registry is active.",
  "evidence": "The job reports that its table is unavailable."
}
JSON
```

Approve the read. Check the new request ID for the grant ID. Use that ID in the command below.
This command calls AWS. The parent profile must already have the requested permission.

```sh
uv run --locked narrowkey exec --grant GRANT_ID -- aws dynamodb describe-table --table-name batch-registry
uv run --locked narrowkey audit TASK_ID
uv run --locked narrowkey close TASK_ID
```

Use `narrowkey lock` to stop all new delivery. A lock cannot recall credentials that a client has copied.
A full unlock needs separate owner approval. It lets a full request use the parent's permissions.
Changes in AWS can persist after the unlock ends.

## Configure routine access

Start with the [example policy](spec-v0.2.md#manual-start-and-custom-rules).
Check the account, region, ceilings, automatic rules and denials before use.
Run `narrowkey policy validate FILE`, then `narrowkey policy apply FILE` in a terminal and accept the change.
Review mode sends the task, evidence, scope and history to OpenRouter. Do not put secrets in those fields.
If a combined grant needs approval, check the zero-based indexes in `blocking`.
A separate request can cover independent work. The original request stays active until it ends.

Use `narrowkey setup --agents codex` to add one agent.
Other choices include `claude-code`, `gemini`, `opencode`, `t3-code` and `claude-desktop`.
The [agent skill](../src/narrowkey/local/SKILL.md) describes the six tools.
Use `narrowkey catalog refresh` to request an AWS metadata update. Approval of the new revision closes active tasks.
The [release checks](spec-v0.2.md#acceptance-tests-and-release-gates) still need a disposable account before publication.
