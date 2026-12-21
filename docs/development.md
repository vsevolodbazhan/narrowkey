# Test the local broker

This checkout implements the [v0.2 Development design](spec-v0.2.md).
On a trusted Mac or Linux computer, choose an AWS profile with only the permissions you need.
Code that runs as you can use your AWS profile, read its cache, or interfere with approval.
The broker cannot prevent those actions. Check which external systems trust the AWS identity.
A process that receives scoped credentials can copy them until AWS expiry.

## Start

Use Python 3.15 and a named AWS browser login or IAM Identity Center profile.
For the first test, start the broker in a terminal and leave it open.

```sh
uv sync --locked
uv run --locked narrowkey serve
```

In another terminal, run setup. Use `--no-agents` to test without changing any agent settings.

```sh
uv run --locked narrowkey setup --no-agents
uv run --locked narrowkey doctor
```

Setup can also register a per-user service if you start setup without a running broker.
Use the arrow keys and Enter to choose an option. In the agent list, press Space to select each agent.
Keep the recovery code in a password manager outside the agent's reach.
Setup shows the code on a separate screen. Paste the saved code back into the hidden prompt.

When setup asks, run `uv run --locked narrowkey approve` in a separate terminal.
Enter the recovery code there. Use this terminal for sign-in, policy changes, unlocks and recovery.
If you previously used system dialogs, restart the broker and reconnect with your saved code.
Restart ends the current login and all active tasks. The broker keeps the saved policy.

If you shared the code, run `uv run --locked narrowkey rotate-code` outside the owner terminal.
Approve the change in the owner terminal and save the new code. The old code then stops working.

Check the proposed profile, then check the identity that AWS returns.
Use manual mode and select an endpoint region that your test account allows.
The examples use `eu-west-1`. Change both region fields and the region in the ARN for another region.

## Approve requests in your client

In Claude Desktop, T3 Code or another MCP host, add the stdio command and arguments shown by setup.
Use `narrowkey setup --agents claude-desktop` or `narrowkey setup --agents t3` to see them again.
Register the server once. The active provider must support MCP forms.

1. Ask the agent to use Narrowkey for an AWS task.
2. In the owner terminal, check the first request. Select **Pair this client and decide inside it**.
3. Enter the six digits from the client's form in the owner terminal. Keep your recovery code out of the client.
4. Review the AWS account, task and scope in the client. Select **Approve task** or **Deny**.

Only pair clients you trust. The broker relies on the client to show the request and report your answer.
Paired clients can handle their own task and access decisions after you close the owner terminal.
For one request only, use the ordinary approval option in the terminal and skip pairing.
Clients without forms, CLI requests and tasks that need service version checks use the owner terminal.

Pair again after the MCP adapter or broker restarts, or after a lock, login or change of policy.
Use `narrowkey lock` to remove all client pairings and suspend active tasks.

## Try a task

Replace the example account and table with a test table in your account.
The owner checks the goal and table. Approval of this task alone gives no credentials.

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
Run `narrowkey policy validate FILE`, then `narrowkey policy apply FILE` and check the owner prompt.
Review mode sends the task, evidence, scope and history to OpenRouter. Do not put secrets in those fields.
If a combined grant needs approval, check the zero-based indexes in `blocking`.
A separate request can cover independent work. The original request stays active until it ends.

Use `narrowkey setup --agents codex` to preview a standalone integration.
Other choices include `claude`, `gemini` and `opencode`.
For T3 Code or another MCP host, register `narrowkey mcp` once at the host level.
Use the installed executable or the absolute path in the virtual environment.
The [agent skill](../src/narrowkey/local/SKILL.md) describes the six tools.
Use `narrowkey catalog refresh` to request an AWS metadata update. Approval of the new revision closes active tasks.
The [release checks](spec-v0.2.md#acceptance-tests-and-release-gates) still need a disposable account before publication.
