# Setup and usage

This guide explains how to set up a trusted host, register and audit tasks, and run sandboxed agents.

## Prerequisites

Make sure that your environment meets these conditions:

- Use a POSIX host with [uv](https://docs.astral.sh/uv/) installed.
- Install Docker if you want to run agents in the Narrowkey sandbox.
- Set up a named AWS profile that gives refreshable temporary credentials with a known expiry time.
- Make sure that the AWS profile has permission to call `sts:GetScopedCredentials` and the allowed S3 actions.
- Use SSE-S3 buckets in one commercial AWS region.

## Configure the trusted host

Narrowkey keeps its settings and state in one private local directory. The default directory is `~/.narrowkey`. You can pass `--home PATH` to each CLI command to use a different directory.

Keep `policy.json`, `broker.sqlite`, and lock files together in this directory. Narrowkey uses local file locks across processes.

**WARNING:** Only the trusted host harness can run the Narrowkey CLI or edit files in the home directory. Only the trusted host harness can select a task and agent. If an agent accesses this directory, the agent can change policies or state.

### Create the policy file

Create `~/.narrowkey/policy.json` with your AWS profile, region, local allowlist, and access rules.

```json
{
  "version": "1",
  "local": {
    "version": "1",
    "profile": "investigator",
    "region": "eu-north-1",
    "seconds": 900,
    "scopes": [{
      "target": {"bucket": "company-data", "kind": "prefix", "path": "events/"},
      "actions": ["read", "list"]
    }]
  },
  "rules": [{
    "target": {"bucket": "company-data", "kind": "prefix", "path": "events/"},
    "actions": ["read", "list"],
    "decision": "ask"
  }]
}
```

The local login helper reads the versioned `local` allowlist independently. It returns only stage-1 credentials.

The broker reads `policy.json` again before it issues each grant. When you change `policy.json`, replace the file atomically. Write a temporary file first, then rename it.

### How rules work

Each rule sets a `target`, one or two `actions` (`read` or `list`), and a `decision`. If two or more rules match a request or its child paths, the strictest decision wins:

1. `deny`
2. `ask`
3. `review`
4. `allow`

A list request also checks `read` rules on exposed child paths. If a child path has a `deny` rule, the broker denies the list request.

### Approval modes

- **`ask`:** The broker prompts you on the host terminal (`/dev/tty`). You must enter the 8-character approval code shown on screen. Each approval works once. If no terminal is available, the broker denies the request.
- **`review`:** The broker sends the request to an independent reviewer model through [OpenRouter](https://openrouter.ai/models). Set the top-level `reviewer_model` field in `policy.json` to an OpenRouter model ID (for example, `vendor/model`). Set `OPENROUTER_API_KEY` in the host environment.

The reviewer model gets these inputs:

- The task instruction and previous grants.
- The request, agent justification, and agent evidence.
- The generated IAM policy.

Narrowkey asks OpenRouter to route only to providers that support structured output and do not collect request data.

**CAUTION:** Do not use `review` mode if your organization forbids you to send task data to OpenRouter. That data contains task instructions, S3 paths, and agent evidence.

The reviewer model can return `allow`, `deny`, or `ask`. Test a model with the live reviewer suite before you use it. Refer to [Development and testing](testing.md#live-reviewer-tests).

## Register a task

Create a trusted `task.json` file before you start an agent.

```json
{
  "id": "investigate-42",
  "user": "arn:aws:sts::123456789012:assumed-role/Example/user",
  "agent": "reader",
  "instruction": "Find the missing files in run 42.",
  "deadline": "2030-01-01T12:00:00Z",
  "max_grants": 3,
  "max_targets": 2,
  "scopes": [{
    "target": {"bucket": "company-data", "kind": "prefix", "path": "events/"},
    "actions": ["read", "list"]
  }]
}
```

Follow these rules when you write `task.json`:

- Set `id` to a unique task ID. You cannot reuse a task ID.
- Set `user` to the exact AWS session ARN of the caller.
- Set `deadline` to a short, fixed timestamp with a time zone offset or `Z`.
- Set `scopes` to one or more S3 prefixes. Each `kind` must be `prefix`, and each `path` must end with `/`.
- You can set `max_grants` and `max_targets`. Both limits also count expired grants.

Register the task on the trusted host:

```sh
uv run narrowkey register task.json
```

## Run a sandboxed agent

Start an isolated agent container with `narrowkey run`. Pass the task ID, agent name, local Docker image, `--`, and the command to run in the container:

```sh
uv run narrowkey run investigate-42 reader my-local-image -- /app/mcp-client
```

### Container conditions and sandbox controls

Use a trusted local Docker image. Make sure that the image meets these conditions:

- It contains `/usr/bin/env`.
- It runs an MCP client that sends newline-delimited JSON-RPC messages on stdout and reads responses on stdin.
- It contains no AWS credentials, Narrowkey policies, or SSO caches.

The launcher applies these sandbox controls to the container:

- Disables network access (`--network=none`) by default.
- Mounts no host directories.
- Sets a read-only root filesystem with a 64 MiB temporary `/tmp` mount (`nosuid`, `nodev`, `noexec`).
- Runs as UID and GID `65534` with all Linux capabilities dropped and `no-new-privileges` enabled.
- Limits process count to 128 and sets `AWS_EC2_METADATA_DISABLED=true`.
- Escapes and prefixes container `stderr` lines with `agent>` on the host. This prevents fake approval prompts and terminal control codes.

### Allow model API access through the egress proxy

Most AI agents need access to a model API. Use `--allow-host` to allow exact HTTPS hostnames. Use `--pass-env` to pass host environment variables by name:

```sh
uv run narrowkey run investigate-42 reader my-agent-image \
  --allow-host openrouter.ai --pass-env OPENROUTER_API_KEY -- /app/agent
```

If you pass one or more `--allow-host` options, Narrowkey creates an internal Docker network with no external route. Narrowkey starts a hardened proxy container as the only exit from that network. Narrowkey also sets `HTTPS_PROXY` in the agent container.

The proxy container applies these controls:

- Tunnels only HTTP `CONNECT` requests on port 443 to hosts in `--allow-host`.
- Rejects all other methods, ports, and hosts.
- Rejects any host that resolves to a private, loopback, link-local, multicast, or metadata IP address.
- Runs `python3` from the agent image, or from the image set with `--proxy-image`.

`--pass-env` copies a variable from the host environment into the container. It does not put the value in command arguments. Narrowkey rejects `--pass-env` for `HOME`, `PATH`, proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `ALL_PROXY`), and any `AWS_*` variable.

**WARNING:** Data that the agent sends to an allowed host leaves the sandbox. Allow only the model API hosts that the agent needs.

### Use an external isolated harness

If you isolate the agent in your own harness, start the MCP server directly on the trusted host:

```sh
uv run narrowkey serve investigate-42 reader
```

Possession of the private stdio pipe authenticates the agent for that task.

**WARNING:** Do not let the agent start `narrowkey serve`, select CLI arguments, or share the stdio pipe with another task.

## MCP tools

The MCP server exposes three tools to the agent: `request_access`, `read_object`, and `list_prefix`.

### Request access

After MCP initialization, call `request_access` with these arguments:

```json
{
  "request": {
    "target": {"bucket": "company-data", "kind": "object", "path": "events/run-42/manifest.json"},
    "actions": ["read"],
    "seconds": 60,
    "justification": "Check the expected output files.",
    "evidence": "The run log names this manifest."
  }
}
```

If the broker approves the request, `request_access` returns a `handle` and an `expires` timestamp. The handle stays valid only on the current MCP connection. The agent does not receive AWS credentials.

### Read an object

Call `read_object(handle, key, offset=0)` with a read grant handle.

- `key` must be a literal S3 object key covered by the grant.
- `offset` is the byte offset to start from (default `0`).
- The tool returns up to 1 MiB of base64-encoded object data.
- The tool checks that S3 reports `AES256` (SSE-S3) encryption.

### List a prefix

Request a separate grant with `kind` set to `prefix`, `path` that ends with `/`, and `actions` set to `["list"]`. Then call `list_prefix(handle, prefix, continuation=None)`.

- `prefix` must be a literal S3 prefix that ends with `/` and falls inside the grant.
- The tool returns a JSON object with `keys` (a list of object keys) and `next` (a continuation token or `null`).
- Pass `next` as `continuation` to get the next page.

For both `read_object` and `list_prefix`, the host checks the handle, scope, and expiry time. The host then calls S3 with the stage-3 credentials for that handle. If the MCP server restarts, live handles do not work. Task limits, audit history, and capacity reservations stay in SQLite.

## Audit and close a task

Inspect the local audit log or close a task from the trusted host:

```sh
uv run narrowkey audit investigate-42
uv run narrowkey close investigate-42
```

### Audit log format

`narrowkey audit` prints JSON lines. First it prints each credential attempt, then it prints each denied request.

Each attempt record shows these fields:

- Attempt description (`task:<id>:grant:<n>`) and issuer key ID.
- Scope, policy decision, policy digest, and expiry time.
- Status (`pending`, `unknown`, `issued`, or `failed`) and issued access key ID when known.

If an STS call times out, the attempt stays `pending` until its requested expiry time. After expiry, its status changes to `unknown`. An `unknown` attempt still counts against `max_grants` and `max_targets`, even after a restart. Only a known STS failure releases capacity.

Each denied request shows `"status": "denied"`, a timestamp (`at`), `scope` when valid, optional `detail`, and `stage`:

| Stage | Cause |
|---|---|
| `task` | Task is closed or past its deadline. |
| `policy` | Scope is not covered by policy or matches a `deny` rule. |
| `limits` | Task reached `max_grants` or `max_targets`. |
| `approval` | Human or reviewer model did not approve the request. |
| `issuance` | AWS STS rejected the call (error code is in `detail`). |
| `stale` | Policy or task history changed during review. |
| `grant` | Handle is unknown or expired, or the path is outside the grant. |
| `s3` | AWS S3 rejected the call or encryption is not `AES256`. |

Denied requests do not count against task limits.

### Close a task

`narrowkey close` permanently stops new grants for the task. Grants that the broker already issued can stay valid until they expire.

If you suspect compromised credentials, follow the emergency revoke steps in [Technical specification](spec.md#audit-and-emergency-credential-revoke).
