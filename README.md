# Narrowkey

Narrowkey gives an agent up to five minutes of read or list access to one S3 object or prefix. The trusted host narrows the user's temporary session through three regional [STS GetScopedCredentials](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html) calls. Only the final session can serve an agent request.

**Experimental.** The [MVP spec](docs/spec.md) defers real AWS enforcement, expiry and revocation tests to an isolated CI account. Do not use this to protect production data.

## Try it offline

Use a POSIX host with [uv](https://docs.astral.sh/uv/). The tests use botocore Stubber and fake reviews. The optional Docker test uses an already installed Python image, runs an MCP handshake and checks isolation without AWS credentials.

```sh
uv sync --locked
uv run pytest
NARROWKEY_TEST_IMAGE=python:3.12-slim-bookworm uv run pytest tests/test_server.py
uv run ruff check
uv run ruff format --check
uv run ty check
uv run bandit -c pyproject.toml -r src tests
```

## Commit checks

Install the Git hook once per clone and run the same checks as CI with these commands.

```sh
uv run --locked pre-commit install --allow-missing-config
uv run --locked pre-commit run --all-files --show-diff-on-failure
```

The hook runs Ruff lint and formatting checks, ty, Bandit and pytest without rewriting files. When `pyproject.toml` or `uv.lock` is staged, it also runs `uv audit --locked`, which needs network access to the OSV vulnerability database. CI runs all six checks on pull requests and pushes to `main`.

## Live AWS tests

[`tests/test_live_aws.py`](tests/test_live_aws.py) checks that AWS enforces the issued grants: sibling reads, broader listings, writes, copies, deletes, bucket changes, role assumption and further scoping are denied, and grants expire. It runs against a dedicated test account created from [`infra/aws/test-account.yaml`](infra/aws/test-account.yaml), which holds only test fixtures. The stack creates a test bucket with SSE-S3, a GitHub OIDC role, a role with no permissions that the tests try to assume, and a monthly budget alert.

```sh
aws cloudformation deploy --stack-name narrowkey-test --region <region> \
  --template-file infra/aws/test-account.yaml --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides BudgetEmail=<email>

NARROWKEY_AWS_PROFILE=<profile> NARROWKEY_AWS_REGION=<region> \
NARROWKEY_AWS_BUCKET=narrowkey-test-<account>-<region> uv run pytest -m aws -v
```

The profile is the parent identity and needs temporary credentials, for example from `aws login` or `aws sso login`. It must be allowed everything the tests expect grants to be denied, so each denial proves the scoping. Without these variables the tests are skipped.

In CI, the `aws` job runs after the checks on pushes to `main` and on manual runs. It assumes the stack's CI role with a GitHub OIDC token, and only from the `aws` environment, which deploys only from `main`. Set the environment variables `AWS_ROLE_ARN`, `AWS_REGION` and `AWS_TEST_BUCKET` from the stack outputs. For a fork, set the stack's `GitHubRepository` parameter to `owner@ownerId/repo@repoId`, the form GitHub uses in the OIDC `sub` claim.

## Configure a trusted host

Use one private local directory per broker, by default `~/.narrowkey` (override with `--home`). Keep its policy, SQLite database and lock files together. Only the trusted harness may run the CLI, select a task and agent, or edit these files. The broker uses local file locks across processes.

Configure a named AWS profile with refreshable temporary credentials and a known expiration. It needs permission to scope credentials and to perform the allowed S3 actions. Use SSE-S3 buckets in the selected commercial AWS region.

Create `~/.narrowkey/policy.json` with your profile, region and paths.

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

The local helper independently reads the versioned `local` allowlist. It returns only first-stage credentials. The broker reloads the policy for every grant. Replace the file atomically when updating it. Overlapping rules use the strictest decision, in order of `deny`, `ask`, `review`, `allow`. Listings also respect read restrictions on exposed keys.

- `ask` requires a one-use confirmation on the host's controlling terminal. No terminal means no approval.
- `review` requires a top-level `reviewer_model`, an [OpenRouter](https://openrouter.ai/models) model ID such as `vendor/model`, and host `OPENROUTER_API_KEY`. The independent reviewer receives the instruction, request, evidence, generated policy and prior attempts. Narrowkey asks OpenRouter to route only to providers that support structured output and do not collect request data. Use this mode only if that information may be sent to OpenRouter and the selected provider. It may escalate to `ask`. Check a model before relying on it with `OPENROUTER_API_KEY=… NARROWKEY_REVIEW_MODEL=vendor/model uv run pytest -m review`, which sends a few fixed requests, including prompt injections, and expects only the necessary ones to be approved.

## Register and run

Save a trusted `task.json`. Replace `user` with the exact calling session ARN and choose a short, fixed deadline with an explicit time zone. Task IDs cannot be reused. Both limits are optional and count expired grants too.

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

```sh
uv run narrowkey register task.json
uv run narrowkey run investigate-42 reader my-local-image -- /app/mcp-client
```

Supply a trusted local image containing `/usr/bin/env` and a client that speaks newline-delimited MCP JSON-RPC on stdout and reads responses from stdin. Keep credentials, policies and caches out of the image. The container has no network or host mounts, runs as UID 65534 with a read-only root and uses a temporary home. Send diagnostics to stderr. The launcher escapes and labels them on the host.

An AI agent needs to reach its model API. Allow exactly those hosts and pass the agent's API key by name.

```sh
uv run narrowkey run investigate-42 reader my-agent-image \
  --allow-host openrouter.ai --pass-env OPENROUTER_API_KEY -- /app/agent
```

The container then joins an internal Docker network with no route out. Its only exit is a proxy container, which tunnels HTTPS (`CONNECT` to port 443) to the allowed hosts and refuses everything else, including any host that resolves to a private, loopback, link-local or metadata address. The agent finds the proxy in `HTTPS_PROXY`. The proxy runs `python3` from the agent image, or from `--proxy-image`. `--pass-env` copies a variable from the host environment without putting its value on a command line, and refuses AWS, proxy, `HOME` and `PATH` variables. Whatever the agent sends to an allowed host leaves the sandbox, so allow only the model API.

For an existing isolated harness, start `uv run narrowkey serve investigate-42 reader` on the trusted host. Possession of the private stdio channel authenticates the agent. Never let the agent launch the server, choose the CLI arguments or share the pipe with another task.

After MCP initialization, call `request_access` with these tool arguments.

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

Use the returned connection-local `handle` with `read_object(handle, key, offset=0)` for up to 1 MiB of base64 data. Request a separate `prefix` grant ending in `/` with action `list` for `list_prefix(handle, prefix, continuation)`. Pass the previous page's `next` value to continue. The host checks each operation and uses the matching stage-three credentials. The agent receives no AWS secrets. A restart loses live handles and retains task limits, history and reservations.

## Audit and close

```sh
uv run narrowkey audit investigate-42
uv run narrowkey close investigate-42
```

The local audit log records credential attempts and outcomes, followed by refused requests. A refusal has `"status": "denied"`, its time, the requested scope when it is valid, and the stage that refused it: `task` (closed or past its deadline), `policy` (uncovered or denied), `limits`, `approval`, `issuance` (STS refused, with the error code), `stale` (policy or history kept changing), `grant` (a read or listing outside its grant, with an expired handle or an unknown one) or `s3` (S3 refused, with the error code). Refusals never count against limits. On timeout, the attempt stays pending for the requested duration. After expiry its status becomes `unknown` and it still counts against grant and target limits, even after a restart. Only confirmed failure releases capacity.

Closing blocks new grants immediately. Existing grants can survive until expiry. For compromised sessions, follow the [emergency revocation procedure](docs/spec.md#audit-and-emergency-revocation).
