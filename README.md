# Narrowkey

Task-scoped, short-lived AWS credentials for AI agents.

An agent asks for access to a specific S3 object or prefix for the task it is working on. Narrowkey checks the request against your policy and, optionally, an independent reviewer model, then issues credentials narrowed from your own AWS session with [STS GetScopedCredentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html). The credentials expire within minutes and never exceed what the task needs.

Early design stage. Nothing works yet. See the [spec](docs/spec.md).

## Development

Requires [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run pytest
uv run ruff check
uv run ty check
```

Tests run against mocks and need no AWS account. Tests against real AWS will run in CI later.
