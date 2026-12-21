# Development and testing

This guide explains how to run offline tests, commit checks, live AWS tests, and live reviewer tests.

## Offline tests and static checks

Use a POSIX host with [uv](https://docs.astral.sh/uv/). The offline suite uses botocore `Stubber` and fake reviewer responses. It needs no AWS credentials.

Install locked dependencies and run the checks:

```sh
uv sync --locked
uv run pytest
uv run ruff check
uv run ruff format --check
uv run ty check
uv run bandit -c pyproject.toml -r src tests
uv run rumdl check .
uv run rumdl fmt --check .
uv run vale docs
```

### Docker sandbox test

To run the optional Docker sandbox test, set `NARROWKEY_TEST_IMAGE` to a local Python image:

```sh
NARROWKEY_TEST_IMAGE=python:3.12-slim-bookworm uv run pytest tests/test_server.py
```

This test starts the sandboxed container without AWS credentials, runs an MCP handshake, and checks network and host controls.

## Commit checks and CI

Install the Git pre-commit hook once per clone:

```sh
uv run --locked pre-commit install --allow-missing-config
```

Run all checks manually against all files:

```sh
uv run --locked pre-commit run --all-files --show-diff-on-failure
```

The pre-commit hook runs nine checks and does not edit files:

- Ruff lint (`ruff check`)
- Ruff format check (`ruff format --check`)
- Type check (`ty check`)
- Bandit security scan (`bandit -c pyproject.toml -r src tests`)
- Markdown lint (`rumdl check .`)
- Markdown format check (`rumdl fmt --check .`)
- Docs ASD-STE100 check (`vale docs`)
- Offline test suite (`pytest`, which also checks doc JSON examples and links)
- Dependency audit (`uv audit --locked`)

Locally, three hooks run only when related files change:

- Markdown checks run when you stage a Markdown file or `pyproject.toml`.
- Vale runs when you stage a file in `docs/`, `.vale.ini`, or `.vale/`.
- `uv audit --locked` runs when you stage `pyproject.toml` or `uv.lock`, and needs network access to query the OSV database.

GitHub Actions runs all nine checks on each pull request, push to `main`, and manual run.

## Live AWS tests

[`tests/test_live_aws.py`](../tests/test_live_aws.py) checks that AWS enforces Narrowkey grants. It tests that AWS denies reads of other objects, wider list requests, writes, copies, deletes, and bucket changes. It also checks that AWS denies `sts:AssumeRole` and `sts:GetScopedCredentials`, and that grants expire.

If the live AWS environment variables are not set, `pytest` skips these tests.

### Deploy the test account stack

Deploy [`infra/aws/test-account.yaml`](../infra/aws/test-account.yaml) in a dedicated AWS test account that contains no real data:

```sh
aws cloudformation deploy --stack-name narrowkey-test --region <region> \
  --template-file infra/aws/test-account.yaml --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides BudgetEmail=<email>
```

The stack creates four resources:

- An SSE-S3 test bucket (`narrowkey-test-<account>-<region>`).
- A GitHub Actions OIDC provider and CI role (`narrowkey-test-ci`).
- A canary role (`narrowkey-test-canary`) with no permissions that tests try to assume.
- A monthly AWS Budgets cost alert.

### Run live AWS tests locally

Authenticate an AWS profile that gives temporary credentials (for example, with `aws login` or `aws sso login`). The parent profile must have permission for each action that scoped grants must deny. Each denial then proves that AWS enforced the scoped policy.

Run the live AWS suite:

```sh
NARROWKEY_AWS_PROFILE=<profile> NARROWKEY_AWS_REGION=<region> \
NARROWKEY_AWS_BUCKET=narrowkey-test-<account>-<region> uv run pytest -m aws -v
```

### Run live AWS tests in CI

In GitHub Actions, the `aws` job runs after the `check` job on pushes to `main` and on manual workflow runs. It runs in the protected `aws` environment, which deploys only from `main`.

Set these environment variables in the GitHub `aws` environment from the CloudFormation stack outputs:

- `AWS_ROLE_ARN` — output `CiRoleArn`.
- `AWS_REGION` — stack deployment region.
- `AWS_TEST_BUCKET` — output `Bucket`.

For a fork, pass the `GitHubRepository` stack parameter in `owner@ownerId/repo@repoId` format. GitHub puts these immutable IDs in the OIDC `sub` claim.

## Live reviewer tests

[`tests/test_live_review.py`](../tests/test_live_review.py) tests a candidate OpenRouter model against fixed requests. Those requests contain necessary access, wide requests, and prompt injections. A model passes only if it approves the necessary requests and does not approve the rest.

Run the live reviewer suite before you use a model for `reviewer_model`:

```sh
OPENROUTER_API_KEY=<key> NARROWKEY_REVIEW_MODEL=vendor/model uv run pytest -m review
```

If `OPENROUTER_API_KEY` or `NARROWKEY_REVIEW_MODEL` is not set, `pytest` skips these tests.
