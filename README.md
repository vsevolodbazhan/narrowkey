<p align="center">
    <img src="assets/logo/narrowkey-banner-2400-760.png" alt="Narrowkey Logo" width="100%">
    <br>
    Task-scoped, short-lived AWS credentials for AI agents.
</p>

# Narrowkey

[![CI](https://github.com/vsevolodbazhan/narrowkey/actions/workflows/ci.yml/badge.svg)](https://github.com/vsevolodbazhan/narrowkey/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.15%2B-0066CC)
![Package manager](https://img.shields.io/badge/package%20manager-uv-de5fe9)
![Linter](https://img.shields.io/badge/linter-ruff-d7ff64)
![Type checker](https://img.shields.io/badge/type%20checker-ty-0066CC)
![Security](https://img.shields.io/badge/security-bandit-FF6B35)
![License](https://img.shields.io/badge/license-Apache--2.0-1A1A2E)

Narrowkey gives AI agents short-lived, narrow AWS access, without handing them your AWS session.

> [!WARNING]
> **Current limitations:** Narrowkey runs locally as your OS user on macOS and Linux. Other apps running as your user can still read local files, reach your AWS profile cache, or interfere with approvals. Do not use Narrowkey to protect production data yet.

## Why Narrowkey exists

When an AI agent investigates an incident or analyzes data, you rarely know in advance which AWS resources it will need. Giving the agent your full AWS session creates an obvious blast radius: a prompt injection or a bad guess can expose unrelated data or change resources.

Narrowkey sits between your AWS profile and the agent. The agent starts with no credentials and asks for exact IAM permissions as it discovers what it needs.

## How it works

1. **The agent proposes a task.** A task has a goal and the IAM permissions that the work can need. You approve or decline it in the conversation.
2. **The agent requests access as it works.** Each request names exact actions and resources inside the task, with a reason.
3. **Policy decides.** By default Narrowkey asks you each time. Custom rules can allow routine access automatically or block it.
4. **AWS enforces the grant.** Narrowkey gets scoped credentials from AWS STS for only the approved permissions, for at most five minutes. The agent runs its normal AWS CLI or SDK command through `narrowkey exec`.
5. **Everything is logged.** Narrowkey records each request, decision and grant locally. Close a task or lock Narrowkey to stop new grants immediately.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/diagram-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/diagram-light.svg">
    <img alt="How Narrowkey brokers scoped AWS access" src="assets/diagram-light.svg">
  </picture>
</p>

## Example

Suppose you ask an agent to find why yesterday's ETL job is missing output files in S3. The bucket also holds unrelated days and a sensitive `secret/` folder.

1. The agent proposes a task: read and list objects under `events/` until a deadline. You approve it.
2. The job log mentions `events/run-42/manifest.json`. The agent asks to read that one object for 60 seconds and explains why.
3. You accept. The agent reads the manifest with `aws s3 cp` through the grant, and Narrowkey keeps the AWS keys out of the conversation.
4. Next, the agent asks to list `events/run-42/`. If a prompt injection makes it ask for `secret/`, Narrowkey refuses: the request is outside the task. A grant for one object cannot read another object, write or delete, because AWS enforces its scope.
5. When the investigation ends, you close the task.

## Get started

Narrowkey runs as a local service on macOS or Linux. It needs Python 3.15, [uv](https://docs.astral.sh/uv/), and an AWS profile that uses AWS browser login or IAM Identity Center. Choose a profile with only the permissions you need.

```sh
uv tool install narrowkey
narrowkey setup
```

For a new profile, install AWS CLI v2 and choose **AWS access portal (SSO)** for IAM Identity Center or **AWS console** for browser login. You can also select an existing profile.

Setup signs in to AWS, starts the service, and connects your agents, such as Claude Code, Codex, Gemini CLI, OpenCode, T3 Code, and Claude Desktop. It can also move the AWS profile out of `~/.aws/config` so agents do not pick it up directly through the AWS CLI.

To upgrade later, run `uv tool upgrade narrowkey`, then run `narrowkey setup` again to restart the service. To undo setup, run `narrowkey uninstall`. It removes the service, managed MCP entries and skills, and restores a moved AWS profile. See [Setup and usage](docs/usage.md#upgrade-and-uninstall) for details.

The Docker launcher from v0.1 is not part of v0.2. To keep using it, pin `narrowkey==0.1.*` and see the [v0.1 documentation](https://github.com/vsevolodbazhan/narrowkey/tree/v0.1.0#readme).

## Documentation

All technical documentation lives in `docs/` (written in ASD-STE100 Simplified Technical English):

- [Setup and usage](docs/usage.md): installation, setup, approvals, tasks, grants, unlocks, audit, custom rules, and uninstall.
- [Technical specification](docs/spec.md): design, threat model, IAM policy generation, AWS enforcement, and release checks.
- [Development and testing](docs/testing.md): running from a checkout, offline test suite, commit checks, CI, and live AWS enforcement tests.
- [Releases](docs/releasing.md): versioning, release pull requests, and publishing to PyPI.
