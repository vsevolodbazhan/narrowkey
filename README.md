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

Narrowkey gives AI agents short-lived, narrow read access to Amazon S3—without handing them broad AWS credentials up front.

## Why Narrowkey exists

When an AI agent investigates an incident or analyzes data, you rarely know in advance which exact S3 files it will need. Giving the agent your full AWS session or a broad bucket role creates an obvious blast radius: a prompt injection or a bad guess can expose unrelated data or modify resources.

Narrowkey sits between your AWS identity and a sandboxed agent. Instead of starting with credentials, the agent starts with none and asks for access one S3 object or prefix at a time as it discovers what it needs.

## How it works

1. **You set the outer boundary.** You register a task with allowed S3 prefixes, a fixed deadline, and optional grant limits.
2. **The agent requests access as it works.** When the agent needs to list a prefix or read a file, it asks Narrowkey and explains why.
3. **Policy decides.** Depending on your rules for that path, Narrowkey allows the request, denies it, asks you to confirm in your terminal, or asks an independent reviewer model to judge whether the request fits the task.
4. **AWS enforces the grant.** Approved grants are read-only or list-only, cover only that exact object or prefix, and expire within five minutes. Narrowkey hands the agent only those short-lived scoped credentials, and the agent reads S3 directly with its normal tools.
5. **Everything is logged.** Narrowkey records every grant attempt and refusal locally, and lets you close a task immediately to block further access.

## Example

Suppose you ask an AI agent to find why yesterday's ETL job (run 42) is missing output files. The files live in an S3 bucket alongside unrelated days and a sensitive `secret/` folder. You do not know in advance which exact files the agent will need, and you do not want to hand it broad, long-lived AWS credentials.

With Narrowkey, you set a boundary—read and list under `events/`, `events/secret/` blocked, a 30-minute deadline, and a limit of a few grants—and start the agent with **no AWS credentials**.

1. While reading job logs, the agent sees a reference to `events/run-42/manifest.json` and asks Narrowkey for 60 seconds of read access to that single file, explaining why.
2. Narrowkey checks your rules and sends the request, the original task, and prior grants to an independent AI reviewer.
3. The reviewer approves the narrow request (or escalates to your terminal if unsure). Narrowkey gets a 60-second AWS credential scoped to that one file and hands it to the agent, which reads the file directly from S3.
4. Next, the agent asks to list `events/run-42/` to spot the missing files. If a prompt injection or bad guess makes it ask for `events/secret/` or the whole bucket, Narrowkey blocks it immediately—and AWS itself enforces that no grant can read outside its path, write, or delete.
5. Every attempt and refusal is logged locally. When the investigation finishes, you close the task to stop any further access.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#0066CC", "primaryTextColor": "#F8F9FB", "primaryBorderColor": "#1A1A2E", "lineColor": "#FF6B35", "actorBkg": "#0066CC", "actorBorder": "#1A1A2E", "actorTextColor": "#F8F9FB", "actorLineColor": "#0066CC", "signalColor": "#FF6B35", "signalTextColor": "#1A1A2E"}}}%%
sequenceDiagram
    participant User
    participant Agent
    participant Narrowkey
    participant Reviewer as AI reviewer
    participant AWS

    User->>Narrowkey: Set task boundary
    Agent->>Narrowkey: Request one file
    Narrowkey->>Reviewer: Review request
    Reviewer-->>Narrowkey: Approve
    Narrowkey->>AWS: Get short-lived grant
    AWS-->>Narrowkey: Scoped credentials
    Narrowkey-->>Agent: Return credentials
    Agent->>AWS: Read file from S3
    AWS-->>Agent: File contents
```

For full configuration files and CLI commands, see [Setup and usage](docs/usage.md).

## Current status

**Experimental.** Narrowkey currently supports read and list access on SSE-S3 buckets only (no KMS, writes, or deletes). Live AWS tests cover S3 read/list enforcement and expiry, while live deletion and emergency revocation tests remain planned. Do not use Narrowkey to protect production data yet.

## Documentation

All technical documentation lives in `docs/` (written in ASD-STE100 Simplified Technical English):

- [Setup and usage](docs/usage.md) — host configuration, policies, tasks, sandboxed agent runs, MCP tools, audit logs, and closing tasks.
- [Technical specification](docs/spec.md) — scope discovery, decision rules, three-stage AWS STS scoping, sandbox boundaries, emergency revocation, and acceptance criteria.
- [Development and testing](docs/testing.md) — offline test suite, commit checks, CI, live AWS enforcement tests, and live reviewer model checks.
- [Releases](docs/releasing.md) — versioning, release pull requests, and publishing to PyPI.
