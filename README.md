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
4. **AWS enforces the grant.** Approved grants are read-only or list-only, cover only that exact object or prefix, and expire within five minutes. The agent never sees AWS keys—it calls Narrowkey's MCP tools, and Narrowkey reads S3 on the host using the scoped credentials.
5. **Everything is logged.** Narrowkey records every grant attempt and refusal locally, and lets you close a task immediately to block further access.

## Current status

**Experimental.** Narrowkey currently supports read and list access on SSE-S3 buckets only (no KMS, writes, or deletes). Live AWS tests cover S3 read/list enforcement and expiry, while live deletion and emergency revocation tests remain planned. Do not use Narrowkey to protect production data yet.

## Documentation

All technical documentation lives in `docs/` (written in ASD-STE100 Simplified Technical English):

- [Setup and usage](docs/usage.md) — host configuration, policies, tasks, sandboxed agent runs, MCP tools, audit logs, and closing tasks.
- [Technical specification](docs/spec.md) — scope discovery, decision rules, three-stage AWS STS scoping, sandbox boundaries, emergency revocation, and acceptance criteria.
- [Development and testing](docs/testing.md) — offline test suite, commit checks, CI, live AWS enforcement tests, and live reviewer model checks.
