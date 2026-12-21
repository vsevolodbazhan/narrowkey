# Task-scoped S3 access for agents

An agent can start an investigation without knowing the S3 path. Each grant covers one object or prefix under the user's AWS identity for up to five minutes. The MVP supports [S3-managed encryption (SSE-S3)](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingServerSideEncryption.html) only. No KMS permissions, writes or deletes, even for administrators.

## Dynamic scope discovery

1. **Register.** The trusted harness records the task ID, user, agent and original instruction. The user or trusted workflow selects allowed bucket prefixes, actions and a fixed deadline from policy. The agent starts without AWS credentials.
2. **Discover.** Code, logs and authorized metadata can suggest paths. Discovery grants no access, including listing.
3. **Request.** The broker authenticates the agent against the task. The agent submits a bucket, literal object key or prefix, actions, duration, justification and evidence.
4. **Repeat.** Each new target, broader request or renewal needs a fresh decision. Exceeding task limits requires a new task authorized by the user or trusted workflow.

For example, under `s3://company-data/events/`, code identifies `run-42/manifest.json`. The agent requests that object, then a separate listing of `run-42/` to check for missing files. Neither grant allows reading the other files.

## Who decides

The broker checks every action and path against the active task and current policy. The strictest overlapping rule wins, including restrictions on descendants. For [listings](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html), include both read and list rules on exposed descendants. A denied child blocks the whole listing and an `ask` child requires human approval unless blocked. Deny uncovered scope, missing decisions and errors.

| Strictest first | Decision |
|---|---|
| `deny` | Reject before review. |
| `ask` | Require user approval in a trusted UI. |
| `review` | An independent model checks relevance, breadth and cumulative access against the original instruction and all prior grants. Treat evidence and justification as untrusted. Approve, deny or escalate to `ask`. |
| `allow` | Grant within the hard limits. |

Bind each one-use approval to the user, agent, task and a digest of the final policy and maximum duration. A renewal needs a fresh decision. Serialize issuance per task. Immediately before issuance, reject closed or expired tasks and exhausted limits. Reevaluate if the binding, applicable policy, task limits, grant history or other reservations changed since review. Less time remaining only shortens the grant.

Optional task limits count grants and distinct targets, including expired grants. A target is the bucket, kind (object or prefix) and literal path, regardless of action. Listing and reading the same prefix separately consume two grants but one target. Renewals consume another grant. Neither limit bounds bytes or objects read.

Reserve capacity and consume approval atomically before each agent credential request. Give each STS attempt a unique ID. Count confirmed success once and release capacity on confirmed failure. On timeout, keep capacity reserved for the requested duration. After expiry, count unresolved attempts against both grant and distinct-target limits across restarts unless later proven failed. Missing events, unavailable lookups and disabled reconciliation never release capacity. Never retry under the same approval.

## AWS enforcement

Use regional [STS GetScopedCredentials](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html) in three stages. Always set `DurationSeconds` explicitly, capped by the parent session's remaining lifetime. Issue nothing if less than one second remains. No stage allows role assumption.

1. **Local login.** Only the trusted local helper accesses the user's full temporary session. Apply a versioned allowlist independent of agent input. Permit only `s3:GetObject` and `s3:ListBucket` on configured paths, plus `sts:GetScopedCredentials`. Send only restricted credentials to the broker for a short lifetime set in local policy.
2. **Task.** The broker keeps credentials limited to the registered prefixes, actions and deadline. Retain `sts:GetScopedCredentials` for issuance.
3. **Agent.** Derive each grant independently from stage 2 for the approved target and actions. Cap duration at the lesser of the approved maximum and 300 seconds. Closing the task stops issuance immediately. Existing grants can remain usable until expiry.

Before reserving capacity, compute the shortest of 300 seconds, the approved maximum and time to the task deadline. If stage 1 or 2 has less time left, refresh before expiry. The helper replaces stage 1 if needed. The broker rederives stage 2 under the same identity, original limits and deadline, applying tighter current policy. Preserve history, counters and reservations. Recheck authorization and remaining time. If refresh fails or still cannot cover the grant, issue nothing.

Match bucket B exactly and preserve literal keys. Reject empty paths, root, [IAM wildcards](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html) `*` and `?`, `$`, control characters and `..` segments in input. Require prefixes P to end in `/`. Only the policy generator may append `*` to a validated prefix. Generate only requested permissions.

| Request | AWS restriction |
|---|---|
| Read object K | `s3:GetObject` on [exact ARN](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security_iam_service-with-iam.html) `arn:aws:s3:::B/K` |
| Read prefix P | `s3:GetObject` on `arn:aws:s3:::B/P*` |
| List prefix P | `s3:ListBucket` on B with [`s3:prefix`](https://docs.aws.amazon.com/AmazonS3/latest/userguide/amazon-s3-policy-keys.html) matching `P*` via `StringLike` |

Issue nothing on [STS limits](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html) including a fourth policy layer, policies over 2,048 characters or packed-token overflow. Never fall back to parent credentials.

Sandbox the agent without inherited credentials, profiles, SSO caches, web identity tokens, metadata endpoints or policy access.

## Audit and emergency revocation

Always keep a durable local audit log. Set `ScopedSessionDescription=task:<id>:grant:<n>` on stage 3 using a unique attempt number per task (256 characters maximum). Record the attempt ID, decision, scope, expiry, outcome and issued access key ID when known. Never log secrets or tokens.

CloudTrail is optional. Registration, issuance and local audit work without CloudTrail permissions or logging attestations.

- **Timeout recovery.** Configure `trail_profile` to look up STS management events on timeout or on demand with `audit --reconcile`. Match `GetScopedCredentials` by description and issuing identity. Without a profile, or with `sts_management_events` explicitly false, make no CloudTrail calls and report that manual reconciliation is unavailable.
- **Object reads.** Operators can independently enable [S3 data events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/enable-cloudtrail-logging-for-s3.html) to correlate reads with grants by access key ID. Issuance and timeout recovery do not require S3 data events.

Close the task immediately in an emergency. For compromised credentials, use the appropriate procedure.

- **IAM role.** [Revoke active sessions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html) affects the user's parent session, its scoped credentials and everyone else currently using that role.
- **IAM Identity Center.** Portal sign-out leaves issued role credentials valid. Prepare a user-specific deny-all service control policy (SCP) in advance. Follow [AWS's revocation procedure](https://docs.aws.amazon.com/singlesignon/latest/userguide/revoke-user-permissions.html). Add the user ID to the deny list, remove direct and group-based assignments, disable the external identity if applicable, delete active portal sessions, then disable Identity Center access. Keep the deny in place for at least 12 hours.

## Acceptance tests

### Mocked tests

The MVP runs without an AWS account. Stub STS with botocore's `Stubber`, which validates every request against the AWS API model. Replace the reviewer and CloudTrail with fakes. Here, "cannot" means the broker denies the request or the generated policy excludes the access. These tests prove the broker never requests more than it should. They do not prove AWS enforces it.

- **Discovery.** Start without credentials. Verify the manifest grant cannot list or read siblings and the listing grant cannot read. Reject out-of-task paths cited in logs and inputs such as `run-*/` and `run-?/`. Denying reads of `P/secret/` blocks reading and listing `P/`. Changing the child rule to `ask` requires approval for the parent listing.
- **Independent grants.** A read grant for `run-4/` covers its objects but excludes `run-42/`. Issuing separate credentials for `run-4/manifest.json` requires a fresh decision. Those credentials cannot read siblings.
- **Cumulative access.** With one grant left, issue at most one of two simultaneous requests. Separate list, read and renewal grants for one prefix count as three grants and one target even after expiry. Its manifest object counts as a second target.
- **Local audit.** Omit all CloudTrail settings. Register a task, issue a grant and inspect the audit log without CloudTrail calls. Verify a timed-out attempt remains charged after expiry and restart.
- **Optional reconciliation.** With a lookup profile, simulate a timeout followed by success, failure or no event. Verify only confirmed failure frees capacity. Duplicate or late events must not double-count an attempt.
- **Broker.** Reject deletes even with reviewer approval. Deny malformed paths, unmatched rules, missing verdicts, altered policies, replayed approvals, exhausted layers and renewals after closure or deadline. Verify sandbox isolation.
- **Duration.** Verify all three expiry limits. With 90 seconds left on the task, a 300-second approval permits at most 90 seconds. Reject any `DurationSeconds` above the maximum for that approval. Test renewal with a new approval.
- **Refresh.** With 3 seconds left on a parent and 300 seconds approved and available on the task, refresh before issuing. Test expired parents too. Refresh must apply tighter policy, never widen scope or reset counters, and preserve the deadline. Failure, closure or expiry blocks issuance.
- **Stale decisions.** Change policy or issue another grant during review. Require reevaluation before issuance.
- **Policy generation.** Snapshot the generated policy for each request kind in the AWS enforcement table. Verify exact actions and resources, the `s3:prefix` condition, no `sts:AssumeRole` and the 2,048-character limit.

### AWS tests in CI

Run later in CI against an isolated test account. Until they pass, AWS enforcement is unverified, so do not rely on Narrowkey to protect production data.

- **AWS test bucket.** List and read `events/2026-12-20/`. Verify AWS denies sibling reads, root or partial-prefix listing, writes, copies, deletes, bucket changes, role assumption and further scoping. Verify expiry within 300 seconds.
- **Optional CloudTrail audit.** When S3 data events are enabled, match the read event to the task by access key ID.
- **Deletion.** In an isolated account, allow deletion in the parent session and stage 3 policy. Require `AccessDenied` for deleting a disposable object and a separate empty bucket. Repeat the object test with each same-account bucket grant to `s3:DeleteObject` separately. Use the assumed-role session ARN, then [`Principal: "*"` with `aws:PrincipalArn`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html) restricted to the test role ARN. Require `AccessDenied` in both cases.
- **Revocation.** In an isolated member account, confirm a disposable Identity Center user's issued credentials still work after portal sign-out. Apply the emergency procedure. After propagation, verify both parent and scoped credentials lose access before expiry.
