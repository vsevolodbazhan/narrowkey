# Technical specification

This document defines the security model, credential flow, and acceptance tests for Narrowkey.

Narrowkey gives an agent read or list access to one S3 object or prefix under a user AWS identity. Each grant expires in at most five minutes. Narrowkey supports [S3-managed encryption (SSE-S3)](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingServerSideEncryption.html) only. Narrowkey does not grant KMS permissions, writes, or deletes, even for administrators.

## Dynamic scope discovery

An agent can start a task before it knows the exact S3 paths. Narrowkey controls discovery in four steps:

1. **Register.** The trusted harness records the task ID, user ARN, agent name, and original instruction. The user or trusted workflow selects allowed bucket prefixes, actions, and a fixed deadline from policy. The agent starts with no AWS credentials.
2. **Discover.** Code, logs, and authorized metadata can name S3 paths. Discovery grants no S3 access, and does not grant list access.
3. **Request.** The broker authenticates the agent against the task. The agent sends a bucket, a literal object key or prefix, actions, duration, justification, and evidence.
4. **Repeat.** Each new target, wider request, or renewal needs a new decision. If the task reaches its limits, the user or trusted workflow must register a new task.

For example, under `s3://company-data/events/`, application code names `run-42/manifest.json`. The agent requests read access to that object. Next, the agent requests list access on `run-42/` to check for missing files. Neither grant allows the agent to read other files in `run-42/`.

## Decision model

The broker checks each action and path against the active task and the current policy. If two or more rules match the target or its child paths, the strictest rule wins.

For [S3 list operations](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html), the broker checks both `read` and `list` rules on exposed child paths. A `deny` rule on a child path blocks the full list request. If no `deny` rule blocks it, an `ask` rule on a child path needs human approval.

The broker denies any uncovered scope, missing decision, or error.

| Priority (strictest first) | Decision | Behavior |
|---|---|---|
| 1 | `deny` | Reject the request before review. |
| 2 | `ask` | Ask the user to approve in a trusted terminal. |
| 3 | `review` | An independent model checks relevance, scope width, and total access against the instruction and previous grants. The model treats justification and evidence as untrusted text. The model returns `allow`, `deny`, or `ask`. |
| 4 | `allow` | Issue a grant within the hard limits. |

### Approval binding and serialization

Each approval works once. The broker binds each approval to:

- The user ARN, agent name, and task ID.
- A SHA-256 digest of the final IAM policy document and maximum duration.

A renewal always needs a new decision.

The broker serializes grant requests per task. Immediately before the broker calls STS, it checks these conditions:

- Reject the request if the task is closed, past its deadline, or at its limits.
- Evaluate the request again if the approval binding, applicable policy, task limits, grant history, or active reservations changed during review.
- Shorten the grant duration if less time remains before the task deadline.

### Task limits and capacity reservation

Optional task limits bound total grants (`max_grants`) and different targets (`max_targets`). Both counters include expired grants.

A target consists of a bucket, a kind (`object` or `prefix`), and a literal path. The action does not change the target. For example:

- A list grant and a read grant on the same prefix use two grants and one target.
- A renewal on the same prefix uses another grant and no additional target.
- A grant on an object inside that prefix uses a second target.

Limits do not bound the number of bytes or objects that an agent reads.

Before each agent STS request, the broker reserves capacity and marks the approval as used in one atomic operation. Each STS attempt gets a unique ID.

- On known STS success, the broker counts the attempt once.
- On known STS failure, the broker releases the reserved capacity.
- On STS timeout, the broker keeps capacity reserved until the requested expiry time. After expiry, the attempt status changes to `unknown`. It still counts against `max_grants` and `max_targets` across restarts.
- Do not retry STS under the same approval.

## How AWS enforces grants

Narrowkey calls regional [STS GetScopedCredentials](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html) in three stages. Each call sets `DurationSeconds` in the request and caps it by the parent session time left. If less than 1 second remains, the broker issues nothing. No stage allows `sts:AssumeRole`.

1. **Stage 1 (local login).** Only the trusted local helper reads the full temporary AWS session of the user. The helper applies a versioned allowlist that does not depend on agent input. The policy allows only `s3:GetObject` and `s3:ListBucket` on configured paths, plus `sts:GetScopedCredentials`. The helper sends only the stage-1 credentials to the broker for a short lifetime set in local policy.
2. **Stage 2 (task).** The broker derives task credentials limited to the registered task prefixes, actions, current policy restrictions, and task deadline. Stage 2 keeps `sts:GetScopedCredentials` so the broker can issue stage-3 grants.
3. **Stage 3 (agent grant).** The broker derives each grant independently from stage 2 for the approved target and actions. Stage 3 does not include `sts:GetScopedCredentials`. Duration is at most 300 seconds, the approved maximum, or the time left before the deadline. Closing the task stops new grants immediately. Active grants can stay valid until they expire.

### Parent session refresh

Before the broker reserves capacity, it calculates the target duration. The target duration is the shortest of 300 seconds, the approved maximum, and the time left before the deadline.

If stage 1 or stage 2 has less time left than the target duration, the broker refreshes parent credentials:

1. The local helper creates a new stage-1 session if stage 1 does not cover the target duration.
2. The broker derives a new stage-2 session under the same user identity, original task limits, and original deadline.
3. Stage-2 refresh applies tighter current policy.
4. The broker keeps all grant history, counters, and reservations.
5. The broker checks permissions and time left again.

If refresh fails or still cannot cover the grant, the broker issues nothing.

### Path checks and IAM policy generation

The broker matches bucket `B` exactly and keeps literal keys unchanged. The broker rejects input paths that contain:

- An empty path or bucket root (`/`).
- [IAM wildcards](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html) `*` or `?`.
- The `$` character.
- Unicode control characters.
- Path segments equal to `..`.
- More than 1,024 UTF-8 bytes.

Each prefix `P` must end with `/`. Only the IAM policy generator can append `*` to a checked prefix. The generator emits only the requested permissions:

| Request | Generated AWS IAM statement |
|---|---|
| Read object `K` | `s3:GetObject` on [exact ARN](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security_iam_service-with-iam.html) `arn:aws:s3:::B/K` |
| Read prefix `P` | `s3:GetObject` on `arn:aws:s3:::B/P*` |
| List prefix `P` | `s3:ListBucket` on `arn:aws:s3:::B` with [`s3:prefix`](https://docs.aws.amazon.com/AmazonS3/latest/userguide/amazon-s3-policy-keys.html) that matches `P*` with `StringLike` |

The broker issues nothing when [STS limits](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html) block the call. These limits include a fourth policy layer, a policy document longer than 2,048 characters, or packed-token overflow. The broker does not use parent credentials instead of a stage-3 grant.

### Agent sandbox

Run the agent in a sandbox with no AWS credentials, profiles, SSO caches, or web identity tokens. Also block instance metadata endpoints and access to Narrowkey policy files.

By default, the sandbox has no network access. When an AI agent needs a model API, route its traffic through an HTTPS `CONNECT` proxy on an internal network. The proxy must allow only configured hosts on port 443. The proxy must reject all private, loopback, link-local, multicast, and metadata IP addresses.

## Audit and emergency credential revoke

Always keep a durable local audit log in SQLite.

On each stage-3 STS call, set `ScopedSessionDescription` to `task:<id>:grant:<n>` with a unique attempt number `n` per task (maximum 256 characters). For each attempt, record:

- Attempt description (`task:<id>:grant:<n>`) and issuer access key ID.
- Requested scope, policy decision, and policy digest.
- Expiry time, status (`pending`, `unknown`, `issued`, or `failed`), and issued access key ID when known.

Record each denied request and each denied read or list operation. Record its timestamp, stage, optional detail, and requested scope when valid. Store denied records separately from attempts so they do not count against task limits. Do not log AWS secrets or session tokens.

Narrowkey does not use AWS CloudTrail. Task registration, grant issue, and local audit need no CloudTrail permissions.

### Emergency procedures

In an emergency, close the task immediately with `narrowkey close <task_id>`.

If credentials are compromised, revoke active sessions in AWS:

- **IAM role:** Follow [Revoke active sessions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html). This revokes the user parent session, all scoped credentials derived from it, and all other active sessions for that role.
- **IAM Identity Center:** Portal sign-out does not revoke issued role credentials. Prepare a user-specific deny-all service control policy (SCP) in advance and follow the [AWS revoke procedure](https://docs.aws.amazon.com/singlesignon/latest/userguide/revoke-user-permissions.html):
  1. Add the user ID to the deny-all SCP list.
  2. Remove direct and group assignments for the user.
  3. Disable the external identity if your organization uses one.
  4. Delete active portal sessions.
  5. Disable Identity Center access for the user.
  6. Keep the deny-all SCP active for at least 12 hours.

## Acceptance tests

### Mocked tests

The offline suite runs without an AWS account. It stubs STS with botocore `Stubber`, which checks each request against the AWS API model, and uses a fake reviewer. In this section, "cannot" means that the broker denies the request or omits the permission from the IAM policy. These tests prove that the broker requests only approved scope. They do not prove that AWS enforces the scope.

- **Discovery:** Start without credentials. Check that the manifest grant cannot list objects or read other objects in the same prefix. Check that the list grant cannot read objects. Reject out-of-task paths from logs and inputs such as `run-*/` and `run-?/`. Check that a `deny` rule on `P/secret/` blocks both read and list requests on `P/`. If you change the child rule to `ask`, check that a parent list request asks for approval.
- **Independent grants:** Check that a read grant for `run-4/` covers its objects and excludes `run-42/`. Check that a grant for `run-4/manifest.json` needs a new decision and cannot read other objects.
- **Cumulative access:** With one grant left, issue at most one of two simultaneous requests. Check that separate list, read, and renewal grants on one prefix count as three grants and one target. Check that those counts stay after expiry. Check that an object inside that prefix counts as a second target.
- **Local audit:** Register a task, issue a grant, and read the audit log. Check that a timed-out attempt stays charged after expiry and restart, and does not retry.
- **Broker guards:** Reject delete requests even if the reviewer approves them. Reject malformed paths, unmatched rules, missing verdicts, changed policies, replayed approvals, and exhausted policy layers. Reject renewals after a task closes or passes its deadline. Check sandbox controls.
- **Duration limits:** Check all three expiry caps. With 90 seconds left on the task, a 300-second approval allows at most 90 seconds. Reject any `DurationSeconds` value higher than the approved maximum. Test renewal with a new approval.
- **Refresh:** Suppose 3 seconds remain on a parent session, and the approval and task both allow 300 seconds. Refresh before the broker issues the grant. Test expired parent sessions too. Check that refresh applies tighter policy, does not widen scope or reset counters, and keeps the original deadline. Check that refresh failure, a closed task, or an expired task blocks the grant.
- **Stale decisions:** Change policy or issue another grant during review. Check that the broker evaluates the request again before it issues credentials.
- **Policy generation:** Snapshot the generated IAM policy for each request type in the IAM statement table. Check exact actions, resources, the `s3:prefix` condition, absence of `sts:AssumeRole`, and the 2,048-character limit.

### Live AWS tests in CI

Live tests run against an isolated test account. Until all live tests pass, do not use Narrowkey to protect production data.

- **AWS test bucket (implemented in CI):** List and read `events/2026-12-20/`. Check that AWS denies reads of other objects, root lists, and partial-prefix lists. Check that AWS denies writes, copies, deletes, bucket changes, `sts:AssumeRole`, and `sts:GetScopedCredentials`. Check that grants expire within 300 seconds.
- **Deletion (planned):** In an isolated account, allow `s3:DeleteObject` in the parent session and stage-3 policy. Check that AWS returns `AccessDenied` when the grant tries to delete a disposable object or an empty bucket. Repeat the object test with two same-account bucket policy grants to `s3:DeleteObject`. Test first with the assumed-role session ARN. Test next with [`Principal: "*"` and `aws:PrincipalArn`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html) restricted to the test role ARN. Check that AWS returns `AccessDenied` in both cases.
- **Emergency revoke (planned):** In an isolated member account, sign out a test Identity Center user from the portal. Check that issued credentials stay valid. Apply the emergency revoke procedure. After the change takes effect, check that both parent and scoped credentials lose access before expiry.
