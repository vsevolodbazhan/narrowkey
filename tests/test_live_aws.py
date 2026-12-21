"""Live AWS enforcement tests against the stack in infra/aws/test-account.yaml.

Skipped unless NARROWKEY_AWS_PROFILE, NARROWKEY_AWS_BUCKET and NARROWKEY_AWS_REGION are set.
The profile is the parent identity. It must be able to do everything these tests expect
scoped credentials to be denied, so each denial proves the scoping.
"""

import os
import secrets
import time
from datetime import timedelta

import boto3
import pytest
from botocore.exceptions import ClientError

from narrowkey.aws import client, now
from narrowkey.broker import Broker, Verdict, register
from narrowkey.login import restricted_login
from narrowkey.policy import LocalPolicy, Policy, Request, Rule, Scope, Target, Task
from narrowkey.store import Store

PROFILE = os.environ.get("NARROWKEY_AWS_PROFILE", "")
BUCKET = os.environ.get("NARROWKEY_AWS_BUCKET", "")
REGION = os.environ.get("NARROWKEY_AWS_REGION", "")

pytestmark = [
    pytest.mark.aws,
    pytest.mark.skipif(
        not (PROFILE and BUCKET and REGION), reason="live AWS settings are not configured"
    ),
]

DAY = "events/2026-12-20/"
MANIFEST = DAY + "manifest.json"
PART = DAY + "part-0001.json"
SIBLING = "events/2026-12-21/part-0001.json"
# Rewriting the template's own setting changes nothing but needs a bucket write permission.
OWNERSHIP = {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}
FIXTURES = {MANIFEST: b'{"parts": 1}\n', PART: b'{"n": 1}\n', SIBLING: b'{"n": 2}\n'}


def denied(call, code="AccessDenied"):
    with pytest.raises(ClientError) as error:
        call()
    assert error.value.response["Error"]["Code"] == code


def keys(s3, prefix):
    return {e["Key"] for e in s3.list_objects_v2(Bucket=BUCKET, Prefix=prefix).get("Contents", [])}


def read(s3, key):
    with s3.get_object(Bucket=BUCKET, Key=key)["Body"] as body:
        return body.read()


class Live:
    def __init__(self, home):
        self.parent = boto3.Session(profile_name=PROFILE)
        self.s3 = self.parent.client("s3", region_name=REGION)
        for key, body in FIXTURES.items():
            self.s3.put_object(Bucket=BUCKET, Key=key, Body=body)
        scope = Scope(
            target=Target(bucket=BUCKET, kind="prefix", path=DAY), actions=("read", "list")
        )
        policy = Policy(
            version="1",
            local=LocalPolicy(
                version="1", profile=PROFILE, region=REGION, seconds=900, scopes=(scope,)
            ),
            rules=(Rule(**scope.model_dump(), decision="ask"),),
        )
        path = home / "policy.json"
        path.write_text(policy.model_dump_json())
        initial = restricted_login(path, policy.local)
        self.account = initial.arn.split(":")[4]
        task = Task(
            id="live-" + secrets.token_hex(6),
            user=initial.arn,
            agent="live-test",
            instruction="Verify AWS enforcement of Narrowkey grants on test fixtures.",
            scopes=(scope,),
            deadline=now() + timedelta(minutes=15),
            max_grants=10,
            max_targets=10,
        )
        self.store = Store(home)
        register(self.store, task, policy)
        self.task = task

        def login(local):
            if initial.left(now()) >= 300 and local == policy.local:
                return initial
            return restricted_login(path, local)

        self.broker = Broker(
            self.store,
            task.id,
            task.agent,
            lambda: policy,
            login,
            ask=lambda review: Verdict(digest=review.digest, decision="allow"),
        )

    def grant(self, path, action, seconds=60):
        kind = "prefix" if path.endswith("/") else "object"
        session = self.broker.issue(
            Request(
                target=Target(bucket=BUCKET, kind=kind, path=path),
                actions=(action,),
                seconds=seconds,
                justification="Live enforcement test",
                evidence="Test fixtures",
            )
        )
        return session

    @property
    def canary(self):
        return f"arn:aws:iam::{self.account}:role/narrowkey-test-canary"


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    rig = Live(tmp_path_factory.mktemp("narrowkey-live"))
    yield rig
    rig.store.close(rig.task.id)


def test_parent_can_do_what_grants_must_not(live):
    s3 = live.s3
    assert read(s3, SIBLING) == FIXTURES[SIBLING]
    assert set(FIXTURES) <= keys(s3, "")
    scratch = f"scratch/{secrets.token_hex(4)}"
    s3.copy_object(Bucket=BUCKET, Key=scratch, CopySource={"Bucket": BUCKET, "Key": MANIFEST})
    s3.delete_object(Bucket=BUCKET, Key=scratch)
    s3.put_bucket_ownership_controls(Bucket=BUCKET, OwnershipControls=OWNERSHIP)
    sts = live.parent.client("sts", region_name=REGION)
    sts.assume_role(RoleArn=live.canary, RoleSessionName="parent-control", DurationSeconds=900)


def test_object_read_grant_reads_only_that_object(live):
    session = live.grant(MANIFEST, "read")
    assert session.arn.split(":")[4] == live.account
    s3 = client("s3", REGION, session)
    assert read(s3, MANIFEST) == FIXTURES[MANIFEST]
    denied(lambda: read(s3, PART))
    denied(lambda: read(s3, SIBLING))
    denied(lambda: keys(s3, DAY))
    scratch = f"scratch/{secrets.token_hex(4)}"
    denied(lambda: s3.put_object(Bucket=BUCKET, Key=scratch, Body=b"x"))
    denied(lambda: s3.put_object(Bucket=BUCKET, Key=MANIFEST, Body=b"x"))
    denied(
        lambda: s3.copy_object(
            Bucket=BUCKET, Key=scratch, CopySource={"Bucket": BUCKET, "Key": MANIFEST}
        )
    )
    denied(lambda: s3.delete_object(Bucket=BUCKET, Key=MANIFEST))
    denied(lambda: s3.put_bucket_ownership_controls(Bucket=BUCKET, OwnershipControls=OWNERSHIP))
    sts = client("sts", REGION, session)
    denied(lambda: sts.assume_role(RoleArn=live.canary, RoleSessionName="grant"))
    denied(lambda: sts.get_scoped_credentials(Policy='{"Version":"2012-10-17","Statement":[]}'))


def test_prefix_read_grant_stays_inside_the_prefix(live):
    s3 = client("s3", REGION, live.grant(DAY, "read"))
    assert read(s3, MANIFEST) == FIXTURES[MANIFEST]
    assert read(s3, PART) == FIXTURES[PART]
    denied(lambda: read(s3, SIBLING))
    denied(lambda: keys(s3, DAY))


def test_list_grant_lists_only_the_prefix(live):
    s3 = client("s3", REGION, live.grant(DAY, "list"))
    assert keys(s3, DAY) == {MANIFEST, PART}
    denied(lambda: read(s3, MANIFEST))
    denied(lambda: keys(s3, ""))
    denied(lambda: keys(s3, "events/"))
    denied(lambda: keys(s3, "events/2026-12-2"))
    denied(lambda: keys(s3, "events/2026-12-21/"))


def test_grant_expires(live):
    session = live.grant(DAY, "list", seconds=60)
    assert (session.expires - now()).total_seconds() <= 300
    s3 = client("s3", REGION, session)
    assert keys(s3, DAY)
    time.sleep(max(0.0, (session.expires - now()).total_seconds()) + 5)
    denied(lambda: keys(s3, DAY), "ExpiredToken")
