"""Live AWS enforcement tests against the stack in infra/aws/test-account.yaml.

Skipped unless NARROWKEY_AWS_PROFILE, NARROWKEY_AWS_BUCKET and NARROWKEY_AWS_REGION are set.
The profile is the parent identity. It must be able to do everything these tests expect
scoped credentials to be denied, so each denial proves the scoping.
"""

import os
import secrets
import time
from datetime import UTC, datetime

import boto3
import pytest
from botocore.exceptions import ClientError

from narrowkey.local.iam import Statement, document
from narrowkey.local.models import Session
from narrowkey.local.provider import scope, sdk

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
NESTED = DAY + "hour=01/part-0001.json"
SIBLING = "events/2026-12-21/part-0001.json"
# Rewriting the template's own setting changes nothing but needs a bucket write permission.
OWNERSHIP = {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}
FIXTURES = {
    MANIFEST: b'{"parts": 1}\n',
    PART: b'{"n": 1}\n',
    NESTED: b'{"n": 3}\n',
    SIBLING: b'{"n": 2}\n',
}
ARN = f"arn:aws:s3:::{BUCKET}"


def denied(call, code="AccessDenied"):
    with pytest.raises(ClientError) as error:
        call()
    assert error.value.response["Error"]["Code"] == code


def keys(s3, prefix, **kw):
    page = s3.list_objects_v2(Bucket=BUCKET, Prefix=prefix, **kw)
    return {e["Key"] for e in page.get("Contents", [])} | {
        p["Prefix"] for p in page.get("CommonPrefixes", [])
    }


def read(s3, key):
    with s3.get_object(Bucket=BUCKET, Key=key)["Body"] as body:
        return body.read()


class Live:
    def __init__(self):
        self.parent = boto3.Session(profile_name=PROFILE)
        self.s3 = self.parent.client("s3", region_name=REGION)
        for key, body in FIXTURES.items():
            self.s3.put_object(Bucket=BUCKET, Key=key, Body=body)
        credentials = self.parent.get_credentials()
        frozen = credentials.get_frozen_credentials()
        expiry = getattr(credentials, "_expiry_time", None)
        assert isinstance(expiry, datetime), "temporary credentials required"
        assert frozen.token, "temporary credentials required"
        who = self.parent.client("sts", region_name=REGION).get_caller_identity()
        self.account = who["Account"]
        self.session = Session(
            arn=who["Arn"],
            key=frozen.access_key,
            secret=frozen.secret_key,
            token=frozen.token,
            expires=expiry,
            layers=0,
        )

    def grant(self, *raws, seconds=60):
        """Scope the parent in three layers, as the broker and its login helper do."""
        statements = [
            Statement.parse({"region": REGION, **raw}, self.account, grant=True) for raw in raws
        ]
        deadline = time.time() + 600
        session = self.session
        for region in (REGION, REGION, None):
            session = scope(session, REGION, document(statements, region), seconds, deadline)
        assert session.layers == 3
        return session

    @property
    def canary(self):
        return f"arn:aws:iam::{self.account}:role/narrowkey-test-canary"


@pytest.fixture(scope="module")
def live():
    return Live()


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
    session = live.grant({"actions": ["s3:GetObject"], "resources": [f"{ARN}/{MANIFEST}"]})
    assert session.arn.split(":")[4] == live.account
    s3 = sdk(session, REGION, "s3")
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
    sts = sdk(session, REGION)
    denied(lambda: sts.assume_role(RoleArn=live.canary, RoleSessionName="grant"))
    denied(lambda: sts.get_scoped_credentials(Policy='{"Version":"2012-10-17","Statement":[]}'))


def test_list_grant_lists_only_the_prefix(live):
    s3 = sdk(
        live.grant({"actions": ["s3:ListBucket"], "resources": [ARN], "prefix": DAY}),
        REGION,
        "s3",
    )
    assert keys(s3, DAY) == {MANIFEST, PART, NESTED}
    denied(lambda: read(s3, MANIFEST))
    denied(lambda: keys(s3, ""))
    denied(lambda: keys(s3, "events/"))
    denied(lambda: keys(s3, "events/2026-12-2"))
    denied(lambda: keys(s3, "events/2026-12-21/"))


def test_folder_grant_lists_one_level(live):
    s3 = sdk(
        live.grant(
            {"actions": ["s3:ListBucket"], "resources": [ARN], "prefix": DAY, "delimiter": "/"}
        ),
        REGION,
        "s3",
    )
    assert keys(s3, DAY, Delimiter="/") == {MANIFEST, PART, DAY + "hour=01/"}
    denied(lambda: keys(s3, DAY))
    denied(lambda: keys(s3, DAY + "hour=01/", Delimiter="/"))
    denied(lambda: keys(s3, "", Delimiter="/"))


def test_root_folder_grant_lists_only_the_root(live):
    s3 = sdk(
        live.grant({"actions": ["s3:ListBucket"], "resources": [ARN], "delimiter": "/"}),
        REGION,
        "s3",
    )
    assert "events/" in keys(s3, "", Delimiter="/")
    denied(lambda: keys(s3, ""))
    denied(lambda: keys(s3, "events/", Delimiter="/"))


def test_grant_expires(live):
    session = live.grant(
        {"actions": ["s3:ListBucket"], "resources": [ARN], "prefix": DAY}, seconds=60
    )
    assert (session.expires - datetime.now(UTC)).total_seconds() <= 65
    s3 = sdk(session, REGION, "s3")
    assert keys(s3, DAY)
    time.sleep(max(0.0, (session.expires - datetime.now(UTC)).total_seconds()) + 5)
    denied(lambda: keys(s3, DAY), "ExpiredToken")
