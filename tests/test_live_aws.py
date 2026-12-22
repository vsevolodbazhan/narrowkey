"""Live AWS enforcement tests against the stack in infra/aws/test-account.yaml.

Skipped unless NARROWKEY_AWS_PROFILE, NARROWKEY_AWS_BUCKET and NARROWKEY_AWS_REGION are set.
The profile is the parent identity. It must be able to do everything these tests expect
scoped credentials to be denied, so each denial proves the scoping.

Each run writes its fixtures under a unique prefix and deletes them at the end.
The broker test signs in through the real login helper, so it needs a browser login or
IAM Identity Center profile and skips a role profile such as the one CI uses.
"""

import json
import os
import secrets
import time
from datetime import UTC, datetime

import boto3
import pytest
from botocore.exceptions import ClientError

from narrowkey.local import broker, custody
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

RUN = f"narrowkey-live/{secrets.token_hex(4)}/"
DAY = RUN + "events/2026-12-20/"
MANIFEST = DAY + "manifest.json"
PART = DAY + "part-0001.json"
NESTED = DAY + "hour=01/part-0001.json"
SIBLING = RUN + "events/2026-12-21/part-0001.json"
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
    rig = Live()
    yield rig
    for page in rig.s3.get_paginator("list_objects_v2").paginate(Bucket=BUCKET, Prefix=RUN):
        objects = [{"Key": e["Key"]} for e in page.get("Contents", [])]
        if objects:
            rig.s3.delete_objects(Bucket=BUCKET, Delete={"Objects": objects})
    assert not keys(rig.s3, RUN)


def test_parent_can_do_what_grants_must_not(live):
    s3 = live.s3
    assert read(s3, SIBLING) == FIXTURES[SIBLING]
    assert set(FIXTURES) <= keys(s3, "")
    scratch = RUN + "scratch"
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
    scratch = RUN + "scratch"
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
    denied(lambda: keys(s3, RUN + "events/"))
    denied(lambda: keys(s3, RUN + "events/2026-12-2"))
    denied(lambda: keys(s3, RUN + "events/2026-12-21/"))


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
    assert "narrowkey-live/" in keys(s3, "", Delimiter="/")
    denied(lambda: keys(s3, ""))
    denied(lambda: keys(s3, "narrowkey-live/", Delimiter="/"))


def test_grant_expires(live):
    session = live.grant(
        {"actions": ["s3:ListBucket"], "resources": [ARN], "prefix": DAY}, seconds=60
    )
    assert (session.expires - datetime.now(UTC)).total_seconds() <= 65
    s3 = sdk(session, REGION, "s3")
    assert keys(s3, DAY)
    time.sleep(max(0.0, (session.expires - datetime.now(UTC)).total_seconds()) + 5)
    denied(lambda: keys(s3, DAY), "ExpiredToken")


PEER = (123, "pts/3")


def login_profile():
    config = boto3.Session(profile_name=PROFILE)._session.get_scoped_config()
    return bool({"login_session", "sso_start_url", "sso_session"} & set(config))


def respond(b, allow=True):
    with b.mutex:
        msg = b.challenge()
        b.answer(msg["request_id"], msg["nonce"], allow)
        return b.status(msg["request_id"])


@pytest.fixture
def service(live, tmp_path, monkeypatch):
    if not login_profile():
        pytest.skip("the login helper needs a browser login or IAM Identity Center profile")
    # Point the helper at the profile this run uses, not at Narrowkey's own state folder.
    names = ("AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_LOGIN_CACHE_DIRECTORY")
    monkeypatch.setattr(
        custody, "environment", lambda: {k: os.environ[k] for k in names if k in os.environ}
    )
    b = broker.Broker(tmp_path / "live.sqlite")
    b.owner = True
    b.owner_tty = "pts/9"
    who = b.sign_in(PROFILE, REGION, False, private=True)
    assert who["Account"] == live.account
    policy = {
        "version": 2,
        "scope_source": "task",
        "account": live.account,
        "sts_region": REGION,
        "regions": [REGION],
        "defaults": {"decision": "ask"},
    }
    assert b.owner_policy(json.dumps(policy))["applied"] is True
    yield b
    b.db.close()


def test_broker_grants_work_only_inside_the_approved_task(live, service):
    b = service
    read_day = {"actions": ["s3:GetObject"], "resources": [f"{ARN}/{DAY}*"], "region": REGION}
    list_day = {"actions": ["s3:ListBucket"], "resources": [ARN], "prefix": DAY, "region": REGION}
    proposal = {"goal": "Find the missing output", "scope": {"statements": [read_day, list_day]}}
    assert b.dispatch("create_task", proposal, PEER)["status"] == "pending"
    tid = respond(b)["result"]["task_id"]

    def request(**statement):
        body = {
            "task_id": tid,
            "region": REGION,
            "seconds": 60,
            "justification": "Live broker test",
            "evidence": "Test fixtures",
            **statement,
        }
        return b.dispatch("request_access", body, PEER)

    def client(result):
        # narrowkey exec opens the grant's profile first, then the SDK asks for credentials.
        profile = b.dispatch("profile", {"grant_id": result["grant_id"]}, PEER)["profile"]
        creds = b.dispatch("credentials", {"profile": profile}, PEER)
        return boto3.Session().client(
            "s3",
            region_name=REGION,
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )

    assert request(actions=["s3:GetObject"], resources=[f"{ARN}/{SIBLING}"])["status"] == "denied"
    assert request(actions=["s3:GetObject"], resources=[f"{ARN}/{PART}"])["status"] == "pending"
    assert respond(b, False)["status"] == "denied"
    assert not b.grants

    assert request(actions=["s3:GetObject"], resources=[f"{ARN}/{MANIFEST}"])["status"] == "pending"
    granted = respond(b)["result"]
    s3 = client(granted)
    assert read(s3, MANIFEST) == FIXTURES[MANIFEST]
    denied(lambda: read(s3, PART))
    denied(lambda: keys(s3, DAY))

    assert request(actions=["s3:ListBucket"], resources=[ARN], prefix=DAY)["status"] == "pending"
    s3 = client(respond(b)["result"])
    assert keys(s3, DAY) == {MANIFEST, PART, NESTED}
    denied(lambda: keys(s3, RUN))
    denied(lambda: read(s3, MANIFEST))

    audit = json.dumps(b.dispatch("audit", {"task_id": tid}, PEER))
    assert live.session.secret not in audit
    assert granted["grant_id"] in audit
    b.dispatch("close", {"task_id": tid}, PEER)
    assert not b.grants
