import json

import pytest
from conftest import BUCKET, MANIFEST, RUN, request, rule, target
from pydantic import ValidationError

from narrowkey.policy import Denied, Request, Scope, Target, decide, iam


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/",
        "///",
        "events/../",
        "events/run-*/",
        "events/run-?/",
        "events/${foo}/",
        "events/\n",
        "events/\x80/",
        "events/..",
    ],
)
def test_invalid_paths(path):
    with pytest.raises(ValidationError):
        target(path)


@pytest.mark.parametrize("bucket", ["evil/*", "company-data?", "company-data/", "bad:arn", "*"])
def test_invalid_buckets(bucket):
    with pytest.raises(ValidationError):
        Target(bucket=bucket, path=RUN, kind="prefix")


def test_malformed_request():
    with pytest.raises(ValidationError):
        Target(bucket=BUCKET, path="events", kind="prefix")
    for action in ["delete", "write", "list", "sts:AssumeRole", "kms:Decrypt"]:
        with pytest.raises(ValidationError):
            request(MANIFEST, action)
    for bad in [{"actions": []}, {"seconds": 0}, {"seconds": True}, {"policy": "altered"}]:
        with pytest.raises(ValidationError):
            Request.model_validate(request().model_dump() | bad)


@pytest.mark.parametrize(
    ("path", "action", "statement"),
    [
        (
            MANIFEST,
            "read",
            {
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::company-data/events/run-4/manifest.json",
            },
        ),
        (
            RUN,
            "read",
            {"Action": "s3:GetObject", "Resource": "arn:aws:s3:::company-data/events/run-4/*"},
        ),
        (
            RUN,
            "list",
            {
                "Action": "s3:ListBucket",
                "Resource": "arn:aws:s3:::company-data",
                "Condition": {"StringLike": {"s3:prefix": "events/run-4/*"}},
            },
        ),
    ],
)
def test_snapshot(path, action, statement):
    assert json.loads(iam((request(path, action).scope,))) == {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", **statement}],
    }


def test_literal_and_size():
    key = 'events//./+%2F "é'
    assert json.loads(iam((request(key).scope,)))["Statement"][0]["Resource"].endswith(key)
    with pytest.raises(Denied):
        iam((request("events/" + "a" * 1000).scope,) * 2)


def test_overlap_and_coverage(rig):
    rig.rules(rule(), rule(RUN + "secret/", "deny", ("read",)))
    for action in ("read", "list"):
        with pytest.raises(Denied):
            decide(rig.task, rig.policy, request(RUN, action).scope)
    assert decide(rig.task, rig.policy, request(MANIFEST).scope) == "allow"
    rig.rules(rule(), rule(RUN + "secret/", "ask", ("read",)))
    assert decide(rig.task, rig.policy, request(RUN, "list").scope) == "ask"
    rig.rules(rule(RUN, actions=("list",)))
    for req in [request(), request("events/", "list"), request("events/run-42/", "list")]:
        with pytest.raises(Denied):
            decide(rig.task, rig.policy, req.scope)
    rig.rules(rule())
    other = Target(bucket=BUCKET + "2", path=RUN, kind="prefix")
    with pytest.raises(Denied):
        decide(rig.task, rig.policy, Scope(target=other, actions=("read",)))
