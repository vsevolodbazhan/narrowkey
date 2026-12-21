import secrets
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from botocore.stub import Stubber

from narrowkey import aws
from narrowkey.aws import Session, derive
from narrowkey.broker import Broker, Verdict, register
from narrowkey.policy import (
    LocalPolicy,
    Policy,
    Request,
    Rule,
    Scope,
    Target,
    Task,
    iam,
    task_policy,
)
from narrowkey.store import Store

ARN = "arn:aws:sts::123456789012:assumed-role/Example/user"
REGION = "eu-north-1"
ROOT = "events/"
RUN = "events/run-4/"
MANIFEST = RUN + "manifest.json"
BUCKET = "company-data"


def target(path):
    return Target(bucket=BUCKET, path=path, kind="prefix" if path.endswith("/") else "object")


def request(path=RUN, action="read", seconds=300):
    return Request(
        target=target(path),
        actions=(action,),
        seconds=seconds,
        evidence="Found in logs",
        justification="Check the manifest",
    )


def allow(review):
    return Verdict(digest=review.digest, decision="allow")


def rule(path=ROOT, decision="allow", actions=("read", "list")):
    return Rule(target=target(path), actions=actions, decision=decision)


class Rig:
    def __init__(self, tmp_path, stub):
        self.at = datetime(2030, 1, 1, tzinfo=UTC)
        self.stub = stub
        self.store = Store(tmp_path)
        scopes = (Scope(target=target(ROOT), actions=("read", "list")),)
        local = LocalPolicy(version="1", profile="user", region=REGION, seconds=900, scopes=scopes)
        self.policy = Policy(
            version="1",
            local=local,
            rules=(rule(),),
        )
        self.task = Task(
            id="run",
            user=ARN,
            agent="reader",
            instruction="Find missing events",
            scopes=scopes,
            deadline=self.at + timedelta(hours=1),
        )
        self.root = Session(
            arn=ARN,
            key="ASIA" + "0" * 16,
            secret=secrets.token_hex(16),
            token=secrets.token_hex(16),
            expires=self.at + timedelta(hours=2),
            layers=0,
        )

    def start(self, **changes):
        self.task = self.task.model_copy(update=changes)
        register(self.store, self.task, self.policy, lambda: self.at)
        return self.bind()

    def bind(self):
        return Broker(
            self.store,
            self.task.id,
            self.task.agent,
            lambda: self.policy,
            self.login,
            clock=lambda: self.at,
        )

    def login(self, local):
        return derive(
            self.root, REGION, iam(local.scopes, parent=True), local.seconds, clock=lambda: self.at
        )

    def rules(self, *rules):
        self.policy = self.policy.model_copy(update={"rules": rules})

    def history(self):
        return self.store.history(self.task, self.at)

    def denials(self):
        return self.store.denials(self.task)

    def response(self, layer, seconds, doc, description=None, error=None):
        params = {"DurationSeconds": seconds, "Policy": doc}
        if description:
            params["ScopedSessionDescription"] = description
        if error:
            self.stub.add_client_error("get_scoped_credentials", error, expected_params=params)
            return
        self.stub.add_response(
            "get_scoped_credentials",
            {
                "ScopedPoliciesCount": layer,
                "SessionInfo": {"ScopedSessionId": "id-of-session", "Arn": ARN},
                "Credentials": {
                    "AccessKeyId": "ASIA" + str(layer) * 16,
                    "SecretAccessKey": f"secret-{layer}-{secrets.token_hex(8)}",
                    "SessionToken": f"token-{layer}-{secrets.token_hex(8)}",
                    "Expiration": self.at + timedelta(seconds=seconds),
                },
            },
            params,
        )

    def parents(self, local=900, task=900):
        if local:
            self.response(1, local, iam(self.policy.local.scopes, parent=True))
        self.response(2, task, task_policy(self.task, self.policy))

    def grant(self, req, number=1, seconds=300, error=None):
        self.response(3, seconds, iam((req.scope,)), f"task:run:grant:{number}", error)


@pytest.fixture
def rig(tmp_path, monkeypatch):
    sts = boto3.client(
        "sts",
        region_name=REGION,
        aws_access_key_id="test",
        aws_secret_access_key=secrets.token_hex(16),
    )
    monkeypatch.setattr(aws, "client", lambda service, region, parent: sts)
    with Stubber(sts) as stub:
        yield Rig(tmp_path, stub)
        stub.assert_no_pending_responses()
