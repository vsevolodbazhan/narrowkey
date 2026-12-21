import json
from datetime import timedelta
from unittest.mock import Mock

import pytest
from conftest import REGION, request

from narrowkey import aws, login
from narrowkey.policy import Denied, iam, task_policy


def test_local_helper_uses_only_the_independent_allowlist(rig, monkeypatch):
    provider = Mock()
    provider.get_frozen_credentials.return_value = Mock(
        token=rig.root.token, access_key=rig.root.key, secret_key=rig.root.secret
    )
    provider._expiry_time = aws.now() + timedelta(hours=1)
    profile = Mock()
    profile.return_value.get_credentials.return_value = provider
    monkeypatch.setattr(login.boto3, "Session", profile)
    local = rig.policy.local
    statements = [
        {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::company-data/events/*",
        },
        {
            "Effect": "Allow",
            "Action": "s3:ListBucket",
            "Resource": "arn:aws:s3:::company-data",
            "Condition": {"StringLike": {"s3:prefix": "events/*"}},
        },
        {"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"},
    ]
    document = iam(local.scopes, parent=True)
    assert json.loads(document)["Statement"] == statements
    assert json.loads(task_policy(rig.task, rig.policy))["Statement"] == statements
    rig.response(1, 900, document)
    scoped = login.login(local)
    assert scoped.layers == 1
    assert scoped.key != rig.root.key
    assert rig.root.secret not in repr(scoped)
    assert rig.root.token not in repr(scoped)
    profile.assert_called_once_with(profile_name=local.profile)
    provider._expiry_time = None
    with pytest.raises(Denied):
        login.login(local)


def test_regional_clients_with_no_retry(monkeypatch):
    import secrets

    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://unused.invalid")
    session = aws.Session(
        arn="test",
        key="test",
        secret=secrets.token_hex(),
        token=secrets.token_hex(),
        expires=aws.now() + timedelta(minutes=5),
        layers=1,
    )
    for service in ("sts", "s3"):
        client = aws.client(service, REGION, session)
        assert client.meta.endpoint_url == f"https://{service}.{REGION}.amazonaws.com"
        assert client.meta.config.retries["total_max_attempts"] == 1


@pytest.mark.parametrize("alteration", ["duration", "document"])
def test_reject_changed_parameters_before_reservation(rig, monkeypatch, alteration):
    from narrowkey import broker

    bound = rig.start()
    rig.parents()
    original = broker.derive

    def altered(parent, region, document, seconds, **options):
        if parent.layers == 2:
            if alteration == "duration":
                seconds += 1
            else:
                document = iam(rig.policy.local.scopes, parent=True)
        return original(parent, region, document, seconds, **options)

    monkeypatch.setattr(broker, "derive", altered)
    with pytest.raises(Denied):
        bound.issue(request(seconds=10))
    assert not rig.history()
