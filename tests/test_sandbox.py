from datetime import UTC, datetime, timedelta

import pytest

from narrowkey import sandbox
from narrowkey.policy import Denied, Scope, Target, Task


def test_s3_hosts_cover_regional_and_bucket_endpoints():
    task = Task(
        id="t1",
        user="arn:aws:sts::123456789012:assumed-role/Example/user",
        agent="reader",
        instruction="Inspect logs",
        deadline=datetime(2030, 1, 1, tzinfo=UTC) + timedelta(minutes=10),
        scopes=(
            Scope(target=Target(bucket="b-bucket", kind="prefix", path="logs/"), actions=("read",)),
            Scope(target=Target(bucket="a-bucket", kind="prefix", path="raw/"), actions=("list",)),
            Scope(
                target=Target(bucket="b-bucket", kind="prefix", path="other/"), actions=("read",)
            ),
        ),
    )
    assert sandbox.s3_hosts(task, "eu-north-1") == (
        "s3.eu-north-1.amazonaws.com",
        "a-bucket.s3.eu-north-1.amazonaws.com",
        "b-bucket.s3.eu-north-1.amazonaws.com",
    )


def test_offline_agent_has_no_network_and_no_passed_values():
    args = sandbox.agent_args("docker", "image", ["client"], "none")
    assert "--network=none" in args
    assert args[-2:] == ["image", "client"]
    assert not [a for a in args if "PROXY" in a]


def test_egress_agent_uses_only_the_proxy_and_passes_values_by_name(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "secret-value")
    sandbox.validate("image", ["openrouter.ai"], ["OPENROUTER_API_KEY"])
    args = sandbox.agent_args(
        "docker", "image", ["client"], "narrowkey-net", ["OPENROUTER_API_KEY"], "http://p:3128"
    )
    assert "--network=narrowkey-net" in args
    assert "--env=HTTPS_PROXY=http://p:3128" in args
    assert "--env=OPENROUTER_API_KEY" in args
    assert not [a for a in args if "secret-value" in a]


def test_proxy_runs_hardened_with_the_allowlist():
    args = sandbox.proxy_args("docker", "image", "proxy", ["b.example", "a.example", "a.example"])
    assert {"--read-only", "--cap-drop=ALL", "--user=65534:65534", "--network=bridge"} <= set(args)
    assert args[-1] == "a.example,b.example"
    assert "def allowed(" in args[-2]


@pytest.mark.parametrize(
    ("hosts", "names"),
    [
        (["*.example.com"], []),
        (["example.com:443"], []),
        (["http://example.com"], []),
        (["localhost"], []),
        ([], ["AWS_SECRET_ACCESS_KEY"]),
        ([], ["HTTPS_PROXY"]),
        ([], ["PATH"]),
        ([], ["NOT_SET_ANYWHERE"]),
        ([], ["BAD-NAME"]),
    ],
)
def test_rejects_unsafe_hosts_and_variables(hosts, names, monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    monkeypatch.setenv("HTTPS_PROXY", "x")
    with pytest.raises(Denied):
        sandbox.validate("image", hosts, names)
