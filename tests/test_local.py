"""Exercise the Development protocol with the exact spec fixtures and no live accounts."""

import asyncio
import json
import os
import re
import socket
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from narrowkey.aws import Session
from narrowkey.cli import app
from narrowkey.local import broker, client, provider, reviewer, transport
from narrowkey.local.iam import Statement, catalog, document
from narrowkey.local.policy import Policy, grant_input
from narrowkey.local.presentation import describe
from narrowkey.local.schema import Error, parse

SPEC = (Path(__file__).parents[1] / "docs/spec-v0.2.md").read_text()
YAML = SPEC.split("```yaml")[1].split("```")[0]
S3, REGISTRY, TASK, COMBINED, _ = map(json.loads, re.findall(r"```json\n(.*?)\n```", SPEC, re.S))
ACCOUNT = "123456789012"
HOME = "eu-west-1"
IDENTITY = {
    "Account": ACCOUNT,
    "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/test/dev",
    "UserId": "test",
}
PEER = (123, "pts/3")


def respond(b, allow=True):
    with b.mutex:
        msg = b.challenge()
        assert describe(msg).body
        b.answer(msg["request_id"], msg["nonce"], allow)
        return b.status(msg["request_id"])


def session(seconds=60, layers=3):
    return Session(
        arn=IDENTITY["Arn"],
        key="test",
        secret="dummy-secret",  # noqa: S106  # nosec B106
        token="dummy-session",  # noqa: S106  # nosec B106
        expires=datetime.now(UTC) + timedelta(seconds=seconds),
        layers=layers,
    )


@pytest.fixture
def local(tmp_path, monkeypatch):
    b = broker.Broker(tmp_path / "test.sqlite")
    assert b.dispatch("status", {}, PEER)["home"] is None
    monkeypatch.setattr(provider, "call", lambda **kwargs: IDENTITY)
    monkeypatch.setattr(
        provider, "issue", lambda *args: session(seconds=args[4], layers=3 if args[3] else 0)
    )
    b.owner = True
    b.owner_tty = "pts/9"
    assert b.sign_in("test", HOME, False) == IDENTITY
    assert b.owner_policy(YAML, None)["applied"] is True
    yield b
    b.db.close()


def task(b, req=TASK):
    assert b.dispatch("create_task", req, PEER)["status"] == "pending"
    return respond(b)["result"]["task_id"]


def test_multi_region_round_trip(local):
    b = local
    tid = task(b)
    req = {**COMBINED, "task_id": tid}
    response = b.dispatch("request_access", req, PEER)
    assert response["blocking"] == [{"decision": "ask", "index": 2, "reason": "owner_required"}]
    reversed_req = {**req, "statements": req["statements"][::-1]}
    copy = b.dispatch("request_access", reversed_req, PEER)
    assert copy["blocking"][0]["index"] == 0
    routine = b.dispatch("request_access", {**req, "statements": req["statements"][:2]}, PEER)
    assert routine["status"] == "accepted"
    assert respond(b, False)["blocking"] == response["blocking"]
    assert b.status(copy["request_id"])["status"] == "denied"
    assert len(b.grants) == 1
    b.dispatch("request_access", req, PEER)
    granted = respond(b)["result"]
    assert b.dispatch("request_access", reversed_req, PEER)["result"] == granted
    assert b.tasks[tid].used == 2
    assert len(b.tasks[tid].targets) == 3
    grants = b.dispatch("list_grants", {"task_id": tid}, PEER)
    assert "dummy" not in json.dumps(grants)
    assert b.dispatch("profile", {"grant_id": granted["grant_id"]}, PEER)["region"] == HOME
    creds = b.dispatch("credentials", {"profile": granted["profile"]}, PEER)
    assert creds["Version"] == 1
    assert "dummy" not in json.dumps(b.dispatch("audit", {"task_id": tid}, PEER))
    b.dispatch("lock", {}, PEER)
    assert not b.profiles
    assert not b.grants
    assert b.tasks[tid].state == "suspended"


def test_manual_and_full(local):
    b = local
    raw = {
        "account": ACCOUNT,
        "regions": [HOME],
        "sts_region": HOME,
        "scope_source": "task",
        "version": 2,
        "defaults": {"decision": "ask"},
    }
    b.dispatch("policy_apply", {"candidate": json.dumps(raw)}, PEER)
    respond(b)
    tid = task(
        b,
        {
            "goal": "registry",
            "regions": [HOME],
            "scope": {"statements": [{k: REGISTRY[k] for k in ("actions", "resources", "region")}]},
        },
    )
    full = {
        "mode": "full",
        "task_id": tid,
        "evidence": "test",
        "justification": "test",
        "seconds": 60,
    }
    assert b.dispatch("request_access", full, PEER)["status"] == "denied"
    b.dispatch("unlock", {"task_id": tid, "full": True, "duration": "5m"}, PEER)
    assert "full_warning" in b.challenge()
    respond(b)
    result = b.dispatch("request_access", full, PEER)
    assert result["result"]["mode"] == "full"
    assert b.tasks[tid].used == 0
    normal = b.dispatch("request_access", {**REGISTRY, "task_id": tid}, PEER)
    assert normal["status"] == "pending"
    b.disconnect()
    assert not b.grants
    assert b.status(normal["request_id"])["error"] == "owner_offline"


def test_policy_and_task_checks(local):
    b = local
    tid = task(b, {"goal": "manifest", "regions": [HOME], "scope": {"sets": ["batch-42"]}})
    for folder, status in [("private", "denied"), ("customers", "pending"), ("ok", "accepted")]:
        req = {
            **S3,
            "task_id": tid,
            "resources": [S3["resources"][0].replace("manifest", folder + "/x")],
        }
        assert b.dispatch("request_access", req, PEER)["status"] == status
    assert b.dispatch("request_access", {**REGISTRY, "task_id": tid}, PEER)["status"] == "denied"
    b.dispatch("close", {"task_id": tid}, PEER)
    assert not b.grants
    assert not b.pending


def test_owner_guard_and_stale_decisions(local):
    b = local
    assert b.dispatch("create_task", TASK, (123, b.owner_tty))["error"] == "owner_offline"
    r = b.dispatch("create_task", TASK, PEER)
    challenge = b.challenge()
    b.dispatch("lock", {}, PEER)
    with pytest.raises(Error, match="expired"):
        b.answer(r["request_id"], challenge["nonce"], True)
    assert not b.tasks


def test_iam_documents():
    p = Policy(parse(YAML, True))
    statements = grant_input(COMBINED, p, "process")
    for home in [HOME, None]:
        doc = json.loads(document(statements, home))
        assert len(doc["Statement"]) == 3 + int(bool(home))
        for item, st in zip(doc["Statement"][:3], statements, strict=True):
            assert item["Condition"] == {"StringEquals": {"aws:RequestedRegion": st.region}}
            assert item["Resource"] == list(st.targets)
    assert len(catalog()[1]) > 15000
    assert Statement.parse(
        {"region": HOME, "actions": ["ec2:DescribeInstances"], "resources": []}, ACCOUNT, grant=True
    ).targets == ("*",)


@pytest.mark.parametrize(
    "bad",
    [
        {"resources": ["*"]},
        {"resources": []},
        {"region": "us-east-1"},
        {"actions": ["dynamodb:*"]},
        {"resources": [REGISTRY["resources"][0] + "/*"]},
        {"seconds": 301},
        {"seconds": True},
        {"conditions": {}},
        {"statements": []},
    ],
)
def test_invalid_request(bad):
    with pytest.raises(Error):
        grant_input({**REGISTRY, **bad}, Policy(parse(YAML, True)), "process")


@pytest.mark.parametrize("raw", ['{"x":1,"x":2}', "a: 1\na: 2", "a: &val [*val]", "key: null"])
def test_reject_duplicate_or_unsafe_yaml(raw):
    with pytest.raises(Error):
        parse(raw, True)


def test_mcp_surface():
    tools = asyncio.run(client.mcp_server().list_tools())
    assert {t.name for t in tools} == {
        "create_task",
        "get_request",
        "get_task",
        "request_access",
        "list_grants",
        "read_with_grant",
    }


def test_socket_roundtrip(local):
    a, b = socket.socketpair()
    worker = threading.Thread(target=transport.handle, args=(local, b, False))
    worker.start()
    with a:
        assert transport.request(a, "status", {})["principal"] == IDENTITY
    worker.join()


def test_cli_process_profile(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "inherited")
    monkeypatch.setattr(client, "rpc", lambda *a, **kw: {"profile": "narrowkey-id", "region": HOME})
    result = CliRunner().invoke(
        app,
        [
            "exec",
            "--grant",
            "id",
            "--",
            "/bin/sh",
            "-c",
            'test -z "$AWS_ACCESS_KEY_ID" && test "$AWS_REGION" = eu-west-1 && '
            'grep -q credential_process "$AWS_CONFIG_FILE"',
        ],
    )
    assert result.exit_code == 0, result.exception
    assert os.environ["AWS_ACCESS_KEY_ID"] == "inherited"


def test_docker_guidance():
    result = CliRunner().invoke(app, ["run", "id", "agent", "image"])
    assert result.exit_code
    assert "narrowkey==0.1.*" in result.stdout


def test_profile_renewal_and_budget(local):
    b = local
    tid = task(b, {**TASK, "max_grants": 2})
    result = b.dispatch("request_access", {**REGISTRY, "task_id": tid}, PEER)["result"]
    b.dispatch("profile", {"grant_id": result["grant_id"]}, PEER)
    profile = {"profile": result["profile"]}
    assert b.dispatch("credentials", profile, PEER)["Expiration"] == result["expires"]
    b.profiles[result["profile"]].session = session(-1)
    assert "Expiration" in b.dispatch("credentials", profile, PEER)
    assert b.tasks[tid].used == 2
    b.profiles[result["profile"]].session = session(-1)
    denied = b.dispatch("credentials", profile, PEER)
    assert b.status(denied["request_id"])["error"] == "limit_exhausted"


def test_ask_renewal_and_timeout(local):
    b = local
    tid = task(b)
    b.dispatch("request_access", {**COMBINED, "task_id": tid}, PEER)
    result = respond(b)["result"]
    b.dispatch("profile", {"grant_id": result["grant_id"]}, PEER)
    b.profiles[result["profile"]].session = session(-1)
    renewal = b.dispatch("credentials", {"profile": result["profile"]}, PEER)
    assert renewal["error"] == "renewal_pending"
    rid = renewal["request_id"]
    b.pending[rid]["end"] = 0
    assert b.status(rid)["error"] == "approval_timeout"
    assert b.status(rid)["blocking"][0]["index"] == 2
    assert b.tasks[tid].used == 1


def test_locked_inflight(local, monkeypatch):
    b = local
    tid = task(b)

    def locked(*args):
        b.dispatch("lock", {}, PEER)
        return session()

    monkeypatch.setattr(provider, "issue", locked)
    response = b.dispatch("request_access", {**REGISTRY, "task_id": tid}, PEER)
    assert response["status"] != "accepted"
    assert not b.grants


def test_three_stage_provider(monkeypatch):
    p = Policy(parse(YAML, True))
    sts = grant_input(COMBINED, p, "process")
    calls = []

    class FakeSTS:
        def get_scoped_credentials(self, **args):
            calls.append(args)
            return {
                "Credentials": {
                    "AccessKeyId": "dummy",
                    "SecretAccessKey": "dummy",
                    "SessionToken": "dummy",
                    "Expiration": datetime.now(UTC) + timedelta(seconds=args["DurationSeconds"]),
                },
                "SessionInfo": {"Arn": IDENTITY["Arn"]},
                "ScopedPoliciesCount": len(calls),
            }

    monkeypatch.setattr(provider, "sdk", lambda *a: FakeSTS())

    def first(**kw):
        return provider.scope(
            session(900, 0), HOME, document(sts, HOME), kw["seconds"], kw["deadline"]
        ).model_dump(mode="json")

    monkeypatch.setattr(provider, "call", first)
    result = provider.issue(
        {"principal": IDENTITY, "home": HOME},
        p,
        p.ceiling,
        sts,
        300,
        session(900).expires.timestamp(),
        "",
    )
    assert result.layers == 3
    assert [c["Policy"] for c in calls] == [document(sts, HOME)] * 2 + [document(sts)]
    assert all(0 < c["DurationSeconds"] <= 300 for c in calls)


def test_full_duration_only_and_expiry(monkeypatch):
    class FakeSTS:
        def get_scoped_credentials(self, **args):
            assert set(args) == {"DurationSeconds"}
            return {
                "Credentials": {
                    "AccessKeyId": "dummy",
                    "SecretAccessKey": "dummy",
                    "SessionToken": "dummy",
                    "Expiration": session(900).expires,
                },
                "SessionInfo": {"Arn": IDENTITY["Arn"]},
                "ScopedPoliciesCount": 0,
            }

    monkeypatch.setattr(provider, "sdk", lambda *a: FakeSTS())
    with pytest.raises(Error, match="invalid_session"):
        provider.scope(session(800, 0), HOME, None, 300, session(600).expires.timestamp())


def test_policy_cannot_expand_existing_task(local):
    b = local
    proposal = {"goal": "batch", "regions": [HOME], "scope": {"sets": ["batch-42"]}}
    first = task(b, proposal)
    raw = parse(YAML, True)
    raw["rules"] = [r for r in raw["rules"] if r["decision"] != "ask"]
    b.dispatch("policy_apply", {"candidate": json.dumps(raw)}, PEER)
    respond(b)
    second = task(b, proposal)
    req = {**S3, "resources": [S3["resources"][0].replace("manifest", "customers/one")]}
    assert b.dispatch("request_access", {**req, "task_id": first}, PEER)["status"] == "pending"
    assert b.dispatch("request_access", {**req, "task_id": second}, PEER)["status"] == "accepted"


def test_critical_read_under_scoped_unlock(local):
    b = local
    tid = task(b, {"goal": "batch", "regions": [HOME], "scope": {"sets": ["batch-42"]}})
    b.dispatch("unlock", {"task_id": tid, "duration": "30s", "statement": 2}, PEER)
    respond(b)
    for folder, expected in [("private", "denied"), ("customers", "accepted")]:
        req = {
            **S3,
            "task_id": tid,
            "resources": [S3["resources"][0].replace("manifest", folder + "/one")],
        }
        assert b.dispatch("request_access", req, PEER)["status"] == expected


def test_read_only_exact_model_target(local, monkeypatch):
    import io

    b = local
    raw = parse(YAML, True)
    raw["defaults"]["allow_model_reads"] = True
    b.dispatch("policy_apply", {"candidate": json.dumps(raw)}, PEER)
    respond(b)
    tid = task(
        b,
        {
            "goal": "manifest",
            "regions": [HOME],
            "destination": "model",
            "scope": {"statements": [{k: S3[k] for k in ("actions", "resources", "region")}]},
        },
    )
    result = b.dispatch("request_access", {**S3, "task_id": tid}, PEER)["result"]
    assert "profile" not in result

    class FakeS3:
        def get_object(self, **params):
            assert params["Range"] == "bytes=0-65535"
            return {"Body": io.BytesIO(b"a" * 70000), "ContentRange": "bytes 0-65535/70000"}

    monkeypatch.setattr(provider, "sdk", lambda *args: FakeS3())
    ref = {"grant_id": result["grant_id"]}
    with pytest.raises(Error):
        b.dispatch("profile", ref, PEER)
    data = b.dispatch("read_with_grant", ref, PEER)
    assert data == {"untrusted": True, "truncated": True, "data": "a" * 65536}


def test_boto3_credential_process(local, monkeypatch):
    import sys
    from tempfile import TemporaryDirectory

    b = local
    tid = task(b)
    b.dispatch("request_access", {**COMBINED, "task_id": tid}, PEER)
    gid = respond(b)["result"]["grant_id"]
    with TemporaryDirectory(dir="/tmp") as home, socket.socket(socket.AF_UNIX) as sock:  # nosec B108
        state = Path(home) / transport.STATE.relative_to(Path.home())
        state.mkdir(parents=True)
        sock.bind(str(state / "broker"))
        sock.listen(8)
        worker = threading.Thread(target=transport.listen, args=(b, sock, False))
        worker.start()
        monkeypatch.setenv("HOME", home)
        monkeypatch.setattr(transport, "STATE", state)
        monkeypatch.setenv("AWS_PROFILE", "wrong")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "inherited")
        program = """
import boto3,os
from pathlib import Path
s=boto3.Session()
assert s.region_name=='eu-west-1'
assert s.get_credentials().method=='custom-process'
assert s.get_credentials().get_frozen_credentials().access_key=='test'
config=Path(os.environ["AWS_CONFIG_FILE"])
assert "dummy" not in config.read_text()
Path(os.environ["HOME"],"path").write_text(str(config))
"""
        try:
            assert client.execute(gid, [sys.executable, "-I", "-c", program]) == 0
            assert not Path((Path(home) / "path").read_text()).exists()
            assert b.tasks[tid].used == 1
        finally:
            b.stopping = True
            worker.join(timeout=3)


def test_owner_terminal_and_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(provider, "call", lambda **kwargs: IDENTITY)
    path = tmp_path / "journal.sqlite"
    b = broker.Broker(path)
    terminal = object()
    with pytest.raises(Error, match="terminal_required"):
        transport.admin(b, terminal, (123, "??"), "pair", {})
    assert transport.admin(b, terminal, PEER, "pair", {})["paired"]
    with pytest.raises(Error, match="already_paired"):
        transport.admin(b, object(), (124, "pts/4"), "pair", {})
    with pytest.raises(Error, match="not_paired"):
        transport.admin(b, object(), (124, "pts/4"), "next", {})
    transport.admin(b, terminal, PEER, "sign_in", {"profile": "test", "home": HOME})
    transport.admin(b, terminal, PEER, "clients", {"names": ["codex"]})
    with pytest.raises(Error):
        transport.admin(b, terminal, PEER, "clients", {"names": ["../bad"]})
    b.db.close()
    b = broker.Broker(path)
    assert b.login is None
    assert b.get("login")["principal"] == IDENTITY
    assert b.trusted() == {"codex"}
    b.db.close()


def test_overlong_session_rejected(local, monkeypatch):
    b = local
    tid = task(b)
    b.dispatch("unlock", {"task_id": tid, "statement": 1, "duration": "30s"}, PEER)
    respond(b)
    monkeypatch.setattr(provider, "issue", lambda *args: session(60))
    r = b.dispatch("request_access", {**REGISTRY, "task_id": tid}, PEER)
    assert r["error"] == "expired"
    assert not b.grants


def test_fake_reviewer_failure(local, monkeypatch):
    import openai

    b = local
    raw = parse(YAML, True)
    raw["reviewer"] = {"provider": "openrouter", "model": "test"}
    raw["rules"][1]["decision"] = "review"
    b.dispatch("policy_apply", {"candidate": json.dumps(raw)}, PEER)
    with b.mutex:
        msg = b.challenge()
        b.answer(msg["request_id"], msg["nonce"], True, key="placeholder")
    tid = task(b)
    done = threading.Event()
    original = b.review

    def run(rid):
        try:
            original(rid)
        finally:
            done.set()

    def offline(**kwargs):
        raise TimeoutError

    monkeypatch.setattr(b, "review", run)
    monkeypatch.setattr(openai, "OpenAI", offline)
    monkeypatch.setattr(reviewer, "kind", lambda key, model: "chat")
    result = b.dispatch("request_access", {**REGISTRY, "task_id": tid}, PEER)
    assert done.wait(5)
    assert b.status(result["request_id"])["status"] == "denied"
    assert not b.grants
    assert "TimeoutError" in b.reviewer_error


def test_s3_child_protections():
    data = parse(YAML, True)
    bound = {
        "region": HOME,
        "actions": ["s3:ListBucket"],
        "resources": ["arn:aws:s3:::company-data"],
        "prefix": "events/42/",
    }
    data["permissions"]["batch-42"].append(bound)
    p = Policy(data)

    def decision(prefix):
        return p.decide(Statement.parse({**bound, "prefix": prefix}, ACCOUNT, grant=True))

    assert decision("events/42/") == "deny"
    assert decision("events/42/customers/") == "ask"
    assert decision("events/42/other/") == "allow"


@pytest.mark.parametrize(
    "action",
    [
        "iam:PassRole",
        "sts:AssumeRoot",
        "ecr:GetAuthorizationToken",
        "sts:GetSessionToken",
        "iam:CreateServiceSpecificCredential",
        "ssm:SendCommand",
        "lambda:UpdateFunctionCode",
        "sts:GetScopedCredentials",
    ],
)
def test_critical_floor(action):
    assert Statement(HOME, action, ()).risk() == "deny"


def test_catalog_refresh(local, monkeypatch, tmp_path):
    from narrowkey.local import catalog as source

    b = local
    active = tmp_path / "active.gz"
    monkeypatch.setattr(source, "ACTIVE", active)
    completed = threading.Event()
    original = b.refresh

    def finish(rid):
        try:
            original(rid)
        finally:
            completed.set()

    monkeypatch.setattr(b, "refresh", finish)
    monkeypatch.setattr(source, "build", source.BASELINE.read_bytes)
    try:
        b.dispatch("refresh", {}, PEER)
        respond(b)
        assert completed.wait(5)
        assert respond(b)["status"] == "accepted"
        previous = active.read_bytes()
        assert previous == source.BASELINE.read_bytes()
        monkeypatch.setattr(source, "build", lambda: b"invalid")
        completed.clear()
        result = b.dispatch("refresh", {}, PEER)
        respond(b)
        assert completed.wait(5)
        assert b.status(result["request_id"])["error"] == "catalog_download_failed"
        assert active.read_bytes() == previous
    finally:
        catalog.cache_clear()


@pytest.mark.parametrize("name", ["codex", "claude-code", "opencode", "gemini"])
def test_setup_integrations(monkeypatch, tmp_path, name):
    from narrowkey.local import integrations as targets

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(targets, "STATE", tmp_path / "state")
    folder, settings = targets.TARGETS[name].skills, targets.TARGETS[name].settings
    path = tmp_path / settings
    path.parent.mkdir(parents=True, exist_ok=True)
    original = b'custom = "keep"\n' if name == "codex" else b'{"custom":"keep"}'
    path.write_bytes(original)
    targets.install(name, targets.plan(name))
    skill = tmp_path / folder / "narrowkey/SKILL.md"
    assert skill.read_bytes() == targets.SKILL.read_bytes()
    one = path.read_bytes()
    assert b"keep" in one
    assert b"--client" in one
    assert targets.plan(name) == {}
    assert path.read_bytes() == one
    targets.remove()
    assert not skill.parent.exists()
    targets.install(name, targets.plan(name))
    skill.write_text("custom")
    targets.remove()
    assert skill.read_text() == "custom"
    assert "narrowkey" not in path.read_text()
    assert "keep" in path.read_text()


def test_integration_rollback(monkeypatch, tmp_path):
    from narrowkey.local import integrations as targets

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(targets, "STATE", tmp_path / "state")
    changes = targets.plan("codex")
    original = targets.write
    calls = []

    def write(path, raw):
        calls.append(path)
        if len(calls) == 2:
            raise OSError("disk full")
        original(path, raw)

    monkeypatch.setattr(targets, "write", write)
    with pytest.raises(OSError, match="disk full"):
        targets.install("codex", changes)
    assert not (tmp_path / ".codex/config.toml").exists()
    assert not (tmp_path / ".agents/skills/narrowkey/SKILL.md").exists()


@pytest.mark.parametrize(
    ("service", "version", "allowed"),
    [
        ("es", "OpenSearch 3.7 R20260928", False),
        ("es", "OpenSearch 3.7 R20260929", True),
        ("es", "Elasticsearch 7.8 R20260720", True),
        ("neptune-db", "1.1.0.0", False),
        ("neptune-db", "1.2.0.0", True),
    ],
)
def test_compatibility(service, version, allowed):
    from narrowkey.local.iam import compatible

    assert compatible(f"arn:aws:{service}:{HOME}:{ACCOUNT}:test", version) == allowed


@pytest.mark.parametrize(
    "args",
    [
        ["exec", "--grant", "x", "echo"],
        ["exec", "--grant", "x", "--grant", "y", "--", "echo"],
        ["request", "--task", "x", "--task", "y"],
        ["unlock", "--duration", "60s", "--duration", "30s", "--full", "--global"],
    ],
)
def test_cli_repeated_options(args):
    assert CliRunner().invoke(app, args).exit_code == 2


def test_second_broker_preserves_state(tmp_path, monkeypatch):
    import fcntl

    folder = tmp_path / "state"
    folder.mkdir(mode=0o700)
    monkeypatch.setattr(transport, "STATE", folder)
    old = os.umask(0o077)
    try:
        with (folder / "lock").open("a") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            with pytest.raises(Error, match="broker_already_running"):
                transport.serve()
            assert not (folder / "journal.sqlite").exists()
    finally:
        os.umask(old)


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_mcp_forms(local, monkeypatch, mode):
    from mcp import Client, types

    from narrowkey.local import inline

    b = local

    def invoke(op, **kw):
        return b.dispatch(op, kw, PEER)

    monkeypatch.setattr(inline, "rpc", invoke)
    b.set_clients(["codex"])
    prompts = []

    async def form(context, params):
        prompts.append(params.message)
        if len(prompts) == 1:
            return types.ElicitResult(action="accept", content={"decision": "Approve"})
        return types.ElicitResult(action="cancel")

    async def run():
        server = client.mcp_server("codex")
        async with Client(server, mode=mode, elicitation_callback=form) as host:
            async with asyncio.timeout(5):
                b.disconnect()
                response = await host.call_tool("create_task", {"request": TASK})
                assert not response.is_error, response.content
                assert isinstance(response.content[0], types.TextContent)
                result = json.loads(response.content[0].text)
                assert result["status"] == "accepted", result
                assert "nonce" not in str(result)
                grant = {**COMBINED, "task_id": result["result"]["task_id"]}
                response = await host.call_tool("request_access", {"request": grant})
                assert isinstance(response.content[0], types.TextContent)
                assert json.loads(response.content[0].text)["error"] == "denied"
                assert not b.grants
                assert len(prompts) == 2
                assert TASK["goal"] in prompts[0]
                assert prompts[0].startswith("Narrowkey new task: " + TASK["goal"])
                assert "and 2 more" in prompts[0].splitlines()[1]
                assert "PID" not in prompts[0]
                for statement in COMBINED["statements"]:
                    assert statement["actions"][0] in prompts[1]
                assert not b.challenge()

    asyncio.run(run())


def adapter(b, session, method, params, peer=PEER, name="codex"):
    return b.dispatch(
        "mcp", {"session": session, "name": name, "method": method, "params": params}, peer
    )


def test_connected_client_decides_inline(local):
    import secrets

    b = local
    b.set_clients(["codex"])
    session = secrets.token_hex(32)
    other = secrets.token_hex(32)
    rid = adapter(b, session, "create_task", TASK)["request_id"]
    poll = {"request_id": rid}
    assert not b.challenge()  # nothing reaches the owner terminal
    with pytest.raises(Error):
        adapter(b, session, "unlock", {"global": True})
    assert "challenge" not in adapter(b, other, "poll", poll)
    assert "challenge" not in adapter(b, session, "poll", poll, (44, "pts/4"))
    msg = adapter(b, session, "poll", poll)["challenge"]
    assert msg["client_name"] == "codex"
    assert "challenge" not in adapter(b, session, "poll", poll)
    answer = {"request_id": rid, "nonce": msg["nonce"], "allow": True}
    assert adapter(b, other, "answer", answer)["status"] == "pending"
    assert adapter(b, session, "answer", answer)["status"] == "accepted"
    assert adapter(b, session, "answer", answer)["status"] == "accepted"  # replay changes nothing
    assert len(b.tasks) == 1
    assert session not in str(b.db.execute("select entry from events").fetchall())
    b.disconnect()
    assert adapter(b, other, "create_task", TASK, name="unknown")["error"] == "owner_offline"
    assert b.dispatch("create_task", TASK, PEER)["error"] == "owner_offline"
    rid = adapter(b, session, "create_task", TASK)["request_id"]
    msg = adapter(b, session, "poll", {"request_id": rid})["challenge"]
    b.set_clients([])
    stale = {"request_id": rid, "nonce": msg["nonce"], "allow": True}
    assert adapter(b, session, "answer", stale)["error"] == "not_connected"


def test_form_unavailable_returns_to_owner(local):
    import secrets

    b = local
    b.set_clients(["codex"])
    session = secrets.token_hex(32)
    rid = adapter(b, session, "create_task", TASK)["request_id"]
    shown = adapter(b, session, "poll", {"request_id": rid})["challenge"]
    assert adapter(b, session, "fallback", {"request_id": rid})["status"] == "pending"
    terminal = b.challenge()
    assert "client_name" not in terminal
    assert terminal["nonce"] != shown["nonce"]
    assert respond(b)["status"] == "accepted"


def test_mcp_without_forms_uses_terminal(local, monkeypatch):
    from mcp import Client, types

    from narrowkey.local import inline

    monkeypatch.setattr(inline, "rpc", lambda op, **kw: local.dispatch(op, kw, PEER))

    async def run():
        async with Client(client.mcp_server()) as host:
            result = await host.call_tool("create_task", {"request": TASK})
            assert isinstance(result.content[0], types.TextContent)
            assert json.loads(result.content[0].text)["status"] == "pending"
            assert "client_name" not in local.challenge()
            assert respond(local)["status"] == "accepted"

    asyncio.run(run())


def test_mcp_lock_during_automatic_issuance(local, monkeypatch):
    import secrets
    from concurrent.futures import ThreadPoolExecutor

    b = local
    tid = task(b)
    request = {**COMBINED, "task_id": tid, "statements": COMBINED["statements"][:2]}
    started = threading.Event()
    release = threading.Event()

    def issue(*args):
        started.set()
        release.wait(5)
        return session(seconds=args[4])

    monkeypatch.setattr(provider, "issue", issue)
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = pool.submit(adapter, b, secrets.token_hex(32), "request_access", request)
        try:
            assert started.wait(2)
            pool.submit(b.dispatch, "lock", {}, PEER).result(timeout=2)
        finally:
            release.set()
        assert pending.result()["status"] != "accepted"
    assert not b.grants


def test_mcp_stdio_connected_client(local):
    import sys
    from tempfile import TemporaryDirectory

    from mcp import Client, StdioServerParameters, types

    b = local

    async def host(home):
        async def form(context, params):
            return types.ElicitResult(action="accept", content={"decision": "Approve"})

        server = StdioServerParameters(
            command=sys.executable,
            args=["-I", "-m", "narrowkey", "mcp", "--client", "codex"],
            env={"HOME": home},
        )
        b.set_clients(["codex"])
        b.disconnect()
        async with Client(server, mode="legacy", elicitation_callback=form) as app:
            async with asyncio.timeout(10):
                response = await app.call_tool("create_task", {"request": TASK})
                assert isinstance(response.content[0], types.TextContent)
                result = json.loads(response.content[0].text)
                assert result["status"] == "accepted", result
                tid = result["result"]["task_id"]
                response = await app.call_tool(
                    "request_access", {"request": {**COMBINED, "task_id": tid}}
                )
                assert isinstance(response.content[0], types.TextContent)
                assert json.loads(response.content[0].text)["status"] == "accepted"
                assert "dummy" not in response.content[0].text
                assert b.tasks[tid].used == 1

    with TemporaryDirectory(dir="/tmp") as home, socket.socket(socket.AF_UNIX) as sock:  # nosec B108
        state = Path(home) / transport.STATE.relative_to(Path.home())
        state.mkdir(parents=True)
        sock.bind(str(state / "broker"))
        sock.listen(8)
        worker = threading.Thread(target=transport.listen, args=(b, sock, False))
        worker.start()
        try:
            asyncio.run(host(home))
        finally:
            b.stopping = True
            worker.join(timeout=3)


def test_mcp_resume_cannot_change_request_or_replay(local, monkeypatch):
    from types import SimpleNamespace

    from mcp import types

    from narrowkey.local import inline

    bridge = inline.Inline("codex")
    local.set_clients(["codex"])
    monkeypatch.setattr(inline, "rpc", lambda op, **kw: local.dispatch(op, kw, PEER))
    session = SimpleNamespace(
        client_params=None,
        client_capabilities=types.ClientCapabilities(elicitation=types.ElicitationCapability()),
    )
    ctx = SimpleNamespace(
        protocol_version="2026-07-28", request_state=None, input_responses=None, session=session
    )

    async def run():
        form = await bridge.call(ctx, "create_task", TASK)
        assert isinstance(form, types.InputRequiredResult)
        assert bridge.session not in form.model_dump_json()
        ctx.request_state = form.request_state
        ctx.input_responses = {
            "approval": types.ElicitResult(action="accept", content={"decision": "Approve"})
        }
        changed = await bridge.call(ctx, "create_task", {**TASK, "goal": "other"})
        assert changed == {"error": "expired"}
        replay = await bridge.call(ctx, "create_task", TASK)
        assert replay == {"error": "expired"}
        assert not local.tasks
        assert len(local.pending) == 1

    asyncio.run(run())


def test_errors_tell_the_agent_how_to_fix_the_request(local):
    statement = {"action": ["s3:ListAllMyBuckets"], "region": HOME, "resources": ["*"]}
    task = {"goal": "Count buckets", "regions": [HOME], "scope": {"statements": [statement]}}
    with pytest.raises(Error) as caught:
        local.dispatch("create_task", task, PEER)
    assert "missing actions" in str(caught.value.detail)
    assert "unknown action" in str(caught.value.detail)
    statement = {"actions": ["s3:ListAllMyBuckets"], "region": "cn-north-1", "resources": ["*"]}
    task = {"goal": "Count buckets", "scope": {"statements": [statement]}}
    with pytest.raises(Error) as caught:
        local.dispatch("create_task", task, PEER)
    assert "another AWS partition" in str(caught.value.detail)
    assert transport.reply(caught.value)["detail"] == caught.value.detail


def test_any_region_in_manual_mode_and_limits_only_automatic_decisions():
    manual = Policy(
        {
            "version": 2,
            "scope_source": "task",
            "account": ACCOUNT,
            "sts_region": "us-east-1",
            "regions": ["us-east-1"],
            "defaults": {"decision": "ask"},
        }
    )
    far = Statement.parse(
        {"actions": ["s3:ListAllMyBuckets"], "region": "ap-south-1", "resources": ["*"]}, ACCOUNT
    )
    assert manual.inside(far)
    assert manual.decide(far) == "ask"
    assert manual.expand({"statements": [far.wire(True)]})
    reviewed = Policy(
        {
            **manual.raw,
            "defaults": {"decision": "review"},
            "reviewer": {"provider": "openrouter", "model": "m"},
        }
    )
    near = Statement.parse(
        {"actions": ["s3:ListAllMyBuckets"], "region": "us-east-1", "resources": ["*"]}, ACCOUNT
    )
    assert reviewed.decide(near) == "review"
    assert reviewed.decide(far) == "ask"
    unlimited = Policy({k: v for k, v in reviewed.raw.items() if k != "regions"})
    assert unlimited.decide(far) == "review"


@pytest.mark.parametrize("resources", [[], ["*"]])
def test_all_resource_actions_accept_both_forms(resources):
    for grant in (False, True):
        st = Statement.parse(
            {"actions": ["s3:ListAllMyBuckets"], "region": HOME, "resources": resources},
            ACCOUNT,
            grant=grant,
        )
        assert st.targets == ("*",)


@pytest.mark.parametrize("prefix", ["", "/", "logs"])
def test_bucket_listing_needs_a_folder(local, prefix):
    statement = {
        "actions": ["s3:ListBucket"],
        "region": HOME,
        "resources": ["arn:aws:s3:::example-bucket"],
        "prefix": prefix,
    }
    task = {"goal": "List logs", "regions": [HOME], "scope": {"statements": [statement]}}
    with pytest.raises(Error) as caught:
        local.dispatch("create_task", task, PEER)
    assert '"delimiter": "/" without "prefix"' in str(caught.value.detail)


def test_unknown_grant_says_what_to_do(local):
    with pytest.raises(Error, match="unknown_grant") as caught:
        local.dispatch("profile", {"grant_id": "missing"}, PEER)
    assert "list_grants" in str(caught.value.detail)


BUCKET = "arn:aws:s3:::example-bucket"


def folders(prefix=""):
    st = {"actions": ["s3:ListBucket"], "region": HOME, "resources": [BUCKET], "delimiter": "/"}
    return {**st, "prefix": prefix} if prefix else st


@pytest.mark.parametrize("prefix", ["", "events/"])
def test_folder_listing_is_one_level_and_enforced_by_aws(prefix):
    st = Statement.parse(folders(prefix), ACCOUNT, grant=True)
    assert st.folders
    assert st.wire() == folders(prefix)
    (allow,) = json.loads(document([st]))["Statement"]
    assert allow["Condition"]["StringEquals"]["s3:delimiter"] == "/"
    if prefix:
        assert allow["Condition"]["StringEquals"]["s3:prefix"] == prefix
    else:
        assert allow["Condition"]["StringEqualsIfExists"] == {"s3:prefix": ""}
    recursive = {k: v for k, v in folders("events/").items() if k != "delimiter"}
    deeper = Statement.parse(folders("events/2026/"), ACCOUNT)
    assert not st.covers(Statement.parse(recursive, ACCOUNT))
    assert not st.covers(deeper)
    assert Statement.parse(recursive, ACCOUNT).covers(deeper)
    assert (
        "one level"
        in describe(
            {
                "operation": "grant",
                "request": {**folders(prefix), "justification": "j", "seconds": 60},
            }
        ).body
    )


@pytest.mark.parametrize(
    "change", [{"delimiter": ","}, {"prefix": "events"}, {"actions": ["s3:GetObject"]}]
)
def test_folder_listing_rejects_other_shapes(change):
    with pytest.raises(Error):
        Statement.parse({**folders(), **change}, ACCOUNT)


def test_every_bad_statement_is_reported_at_once(local):
    good = {"actions": ["s3:ListAllMyBuckets"], "region": HOME, "resources": ["*"]}
    bad_list = {"actions": ["s3:ListBucket"], "region": HOME, "resources": [BUCKET]}
    bad_region = {"actions": ["s3:GetBucketLocation"], "region": "xx-1", "resources": [BUCKET]}
    task = {"goal": "Explore", "scope": {"statements": [bad_list, good, bad_region]}}
    with pytest.raises(Error) as caught:
        local.dispatch("create_task", task, PEER)
    detail = str(caught.value.detail)
    assert detail.startswith("statement 0: s3:ListBucket needs")
    assert "statement 2: unknown region xx-1" in detail
    assert "statement 1" not in detail


def ask_each_time(b):
    manual = {
        "version": 2,
        "scope_source": "task",
        "account": ACCOUNT,
        "sts_region": HOME,
        "defaults": {"decision": "ask"},
    }
    assert b.owner_policy(json.dumps(manual), None)["applied"] is True
    return b


def test_grant_without_statements_uses_the_whole_task(local):
    b = ask_each_time(local)
    scope = [folders(), {"actions": ["s3:ListAllMyBuckets"], "region": HOME, "resources": ["*"]}]
    assert b.dispatch("create_task", {"goal": "Explore", "scope": {"statements": scope}}, PEER)
    tid = respond(b)["result"]["task_id"]
    base = {"task_id": tid, "seconds": 60, "justification": "j", "evidence": "e"}
    assert b.dispatch("request_access", base, PEER)["status"] == "pending"
    answer = respond(b)
    assert answer["status"] == "accepted"
    assert answer["decided_by"] == "you"
    grant = b.grants[answer["result"]["grant_id"]]
    assert set(grant.statements) == {Statement.parse(st, ACCOUNT) for st in scope}
    reused = b.dispatch("request_access", base, PEER)
    assert reused["decided_by"] == "existing grant"


def test_whole_task_grant_needs_exact_resources(local):
    b = ask_each_time(local)
    reads = {"actions": ["s3:GetObject"], "region": HOME, "resources": [BUCKET + "/data/*"]}
    assert b.dispatch("create_task", {"goal": "Read", "scope": {"statements": [reads]}}, PEER)
    tid = respond(b)["result"]["task_id"]
    base = {"task_id": tid, "seconds": 60, "justification": "j", "evidence": "e"}
    with pytest.raises(Error, match="unsupported_scope") as caught:
        b.dispatch("request_access", base, PEER)
    assert "task statement 0" in str(caught.value.detail)


def test_denial_says_who_decided(local):
    b = local
    tid = task(b)
    b.dispatch("request_access", {**COMBINED, "task_id": tid}, PEER)
    assert respond(b, False)["decided_by"] == "you"
    routine = {**COMBINED, "task_id": tid, "statements": COMBINED["statements"][:2]}
    assert b.dispatch("request_access", routine, PEER)["decided_by"] == "rule"


def decisions_reply(choice, confidence):
    return {"answers": {"decision": {"type": "choice", "choice": choice, "confidence": confidence}}}


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (decisions_reply("allow", 0.95), "allow"),
        (decisions_reply("deny", 0.9), "deny"),
        (decisions_reply("allow", 0.5), "ask"),
        ({"answers": {"decision": {"type": "refusal"}}}, None),
    ],
)
def test_decisions_model_reviews_with_one_choice(monkeypatch, answer, expected):
    sent = []

    def call(key, path, body=None):
        sent.append((path, body))
        return answer

    monkeypatch.setattr(reviewer, "call", call)
    monkeypatch.setattr(reviewer, "kind", lambda key, model: "decisions")
    if expected is None:
        with pytest.raises(Error, match="review_failed"):
            reviewer.decide("k", "vendor/decide", "request")
        return
    assert reviewer.decide("k", "vendor/decide", "request") == expected
    path, body = sent[0]
    assert path == "/decisions"
    assert body["state"] == "request"
    assert body["provider"] == {"data_collection": "deny"}
    assert set(body["questions"]["decision"]["criteria"]) == {"allow", "ask", "deny"}


def test_failed_review_tells_the_owner_why(local, monkeypatch):
    b = local
    raw = parse(YAML, True)
    raw["reviewer"] = {"provider": "openrouter", "model": "vendor/decide"}
    raw["rules"][1]["decision"] = "review"
    raw["defaults"]["manual_fallback"] = True
    b.dispatch("policy_apply", {"candidate": json.dumps(raw)}, PEER)
    with b.mutex:
        msg = b.challenge()
        b.answer(msg["request_id"], msg["nonce"], True, key="placeholder")
    tid = task(b)

    def broken(key, model, text):
        raise Error("review_failed", "OpenRouter 400: not a chat model")

    monkeypatch.setattr(reviewer, "decide", broken)
    monkeypatch.setattr(threading, "Thread", lambda target, args, daemon: Immediate(target, args))
    result = b.dispatch("request_access", {**REGISTRY, "task_id": tid}, PEER)
    assert result["blocking"][0]["reason"] == "review_failed"
    assert b.dispatch("status", {}, PEER)["reviewer_error"] == "OpenRouter 400: not a chat model"


class Immediate:
    def __init__(self, target, args):
        self.target, self.args = target, args

    def start(self):
        self.target(*self.args)


def test_task_can_allow_one_level_listings_at_any_depth(local):
    b = ask_each_time(local)
    anywhere = {**folders(), "subfolders": True}
    bound = Statement.parse(anywhere, ACCOUNT)
    assert bound.wire() == anywhere
    for prefix in ("", "events/", "events/2026-12-21/"):
        assert bound.covers(Statement.parse(folders(prefix), ACCOUNT, grant=True))
    recursive = {**folders("events/"), "prefix": "events/"}
    del recursive["delimiter"]
    assert not bound.covers(Statement.parse(recursive, ACCOUNT))
    under = Statement.parse({**folders("events/"), "subfolders": True}, ACCOUNT)
    assert not under.covers(Statement.parse(folders(), ACCOUNT))
    assert not Statement.parse(folders(), ACCOUNT).covers(bound)
    with pytest.raises(Error, match="invalid_request") as caught:
        Statement.parse(anywhere, ACCOUNT, grant=True)
    assert "only for task scopes" in str(caught.value.detail)
    for bad in ({**anywhere, "subfolders": 1}, {**recursive, "subfolders": True}):
        with pytest.raises(Error):
            Statement.parse(bad, ACCOUNT)
    assert (
        "anywhere in the bucket"
        in describe(
            {
                "operation": "task",
                "task": {
                    "goal": "g",
                    "deadline": "2026-12-21T14:30:00+00:00",
                    "scope": {"statements": [anywhere]},
                },
            }
        ).body
    )
    assert b.dispatch("create_task", {"goal": "Explore", "scope": {"statements": [anywhere]}}, PEER)
    tid = respond(b)["result"]["task_id"]
    base = {"task_id": tid, "seconds": 60, "justification": "j", "evidence": "e", "region": HOME}
    for prefix in ("", "events/", "events/a/", "events/b/", "logs/", "logs/x/"):
        b.dispatch("request_access", {**base, **folders(prefix)}, PEER)
        assert respond(b)["status"] == "accepted"
    assert b.tasks[tid].targets == {(BUCKET, "/")}


SECRET_BEARING = [
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "ssm:GetParameterHistory",
    "kms:Decrypt",
    "ec2:GetPasswordData",
    "ec2:GetConsoleOutput",
    "glue:GetConnection",
    "lambda:GetFunctionConfiguration",
    "ecs:DescribeTaskDefinition",
    "codebuild:BatchGetProjects",
    "batch:DescribeJobDefinitions",
    "codecommit:GetFile",
    "cloudformation:GetTemplate",
    "ecr:BatchGetImage",
    "sqs:ReceiveMessage",
]


@pytest.mark.parametrize("action", SECRET_BEARING)
def test_secret_bearing_reads_are_never_automatic(action):
    # A catalog refresh must not move these into the automatic group.
    assert action in catalog()[1]
    assert Statement(HOME, action, ()).risk() != "allow"


def test_low_risk_mode_marks_each_permission_on_the_task_form(local):
    b = local
    automatic = {
        "version": 2,
        "scope_source": "task",
        "account": ACCOUNT,
        "sts_region": HOME,
        "defaults": {"decision": "allow"},
    }
    assert b.owner_policy(json.dumps(automatic), None)["applied"] is True
    describe_instances = {"actions": ["ec2:DescribeInstances"], "region": HOME, "resources": ["*"]}
    secret = {
        "actions": ["secretsmanager:GetSecretValue"],
        "region": HOME,
        "resources": [f"arn:aws:secretsmanager:{HOME}:{ACCOUNT}:secret:db-AbCdEf"],
    }
    goal = {"goal": "Check the hosts", "scope": {"statements": [describe_instances, secret]}}
    b.dispatch("create_task", goal, PEER)
    with b.mutex:
        msg = b.challenge()
    assert msg["decisions"] == ["allow", "ask"]
    body = describe(msg).body
    assert "Automatic  ec2:DescribeInstances" in body
    assert "Ask        secretsmanager:GetSecretValue" in body
    with b.mutex:
        b.answer(msg["request_id"], msg["nonce"], True)
    tid = b.status(msg["request_id"])["result"]["task_id"]
    base = {"task_id": tid, "seconds": 60, "justification": "j", "evidence": "e", "region": HOME}
    granted = b.dispatch("request_access", {**base, **describe_instances}, PEER)
    assert granted["status"] == "accepted"
    assert granted["decided_by"] == "rule"
    assert b.dispatch("request_access", {**base, **secret}, PEER)["status"] == "pending"
