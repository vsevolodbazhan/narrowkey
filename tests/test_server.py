import asyncio
import os
from unittest.mock import Mock

import pytest
from conftest import BUCKET, MANIFEST, REGION, RUN, request
from mcp.server.mcpserver.exceptions import ToolError
from typer.testing import CliRunner

from narrowkey import server
from narrowkey.legacy import app


def test_request_access_returns_stage_three_credentials(rig):
    broker = rig.start()
    mcp = server.server(broker)

    tools = asyncio.run(mcp.list_tools())
    assert {tool.name for tool in tools} == {"request_access"}

    def call(tool, **args):
        return asyncio.run(mcp.call_tool(tool, args))

    rig.parents()
    req = request(MANIFEST)
    rig.grant(req)
    result = call("request_access", request=req.model_dump(mode="json"))
    creds = result.structured_content
    assert set(creds) == {
        "access_key_id",
        "secret_access_key",
        "session_token",
        "region",
        "expires",
    }
    assert creds["access_key_id"] == "ASIA" + "3" * 16
    assert creds["secret_access_key"].startswith("secret-3-")
    assert creds["session_token"].startswith("token-3-")
    assert creds["region"] == REGION
    assert rig.root.secret not in str(result)
    assert rig.root.token not in str(result)

    with pytest.raises(ToolError):
        call("request_access", request=request("outside/").model_dump(mode="json"))
    assert [(d.stage, d.scope and d.scope.target.path) for d in rig.denials()] == [
        ("policy", "outside/"),
    ]

    for path in rig.store.directory.iterdir():
        data = path.read_bytes()
        assert rig.root.secret.encode() not in data
        assert rig.root.token.encode() not in data
        assert creds["secret_access_key"].encode() not in data
        assert creds["session_token"].encode() not in data


def test_server_refuses_non_stage_three_session(rig):
    broker = Mock()
    broker.region = REGION
    broker.issue.return_value = rig.root.model_copy(update={"layers": 2})
    mcp = server.server(broker)

    with pytest.raises(ToolError):
        asyncio.run(
            mcp.call_tool("request_access", {"request": request(RUN).model_dump(mode="json")})
        )


def register(rig, tmp_path):
    runner = CliRunner()
    (tmp_path / "policy.json").write_text(rig.policy.model_dump_json(exclude_none=True))
    path = tmp_path / "task.json"
    path.write_text(rig.task.model_dump_json())
    result = runner.invoke(app, ["register", str(path), "--home", str(tmp_path)])
    assert result.exit_code == 0, result.exception
    return runner


def test_cli_trusted_lifecycle(rig, tmp_path):
    runner = register(rig, tmp_path)
    args = ["run", "--home", str(tmp_path)]
    assert runner.invoke(app, ["audit", *args]).exit_code == 0
    assert runner.invoke(app, ["audit", *args, "--reconcile"]).exit_code == 2
    assert runner.invoke(app, ["close", *args]).exit_code == 0
    assert runner.invoke(app, ["run", *args, "reader", "image", "--", "command"]).exit_code != 0


def test_docker_boundary(rig, tmp_path, monkeypatch):
    image = os.getenv("NARROWKEY_TEST_IMAGE")
    if not image:
        pytest.skip("set NARROWKEY_TEST_IMAGE to a local Python image")
    runner = register(rig, tmp_path)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", rig.root.secret)
    monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", str(tmp_path / "task.json"))
    probe = """
import json, os, socket, sys
from urllib.parse import urlsplit
assert os.geteuid()==65534
assert not os.path.exists('/root/.aws') and not os.path.exists('/tmp/.aws')
assert not os.path.exists(sys.argv[1]) and not os.path.exists('/var/run/docker.sock')
assert [k for k in os.environ if k.startswith('AWS_')]==['AWS_EC2_METADATA_DISABLED']
proxy=urlsplit(os.environ['HTTPS_PROXY'])
def tunnel(authority):
    s=socket.create_connection((proxy.hostname, proxy.port), timeout=20)
    s.sendall(('CONNECT %s HTTP/1.1\\r\\n\\r\\n' % authority).encode())
    status=s.recv(200).split(b'\\r\\n')[0]
    s.close()
    return status
for refused in ('example.org:443','other.s3.eu-north-1.amazonaws.com:443','169.254.169.254:443'):
    assert tunnel(refused)==b'HTTP/1.1 403 Forbidden', refused
for address in (('1.1.1.1',443),('example.com',443)):
    try:
        socket.create_connection(address, timeout=5).close()
    except OSError:
        pass
    else:
        raise AssertionError(address)
def rpc(method, params, i):
    msg=dict(jsonrpc="2.0",method=method,params=params)
    if i: msg['id']=i
    print(json.dumps(msg),flush=True)
    if i: return json.loads(input())['result']
rpc('initialize',{'protocolVersion':'2025-06-18','capabilities':{},
                  'clientInfo':{'name':'probe','version':'1'}},1)
rpc('notifications/initialized',{},None)
tools=rpc('tools/list',{},2)['tools']
assert {x['name'] for x in tools}=={'request_access'}
call={'name':'request_access','arguments':{'request':json.loads(sys.argv[2])}}
assert rpc('tools/call',call,3)['isError']
print('isolated',file=sys.stderr)
"""
    result = runner.invoke(
        app,
        [
            "run",
            "run",
            "reader",
            image,
            "--home",
            str(tmp_path),
            "--",
            "python",
            "-c",
            probe,
            str(tmp_path / "policy.json"),
            request("outside/").model_dump_json(),
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert "isolated" in result.output


def test_docker_egress_allowlist(rig, tmp_path, monkeypatch):
    image = os.getenv("NARROWKEY_TEST_IMAGE")
    if not image:
        pytest.skip("set NARROWKEY_TEST_IMAGE to a local Python image with network access")
    runner = register(rig, tmp_path)
    monkeypatch.setenv("NARROWKEY_PROBE_VALUE", "passed")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", rig.root.secret)
    probe = f"""
import os, socket, sys
from urllib.parse import urlsplit
assert os.environ['NARROWKEY_PROBE_VALUE']=='passed'
assert [k for k in os.environ if k.startswith('AWS_')]==['AWS_EC2_METADATA_DISABLED']
proxy=urlsplit(os.environ['HTTPS_PROXY'])
def tunnel(authority):
    s=socket.create_connection((proxy.hostname, proxy.port), timeout=20)
    s.sendall(('CONNECT %s HTTP/1.1\\r\\n\\r\\n' % authority).encode())
    status=s.recv(200).split(b'\\r\\n')[0]
    s.close()
    return status
for allowed in (
    'example.com:443',
    's3.{REGION}.amazonaws.com:443',
    '{BUCKET}.s3.{REGION}.amazonaws.com:443',
):
    assert tunnel(allowed)==b'HTTP/1.1 200 Connection established', allowed
for refused in ('example.org:443','example.com:80','169.254.169.254:443'):
    assert tunnel(refused)==b'HTTP/1.1 403 Forbidden', refused
for address in (('1.1.1.1',443),('example.com',443)):
    try:
        socket.create_connection(address, timeout=5).close()
    except OSError:
        pass
    else:
        raise AssertionError(address)
print('egress limited',file=sys.stderr)
"""
    result = runner.invoke(
        app,
        [
            "run",
            "run",
            "reader",
            image,
            "--home",
            str(tmp_path),
            "--allow-host",
            "example.com",
            "--pass-env",
            "NARROWKEY_PROBE_VALUE",
            "--",
            "python",
            "-c",
            probe,
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert "egress limited" in result.output
