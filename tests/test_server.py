import asyncio
import io
import os
from datetime import timedelta
from unittest.mock import Mock

import pytest
from conftest import BUCKET, MANIFEST, RUN, request
from mcp.server.mcpserver.exceptions import ToolError
from typer.testing import CliRunner

from narrowkey import server
from narrowkey.cli import app


def test_private_relay(rig, monkeypatch):
    broker = rig.start()
    mcp = server.server(broker)
    s3 = Mock()
    clients = []

    def client(service, region, session):
        assert service == "s3"
        assert region == broker.region
        assert session.layers == 3
        clients.append(session)
        return s3

    monkeypatch.setattr(server, "client", client)

    def call(tool, **args):
        return asyncio.run(mcp.call_tool(tool, args))

    with pytest.raises(ToolError):
        call("read_object", handle="unknown", key=MANIFEST)
    rig.parents()
    req = request(MANIFEST)
    rig.grant(req)
    result = call("request_access", request=req.model_dump(mode="json"))
    assert rig.root.secret not in str(result)
    assert rig.root.token not in str(result)
    handle = result.structured_content["handle"]
    with pytest.raises(ToolError):
        call("list_prefix", handle=handle, prefix=RUN)
    with pytest.raises(ToolError):
        call("read_object", handle=handle, key=RUN + "sibling")
    assert not clients
    s3.get_object.return_value = {"Body": io.BytesIO(b"data"), "ServerSideEncryption": "AES256"}
    assert "ZGF0YQ==" in str(call("read_object", handle=handle, key=MANIFEST))
    s3.get_object.assert_called_once_with(Bucket=BUCKET, Key=MANIFEST, Range="bytes=0-1048575")
    s3.get_object.return_value = {"Body": io.BytesIO(b"data"), "ServerSideEncryption": "aws:kms"}
    with pytest.raises(ToolError):
        call("read_object", handle=handle, key=MANIFEST)
    req = request(RUN, "list")
    rig.grant(req, 2)
    listing = call("request_access", request=req.model_dump(mode="json")).structured_content[
        "handle"
    ]
    with pytest.raises(ToolError):
        call("read_object", handle=listing, key=MANIFEST)
    s3.list_objects_v2.return_value = {"Contents": [{"Key": MANIFEST}]}
    assert MANIFEST in str(call("list_prefix", handle=listing, prefix=RUN))
    s3.list_objects_v2.assert_called_once_with(Bucket=BUCKET, Prefix=RUN)
    rig.at += timedelta(seconds=300)
    with pytest.raises(ToolError):
        call("list_prefix", handle=listing, prefix=RUN)
    assert [(d.stage, d.scope and d.scope.target.path, d.detail) for d in rig.denials()] == [
        ("grant", None, "unknown handle for read"),
        ("grant", RUN, "outside grant"),
        ("grant", RUN + "sibling", "outside grant"),
        ("s3", MANIFEST, "unsupported encryption"),
        ("grant", MANIFEST, "outside grant"),
        ("grant", RUN, "expired"),
    ]
    for path in rig.store.directory.iterdir():
        assert rig.root.secret.encode() not in path.read_bytes()
        assert rig.root.token.encode() not in path.read_bytes()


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
assert os.geteuid()==65534
assert not os.path.exists('/root/.aws') and not os.path.exists('/tmp/.aws')
assert not os.path.exists(sys.argv[1]) and not os.path.exists('/var/run/docker.sock')
assert [k for k in os.environ if k.startswith('AWS_')]==['AWS_EC2_METADATA_DISABLED']
assert socket.if_nameindex()==[(1,'lo')]
def rpc(method, params, i):
    msg=dict(jsonrpc="2.0",method=method,params=params)
    if i: msg['id']=i
    print(json.dumps(msg),flush=True)
    if i: return json.loads(input())['result']
rpc('initialize',{'protocolVersion':'2025-06-18','capabilities':{},
                  'clientInfo':{'name':'probe','version':'1'}},1)
rpc('notifications/initialized',{},None)
tools=rpc('tools/list',{},2)['tools']
assert {x['name'] for x in tools}=={'request_access','list_prefix','read_object'}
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
    probe = """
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
assert tunnel('example.com:443')==b'HTTP/1.1 200 Connection established', tunnel('example.com:443')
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
