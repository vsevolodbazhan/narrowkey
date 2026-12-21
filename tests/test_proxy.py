import asyncio

import pytest

from narrowkey import proxy

HOSTS = frozenset({"api.example.com"})


@pytest.mark.parametrize(
    ("authority", "expected"),
    [
        ("api.example.com:443", "api.example.com"),
        ("API.Example.com.:443", "api.example.com"),
        ("api.example.com:80", None),
        ("api.example.com", None),
        ("other.example.com:443", None),
        ("api.example.com.evil.test:443", None),
        ("[::1]:443", None),
    ],
)
def test_allowlist(authority, expected):
    assert proxy.allowed(authority, HOSTS) == expected


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("8.8.8.8", True),
        ("2606:4700::1111", True),
        ("127.0.0.1", False),
        ("10.0.0.1", False),
        ("192.168.65.254", False),
        ("169.254.169.254", False),
        ("::1", False),
        ("fd00::1", False),
        ("224.0.0.1", False),
    ],
)
def test_only_public_addresses(address, expected):
    assert proxy.public(address) is expected


def test_resolve_refuses_private_names():
    with pytest.raises(PermissionError):
        asyncio.run(proxy.resolve("localhost"))


async def exchange(port, request):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(request)
    await writer.drain()
    status = await reader.readuntil(b"\r\n\r\n")
    return status.split(b"\r\n", 1)[0], reader, writer


def test_tunnels_only_allowed_hosts():
    async def scenario():
        async def echo(reader, writer):
            writer.write(await reader.read(100))
            await writer.drain()
            writer.close()

        upstream = await asyncio.start_server(echo, "127.0.0.1", 0)
        upstream_port = upstream.sockets[0].getsockname()[1]

        async def resolver(host):
            if host != "api.example.com":
                raise AssertionError(host)
            return "127.0.0.1"

        ready = asyncio.get_running_loop().create_future()
        task = asyncio.create_task(
            proxy.serve(HOSTS, 0, resolver=resolver, upstream=upstream_port, ready=ready.set_result)
        )
        port = await ready
        line, reader, writer = await exchange(port, b"CONNECT api.example.com:443 HTTP/1.1\r\n\r\n")
        assert line == b"HTTP/1.1 200 Connection established"
        writer.write(b"ping")
        assert await reader.read(100) == b"ping"
        writer.close()
        for request in (
            b"CONNECT other.example.com:443 HTTP/1.1\r\n\r\n",
            b"CONNECT api.example.com:80 HTTP/1.1\r\n\r\n",
            b"GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        ):
            line, _, writer = await exchange(port, request)
            assert line == b"HTTP/1.1 403 Forbidden"
            writer.close()
        task.cancel()
        upstream.close()

    asyncio.run(scenario())


def test_unresolvable_host_is_a_bad_gateway():
    async def scenario():
        async def resolver(host):
            raise PermissionError(host)

        ready = asyncio.get_running_loop().create_future()
        task = asyncio.create_task(proxy.serve(HOSTS, 0, resolver=resolver, ready=ready.set_result))
        line, _, writer = await exchange(
            await ready, b"CONNECT api.example.com:443 HTTP/1.1\r\n\r\n"
        )
        assert line == b"HTTP/1.1 502 Bad Gateway"
        writer.close()
        task.cancel()

    asyncio.run(scenario())
