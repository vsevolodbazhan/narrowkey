"""HTTPS CONNECT proxy that is the sandbox's only way out.

The launcher runs this file's source with the proxy image's python3. Keep it self-contained,
standard library only and compatible with Python 3.8.
"""

import asyncio
import ipaddress
import socket
import sys

PORT = 3128
CONNECTIONS = 64
HEADER = 8192


def allowed(authority, hosts):
    """Return the host when AUTHORITY is an allowlisted host on port 443, else None."""
    host, sep, port = authority.rpartition(":")
    host = host.lower().rstrip(".")
    if not sep or port != "443" or host not in hosts:
        return None
    return host


def public(address):
    ip = ipaddress.ip_address(address)
    return ip.is_global and not ip.is_multicast


async def resolve(host):
    """Resolve HOST and refuse it unless every address is public."""
    infos = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    addresses = [info[4][0] for info in infos]
    if not addresses or not all(public(a) for a in addresses):
        raise PermissionError(host)
    return addresses[0]


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


def log(*parts):
    print("proxy", *(ascii(p) for p in parts), file=sys.stderr, flush=True)


async def handle(reader, writer, hosts, resolver, upstream):
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
        if len(head) > HEADER:
            raise ValueError("header too large")
        request = head.split(b"\r\n", 1)[0].decode("ascii", "replace").split(" ")
        host = None
        if len(request) == 3 and request[0] == "CONNECT":
            host = allowed(request[1], hosts)
        if not host:
            log("refused", " ".join(request)[:200])
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
            return
        try:
            address = await resolver(host)
            target = await asyncio.wait_for(asyncio.open_connection(address, upstream), 10)
        except Exception as exc:
            log("unreachable", host, type(exc).__name__)
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
            return
        log("tunnel", host)
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        upstream_reader, upstream_writer = target
        await asyncio.gather(pipe(reader, upstream_writer), pipe(upstream_reader, writer))
    except Exception:
        writer.close()


async def serve(hosts, port=PORT, resolver=resolve, upstream=443, ready=None):
    slots = asyncio.Semaphore(CONNECTIONS)

    async def guarded(reader, writer):
        if slots.locked():
            writer.close()
            return
        async with slots:
            await handle(reader, writer, hosts, resolver, upstream)

    server = await asyncio.start_server(guarded, "0.0.0.0", port, limit=HEADER)  # noqa: S104  # nosec B104
    if ready is not None:
        ready(server.sockets[0].getsockname()[1])
    async with server:
        await server.serve_forever()


def main(argv):
    hosts = frozenset(h for h in argv[1].split(",") if h)
    if not hosts:
        raise SystemExit("usage: proxy HOST[,HOST...]")
    asyncio.run(serve(hosts, ready=lambda port: print("ready", port, flush=True)))


if __name__ == "__main__":
    main(sys.argv)
